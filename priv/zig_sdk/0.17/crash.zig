const std = @import("std");
const builtin = @import("builtin");
const os = @import("os.zig");
const wire = @import("wire.zig");

pub const stderr_ring_capacity: usize = 4096;

/// Private isolated RPC I/O handles (separate from stdin/stdout/stderr).
pub var rpc_in: os.IoHandle = if (os.is_windows) std.os.windows.INVALID_HANDLE_VALUE else 0;
pub var rpc_out: os.IoHandle = if (os.is_windows) std.os.windows.INVALID_HANDLE_VALUE else 1;

var capture_read_handle: os.IoHandle = if (os.is_windows) std.os.windows.INVALID_HANDLE_VALUE else -1;
var stdio_initialized: bool = false;
var watchdog_started: bool = false;
var main_stack_top: usize = 0;

/// Single-writer 4 KiB ring buffer capturing redirected stdout and stderr.
var stderr_ring: [stderr_ring_capacity]u8 = undefined;
var stderr_total_written: usize = 0;
var ring_frozen: u8 = 0;
var reader_draining: u8 = 0;
var ring_seq: usize = 0;

/// Atomic telemetry about the currently executing RPC call for crash forensics.
var current_req_id: u32 = 0;
var current_fn_idx: u32 = 0xFFFF_FFFF;
var in_flight: u8 = 0;
var crash_emitted: u8 = 0;

/// Static .bss scratch buffers used strictly inside panic/signal/exception crash reporting.
var panic_trace_buf: [6144]u8 = undefined;
var crash_frame_buf: [wire.header_size + 24576]u8 = undefined;
var drain_tmp_buf: [1024]u8 = undefined;
var posix_alt_stack: [64 * 1024]u8 align(16) = undefined;

pub fn setCurrentRequest(req_id: u32, fn_idx: u32) void {
    @atomicStore(u32, &current_req_id, req_id, .release);
    @atomicStore(u32, &current_fn_idx, fn_idx, .release);
    @atomicStore(u8, &in_flight, 1, .release);
}

pub fn clearCurrentRequest() void {
    @atomicStore(u8, &in_flight, 0, .release);
}

/// Stage 1 (single-threaded): Isolate stdin/stdout/stderr, install altstack,
/// Linux PR_SET_PDEATHSIG, and hardware fault/exception handlers.
/// Must run BEFORE sideband connect and OS sandbox restriction.
pub fn initStdioAndSignals(stack_top_addr: usize) !void {
    if (stdio_initialized) return;
    main_stack_top = stack_top_addr;

    if (os.is_windows) {
        try WindowsImpl.initStdioAndHandlers();
    } else {
        try PosixImpl.initStdioAndSignals();
    }
    stdio_initialized = true;
}

/// Stage 2 (post-sandbox): Spawn background stderr-capture & parent-exit watchdog thread
/// so the background thread inherits the irreversible OS kernel sandbox.
pub fn startWatchdog() !void {
    if (watchdog_started) return;
    if (os.is_windows) {
        try WindowsImpl.startWatchdog();
    } else {
        try PosixImpl.startWatchdog();
    }
    watchdog_started = true;
}

/// Pre-loads ELF DWARF symbol tables in Debug builds BEFORE Landlock permanently
/// locks filesystem access, so Debug panics inside a deny-all kernel sandbox still
/// report exact `file:line:col` stacktraces.
pub fn prewarmDebugInfo() void {
    if (builtin.mode == .debug and builtin.os.tag == .linux) {
        var scratch: [256]u8 = undefined;
        var w = std.Io.Writer.fixed(&scratch);
        const term: std.Io.Terminal = .{ .writer = &w, .mode = .no_color };
        std.debug.writeCurrentStackTrace(.{
            .first_address = @returnAddress(),
            .allow_unsafe_unwind = true,
        }, term) catch {};
    }
}

/// Convenience combined initializer for direct standalone callers.
pub fn init(stack_top_addr: usize) !void {
    try initStdioAndSignals(stack_top_addr);
    try startWatchdog();
}

fn appendToRing(bytes: []const u8) void {
    const seq = @atomicLoad(usize, &ring_seq, .monotonic);
    @atomicStore(usize, &ring_seq, seq +% 1, .release);
    var pos = stderr_total_written;
    for (bytes) |b| {
        stderr_ring[pos % stderr_ring_capacity] = b;
        pos +%= 1;
    }
    stderr_total_written = pos;
    @atomicStore(usize, &ring_seq, seq +% 2, .release);
}

fn freezeRingAndDrain() []const u8 {
    @atomicStore(u8, &ring_frozen, 1, .seq_cst);
    var spins: usize = 0;
    while (@atomicLoad(u8, &reader_draining, .acquire) != 0 and spins < 100_000) : (spins += 1) {
        std.atomic.spinLoopHint();
    }
    if (os.is_windows) {
        return WindowsImpl.drainPipeNonBlocking();
    } else {
        return PosixImpl.drainPipeNonBlocking();
    }
}

/// Custom Zig panic handler wired into `root.panic`.
pub const Panic = std.debug.FullPanic(handleZigPanic);

fn handleZigPanic(msg: []const u8, first_trace_addr: ?usize) noreturn {
    @branchHint(.cold);
    if (@atomicRmw(u8, &crash_emitted, .Xchg, 1, .acq_rel) != 0) {
        os.exitImmediate(101);
    }

    const extra = freezeRingAndDrain();

    var trace_writer = std.Io.Writer.fixed(&panic_trace_buf);
    const term: std.Io.Terminal = .{
        .writer = &trace_writer,
        .mode = .no_color,
    };
    std.debug.writeCurrentStackTrace(.{
        .first_address = first_trace_addr orelse @returnAddress(),
        .allow_unsafe_unwind = true,
    }, term) catch {};

    emitCrashFrame("panic", null, null, msg, trace_writer.buffered(), extra);
    os.exitImmediate(101);
}

// ============================================================================
// POSIX implementation (Linux + macOS/BSD)
// ============================================================================
const PosixImpl = if (!os.is_windows) struct {
    const posix = std.posix;

    extern "c" fn close(fd: posix.fd_t) c_int;
    extern "c" fn fcntl(fd: posix.fd_t, cmd: c_int, ...) c_int;
    extern "c" fn open(path: [*:0]const u8, oflag: c_int, ...) c_int;

    const F_SETFD: c_int = 2;
    const F_GETFL: c_int = 3;
    const F_SETFL: c_int = 4;
    const FD_CLOEXEC: c_int = 1;
    const O_RDONLY_FLAG: c_int = 0;
    const O_NONBLOCK_FLAG: c_int = switch (builtin.os.tag) {
        .macos, .ios, .freebsd, .netbsd, .openbsd => 0x0004,
        .linux => 0x0800,
        else => 0x0800,
    };

    var parent_pid: posix.pid_t = 0;

    fn setCloexec(fd: posix.fd_t) void {
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC);
    }

    fn initStdioAndSignals() !void {
        parent_pid = posix.getppid();

        const ign: posix.Sigaction = .{
            .handler = .{ .handler = posix.SIG.IGN },
            .mask = posix.sigemptyset(),
            .flags = 0,
        };
        posix.sigaction(.PIPE, &ign, null);

        // 1. Isolate stdin (fd 0) -> private rpc_in, redirect fd 0 -> /dev/null
        const dup_in = std.c.dup(0);
        if (dup_in < 0) return error.DupFailed;
        setCloexec(dup_in);
        rpc_in = dup_in;

        const dev_null = open("/dev/null", O_RDONLY_FLAG);
        if (dev_null >= 0) {
            _ = std.c.dup2(dev_null, 0);
            if (dev_null != 0) _ = close(dev_null);
        }

        // 2. Isolate stdout (fd 1) -> private rpc_out
        const dup_out = std.c.dup(1);
        if (dup_out < 0) return error.DupFailed;
        setCloexec(dup_out);
        rpc_out = dup_out;

        // 3. Internal pipe capturing BOTH fd 1 (stdout) and fd 2 (stderr)
        var pipe_fds: [2]posix.fd_t = undefined;
        if (std.c.pipe(&pipe_fds) != 0) return error.PipeFailed;

        const pipe_r = pipe_fds[0];
        const pipe_w = pipe_fds[1];
        setCloexec(pipe_r);
        setCloexec(pipe_w);

        if (std.c.dup2(pipe_w, 1) < 0) return error.Dup2Failed;
        if (std.c.dup2(pipe_w, 2) < 0) return error.Dup2Failed;
        if (pipe_w != 1 and pipe_w != 2) {
            _ = close(pipe_w);
        }
        capture_read_handle = pipe_r;

        // 4. Linux orphan prevention (with race-closing ppid check)
        if (builtin.os.tag == .linux) {
            _ = posix.prctl(.SET_PDEATHSIG, .{@intFromEnum(posix.SIG.KILL)}) catch {};
            if (posix.getppid() != parent_pid) {
                std.c._exit(1);
            }
        }

        // 5. Register 64 KiB static .bss alternate signal stack so SA.ONSTACK catches stack overflows
        const ss: posix.stack_t = .{
            .sp = if (builtin.os.tag == .freebsd or builtin.os.tag == .openbsd)
                @ptrCast(&posix_alt_stack)
            else
                &posix_alt_stack,
            .size = @intCast(posix_alt_stack.len),
            .flags = 0,
        };
        posix.sigaltstack(&ss, null) catch {};

        // 6. Async-signal-safe hardware fault handlers on altstack with full signal mask
        const act: posix.Sigaction = .{
            .handler = .{ .sigaction = handleSignalPosix },
            .mask = posix.sigfillset(),
            .flags = (posix.SA.SIGINFO | posix.SA.RESETHAND | posix.SA.ONSTACK),
        };
        posix.sigaction(.SEGV, &act, null);
        posix.sigaction(.BUS, &act, null);
        posix.sigaction(.ILL, &act, null);
        posix.sigaction(.FPE, &act, null);
        posix.sigaction(.ABRT, &act, null);
    }

    fn startWatchdog() !void {
        const thr = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, watchdogAndStderrLoop, .{});
        thr.detach();
    }

    fn watchdogAndStderrLoop() void {
        if (os.is_bsd_macos) {
            kqueueWatchdogAndStderrLoop();
        } else {
            stderrReaderLoop();
        }
    }

    fn kqueueWatchdogAndStderrLoop() void {
        const kq = std.c.kqueue();
        if (kq < 0) {
            stderrReaderLoop();
            return;
        }
        setCloexec(kq);

        const NOTE_EXIT: u32 = 0x80000000;
        var changelist = [2]std.c.Kevent{
            .{
                .ident = @intCast(capture_read_handle),
                .filter = std.c.EVFILT.READ,
                .flags = std.c.EV.ADD | std.c.EV.ENABLE,
                .fflags = 0,
                .data = 0,
                .udata = 0,
            },
            .{
                .ident = @intCast(parent_pid),
                .filter = std.c.EVFILT.PROC,
                .flags = std.c.EV.ADD | std.c.EV.ENABLE | std.c.EV.ONESHOT,
                .fflags = NOTE_EXIT,
                .data = 0,
                .udata = 0,
            },
        };
        _ = std.c.kevent(kq, &changelist, 2, &changelist, 0, null);

        if (posix.getppid() != parent_pid) {
            std.c._exit(1);
        }

        var events: [4]std.c.Kevent = undefined;
        var local: [512]u8 = undefined;
        var pipe_active = true;

        while (true) {
            const n = std.c.kevent(kq, &events, 0, &events, events.len, null);
            if (n < 0) {
                if (posix.errno(n) == .INTR) continue;
                _ = close(kq);
                return;
            }
            var i: usize = 0;
            while (i < @as(usize, @intCast(n))) : (i += 1) {
                const ev = events[i];
                if (ev.filter == std.c.EVFILT.PROC) {
                    std.c._exit(1);
                } else if (ev.filter == std.c.EVFILT.READ and pipe_active) {
                    @atomicStore(u8, &reader_draining, 1, .seq_cst);
                    if (@atomicLoad(u8, &ring_frozen, .seq_cst) != 0) {
                        @atomicStore(u8, &reader_draining, 0, .release);
                        _ = close(kq);
                        return;
                    }
                    const rc = std.c.read(capture_read_handle, &local, local.len);
                    if (rc > 0) {
                        appendToRing(local[0..@intCast(rc)]);
                    }
                    @atomicStore(u8, &reader_draining, 0, .release);
                    if (rc == 0) {
                        // Detach EOF capture pipe from kqueue while keeping EVFILT_PROC watchdog armed!
                        var del = [1]std.c.Kevent{.{
                            .ident = @intCast(capture_read_handle),
                            .filter = std.c.EVFILT.READ,
                            .flags = std.c.EV.DELETE,
                            .fflags = 0,
                            .data = 0,
                            .udata = 0,
                        }};
                        _ = std.c.kevent(kq, &del, 1, &del, 0, null);
                        pipe_active = false;
                    }
                }
            }
        }
    }

    fn stderrReaderLoop() void {
        var local: [512]u8 = undefined;
        var pfd = [1]posix.pollfd{.{ .fd = capture_read_handle, .events = posix.POLL.IN, .revents = 0 }};
        while (true) {
            if (@atomicLoad(u8, &ring_frozen, .acquire) != 0) return;
            const n = posix.poll(&pfd, -1) catch return;
            if (n <= 0) continue;
            @atomicStore(u8, &reader_draining, 1, .seq_cst);
            if (@atomicLoad(u8, &ring_frozen, .seq_cst) != 0) {
                @atomicStore(u8, &reader_draining, 0, .release);
                return;
            }
            const rc = std.c.read(capture_read_handle, &local, local.len);
            if (rc > 0) {
                appendToRing(local[0..@intCast(rc)]);
            }
            @atomicStore(u8, &reader_draining, 0, .release);
            if (rc == 0) return;
            if (rc < 0 and posix.errno(rc) != .INTR) return;
        }
    }

    fn drainPipeNonBlocking() []const u8 {
        if (capture_read_handle < 0) return &.{};
        const fl = fcntl(capture_read_handle, F_GETFL);
        if (fl < 0) return &.{};
        if (fcntl(capture_read_handle, F_SETFL, fl | O_NONBLOCK_FLAG) < 0) return &.{};

        var filled: usize = 0;
        var rounds: usize = 0;
        while (rounds < 4 and filled < drain_tmp_buf.len) : (rounds += 1) {
            const rc = std.c.read(capture_read_handle, @as([*]u8, &drain_tmp_buf) + filled, drain_tmp_buf.len - filled);
            if (rc > 0) {
                filled += @intCast(rc);
            } else {
                break;
            }
        }
        return drain_tmp_buf[0..filled];
    }

    fn writeCrashBounded(data: []const u8) void {
        const fl = fcntl(rpc_out, F_GETFL);
        if (fl >= 0) {
            _ = fcntl(rpc_out, F_SETFL, fl | O_NONBLOCK_FLAG);
        }
        var written: usize = 0;
        var polls: usize = 0;
        while (written < data.len and polls < 5) {
            const rc = std.c.write(rpc_out, data.ptr + written, data.len - written);
            if (rc > 0) {
                written += @intCast(rc);
            } else if (rc == 0) {
                return;
            } else {
                const e = posix.errno(rc);
                if (e == .INTR) continue;
                if (e == .AGAIN) {
                    var pfd = [1]posix.pollfd{.{ .fd = rpc_out, .events = posix.POLL.OUT, .revents = 0 }};
                    _ = posix.poll(&pfd, 20) catch return;
                    polls += 1;
                    continue;
                }
                return;
            }
        }
    }

    fn handleSignalPosix(sig: posix.SIG, info: *const posix.siginfo_t, ctx_ptr: ?*anyopaque) callconv(.c) void {
        if (@atomicRmw(u8, &crash_emitted, .Xchg, 1, .acq_rel) != 0) {
            std.c._exit(128 + @as(c_int, @intCast(@intFromEnum(sig))));
        }

        const extra = freezeRingAndDrain();

        const sig_name: []const u8 = switch (sig) {
            .SEGV => "SIGSEGV",
            .BUS => "SIGBUS",
            .ILL => "SIGILL",
            .FPE => "SIGFPE",
            .ABRT => "SIGABRT",
            else => "SIGNAL",
        };

        const fault_addr: ?usize = switch (sig) {
            .SEGV, .BUS, .ILL, .FPE => switch (builtin.os.tag) {
                .macos, .ios, .freebsd, .netbsd, .openbsd => @intFromPtr(info.addr),
                .linux => @intFromPtr(info.fields.sigfault.addr),
                else => null,
            },
            else => null,
        };

        var trace_writer = std.Io.Writer.fixed(&panic_trace_buf);
        if (std.debug.cpu_context.fromPosixSignalContext(ctx_ptr)) |ctx| {
            const pc = ctx.getPc();
            trace_writer.print("pc=0x{x}\n", .{pc}) catch {};

            const top = main_stack_top;
            var fp = ctx.getFp();
            // Skip raw frame-pointer walking in ReleaseFast/ReleaseSmall (may omit FP) or
            // when a SIGSEGV fault address sits near FP (e.g. stack overflow guard page).
            const fp_safe_mode = comptime (builtin.mode == .debug or builtin.mode == .safe);
            const near_fault = if (fault_addr) |fa|
                (fa >= fp and (fa - fp) < 65536) or (fp >= fa and (fp - fa) < 65536)
            else
                false;
            if (fp_safe_mode and !near_fault and top > 4 * 1024 * 1024 and fp <= top and (top - fp) < 4 * 1024 * 1024) {
                var depth: usize = 0;
                while (depth < 24 and fp != 0 and (fp & (@alignOf(usize) - 1)) == 0 and fp + 2 * @sizeOf(usize) <= top) : (depth += 1) {
                    const frame_ptr: [*]const usize = @ptrFromInt(fp);
                    const next_fp = frame_ptr[0];
                    const ret_addr = frame_ptr[1];
                    if (ret_addr != 0) {
                        trace_writer.print("frame[{d}]=0x{x}\n", .{ depth, ret_addr }) catch {};
                    }
                    if (next_fp <= fp or next_fp > top or (next_fp - fp) > 1024 * 1024) break;
                    fp = next_fp;
                }
            }
        }

        emitCrashFrame("signal", sig_name, fault_addr, sig_name, trace_writer.buffered(), extra);
        std.c._exit(128 + @as(c_int, @intCast(@intFromEnum(sig))));
    }
} else struct {};

// ============================================================================
// Windows implementation (Win32 + CRT stdio isolation, parent-PID watchdog, VEH)
// ============================================================================
const WindowsImpl = if (os.is_windows) struct {
    const win = std.os.windows;
    const k32 = os.win32;

    const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC0000005;
    const EXCEPTION_ILLEGAL_INSTRUCTION: u32 = 0xC000001D;
    const EXCEPTION_INT_DIVIDE_BY_ZERO: u32 = 0xC0000094;
    const EXCEPTION_STACK_OVERFLOW: u32 = 0xC00000FD;
    const EXCEPTION_CONTINUE_SEARCH: c_long = 0;

    fn initStdioAndHandlers() !void {
        const h_in = k32.GetStdHandle(k32.STD_INPUT_HANDLE) orelse return error.StdHandleFailed;
        const h_out = k32.GetStdHandle(k32.STD_OUTPUT_HANDLE) orelse return error.StdHandleFailed;
        if (h_in == win.INVALID_HANDLE_VALUE or h_out == win.INVALID_HANDLE_VALUE) {
            return error.StdHandleFailed;
        }
        // Duplicate private non-inheritable RPC handles BEFORE touching CRT fds 0/1,
        // because _dup2(..., 0/1) closes the underlying handles of CRT fds 0 and 1.
        const proc = k32.GetCurrentProcess();
        var dup_in: win.HANDLE = win.INVALID_HANDLE_VALUE;
        var dup_out: win.HANDLE = win.INVALID_HANDLE_VALUE;
        if (k32.DuplicateHandle(proc, h_in, proc, &dup_in, 0, 0, k32.DUPLICATE_SAME_ACCESS) == 0) {
            return error.StdHandleFailed;
        }
        if (k32.DuplicateHandle(proc, h_out, proc, &dup_out, 0, 0, k32.DUPLICATE_SAME_ACCESS) == 0) {
            _ = k32.CloseHandle(dup_in);
            return error.StdHandleFailed;
        }
        rpc_in = dup_in;
        rpc_out = dup_out;

        // Reserve 32 KiB guaranteed stack space so VEH can emit frames on EXCEPTION_STACK_OVERFLOW
        var stack_guarantee: u32 = 32 * 1024;
        _ = k32.SetThreadStackGuarantee(&stack_guarantee);

        // Redirect Win32 stdin + CRT fd 0 to NUL
        const nul = k32.CreateFileA(
            "NUL",
            k32.GENERIC_READ,
            k32.FILE_SHARE_READ | k32.FILE_SHARE_WRITE,
            null,
            k32.OPEN_EXISTING,
            k32.FILE_ATTRIBUTE_NORMAL,
            null,
        );
        if (nul != win.INVALID_HANDLE_VALUE) {
            const crt_nul = k32._open_osfhandle(@intCast(@intFromPtr(nul)), 0);
            if (crt_nul >= 0) {
                _ = k32._dup2(crt_nul, 0);
                if (crt_nul != 0) _ = k32._close(crt_nul);
                const fd0_h = k32._get_osfhandle(0);
                if (fd0_h != -1) _ = k32.SetStdHandle(k32.STD_INPUT_HANDLE, @ptrFromInt(@as(usize, @bitCast(fd0_h))));
            } else {
                _ = k32.SetStdHandle(k32.STD_INPUT_HANDLE, nul);
            }
        }

        // Redirect Win32 stdout/stderr + CRT fds 1/2 into internal capture pipe
        var pipe_r: win.HANDLE = win.INVALID_HANDLE_VALUE;
        var pipe_w: win.HANDLE = win.INVALID_HANDLE_VALUE;
        if (k32.CreatePipe(&pipe_r, &pipe_w, null, 16384) != 0) {
            capture_read_handle = pipe_r;
            const crt_w = k32._open_osfhandle(@intCast(@intFromPtr(pipe_w)), 0);
            if (crt_w >= 0) {
                _ = k32._dup2(crt_w, 1);
                _ = k32._dup2(crt_w, 2);
                if (crt_w != 1 and crt_w != 2) _ = k32._close(crt_w);
                const fd1_h = k32._get_osfhandle(1);
                const fd2_h = k32._get_osfhandle(2);
                if (fd1_h != -1) _ = k32.SetStdHandle(k32.STD_OUTPUT_HANDLE, @ptrFromInt(@as(usize, @bitCast(fd1_h))));
                if (fd2_h != -1) _ = k32.SetStdHandle(k32.STD_ERROR_HANDLE, @ptrFromInt(@as(usize, @bitCast(fd2_h))));
            } else {
                _ = k32.SetStdHandle(k32.STD_OUTPUT_HANDLE, pipe_w);
                _ = k32.SetStdHandle(k32.STD_ERROR_HANDLE, pipe_w);
            }
        }

        _ = win.ntdll.RtlAddVectoredExceptionHandler(1, handleExceptionWindows);
    }

    fn startWatchdog() !void {
        if (capture_read_handle != win.INVALID_HANDLE_VALUE) {
            const thr = try std.Thread.spawn(.{ .stack_size = 128 * 1024 }, winStderrReaderLoop, .{});
            thr.detach();
        }

        // Parent-PID orphan watchdog (when ZIGRIS_PARENT_PID is passed by Elixir Session)
        var pid_buf: [32]u8 = undefined;
        if (os.getEnvBuf("ZIGRIS_PARENT_PID", &pid_buf)) |pid_str| {
            if (std.fmt.parseInt(u32, pid_str, 10)) |ppid| {
                if (k32.OpenProcess(k32.SYNCHRONIZE, 0, ppid)) |ph| {
                    if (std.Thread.spawn(.{ .stack_size = 64 * 1024 }, winParentWatchdog, .{ph})) |t| {
                        t.detach();
                    } else |_| {
                        _ = k32.CloseHandle(ph);
                    }
                }
            } else |_| {}
        }
    }

    fn winParentWatchdog(parent_handle: win.HANDLE) void {
        _ = k32.WaitForSingleObject(parent_handle, k32.INFINITE);
        k32.ExitProcess(1);
    }

    fn winStderrReaderLoop() void {
        var local: [512]u8 = undefined;
        while (true) {
            if (@atomicLoad(u8, &ring_frozen, .acquire) != 0) return;
            const n = os.readSome(capture_read_handle, &local);
            if (n <= 0) return;
            @atomicStore(u8, &reader_draining, 1, .seq_cst);
            if (@atomicLoad(u8, &ring_frozen, .seq_cst) != 0) {
                @atomicStore(u8, &reader_draining, 0, .release);
                return;
            }
            appendToRing(local[0..@intCast(n)]);
            @atomicStore(u8, &reader_draining, 0, .release);
        }
    }

    fn drainPipeNonBlocking() []const u8 {
        if (capture_read_handle == win.INVALID_HANDLE_VALUE) return &.{};
        var avail: u32 = 0;
        if (k32.PeekNamedPipe(capture_read_handle, null, 0, null, &avail, null) == 0 or avail == 0) {
            return &.{};
        }
        const to_read = @min(@as(usize, avail), drain_tmp_buf.len);
        const n = os.readSome(capture_read_handle, drain_tmp_buf[0..to_read]);
        if (n > 0) return drain_tmp_buf[0..@intCast(n)];
        return &.{};
    }

    fn handleExceptionWindows(info: *win.EXCEPTION_POINTERS) callconv(.winapi) c_long {
        const code: u32 = @bitCast(info.ExceptionRecord.ExceptionCode);
        const sig_name: []const u8 = switch (code) {
            EXCEPTION_ACCESS_VIOLATION => "SIGSEGV",
            EXCEPTION_ILLEGAL_INSTRUCTION => "SIGILL",
            EXCEPTION_INT_DIVIDE_BY_ZERO => "SIGFPE",
            EXCEPTION_STACK_OVERFLOW => "SIGSEGV",
            else => return EXCEPTION_CONTINUE_SEARCH,
        };

        if (@atomicRmw(u8, &crash_emitted, .Xchg, 1, .acq_rel) != 0) {
            k32.ExitProcess(139);
        }

        const extra = freezeRingAndDrain();
        const fault_addr: ?usize = if (code == EXCEPTION_ACCESS_VIOLATION and info.ExceptionRecord.NumberParameters >= 2)
            @intCast(info.ExceptionRecord.ExceptionInformation[1])
        else
            @intFromPtr(info.ExceptionRecord.ExceptionAddress);

        var trace_writer = std.Io.Writer.fixed(&panic_trace_buf);
        trace_writer.print("pc=0x{x}\n", .{@intFromPtr(info.ExceptionRecord.ExceptionAddress)}) catch {};

        emitCrashFrame("signal", sig_name, fault_addr, sig_name, trace_writer.buffered(), extra);
        k32.ExitProcess(139);
    }
} else struct {};

// ============================================================================
// Common JSON crash frame encoder (strict UTF-8 safe + bounded field budgets)
// ============================================================================

fn emitCrashFrame(
    reason: []const u8,
    signal_name: ?[]const u8,
    fault_addr: ?usize,
    message: []const u8,
    raw_trace: []const u8,
    drained_extra: []const u8,
) void {
    if (os.is_windows and rpc_out == std.os.windows.INVALID_HANDLE_VALUE) return;

    var w = std.Io.Writer.fixed(crash_frame_buf[wire.header_size..]);
    const active = @atomicLoad(u8, &in_flight, .acquire) != 0;
    const req_id = if (active) @atomicLoad(u32, &current_req_id, .acquire) else 0;

    w.writeAll("{\"reason\":") catch {};
    writeSafeJsonString(&w, reason, 32);

    if (signal_name) |sn| {
        w.writeAll(",\"signal\":") catch {};
        writeSafeJsonString(&w, sn, 32);
    } else {
        w.writeAll(",\"signal\":null") catch {};
    }

    if (fault_addr) |fa| {
        w.print(",\"fault_addr\":\"0x{x}\"", .{fa}) catch {};
    } else {
        w.writeAll(",\"fault_addr\":null") catch {};
    }

    if (active) {
        w.print(",\"req_id\":{d}", .{req_id}) catch {};
    } else {
        w.writeAll(",\"req_id\":null") catch {};
    }

    w.writeAll(",\"message\":") catch {};
    writeSafeJsonString(&w, message, 512);

    w.writeAll(",\"raw_trace\":") catch {};
    writeSafeJsonString(&w, raw_trace, 2048);

    w.writeAll(",\"stderr_tail\":") catch {};
    writeCombinedStderrJson(&w, drained_extra, 1024);

    w.writeAll("}") catch {};

    const payload_len = w.buffered().len;
    const hdr = (wire.FrameHeader{
        .frame_type = @intFromEnum(wire.FrameType.crash),
        .flags = 0,
        .req_id = req_id,
        .payload_len = @intCast(payload_len),
    }).encode();
    @memcpy(crash_frame_buf[0..wire.header_size], &hdr);

    const frame_bytes = crash_frame_buf[0 .. wire.header_size + payload_len];
    if (os.is_windows) {
        _ = os.writeAll(rpc_out, frame_bytes);
    } else {
        PosixImpl.writeCrashBounded(frame_bytes);
    }
}

fn writeSafeJsonString(w: *std.Io.Writer, s: []const u8, max_input: usize) void {
    const slice = if (s.len > max_input) s[0..max_input] else s;
    w.writeByte('"') catch return;
    writeSafeJsonBytes(w, slice);
    w.writeByte('"') catch return;
}

fn writeSafeJsonBytes(w: *std.Io.Writer, s: []const u8) void {
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        switch (c) {
            '"' => {
                w.writeAll("\\\"") catch return;
                i += 1;
            },
            '\\' => {
                w.writeAll("\\\\") catch return;
                i += 1;
            },
            '\n' => {
                w.writeAll("\\n") catch return;
                i += 1;
            },
            '\r' => {
                w.writeAll("\\r") catch return;
                i += 1;
            },
            '\t' => {
                w.writeAll("\\t") catch return;
                i += 1;
            },
            else => {
                if (c < 0x20 or c == 0x7F) {
                    w.print("\\u{x:0>4}", .{c}) catch return;
                    i += 1;
                } else if (c < 0x80) {
                    w.writeByte(c) catch return;
                    i += 1;
                } else {
                    const seq_len = std.unicode.utf8ByteSequenceLength(c) catch 0;
                    if (seq_len > 1 and i + seq_len <= s.len and std.unicode.utf8ValidateSlice(s[i .. i + seq_len])) {
                        w.writeAll(s[i .. i + seq_len]) catch return;
                        i += seq_len;
                    } else {
                        w.writeAll("\\uFFFD") catch return;
                        i += 1;
                    }
                }
            },
        }
    }
}

fn writeCombinedStderrJson(w: *std.Io.Writer, extra: []const u8, max_bytes: usize) void {
    w.writeByte('"') catch return;

    const seq1 = @atomicLoad(usize, &ring_seq, .acquire);
    const ring_ok = (seq1 & 1) == 0;

    if (ring_ok) {
        const total = stderr_total_written;
        const avail_ring = @min(total, stderr_ring_capacity);
        const take_extra = @min(extra.len, max_bytes);
        const take_ring = @min(avail_ring, max_bytes - take_extra);
        const start = total - take_ring;

        var ring_copy: [1024]u8 = undefined;
        var i: usize = 0;
        while (i < take_ring) : (i += 1) {
            ring_copy[i] = stderr_ring[(start + i) % stderr_ring_capacity];
        }
        var valid_start: usize = 0;
        while (valid_start < take_ring and (ring_copy[valid_start] & 0xC0) == 0x80) {
            valid_start += 1;
        }
        writeSafeJsonBytes(w, ring_copy[valid_start..take_ring]);
        if (take_extra > 0) {
            writeSafeJsonBytes(w, extra[extra.len - take_extra ..]);
        }
    } else if (extra.len > 0) {
        const take_extra = @min(extra.len, max_bytes);
        writeSafeJsonBytes(w, extra[extra.len - take_extra ..]);
    }

    w.writeByte('"') catch return;
}

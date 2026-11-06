const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const wire = @import("wire.zig");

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

pub const stderr_ring_capacity: usize = 4096;

/// Private duplicated RPC file descriptors isolated from fd 0 (stdin), fd 1 (stdout), and fd 2 (stderr).
pub var rpc_in_fd: posix.fd_t = 0;
pub var rpc_out_fd: posix.fd_t = 1;

var capture_read_fd: posix.fd_t = -1;
var capture_initialized: bool = false;
var parent_pid: posix.pid_t = 0;
var main_stack_top: usize = 0;

/// Single-writer 4 KiB ring buffer capturing redirected stdout and stderr.
/// Protected by `ring_frozen` (set atomically by crash handlers before snapshotting)
/// and `ring_seq` (seqlock counter: odd = writer active, even = quiescent).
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

/// Static .bss scratch buffers used strictly inside panic/signal crash reporting.
/// Sized generously so bounded per-field JSON budgets can NEVER truncate closing quotes/braces.
var panic_trace_buf: [6144]u8 = undefined;
var crash_frame_buf: [wire.header_size + 24576]u8 = undefined;
var drain_tmp_buf: [1024]u8 = undefined;

pub fn setCurrentRequest(req_id: u32, fn_idx: u32) void {
    @atomicStore(u32, &current_req_id, req_id, .release);
    @atomicStore(u32, &current_fn_idx, fn_idx, .release);
    @atomicStore(u8, &in_flight, 1, .release);
}

pub fn clearCurrentRequest() void {
    @atomicStore(u8, &in_flight, 0, .release);
}

fn setCloexec(fd: posix.fd_t) void {
    _ = fcntl(fd, F_SETFD, FD_CLOEXEC);
}

/// Initializes full stdio isolation, orphan prevention, and crash forensics BEFORE
/// any user code or C library runs:
/// 1. Duplicates fd 0 (stdin) -> private `rpc_in_fd` (FD_CLOEXEC), redirects fd 0 -> `/dev/null`.
/// 2. Duplicates fd 1 (stdout) -> private `rpc_out_fd` (FD_CLOEXEC).
/// 3. Redirects BOTH fd 1 (stdout) and fd 2 (stderr) into a private capture pipe.
/// 4. Ignores SIGPIPE so broken pipes return EPIPE cleanly.
/// 5. Arms OS-native orphan termination (Linux PR_SET_PDEATHSIG + ppid check; macOS kqueue EVFILT_PROC).
/// 6. Installs async-signal-safe `SA_ONSTACK` signal handlers with full signal mask.
pub fn init(stack_top_addr: usize) !void {
    if (capture_initialized) return;
    main_stack_top = stack_top_addr;
    parent_pid = posix.getppid();

    // Ignore SIGPIPE so closed pipes return EPIPE cleanly
    const ign: posix.Sigaction = .{
        .handler = .{ .handler = posix.SIG.IGN },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(.PIPE, &ign, null);

    // 1. Isolate stdin (fd 0) -> private rpc_in_fd, point fd 0 at /dev/null
    const dup_in = std.c.dup(0);
    if (dup_in < 0) return error.DupFailed;
    setCloexec(dup_in);
    rpc_in_fd = dup_in;

    const dev_null = open("/dev/null", O_RDONLY_FLAG);
    if (dev_null >= 0) {
        _ = std.c.dup2(dev_null, 0);
        if (dev_null != 0) _ = close(dev_null);
    }

    // 2. Isolate stdout (fd 1) -> private rpc_out_fd
    const dup_out = std.c.dup(1);
    if (dup_out < 0) return error.DupFailed;
    setCloexec(dup_out);
    rpc_out_fd = dup_out;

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

    capture_read_fd = pipe_r;
    capture_initialized = true;

    // Linux orphan prevention (plus race-closing ppid check)
    if (builtin.os.tag == .linux) {
        _ = posix.prctl(.SET_PDEATHSIG, .{@intFromEnum(posix.SIG.KILL)}) catch {};
        if (posix.getppid() != parent_pid) {
            std.c._exit(1);
        }
    }

    // Spawn background capture + macOS parent-exit watchdog thread.
    // Stack size >= 256 KiB ensures pthread_create always succeeds on Linux glibc
    // where static TLS (signal_stack_size = 64 KiB) is carved out of pthread stack.
    const thr = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, watchdogAndStderrLoop, .{});
    thr.detach();

    installSignalHandlers();
}

fn watchdogAndStderrLoop() void {
    if (builtin.os.tag == .macos or builtin.os.tag == .freebsd or builtin.os.tag == .openbsd or builtin.os.tag == .netbsd) {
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
            .ident = @intCast(capture_read_fd),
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

    // Close the startup race: if parent already exited before kevent registered
    if (posix.getppid() != parent_pid) {
        std.c._exit(1);
    }

    var events: [4]std.c.Kevent = undefined;
    var local: [512]u8 = undefined;
    while (true) {
        const n = std.c.kevent(kq, &events, 0, &events, events.len, null);
        if (n < 0) {
            if (posix.errno(n) == .INTR) continue;
            return;
        }
        var i: usize = 0;
        while (i < @as(usize, @intCast(n))) : (i += 1) {
            const ev = events[i];
            if (ev.filter == std.c.EVFILT.PROC) {
                // Parent BEAM process died (even via kill -9): exit immediately, zero orphans!
                std.c._exit(1);
            } else if (ev.filter == std.c.EVFILT.READ) {
                @atomicStore(u8, &reader_draining, 1, .seq_cst);
                if (@atomicLoad(u8, &ring_frozen, .seq_cst) != 0) {
                    @atomicStore(u8, &reader_draining, 0, .release);
                    return;
                }
                const rc = std.c.read(capture_read_fd, &local, local.len);
                if (rc > 0) {
                    appendToRing(local[0..@intCast(rc)]);
                }
                @atomicStore(u8, &reader_draining, 0, .release);
                if (rc == 0) return;
            }
        }
    }
}

fn stderrReaderLoop() void {
    var local: [512]u8 = undefined;
    var pfd = [1]posix.pollfd{.{ .fd = capture_read_fd, .events = posix.POLL.IN, .revents = 0 }};
    while (true) {
        if (@atomicLoad(u8, &ring_frozen, .acquire) != 0) return;
        const n = posix.poll(&pfd, -1) catch return;
        if (n <= 0) continue;
        @atomicStore(u8, &reader_draining, 1, .seq_cst);
        if (@atomicLoad(u8, &ring_frozen, .seq_cst) != 0) {
            @atomicStore(u8, &reader_draining, 0, .release);
            return;
        }
        const rc = std.c.read(capture_read_fd, &local, local.len);
        if (rc > 0) {
            appendToRing(local[0..@intCast(rc)]);
        }
        @atomicStore(u8, &reader_draining, 0, .release);
        if (rc == 0) return;
        if (rc < 0 and posix.errno(rc) != .INTR) return;
    }
}

fn appendToRing(bytes: []const u8) void {
    const seq = @atomicLoad(usize, &ring_seq, .monotonic);
    @atomicStore(usize, &ring_seq, seq +% 1, .release); // odd = writer active
    var pos = stderr_total_written;
    for (bytes) |b| {
        stderr_ring[pos % stderr_ring_capacity] = b;
        pos +%= 1;
    }
    stderr_total_written = pos;
    @atomicStore(usize, &ring_seq, seq +% 2, .release); // even = quiescent
}

fn freezeRingAndDrain() []const u8 {
    @atomicStore(u8, &ring_frozen, 1, .seq_cst);
    // Bounded spin wait for any in-flight non-blocking reader chunk to finish appending
    var spins: usize = 0;
    while (@atomicLoad(u8, &reader_draining, .acquire) != 0 and spins < 100_000) : (spins += 1) {
        std.atomic.spinLoopHint();
    }
    return drainPipeSeparate();
}

/// Non-blocking drain into a SEPARATE static buffer (`drain_tmp_buf`) so the crash
/// handler NEVER races with `stderrReaderLoop` mutating `stderr_ring`.
/// Strictly checks `fcntl` return values so it can NEVER block on the open pipe.
fn drainPipeSeparate() []const u8 {
    if (capture_read_fd < 0) return &.{};
    const fl = fcntl(capture_read_fd, F_GETFL);
    if (fl < 0) return &.{};
    if (fcntl(capture_read_fd, F_SETFL, fl | O_NONBLOCK_FLAG) < 0) return &.{};

    var filled: usize = 0;
    var rounds: usize = 0;
    while (rounds < 4 and filled < drain_tmp_buf.len) : (rounds += 1) {
        const rc = std.c.read(capture_read_fd, @as([*]u8, &drain_tmp_buf) + filled, drain_tmp_buf.len - filled);
        if (rc > 0) {
            filled += @intCast(rc);
        } else {
            break;
        }
    }
    return drain_tmp_buf[0..filled];
}

fn installSignalHandlers() void {
    if (builtin.os.tag == .windows) return;
    // Block all signals while inside the crash handler so nested async signals cannot truncate the crash frame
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

/// Custom Zig panic handler wired into `root.panic`.
pub const Panic = std.debug.FullPanic(handleZigPanic);

fn handleZigPanic(msg: []const u8, first_trace_addr: ?usize) noreturn {
    @branchHint(.cold);
    if (@atomicRmw(u8, &crash_emitted, .Xchg, 1, .acq_rel) != 0) {
        std.c._exit(101);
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
    std.c._exit(101);
}

/// Strictly async-signal-safe POSIX hardware signal handler:
/// ZERO heap allocation, ZERO mutex locks, ZERO DWARF calls, ZERO `fflush`.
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

    // Only read sigfault.addr on hardware fault signals (SIGABRT populates sigkill union instead)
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

        // Only walk frame pointers strictly proven inside the live main-thread stack bounds
        // (prevents double-faults under -fomit-frame-pointer, stack overflow, or corrupt FP).
        const top = main_stack_top;
        var fp = ctx.getFp();
        if (top > 4 * 1024 * 1024 and fp <= top and (top - fp) < 4 * 1024 * 1024) {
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

/// Emits a strictly valid UTF-8, bounded JSON crash frame in ONE atomic non-blocking write.
fn emitCrashFrame(
    reason: []const u8,
    signal_name: ?[]const u8,
    fault_addr: ?usize,
    message: []const u8,
    raw_trace: []const u8,
    drained_extra: []const u8,
) void {
    var w = std.Io.Writer.fixed(crash_frame_buf[wire.header_size..]);
    const active = @atomicLoad(u8, &in_flight, .acquire) != 0;
    const req_id = if (active) @atomicLoad(u32, &current_req_id, .acquire) else 0;

    // Hard per-field input budgets guarantee worst-case 6x JSON escaping fits in 24 KiB buffer
    // with > 2 KiB margin for JSON structure & closing quotes/braces.
    const msg_cap: usize = 512;
    const trace_cap: usize = 2048;
    const stderr_cap: usize = 1024;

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
    writeSafeJsonString(&w, message, msg_cap);

    w.writeAll(",\"raw_trace\":") catch {};
    writeSafeJsonString(&w, raw_trace, trace_cap);

    w.writeAll(",\"stderr_tail\":") catch {};
    writeCombinedStderrJson(&w, drained_extra, stderr_cap);

    w.writeAll("}") catch {};

    const payload_len = w.buffered().len;
    const hdr = (wire.FrameHeader{
        .frame_type = @intFromEnum(wire.FrameType.crash),
        .flags = 0,
        .req_id = req_id,
        .payload_len = @intCast(payload_len),
    }).encode();
    @memcpy(crash_frame_buf[0..wire.header_size], &hdr);

    // Bounded non-blocking write so a full pipe can NEVER hang `_exit`
    writeCrashBounded(rpc_out_fd, crash_frame_buf[0 .. wire.header_size + payload_len]);
}

fn writeCrashBounded(fd: posix.fd_t, data: []const u8) void {
    const fl = fcntl(fd, F_GETFL);
    if (fl >= 0) {
        _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK_FLAG);
    }
    var written: usize = 0;
    var polls: usize = 0;
    while (written < data.len and polls < 5) {
        const rc = std.c.write(fd, data.ptr + written, data.len - written);
        if (rc > 0) {
            written += @intCast(rc);
        } else if (rc == 0) {
            return;
        } else {
            const e = posix.errno(rc);
            if (e == .INTR) continue;
            if (e == .AGAIN) {
                var pfd = [1]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
                _ = posix.poll(&pfd, 20) catch return;
                polls += 1;
                continue;
            }
            return;
        }
    }
}

/// Writes strictly valid RFC 8259 ASCII-safe JSON string (escaping control chars and
/// any non-ASCII/invalid UTF-8 bytes safely so strict Elixir `JSON.decode/1` NEVER fails).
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
                    // Validate UTF-8 sequence; emit intact if valid, otherwise escape as \uFFFD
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

    // Only read ring if reader thread is quiescent (even seqlock); otherwise safely emit drained extra only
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
        // Skip any split leading UTF-8 continuation bytes after ring wraparound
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

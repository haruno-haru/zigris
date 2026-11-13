const std = @import("std");
const builtin = @import("builtin");
const os = @import("os.zig");

pub const is_posix_shm = builtin.os.tag == .linux or
    builtin.os.tag == .macos or
    builtin.os.tag == .freebsd or
    builtin.os.tag == .openbsd or
    builtin.os.tag == .netbsd;

pub const max_shm_bytes: usize = 512 * 1024 * 1024;

/// Zero-copy read-only shared memory slice passed from Elixir via SCM_RIGHTS (`memfd` on Linux,
/// unlinked read-only `shm_open` fd on macOS). Automatically unmapped and closed when the RPC call ends.
pub const ShmSlice = struct {
    pub const __zigris_shm_slice_marker = true;
    bytes: []const u8,
    fd: i32 = -1,
    mapped_len: usize = 0,
};

/// Zero-copy output shared memory buffer allocated by Zig (`ctx.allocShm(size)`).
/// On Linux, backed by `memfd_create(MFD_ALLOW_SEALING)`; before returning to Elixir over
/// SCM_RIGHTS, Zigris unmaps the writable view and applies irreversible
/// `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL` so BEAM can wrap it as an
/// immutable binary with zero copies and zero SIGBUS/TOCTOU risk.
pub const ShmOut = struct {
    pub const __zigris_shm_out_marker = true;
    bytes: []u8,
    fd: i32 = -1,
    len: usize = 0,
};

/// Raw Linux DMA-BUF file descriptor passed zero-copy via SCM_RIGHTS (for hardware pipelines
/// such as DRM/KMS, G2D, CedarX, V4L2, and NPU buffers).
pub const DmaBufFd = struct {
    pub const __zigris_dmabuf_marker = true;
    fd: i32,
};

pub const Sideband = if (is_posix_shm) struct {
    const posix = std.posix;
    const c = std.c;

    extern "c" fn close(fd: i32) c_int;
    extern "c" fn socket(domain: c_int, sock_type: c_int, protocol: c_int) c_int;
    extern "c" fn connect(fd: c_int, addr: *const anyopaque, addrlen: u32) c_int;
    extern "c" fn setsockopt(fd: c_int, level: c_int, optname: c_int, optval: *const anyopaque, optlen: u32) c_int;
    extern "c" fn fcntl(fd: i32, cmd: c_int, ...) c_int;
    extern "c" fn ftruncate(fd: i32, length: c.off_t) c_int;
    extern "c" fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: i32, offset: c.off_t) ?*anyopaque;
    extern "c" fn munmap(addr: *anyopaque, len: usize) c_int;

    const AF_UNIX: c_int = 1;
    const SOCK_STREAM: c_int = 1;
    const SOCK_SEQPACKET: c_int = 5;
    const SOL_SOCKET: c_int = switch (builtin.os.tag) {
        .macos, .freebsd, .openbsd, .netbsd => 0xffff,
        .linux => 1,
        else => 1,
    };
    const SO_NOSIGPIPE: c_int = 0x1022; // macOS
    const SCM_RIGHTS: c_int = 1;
    const MSG_NOSIGNAL: u32 = if (builtin.os.tag == .linux) 0x4000 else 0;
    const MSG_CMSG_CLOEXEC: u32 = if (builtin.os.tag == .linux) 0x4000_0000 else 0;
    const MSG_CTRUNC: u32 = switch (builtin.os.tag) {
        .linux => 0x8,
        .macos, .freebsd, .openbsd, .netbsd => 0x20,
        else => 0x8,
    };

    const PROT_READ: c_int = 1;
    const PROT_WRITE: c_int = 2;
    const MAP_SHARED: c_int = 1;
    const MAP_PRIVATE: c_int = 2;
    const MAP_FAILED_VAL: usize = std.math.maxInt(usize);

    const F_SETFD: c_int = 2;
    const FD_CLOEXEC: c_int = 1;
    const F_ADD_SEALS: c_int = 1033; // Linux only
    const F_SEAL_SEAL: c_int = 0x0001;
    const F_SEAL_SHRINK: c_int = 0x0002;
    const F_SEAL_GROW: c_int = 0x0004;
    const F_SEAL_WRITE: c_int = 0x0008;

    const SockAddrUn = if (builtin.os.tag == .macos or builtin.os.tag == .freebsd or builtin.os.tag == .openbsd or builtin.os.tag == .netbsd)
        extern struct {
            len: u8,
            family: u8,
            path: [104]u8,
        }
    else
        extern struct {
            family: u16,
            path: [108]u8,
        };

    const CmsgHdr = extern struct {
        len: if (builtin.os.tag == .linux) usize else u32,
        level: c_int,
        type: c_int,
    };

    // macOS uses 4-byte CMSG_ALIGN; Linux and 64-bit BSDs align to @sizeOf(usize).
    const cmsg_align: usize = if (builtin.os.tag == .macos) 4 else @sizeOf(usize);

    fn cmsgAlign(n: usize) usize {
        return (n + cmsg_align - 1) & ~(cmsg_align - 1);
    }

    pub var sock_fd: i32 = -1;

    /// Connects to the authenticated parent AF_UNIX sideband socket if `ZIGRIS_FD_SOCK`
    /// is set in the environment. Supports Linux abstract namespace (`@name`) and POSIX paths.
    pub fn connectFromEnv() void {
        var env_buf: [256]u8 = undefined;
        const spec = os.getEnvBuf("ZIGRIS_FD_SOCK", &env_buf) orelse return;
        if (spec.len == 0) return;

        const sock_type: c_int = if (builtin.os.tag == .linux) SOCK_SEQPACKET else SOCK_STREAM;
        const fd = socket(AF_UNIX, sock_type, 0);
        if (fd < 0) return;
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC);
        if (builtin.os.tag == .macos) {
            const one: c_int = 1;
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, @sizeOf(c_int));
        }

        var sa: SockAddrUn = std.mem.zeroes(SockAddrUn);
        var addrlen: u32 = 0;

        if (builtin.os.tag == .linux and spec[0] == '@') {
            // Linux abstract namespace socket: zero filesystem entries
            const name = spec[1..];
            if (name.len + 1 > sa.path.len) {
                _ = close(fd);
                return;
            }
            sa.family = @intCast(AF_UNIX);
            sa.path[0] = 0;
            @memcpy(sa.path[1 .. 1 + name.len], name);
            addrlen = @intCast(@offsetOf(SockAddrUn, "path") + 1 + name.len);
        } else {
            if (spec.len + 1 > sa.path.len) {
                _ = close(fd);
                return;
            }
            if (builtin.os.tag == .linux) {
                sa.family = @intCast(AF_UNIX);
            } else {
                sa.family = @intCast(AF_UNIX);
                sa.len = @intCast(@offsetOf(SockAddrUn, "path") + spec.len + 1);
            }
            @memcpy(sa.path[0..spec.len], spec);
            sa.path[spec.len] = 0;
            addrlen = @intCast(@offsetOf(SockAddrUn, "path") + spec.len + 1);
        }

        if (connect(fd, &sa, addrlen) != 0) {
            _ = close(fd);
            return;
        }
        sock_fd = fd;
    }

    pub fn isConnected() bool {
        return sock_fd >= 0;
    }

    fn harvestScmRights(ctrl: []const u8, controllen: usize, out_fd: *i32, total_fds: *usize) void {
        const hdr_aligned = cmsgAlign(@sizeOf(CmsgHdr));
        const limit = @min(controllen, ctrl.len);
        var offset: usize = 0;

        while (offset + @sizeOf(CmsgHdr) <= limit) {
            const chdr: *const CmsgHdr = @ptrCast(@alignCast(ctrl.ptr + offset));
            const clen: usize = @intCast(chdr.len);
            if (clen < @sizeOf(CmsgHdr) or offset + clen > limit) break;

            if (chdr.level == SOL_SOCKET and chdr.type == SCM_RIGHTS and clen >= hdr_aligned + @sizeOf(i32)) {
                const data_start = offset + hdr_aligned;
                const data_len = clen - hdr_aligned;
                const count = data_len / @sizeOf(i32);
                var i: usize = 0;
                while (i < count) : (i += 1) {
                    var fd: i32 = -1;
                    const pos = data_start + i * @sizeOf(i32);
                    @memcpy(std.mem.asBytes(&fd), ctrl[pos .. pos + @sizeOf(i32)]);
                    if (fd < 0) continue;
                    _ = fcntl(fd, F_SETFD, FD_CLOEXEC);
                    total_fds.* += 1;
                    if (out_fd.* < 0) {
                        out_fd.* = fd;
                    } else {
                        _ = close(fd);
                    }
                }
            }

            const step = cmsgAlign(clen);
            if (step == 0) break;
            offset += step;
        }
    }

    /// Receives a single file descriptor + 8-byte correlation tag over SCM_RIGHTS.
    /// Properly handles SOCK_STREAM partial reads, closes any unexpected extra FDs,
    /// and rejects MSG_CTRUNC or multi-FD smuggling cleanly.
    pub fn recvFd() !struct { fd: i32, tag: u64 } {
        if (sock_fd < 0) return error.ShmSidebandUnavailable;

        var tag_bytes: [8]u8 = undefined;
        var got_bytes: usize = 0;
        var got_fd: i32 = -1;
        var total_fds: usize = 0;
        var cmsg_truncated = false;
        errdefer if (got_fd >= 0) {
            _ = close(got_fd);
        };

        while (got_bytes < tag_bytes.len) {
            var iov = [1]posix.iovec{.{
                .base = @as([*]u8, &tag_bytes) + got_bytes,
                .len = tag_bytes.len - got_bytes,
            }};
            var ctrl: [128]u8 align(@alignOf(CmsgHdr)) = std.mem.zeroes([128]u8);

            var msg: posix.msghdr = std.mem.zeroes(posix.msghdr);
            msg.iov = &iov;
            msg.iovlen = 1;
            msg.control = &ctrl;
            msg.controllen = ctrl.len;

            const rc = blk: {
                while (true) {
                    const r = c.recvmsg(sock_fd, &msg, MSG_CMSG_CLOEXEC);
                    if (r < 0 and posix.errno(r) == .INTR) continue;
                    break :blk r;
                }
            };
            if (rc < 0) return error.FdRecvFailed;

            if ((@as(u32, @bitCast(msg.flags)) & MSG_CTRUNC) != 0) {
                cmsg_truncated = true;
            }
            harvestScmRights(&ctrl, @intCast(msg.controllen), &got_fd, &total_fds);

            if (rc == 0) return error.FdRecvFailed;
            got_bytes += @intCast(rc);
        }

        if (cmsg_truncated or total_fds != 1 or got_fd < 0) {
            return error.FdRecvFailed;
        }

        return .{
            .fd = got_fd,
            .tag = std.mem.readInt(u64, &tag_bytes, .little),
        };
    }

    /// Sends a single file descriptor + 8-byte correlation tag over SCM_RIGHTS.
    pub fn sendFd(fd_to_send: i32, tag: u64) !void {
        if (sock_fd < 0) return error.ShmSidebandUnavailable;

        var tag_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &tag_bytes, tag, .little);

        const data_off = cmsgAlign(@sizeOf(CmsgHdr));
        const total_ctrl = cmsgAlign(data_off + @sizeOf(i32));
        var ctrl: [64]u8 align(@alignOf(CmsgHdr)) = std.mem.zeroes([64]u8);

        const chdr: *CmsgHdr = @ptrCast(@alignCast(&ctrl));
        chdr.level = SOL_SOCKET;
        chdr.type = SCM_RIGHTS;
        chdr.len = @intCast(data_off + @sizeOf(i32));
        @memcpy(ctrl[data_off .. data_off + @sizeOf(i32)], std.mem.asBytes(&fd_to_send));

        var sent: usize = 0;
        var attached = false;
        while (sent < tag_bytes.len) {
            var iov = [1]posix.iovec_const{.{
                .base = @as([*]const u8, &tag_bytes) + sent,
                .len = tag_bytes.len - sent,
            }};
            var msg: posix.msghdr_const = std.mem.zeroes(posix.msghdr_const);
            msg.iov = &iov;
            msg.iovlen = 1;
            if (!attached) {
                msg.control = &ctrl;
                msg.controllen = @intCast(total_ctrl);
            }

            const r = c.sendmsg(sock_fd, &msg, MSG_NOSIGNAL);
            if (r < 0) {
                if (posix.errno(r) == .INTR) continue;
                return error.FdSendFailed;
            }
            if (r == 0) return error.FdSendFailed;
            attached = true;
            sent += @intCast(r);
        }
    }

    fn fdByteSize(fd: i32) ?u64 {
        if (builtin.os.tag == .linux) {
            var stx: std.os.linux.Statx = undefined;
            const rc: isize = @bitCast(std.os.linux.statx(fd, "", std.os.linux.AT.EMPTY_PATH, .{ .SIZE = true }, &stx));
            if (rc < 0) return null;
            return stx.size;
        } else {
            var st: c.Stat = undefined;
            if (c.fstat(fd, &st) != 0 or st.size < 0) return null;
            return @intCast(st.size);
        }
    }

    /// Maps an incoming shared-memory fd read-only for zero-copy access after verifying
    /// `fstat().size >= len` so out-of-bounds reads cannot trigger SIGBUS.
    pub fn mapReadOnly(fd: i32, len: usize) !ShmSlice {
        if (len > max_shm_bytes) return error.FrameTooLarge;
        if (len == 0) {
            return .{ .bytes = &.{}, .fd = fd, .mapped_len = 0 };
        }
        const backing_size = fdByteSize(fd) orelse return error.MmapFailed;
        if (backing_size < @as(u64, len)) {
            return error.MmapFailed;
        }
        // Linux <= 6.6 rejects MAP_SHARED on F_SEAL_WRITE memfds (EPERM) while MAP_PRIVATE+PROT_READ
        // shares the exact same physical pages zero-copy; macOS XNU pshm requires MAP_SHARED (EINVAL otherwise).
        const map_flags: c_int = if (builtin.os.tag == .linux) MAP_PRIVATE else MAP_SHARED;
        const ptr = mmap(null, len, PROT_READ, map_flags, fd, 0) orelse return error.MmapFailed;
        if (@intFromPtr(ptr) == MAP_FAILED_VAL) return error.MmapFailed;
        const slice: [*]const u8 = @ptrCast(ptr);
        return .{
            .bytes = slice[0..len],
            .fd = fd,
            .mapped_len = len,
        };
    }

    pub fn releaseReadOnly(s: *ShmSlice) void {
        if (s.mapped_len > 0) {
            _ = munmap(@constCast(@ptrCast(s.bytes.ptr)), s.mapped_len);
            s.mapped_len = 0;
        }
        if (s.fd >= 0) {
            _ = close(s.fd);
            s.fd = -1;
        }
    }

    /// Allocates a writable anonymous output shared-memory buffer (`memfd_create` on Linux).
    pub fn allocOutput(len: usize, fallback_arena: std.mem.Allocator) !ShmOut {
        if (len > max_shm_bytes) return error.FrameTooLarge;

        if (builtin.os.tag == .linux and isConnected()) {
            const MFD_CLOEXEC: u32 = 0x0001;
            const MFD_ALLOW_SEALING: u32 = 0x0002;
            const fd = try posix.memfd_create("zigris_out", MFD_CLOEXEC | MFD_ALLOW_SEALING);
            errdefer _ = close(fd);

            if (len == 0) {
                return .{ .bytes = &.{}, .fd = fd, .len = 0 };
            }
            if (ftruncate(fd, @intCast(len)) != 0) return error.FtruncateFailed;
            const ptr = mmap(null, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) orelse return error.MmapFailed;
            if (@intFromPtr(ptr) == MAP_FAILED_VAL) return error.MmapFailed;
            const slice: [*]u8 = @ptrCast(ptr);
            return .{
                .bytes = slice[0..len],
                .fd = fd,
                .len = len,
            };
        }

        // Fallback (macOS / Windows / stdio-only): allocate in request arena and send inline
        const buf = try fallback_arena.alloc(u8, len);
        return .{ .bytes = buf, .fd = -1, .len = len };
    }

    /// Releases an unconsumed ShmOut (e.g. when a user function returns an error).
    pub fn releaseOutput(out: *ShmOut) void {
        if (out.fd >= 0) {
            if (out.len > 0 and out.bytes.len > 0) {
                _ = munmap(@ptrCast(out.bytes.ptr), out.len);
                out.bytes = &.{};
            }
            _ = close(out.fd);
            out.fd = -1;
            out.len = 0;
        }
    }

    /// Unmaps the writable view, applies irreversible Linux kernel seals
    /// (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL`), transmits the fd
    /// over SCM_RIGHTS, and closes the worker's fd.
    pub fn sealAndSendOutput(out: *ShmOut, tag: u64) !bool {
        if (out.fd < 0 or !isConnected()) return false;
        defer {
            if (out.fd >= 0) {
                _ = close(out.fd);
                out.fd = -1;
            }
        }
        if (out.len > 0 and out.bytes.len > 0) {
            _ = munmap(@ptrCast(out.bytes.ptr), out.len);
            out.bytes = &.{};
        }
        if (builtin.os.tag == .linux) {
            const seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
            if (fcntl(out.fd, F_ADD_SEALS, seals) != 0) {
                return error.MemfdSealFailed;
            }
        }
        try sendFd(out.fd, tag);
        return true;
    }

    pub fn closeFd(fd: i32) void {
        if (fd >= 0) _ = close(fd);
    }
} else struct {
    pub fn connectFromEnv() void {}
    pub fn isConnected() bool {
        return false;
    }
    pub fn recvFd() !struct { fd: i32, tag: u64 } {
        return error.ShmSidebandUnavailable;
    }
    pub fn sendFd(_: i32, _: u64) !void {
        return error.ShmSidebandUnavailable;
    }
    pub fn mapReadOnly(_: i32, _: usize) !ShmSlice {
        return error.ShmSidebandUnavailable;
    }
    pub fn releaseReadOnly(_: *ShmSlice) void {}
    pub fn allocOutput(len: usize, fallback_arena: std.mem.Allocator) !ShmOut {
        if (len > max_shm_bytes) return error.FrameTooLarge;
        const buf = try fallback_arena.alloc(u8, len);
        return .{ .bytes = buf, .fd = -1, .len = len };
    }
    pub fn releaseOutput(_: *ShmOut) void {}
    pub fn sealAndSendOutput(_: *ShmOut, _: u64) !bool {
        return false;
    }
    pub fn closeFd(_: i32) void {}
};

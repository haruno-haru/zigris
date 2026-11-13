const std = @import("std");
const builtin = @import("builtin");
const zigris = @import("zigris");

extern "c" fn open(path: [*:0]const u8, oflag: c_int, ...) c_int;
extern "c" fn close(fd: c_int) c_int;
extern "c" fn socket(domain: c_int, sock_type: c_int, protocol: c_int) c_int;
extern "c" fn connect(fd: c_int, addr: *const anyopaque, addrlen: u32) c_int;

// Pure deny-all policy: on Linux 5.13+, Landlock permanently blocks ALL filesystem opens,
// and on Linux 6.7+ (ABI v4+) also blocks ALL outbound TCP connect/bind calls!
pub const policy = zigris.Policy.pure;

const SockAddrIn = extern struct {
    family: if (builtin.os.tag == .linux) u16 else u8,
    port_be: u16,
    addr: [4]u8,
    zero: [8]u8,
};

const SockAddrInBsd = extern struct {
    len: u8,
    family: u8,
    port_be: u16,
    addr: [4]u8,
    zero: [8]u8,
};

/// Attempts to open a file path using raw POSIX open().
/// Returns true if open succeeded, false if blocked by kernel (EACCES/EPERM/ENOENT).
pub fn try_open_path(ctx: *zigris.Ctx, path: []const u8) !bool {
    if (builtin.os.tag == .windows) return false;
    const zbuf = try ctx.arena.alloc(u8, path.len + 1);
    @memcpy(zbuf[0..path.len], path);
    zbuf[path.len] = 0;
    const zpath: [*:0]const u8 = @ptrCast(zbuf.ptr);
    const fd = open(zpath, 0);
    if (fd >= 0) {
        _ = close(fd);
        return true;
    }
    return false;
}

/// Attempts an outbound IPv4 TCP connect to 127.0.0.1:port.
/// Returns true if connected, false if blocked by kernel Landlock net ruleset (EACCES).
pub fn try_tcp_connect_loopback(_: *zigris.Ctx, port: u16) bool {
    if (builtin.os.tag == .windows) return false;
    const AF_INET: c_int = 2;
    const SOCK_STREAM: c_int = 1;
    const fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    defer _ = close(fd);

    const port_be = std.mem.nativeToBig(u16, port);
    if (builtin.os.tag == .linux) {
        const sa: SockAddrIn = .{
            .family = @intCast(AF_INET),
            .port_be = port_be,
            .addr = .{ 127, 0, 0, 1 },
            .zero = .{ 0, 0, 0, 0, 0, 0, 0, 0 },
        };
        return connect(fd, &sa, @sizeOf(SockAddrIn)) == 0;
    } else {
        const sa: SockAddrInBsd = .{
            .len = @sizeOf(SockAddrInBsd),
            .family = @intCast(AF_INET),
            .port_be = port_be,
            .addr = .{ 127, 0, 0, 1 },
            .zero = .{ 0, 0, 0, 0, 0, 0, 0, 0 },
        };
        return connect(fd, &sa, @sizeOf(SockAddrInBsd)) == 0;
    }
}

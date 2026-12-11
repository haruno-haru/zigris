const std = @import("std");
const builtin = @import("builtin");

pub const SandboxStatus = enum(u8) {
    none = 0,
    landlock_active = 1,
    unavailable = 2,
};

/// Applies irreversible Linux Landlock kernel sandboxing (ABI v1 through v6)
/// matching the worker module's `Policy` while still single-threaded so every
/// thread and child inherits the restriction permanently:
/// - ABI v1..v3: Filesystem access control (deny-by-default; explicit `fs`/`dev` grants only)
/// - ABI v4 (Linux 6.7+): TCP bind/connect network restriction when no `net` grant is declared
/// - ABI v5 (Linux 6.10+): `IOCTL_DEV` restriction (allowed only on declared `dev` grants)
/// - ABI v6 (Linux 6.12+): Abstract UNIX socket + cross-sandbox signal scoping
pub fn apply(comptime PolicyType: type, comptime policy: PolicyType) SandboxStatus {
    if (comptime policy.base == .unrestricted) {
        return .none;
    }

    if (builtin.os.tag != .linux) {
        return .unavailable;
    }

    return applyLinuxLandlock(PolicyType, policy);
}

const LinuxLandlock = if (builtin.os.tag == .linux) struct {
    const linux = std.os.linux;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // Landlock ABI v1..v5 filesystem access bits
    const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    const ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2
    const ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3
    const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5

    // Landlock ABI v4 network access bits
    const ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    // Landlock ABI v6 scope bits (abstract unix sockets + cross-domain signals)
    const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const SCOPE_SIGNAL: u64 = 1 << 1;

    const ABI_V1_ALL: u64 =
        ACCESS_FS_EXECUTE | ACCESS_FS_WRITE_FILE | ACCESS_FS_READ_FILE |
        ACCESS_FS_READ_DIR | ACCESS_FS_REMOVE_DIR | ACCESS_FS_REMOVE_FILE |
        ACCESS_FS_MAKE_CHAR | ACCESS_FS_MAKE_DIR | ACCESS_FS_MAKE_REG |
        ACCESS_FS_MAKE_SOCK | ACCESS_FS_MAKE_FIFO | ACCESS_FS_MAKE_BLOCK |
        ACCESS_FS_MAKE_SYM;

    const RulesetAttr = extern struct {
        handled_access_fs: u64 = 0,
        handled_access_net: u64 = 0,
        scoped: u64 = 0,
    };

    const PathBeneathAttr = extern struct {
        allowed_access: u64,
        parent_fd: i32,
    };

    extern "c" fn close(fd: i32) c_int;

    fn sysErrno(rc: usize) isize {
        return @bitCast(rc);
    }

    fn openOPath(path: []const u8) ?i32 {
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        if (path.len == 0 or path.len >= path_buf.len) return null;
        @memcpy(path_buf[0..path.len], path);
        path_buf[path.len] = 0;

        const flags = linux.O{
            .PATH = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
        };
        const rc = linux.openat(linux.AT.FDCWD, @ptrCast(&path_buf), flags, 0);
        const signed = sysErrno(rc);
        if (signed < 0) return null;
        return @intCast(signed);
    }

    fn isDirectoryFd(fd: i32) bool {
        var stx: linux.Statx = undefined;
        const rc = linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &stx);
        if (sysErrno(rc) < 0) return false;
        return (stx.mode & linux.S.IFMT) == linux.S.IFDIR;
    }

    fn hasNetGrant(comptime PolicyType: type, comptime policy: PolicyType, comptime action_tag: anytype) bool {
        inline for (policy.grants) |grant| {
            switch (grant) {
                .net => |v| {
                    if (v[0] == action_tag) return true;
                },
                else => {},
            }
        }
        return false;
    }

    fn applyImpl(comptime PolicyType: type, comptime policy: PolicyType) SandboxStatus {
        // 1. Query Landlock ABI version supported by the running kernel
        const ver_rc = linux.syscall3(.landlock_create_ruleset, 0, 0, LANDLOCK_CREATE_RULESET_VERSION);
        const ver = sysErrno(ver_rc);
        if (ver < 1) {
            return .unavailable;
        }

        // 2. Enable PR_SET_NO_NEW_PRIVS (mandatory for unprivileged landlock_restrict_self)
        const nnp_rc = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
        if (sysErrno(nnp_rc) < 0) {
            return .unavailable;
        }

        var handled_fs: u64 = ABI_V1_ALL;
        if (ver >= 2) handled_fs |= ACCESS_FS_REFER;
        if (ver >= 3) handled_fs |= ACCESS_FS_TRUNCATE;
        if (ver >= 5) handled_fs |= ACCESS_FS_IOCTL_DEV;

        var handled_net: u64 = 0;
        if (ver >= 4) {
            if (comptime !hasNetGrant(PolicyType, policy, .bind)) {
                handled_net |= ACCESS_NET_BIND_TCP;
            }
            if (comptime !hasNetGrant(PolicyType, policy, .connect)) {
                handled_net |= ACCESS_NET_CONNECT_TCP;
            }
        }

        var scoped: u64 = 0;
        if (ver >= 6) {
            scoped = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL;
        }

        const attr: RulesetAttr = .{
            .handled_access_fs = handled_fs,
            .handled_access_net = handled_net,
            .scoped = scoped,
        };
        const attr_size: usize = if (ver >= 6) 24 else if (ver >= 4) 16 else 8;

        const rs_rc = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&attr), attr_size, 0);
        const rs_signed = sysErrno(rs_rc);
        if (rs_signed < 0) {
            return .unavailable;
        }
        const ruleset_fd: i32 = @intCast(rs_signed);
        defer _ = close(ruleset_fd);

        // 3. Add explicit path rules for every declared fs/dev grant (fail closed on rule errors)
        inline for (policy.grants) |grant| {
            switch (grant) {
                .fs, .dev => |v| {
                    const is_dev_grant = (grant == .dev);
                    const access = v[0];
                    const path = v[1];
                    const parent_fd = openOPath(path) orelse return .unavailable;
                    defer _ = close(parent_fd);
                    const is_dir = isDirectoryFd(parent_fd);

                    var allowed: u64 = ACCESS_FS_READ_FILE;
                    if (is_dir) allowed |= ACCESS_FS_READ_DIR;
                    if (is_dev_grant and ver >= 5) allowed |= ACCESS_FS_IOCTL_DEV;
                    if (access == .rw) {
                        allowed |= ACCESS_FS_WRITE_FILE;
                        if (ver >= 3) allowed |= ACCESS_FS_TRUNCATE;
                        if (is_dir) {
                            allowed |= ACCESS_FS_REMOVE_DIR | ACCESS_FS_REMOVE_FILE |
                                ACCESS_FS_MAKE_DIR | ACCESS_FS_MAKE_REG;
                            if (ver >= 2) allowed |= ACCESS_FS_REFER;
                        }
                    }
                    allowed &= handled_fs;

                    var pb: PathBeneathAttr = .{
                        .allowed_access = allowed,
                        .parent_fd = parent_fd,
                    };
                    const add_rc = linux.syscall4(
                        .landlock_add_rule,
                        @as(usize, @intCast(ruleset_fd)),
                        LANDLOCK_RULE_PATH_BENEATH,
                        @intFromPtr(&pb),
                        0,
                    );
                    if (sysErrno(add_rc) < 0) {
                        return .unavailable;
                    }
                },
                else => {},
            }
        }

        // 4. Permanently enforce ruleset on this thread and all subsequently spawned threads/children
        const restrict_rc = linux.syscall2(.landlock_restrict_self, @as(usize, @intCast(ruleset_fd)), 0);
        if (sysErrno(restrict_rc) < 0) {
            return .unavailable;
        }
        return .landlock_active;
    }
} else struct {};

fn applyLinuxLandlock(comptime PolicyType: type, comptime policy: PolicyType) SandboxStatus {
    if (builtin.os.tag == .linux) {
        return LinuxLandlock.applyImpl(PolicyType, policy);
    }
    return .unavailable;
}

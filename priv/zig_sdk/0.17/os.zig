const std = @import("std");
const builtin = @import("builtin");

pub const is_windows = builtin.os.tag == .windows;
pub const is_linux = builtin.os.tag == .linux;
pub const is_bsd_macos = builtin.os.tag == .macos or
    builtin.os.tag == .freebsd or
    builtin.os.tag == .openbsd or
    builtin.os.tag == .netbsd;

pub const IoHandle = if (is_windows) std.os.windows.HANDLE else std.posix.fd_t;

// -- Windows Win32 externs (minimal, self-contained, independent of shifting std.os.windows internals) --
const Win32 = if (is_windows) struct {
    const HANDLE = std.os.windows.HANDLE;
    const DWORD = u32;
    const BOOL = i32;
    const LPCSTR = [*:0]const u8;
    const LPVOID = ?*anyopaque;
    const SECURITY_ATTRIBUTES = extern struct {
        nLength: DWORD,
        lpSecurityDescriptor: LPVOID,
        bInheritHandle: BOOL,
    };

    pub const STD_INPUT_HANDLE: DWORD = @bitCast(@as(i32, -10));
    pub const STD_OUTPUT_HANDLE: DWORD = @bitCast(@as(i32, -11));
    pub const STD_ERROR_HANDLE: DWORD = @bitCast(@as(i32, -12));
    pub const SYNCHRONIZE: DWORD = 0x00100000;
    pub const INFINITE: DWORD = 0xFFFFFFFF;
    pub const GENERIC_READ: DWORD = 0x80000000;
    pub const FILE_SHARE_READ: DWORD = 0x00000001;
    pub const FILE_SHARE_WRITE: DWORD = 0x00000002;
    pub const OPEN_EXISTING: DWORD = 3;
    pub const FILE_ATTRIBUTE_NORMAL: DWORD = 0x80;
    pub const DUPLICATE_SAME_ACCESS: DWORD = 0x00000002;

    pub extern "kernel32" fn GetCurrentProcess() callconv(.winapi) HANDLE;
    pub extern "kernel32" fn DuplicateHandle(
        hSourceProcessHandle: HANDLE,
        hSourceHandle: HANDLE,
        hTargetProcessHandle: HANDLE,
        lpTargetHandle: *HANDLE,
        dwDesiredAccess: DWORD,
        bInheritHandle: BOOL,
        dwOptions: DWORD,
    ) callconv(.winapi) BOOL;
    pub extern "kernel32" fn GetStdHandle(nStdHandle: DWORD) callconv(.winapi) ?HANDLE;
    pub extern "kernel32" fn SetStdHandle(nStdHandle: DWORD, hHandle: HANDLE) callconv(.winapi) BOOL;
    pub extern "kernel32" fn CreatePipe(
        hReadPipe: *HANDLE,
        hWritePipe: *HANDLE,
        lpPipeAttributes: ?*SECURITY_ATTRIBUTES,
        nSize: DWORD,
    ) callconv(.winapi) BOOL;
    pub extern "kernel32" fn CreateFileA(
        lpFileName: LPCSTR,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: ?*SECURITY_ATTRIBUTES,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: ?HANDLE,
    ) callconv(.winapi) HANDLE;
    pub extern "kernel32" fn ReadFile(
        hFile: HANDLE,
        lpBuffer: [*]u8,
        nNumberOfBytesToRead: DWORD,
        lpNumberOfBytesRead: *DWORD,
        lpOverlapped: LPVOID,
    ) callconv(.winapi) BOOL;
    pub extern "kernel32" fn WriteFile(
        hFile: HANDLE,
        lpBuffer: [*]const u8,
        nNumberOfBytesToWrite: DWORD,
        lpNumberOfBytesWritten: *DWORD,
        lpOverlapped: LPVOID,
    ) callconv(.winapi) BOOL;
    pub extern "kernel32" fn CloseHandle(hObject: HANDLE) callconv(.winapi) BOOL;
    pub extern "kernel32" fn ExitProcess(uExitCode: u32) callconv(.winapi) noreturn;
    pub extern "kernel32" fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) callconv(.winapi) ?HANDLE;
    pub extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
    pub extern "kernel32" fn PeekNamedPipe(
        hNamedPipe: HANDLE,
        lpBuffer: LPVOID,
        nBufferSize: DWORD,
        lpBytesRead: ?*DWORD,
        lpTotalBytesAvail: ?*DWORD,
        lpBytesLeftThisMessage: ?*DWORD,
    ) callconv(.winapi) BOOL;
    pub extern "kernel32" fn GetEnvironmentVariableA(
        lpName: LPCSTR,
        lpBuffer: [*]u8,
        nSize: DWORD,
    ) callconv(.winapi) DWORD;
    pub extern "kernel32" fn SetThreadStackGuarantee(stack_size_in_bytes: *DWORD) callconv(.winapi) BOOL;
    pub extern "c" fn _open_osfhandle(osfhandle: isize, flags: c_int) c_int;
    pub extern "c" fn _get_osfhandle(fd: c_int) isize;
    pub extern "c" fn _dup2(fd1: c_int, fd2: c_int) c_int;
    pub extern "c" fn _close(fd: c_int) c_int;
} else struct {};

pub const win32 = Win32;

pub fn exitImmediate(code: i32) noreturn {
    if (is_windows) {
        Win32.ExitProcess(@bitCast(code));
    } else {
        std.c._exit(@intCast(code));
    }
}

/// Low-level read returning byte count (>0), 0 on EOF, or -1 on error (retries EINTR on POSIX).
pub fn readSome(handle: IoHandle, buf: []u8) isize {
    if (buf.len == 0) return 0;
    if (is_windows) {
        var n_read: u32 = 0;
        const to_read: u32 = @intCast(@min(buf.len, 0x7FFF_FFFF));
        const ok = Win32.ReadFile(handle, buf.ptr, to_read, &n_read, null);
        if (ok == 0) return 0; // Broken pipe / EOF on Windows anonymous pipes
        return @intCast(n_read);
    } else {
        while (true) {
            const rc = std.c.read(handle, buf.ptr, buf.len);
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            return rc;
        }
    }
}

/// Low-level full write (retries partial writes and EINTR).
pub fn writeAll(handle: IoHandle, data: []const u8) bool {
    var written: usize = 0;
    while (written < data.len) {
        if (is_windows) {
            var n_written: u32 = 0;
            const chunk: u32 = @intCast(@min(data.len - written, 0x7FFF_FFFF));
            if (Win32.WriteFile(handle, data.ptr + written, chunk, &n_written, null) == 0) {
                return false;
            }
            if (n_written == 0) return false;
            written += n_written;
        } else {
            const rc = std.c.write(handle, data.ptr + written, data.len - written);
            if (rc > 0) {
                written += @intCast(rc);
            } else if (rc == 0) {
                return false;
            } else {
                if (std.posix.errno(rc) == .INTR) continue;
                return false;
            }
        }
    }
    return true;
}

/// Single-syscall scatter-gather write for header + payload on POSIX (`writev`),
/// coalesced into a small stack buffer when <= 4 KiB on Windows.
pub fn writeScatter(handle: IoHandle, hdr: []const u8, payload: []const u8) bool {
    if (payload.len == 0) return writeAll(handle, hdr);
    if (is_windows) {
        if (hdr.len + payload.len <= 4096) {
            var tmp: [4096]u8 = undefined;
            @memcpy(tmp[0..hdr.len], hdr);
            @memcpy(tmp[hdr.len .. hdr.len + payload.len], payload);
            return writeAll(handle, tmp[0 .. hdr.len + payload.len]);
        }
        return writeAll(handle, hdr) and writeAll(handle, payload);
    } else {
        var iovs = [2]std.posix.iovec_const{
            .{ .base = hdr.ptr, .len = hdr.len },
            .{ .base = payload.ptr, .len = payload.len },
        };
        const total = hdr.len + payload.len;
        var written: usize = 0;
        while (written < total) {
            const rc = if (written < hdr.len) blk: {
                iovs[0].base = hdr.ptr + written;
                iovs[0].len = hdr.len - written;
                break :blk std.c.writev(handle, &iovs, 2);
            } else blk: {
                const poff = written - hdr.len;
                break :blk std.c.write(handle, payload.ptr + poff, payload.len - poff);
            };
            if (rc > 0) {
                written += @intCast(rc);
            } else if (rc == 0) {
                return false;
            } else {
                if (std.posix.errno(rc) == .INTR) continue;
                return false;
            }
        }
        return true;
    }
}

/// Reads an optional environment variable into `buf` (returns slice or null).
pub fn getEnvBuf(name: [*:0]const u8, buf: []u8) ?[]const u8 {
    if (is_windows) {
        const n = Win32.GetEnvironmentVariableA(name, buf.ptr, @intCast(buf.len));
        if (n == 0 or n >= buf.len) return null;
        return buf[0..n];
    } else {
        const raw = std.c.getenv(name) orelse return null;
        const slice = std.mem.span(raw);
        if (slice.len == 0 or slice.len > buf.len) return null;
        @memcpy(buf[0..slice.len], slice);
        return buf[0..slice.len];
    }
}

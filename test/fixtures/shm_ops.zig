const std = @import("std");
const builtin = @import("builtin");
const zigris = @import("zigris");

extern "c" fn ftruncate(fd: i32, len: i64) c_int;
extern "c" fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: i32, offset: i64) ?*anyopaque;
extern "c" fn munmap(addr: *anyopaque, len: usize) c_int;

pub const policy = zigris.Policy.pure;

/// Zero-copy input read: sums all bytes of a shared-memory buffer (e.g. 24 MiB 4K frame)
/// mapped straight from BEAM without copying bytes over pipes.
pub fn checksum_shm(_: *zigris.Ctx, buf: zigris.ShmSlice) u64 {
    var acc: u64 = 0;
    for (buf.bytes) |b| acc += b;
    return acc;
}

/// Zero-copy bidirectional transform: reads ShmSlice, allocates ShmOut (`memfd` on Linux,
/// sealed with F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE before returning to BEAM).
pub fn xor_shm(ctx: *zigris.Ctx, input: zigris.ShmSlice, mask: u8) !zigris.ShmOut {
    const out = try ctx.allocShm(input.bytes.len);
    for (input.bytes, 0..) |b, i| {
        out.bytes[i] = b ^ mask;
    }
    return out;
}

/// Adversarial test: rogue worker tries to truncate AND map PROT_WRITE on BEAM's
/// read-only ShmSlice fd. Must return 0 (meaning BOTH attacks were rejected by the OS kernel!).
pub fn attempt_shm_tamper(_: *zigris.Ctx, buf: zigris.ShmSlice) u8 {
    if (builtin.os.tag == .windows or buf.fd < 0) return 255;

    var breached: u8 = 0;
    // Attack 1: attempt ftruncate(fd, 0) to trigger SIGBUS in BEAM
    if (ftruncate(buf.fd, 0) == 0) {
        breached |= 1;
    }
    // Attack 2: attempt writable mmap(PROT_READ | PROT_WRITE, MAP_SHARED)
    const PROT_READ: c_int = 1;
    const PROT_WRITE: c_int = 2;
    const MAP_SHARED: c_int = 1;
    const p = mmap(null, if (buf.bytes.len > 0) buf.bytes.len else 4096, PROT_READ | PROT_WRITE, MAP_SHARED, buf.fd, 0);
    if (p != null and @intFromPtr(p.?) != std.math.maxInt(usize)) {
        _ = munmap(p.?, if (buf.bytes.len > 0) buf.bytes.len else 4096);
        breached |= 2;
    }
    return breached;
}

/// Allocates a ShmOut buffer and immediately returns an error to verify deterministic
/// FD + mmap cleanup with zero leaks.
pub fn alloc_then_error(ctx: *zigris.Ctx, len: u32) !zigris.ShmOut {
    const out = try ctx.allocShm(len);
    if (out.bytes.len > 0) out.bytes[0] = 0x42;
    return error.IntentionalError;
}

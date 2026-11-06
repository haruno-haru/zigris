const std = @import("std");
const zigris = @import("zigris");

extern "c" fn printf(fmt: [*:0]const u8, ...) c_int;
extern "c" fn fflush(stream: ?*anyopaque) c_int;
extern "c" fn write(fd: c_int, buf: [*]const u8, n: usize) isize;

// Explicit default policy (omitting `policy` also defaults to `zigris.Policy.pure`)
pub const policy = zigris.Policy.pure;

pub const FrameMeta = struct {
    width: u32,
    height: u32,
    psnr: f64,
};

pub const ScaleMode = enum {
    nearest,
    bilinear,
    bicubic,
};

pub const ApplyResult = struct {
    meta: FrameMeta,
    out: []u8,
};

pub const FilterCtx = struct {
    gain: f32,
    mode: ScaleMode,
    calls: u32 = 0,

    pub fn deinit(self: *FilterCtx) void {
        self.calls = 0;
    }
};

/// Demonstrates persistent handle allocation using `ctx.allocator` (matching `deinit(alloc)`).
pub const BufHandle = struct {
    data: []u8,

    pub fn deinit(self: *BufHandle, alloc: std.mem.Allocator) void {
        alloc.free(self.data);
    }
};

pub fn add(_: *zigris.Ctx, a: i64, b: i64) i64 {
    return a + b;
}

pub fn create_filter(ctx: *zigris.Ctx, gain: f32, mode: ScaleMode) !zigris.Handle(FilterCtx) {
    if (gain <= 0.0) return error.InvalidGain;
    return ctx.newHandle(FilterCtx{ .gain = gain, .mode = mode });
}

pub fn create_buf_handle(ctx: *zigris.Ctx, seed: []const u8) !zigris.Handle(BufHandle) {
    const owned = try ctx.allocator.dupe(u8, seed);
    errdefer ctx.allocator.free(owned);
    return ctx.newHandle(BufHandle{ .data = owned });
}

pub fn read_buf_handle(ctx: *zigris.Ctx, handle: zigris.Handle(BufHandle)) ![]const u8 {
    const h = try ctx.getHandle(BufHandle, handle);
    return h.data;
}

pub fn apply_luma(
    ctx: *zigris.Ctx,
    handle: zigris.Handle(FilterCtx),
    pixels: []const u8,
    w: u32,
    h: u32,
) !ApplyResult {
    const f = try ctx.getHandle(FilterCtx, handle);
    f.calls += 1;

    // Allocated from per-request ctx.arena: zero manual `defer free` needed!
    const out = try ctx.arena.alloc(u8, pixels.len);
    for (pixels, 0..) |p, i| {
        const scaled: f32 = @as(f32, @floatFromInt(p)) * f.gain;
        const clamped: f32 = @min(@max(scaled, 0.0), 255.0);
        out[i] = @intFromFloat(clamped);
    }

    return .{
        .meta = .{
            .width = w,
            .height = h,
            .psnr = 48.5,
        },
        .out = out,
    };
}

pub fn filter_calls(ctx: *zigris.Ctx, handle: zigris.Handle(FilterCtx)) !u32 {
    const f = try ctx.getHandle(FilterCtx, handle);
    return f.calls;
}

pub fn maybe_double(_: *zigris.Ctx, input: ?i32) ?i32 {
    if (input) |v| return v * 2;
    return null;
}

/// Bulk little-endian numeric slice fast-path verification.
pub fn sum_f32_slice(_: *zigris.Ctx, nums: []const f32) f64 {
    var acc: f64 = 0.0;
    for (nums) |v| acc += @as(f64, v);
    return acc;
}

/// Echoes IEEE-754 f64 including NaN, +Inf, -Inf.
pub fn echo_f64(_: *zigris.Ctx, x: f64) f64 {
    return x;
}

/// Intentionally prints directly to C stdout (`printf`) to verify Zigris
/// isolates stdout -> internal capture ring without corrupting binary RPC frames.
pub fn rogue_printf(_: *zigris.Ctx, value: u32) u32 {
    _ = printf("DIRTY_C_STDOUT_VALUE=%u\n", value);
    _ = fflush(null);
    return value + 1;
}

/// Intentionally triggers a Zig safety panic (index out of bounds).
pub fn boom_oob(_: *zigris.Ctx, idx: u32) u8 {
    const buf = [_]u8{ 10, 20, 30, 40 };
    return buf[idx];
}

/// Intentionally emits raw invalid UTF-8 + valid UTF-8 to stderr before panicking.
pub fn boom_non_utf8(_: *zigris.Ctx) u8 {
    const dirty = [_]u8{ 0xFF, 0xFE, 0x80, 'O', 'K', '!', '\n' };
    _ = write(2, &dirty, dirty.len);
    @panic("non_utf8_panic_test");
}

/// Intentionally logs to C stdout then triggers a real hardware SIGSEGV at 0x18.
pub fn boom_segv(_: *zigris.Ctx, offset: u64) u64 {
    _ = printf("ABOUT_TO_SEGFAULT_AT_OFFSET=%llu\n", offset);
    _ = fflush(null);
    const bad: *volatile u64 = @ptrFromInt(@as(usize, @intCast(offset)));
    return bad.*;
}

/// Intentionally spins forever to test server-side timeout SIGKILL + clean respawn.
pub fn hang_forever(_: *zigris.Ctx) u32 {
    var x: u64 = 0;
    while (true) {
        std.mem.doNotOptimizeAway(&x);
        x +%= 1;
    }
}

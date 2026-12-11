const std = @import("std");
const zigris = @import("zigris");

pub const policy = zigris.Policy.pure;

/// Emits N streaming progress events back to the Elixir caller mid-request.
pub fn stream_progress(ctx: *zigris.Ctx, steps: u32) !u32 {
    var i: u32 = 0;
    while (i < steps) : (i += 1) {
        var msg_buf: [64]u8 = undefined;
        const msg = std.fmt.bufPrint(&msg_buf, "step={d}", .{i + 1}) catch "step";
        try ctx.emit("progress", msg);
    }
    return steps;
}

/// Synchronously calls back into Elixir ("get_factor") mid-request and combines the result.
pub fn compute_with_callback(ctx: *zigris.Ctx, key: []const u8, base: u32) !u32 {
    try ctx.emit("before_cb", key);
    const factor = try ctx.callElixir(u32, "get_factor", key);
    try ctx.emit("after_cb", key);
    return base * factor;
}

/// Invokes a callback that intentionally triggers a re-entrant call back into the same Session.
pub fn trigger_reentrant_cb(ctx: *zigris.Ctx) ![]const u8 {
    return ctx.callElixir([]const u8, "reentrant", "ping");
}

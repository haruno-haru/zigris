const zigris = @import("zigris");

pub const Empty = struct {};

pub fn bad_empty_slice(_: *zigris.Ctx, items: []const Empty) u32 {
    return @intCast(items.len);
}

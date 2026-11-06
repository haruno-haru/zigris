const zigris = @import("zigris");

pub const policy = zigris.Policy{
    .base = .pure,
    .grants = &.{
        .{ .dev = .{ .rw, "/dev/g2d" } },
        .{ .fs = .{ .ro, "/sys/class/thermal" } },
    },
};

pub fn ping(_: *zigris.Ctx, x: u32) u32 {
    return x + 1;
}

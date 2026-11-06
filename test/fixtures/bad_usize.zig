const zigris = @import("zigris");

pub fn forbidden_usize(_: *zigris.Ctx, n: usize) usize {
    return n + 1;
}

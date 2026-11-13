const std = @import("std");
const zigris = @import("zigris");
const user_mod = @import("user_mod");

/// Disable Zig's default stderr segfault handler so Zigris owns hardware fault
/// reporting via its async-signal-safe black-box crash frame on the altstack.
/// 64 KiB signal stack fits comfortably inside every thread's 256 KiB pthread stack
/// on Linux glibc NPTL, musl, and macOS.
pub const std_options: std.Options = .{
    .enable_segfault_handler = false,
    .signal_stack_size = 64 * 1024,
};

/// Route all Zig panics (OOB, overflow, null unwrap, @panic) into Zigris crash forensics.
pub const panic = zigris.crash.Panic;

const manifest_blob = zigris.buildEmbeddedManifestBlob(user_mod);

/// Export the SHA-256-verified Manifest blob as a read-only symbol so the linker
/// preserves it in ELF, Mach-O, and PE outputs for zero-execution extraction.
export const zigris_manifest_blob: [manifest_blob.len]u8 align(8) = manifest_blob;

pub fn main() !void {
    // Capture an anchor near the top of the main thread's stack for safe FP bounds checking
    var main_stack_anchor: u8 = 0;
    std.mem.doNotOptimizeAway(&main_stack_anchor);
    std.mem.doNotOptimizeAway(&zigris_manifest_blob);

    // 1. Isolate stdin/stdout/stderr and install altstack + fault handlers while single-threaded
    try zigris.crash.initStdioAndSignals(@intFromPtr(&main_stack_anchor));

    // 2. Connect sideband, lock irreversible Landlock sandbox (while still single-threaded!),
    //    spawn stderr/orphan watchdog thread (inheriting sandbox), and serve RPC loop.
    try zigris.serve(user_mod);
}

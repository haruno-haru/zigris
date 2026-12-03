# Run with: mix run examples/01_basic.exs

defmodule Demo.Image do
  use Zigris.Worker, optimize: :release_fast

  ~Z"""
  const std = @import("std");

  pub fn add(a: i64, b: i64) i64 {
      return a + b;
  }

  // Binaries >= 64 KiB automatically cross over zero-copy shared memory.
  pub fn brighten(allocator: std.mem.Allocator, pixels: []const u8, delta: u8) ![]u8 {
      const out = try allocator.alloc(u8, pixels.len);
      for (pixels, 0..) |p, i| out[i] = p +| delta;
      return out;
  }
  """
end

IO.inspect(Demo.Image.add(19, 23), label: "add(19, 23)")
IO.inspect(Demo.Image.brighten(<<10, 250, 0>>, 10), label: "brighten small")

frame_2mib = :binary.copy(<<1, 2, 3, 4>>, 512 * 1024)
t0 = System.monotonic_time(:microsecond)
bright = Demo.Image.brighten!(frame_2mib, 10)
elapsed_us = System.monotonic_time(:microsecond) - t0

IO.puts("brighten 2 MiB: #{byte_size(bright)} bytes in #{elapsed_us} us")
Demo.Image.stop()

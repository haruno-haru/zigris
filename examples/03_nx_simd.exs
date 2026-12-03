# Run with: mix run examples/03_nx_simd.exs

defmodule Demo.Vision do
  use Zigris.Worker, optimize: :release_fast

  ~Z"""
  const std = @import("std");
  const zigris = @import("zigris");

  pub fn relu_scale(
      allocator: std.mem.Allocator,
      x: zigris.Tensor(f32),
      alpha: f32,
  ) !zigris.Tensor(f32) {
      const out = try allocator.alloc(f32, x.len());
      const V = @Vector(4, f32);
      const zeros: V = @splat(0.0);
      const gains: V = @splat(alpha);

      var i: usize = 0;
      while (i + 4 <= x.len()) : (i += 4) {
          const v: V = x.data[i..][0..4].*;
          out[i..][0..4].* = @max(v, zeros) * gains;
      }
      while (i < x.len()) : (i += 1) {
          out[i] = if (x.data[i] > 0.0) x.data[i] * alpha else 0.0;
      }
      return x.like(out);
  }
  """
end

small = Nx.tensor([[1.0, -2.0], [3.0, -4.0]], type: :f32)
IO.inspect(Demo.Vision.relu_scale!(small, 2.5), label: "small 2x2")

# 4 MiB (1024 x 1024 f32) tensor crosses via automatic zero-copy shared memory
big_bin = :binary.copy(<<1.0::32-float-little, -2.0::32-float-little>>, 512 * 1024)
big = Nx.from_binary(big_bin, :f32) |> Nx.reshape({1024, 1024})

t0 = System.monotonic_time(:microsecond)
big_out = Demo.Vision.relu_scale!(big, 3.0)
elapsed_us = System.monotonic_time(:microsecond) - t0

IO.puts(
  "4 MiB 1024x1024 f32 SIMD relu_scale: #{elapsed_us} us, sample=#{inspect(Nx.to_flat_list(big_out[0][0..3]))}"
)

Demo.Vision.stop()

defmodule Zigris.NxTest do
  use ExUnit.Case, async: false

  alias Zigris.{CallError, Compiler, ShmBuf, Tensor}

  defmodule VisionKernels do
    use Zigris.Worker, pool_size: 2, optimize: :release_fast

    ~Z"""
    const std = @import("std");
    const zigris = @import("zigris");

    /// Fused SIMD ReLU + scale kernel operating directly on aligned `zigris.Tensor(f32)`.
    pub fn relu_scale(
        allocator: std.mem.Allocator,
        x: zigris.Tensor(f32),
        alpha: f32,
    ) !zigris.Tensor(f32) {
        const n = x.len();
        const out = try allocator.alloc(f32, n);
        const V = @Vector(4, f32);
        const zeros: V = @splat(0.0);
        const gains: V = @splat(alpha);

        var i: usize = 0;
        while (i + 4 <= n) : (i += 4) {
            const v: V = x.data[i..][0..4].*;
            const res = @max(v, zeros) * gains;
            out[i..][0..4].* = res;
        }
        while (i < n) : (i += 1) {
            out[i] = if (x.data[i] > 0.0) x.data[i] * alpha else 0.0;
        }
        return x.like(out);
    }

    /// Dtype-changing transform (`u8` image -> normalized `f32` tensor preserving exact shape).
    pub fn normalize_u8(allocator: std.mem.Allocator, img: zigris.Tensor(u8)) !zigris.Tensor(f32) {
        const out = try allocator.alloc(f32, img.len());
        const inv: f32 = 1.0 / 255.0;
        for (img.data, out) |px, *dst| {
            dst.* = @as(f32, @floatFromInt(px)) * inv;
        }
        return img.like(out);
    }

    /// Half-precision IEEE-754 `f16` tensor kernel.
    pub fn scale_f16(allocator: std.mem.Allocator, x: zigris.Tensor(f16), factor: f32) !zigris.Tensor(f16) {
        const out = try allocator.alloc(f16, x.len());
        for (x.data, out) |v, *dst| {
            dst.* = @floatCast(@as(f32, @floatCast(v)) * factor);
        }
        return x.like(out);
    }

    /// Shape-changing 2D matrix multiplication: [M, K] x [K, N] -> [M, N].
    pub fn matmul_f32(
        allocator: std.mem.Allocator,
        a: zigris.Tensor(f32),
        b: zigris.Tensor(f32),
    ) !zigris.Tensor(f32) {
        if (a.rank != 2 or b.rank != 2) return error.ExpectedRank2;
        const m = a.dim(0);
        const k = a.dim(1);
        if (b.dim(0) != k) return error.ShapeMismatch;
        const n = b.dim(1);

        const out = try allocator.alloc(f32, @intCast(m * n));
        var r: usize = 0;
        while (r < @as(usize, @intCast(m))) : (r += 1) {
            var c: usize = 0;
            while (c < @as(usize, @intCast(n))) : (c += 1) {
                var acc: f32 = 0.0;
                var j: usize = 0;
                while (j < @as(usize, @intCast(k))) : (j += 1) {
                    acc += a.data[r * @as(usize, @intCast(k)) + j] *
                        b.data[j * @as(usize, @intCast(n)) + c];
                }
                out[r * @as(usize, @intCast(n)) + c] = acc;
            }
        }
        return zigris.tensor(out, &.{ m, n });
    }

    /// Infallible reduction: returns f64 directly without `!`.
    pub fn sum_f32(x: zigris.Tensor(f32)) f64 {
        var acc: f64 = 0.0;
        for (x.data) |v| acc += @as(f64, v);
        return acc;
    }
    """
  end

  test "1. first-class Nx.Tensor interop: inline small tensors, SIMD 4 MiB auto-SHM, f16, u8->f32, matmul, 0-D scalar, empty shape" do
    try do
      # Small 2x2 f32 tensor (inline < 64 KiB with guaranteed arena alignment)
      t = Nx.tensor([[1.0, -2.0], [3.0, -4.0]], type: :f32)
      {:ok, out} = VisionKernels.relu_scale(t, 2.5)
      assert %Nx.Tensor{type: {:f, 32}, shape: {2, 2}} = out
      assert Nx.to_list(out) == [[2.5, 0.0], [7.5, 0.0]]

      # Large 4 MiB (1024x1024 f32) tensor via automatic >= 64 KiB SCM_RIGHTS zero-copy SHM + @Vector(4, f32) SIMD
      big_bin = :binary.copy(<<1.0::32-float-little, -2.0::32-float-little>>, 512 * 1024)
      big_tensor = Nx.from_binary(big_bin, :f32) |> Nx.reshape({1024, 1024})

      t0 = System.monotonic_time(:microsecond)
      big_out = VisionKernels.relu_scale!(big_tensor, 3.0)
      dt = System.monotonic_time(:microsecond) - t0

      assert %Nx.Tensor{type: {:f, 32}, shape: {1024, 1024}} = big_out
      assert Nx.to_flat_list(big_out[0][0..3]) == [3.0, 0.0, 3.0, 0.0]
      IO.puts("\n  [Zigris Nx Auto-SHM] 4 MiB 1024x1024 f32 SIMD relu_scale: #{dt} us")

      # Dtype conversion u8 -> f32 preserving 3D HWC image shape
      img_u8 = Nx.tensor([[[0, 255, 128]]], type: :u8)
      norm = VisionKernels.normalize_u8!(img_u8)
      assert %Nx.Tensor{type: {:f, 32}, shape: {1, 1, 3}} = norm
      [v0, v1, v2] = Nx.to_flat_list(norm)
      assert_in_delta v0, 0.0, 1.0e-6
      assert_in_delta v1, 1.0, 1.0e-6
      assert_in_delta v2, 128.0 / 255.0, 1.0e-5

      # Native IEEE-754 f16 tensor round-trip
      t16 = Nx.tensor([1.5, -2.5, 4.0], type: :f16)
      out16 = VisionKernels.scale_f16!(t16, 2.0)
      assert %Nx.Tensor{type: {:f, 16}, shape: {3}} = out16
      assert Nx.to_flat_list(out16) == [3.0, -5.0, 8.0]

      # Shape-changing matrix multiplication [2, 3] x [3, 2] -> [2, 2]
      a = Nx.tensor([[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]], type: :f32)
      b = Nx.tensor([[7.0, 8.0], [9.0, 10.0], [11.0, 12.0]], type: :f32)
      c = VisionKernels.matmul_f32!(a, b)
      assert %Nx.Tensor{type: {:f, 32}, shape: {2, 2}} = c
      assert Nx.to_list(c) == [[58.0, 64.0], [139.0, 154.0]]

      # Zig error union returned cleanly on shape mismatch
      assert {:error, :shape_mismatch} == VisionKernels.matmul_f32(a, a)

      # Infallible reduction (no `!` needed) on 0-D scalar tensor AND empty {0, 3} tensor
      scalar = Nx.tensor(42.5, type: :f32)
      assert_in_delta VisionKernels.sum_f32(scalar), 42.5, 1.0e-5

      empty = Nx.from_binary(<<>>, :f32) |> Nx.reshape({0, 3})
      assert VisionKernels.sum_f32(empty) == 0.0
    after
      VisionKernels.stop()
    end
  end

  test "2. frontend dtype safety, reusable ShmBuf-backed Zigris.Tensor, and cross-arch identical abi_hash" do
    try do
      # Passing wrong dtype (:s64 instead of :f32) fails fast on Elixir side before IPC
      wrong = Nx.tensor([1, 2, 3], type: :s64)

      err =
        assert_raise CallError, fn ->
          VisionKernels.sum_f32(wrong)
        end

      assert {:tensor_dtype_mismatch, expected: {:f, 32}, got: {:s, 64}} == err.reason

      # Reusable ShmBuf wrapped inside %Zigris.Tensor{} for zero-copy repeated inference
      buf_bin = :binary.copy(<<2.0::32-float-little>>, 32 * 1024)
      {:ok, shm} = ShmBuf.from_binary(buf_bin)

      try do
        shm_tensor = Tensor.new({:f, 32}, {32, 1024}, shm)
        assert_in_delta VisionKernels.sum_f32(shm_tensor), 65_536.0, 1.0e-3
      after
        ShmBuf.close(shm)
      end

      # Cross-architecture ABI hash must match bit-for-bit across host and ARM64 Linux
      {:ok, arm64_build} =
        Compiler.compile(VisionKernels.__zigris_build__().source_path,
          target: "aarch64-linux-musl",
          cpu: "generic+neon+fullfp16",
          optimize: :release_safe
        )

      assert arm64_build.manifest.abi_hash == VisionKernels.__manifest__().abi_hash
    after
      VisionKernels.stop()
    end
  end
end

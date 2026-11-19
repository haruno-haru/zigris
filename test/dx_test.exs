defmodule Zigris.DxTest do
  use ExUnit.Case, async: false

  alias Zigris.{Compiler, Handle, ShmBuf}

  defmodule FrameInfo do
    defstruct [:length, :checksum, :tag]
  end

  # Zero @import("zigris"), zero Ctx, zero separate .zig file, zero manual start_link!
  defmodule PureInline do
    use Zigris.Worker, pool_size: 2

    ~Z"""
    const std = @import("std");

    pub fn ping() u32 {
        return 777;
    }

    pub fn add(a: i64, b: i64) i64 {
        return a + b;
    }

    // Pure standard Zig taking std.mem.Allocator + []const u8.
    // Automatically gets transparent memfd/shm zero-copy for binaries >= 64 KiB!
    pub fn brighten(allocator: std.mem.Allocator, pixels: []const u8, delta: u8) ![]u8 {
        const out = try allocator.alloc(u8, pixels.len);
        for (pixels, 0..) |p, i| {
            out[i] = p +| delta;
        }
        return out;
    }

    pub fn sum_bytes(data: []const u8) u64 {
        var total: u64 = 0;
        for (data) |b| total += b;
        return total;
    }
    """
  end

  # OTP-supervised module pool + Resource(T) + direct *T / *const T + Elixir struct hydration
  defmodule SupervisedOps do
    use Zigris.Worker,
      structs: [FrameInfo]

    ~Z"""
    const std = @import("std");
    const zigris = @import("zigris");

    pub const FrameInfo = struct {
        length: u32,
        checksum: u64,
        tag: []const u8,
    };

    pub const OwnedBuf = struct {
        data: []u8,
        edits: u32 = 0,

        pub fn deinit(self: *OwnedBuf, alloc: std.mem.Allocator) void {
            alloc.free(self.data);
        }
    };

    // Returning Resource(T) with std.mem.Allocator automatically receives persistent ctx.allocator!
    pub fn create_buf(allocator: std.mem.Allocator, seed: []const u8) !zigris.Resource(OwnedBuf) {
        if (seed.len == 0) return error.EmptySeed;
        const owned = try allocator.dupe(u8, seed);
        return zigris.own(OwnedBuf{ .data = owned });
    }

    // Direct `*OwnedBuf` parameter: zero Ctx, zero getHandle!
    pub fn append_and_info(allocator: std.mem.Allocator, buf: *OwnedBuf, tag: []const u8) !FrameInfo {
        buf.edits += 1;
        var sum: u64 = 0;
        for (buf.data) |b| sum += b;
        const label = try std.fmt.allocPrint(allocator, "{s}#{d}", .{ tag, buf.edits });
        return .{
            .length = @intCast(buf.data.len),
            .checksum = sum,
            .tag = label,
        };
    }

    // Direct `*const OwnedBuf` parameter
    pub fn buf_edits(buf: *const OwnedBuf) u32 {
        return buf.edits;
    }
    """
  end

  test "1. zero-ceremony ~Z pure Zig (no @import(\"zigris\"), no Ctx, no start_link) + transparent >= 64 KiB zero-copy" do
    try do
      # Zero-arg, multi-arg, bang variants, and trailing keyword opts without passing any worker PID
      assert {:ok, 777} == PureInline.ping()
      assert 777 == PureInline.ping!()
      assert {:ok, 777} == PureInline.ping(timeout: 2_000)
      assert {:ok, 42} == PureInline.add(19, 23)
      assert 42 == PureInline.add!(19, 23)
      assert {:ok, 30} == PureInline.add(10, 20, timeout: 2_000)

      # Inline fast path (< 64 KiB)
      assert <<20, 255, 10>> == PureInline.brighten!(<<10, 250, 0>>, 10)

      # Automatic zero-copy threshold (>= 64 KiB) on plain `[]const u8` -> `[]u8`!
      big_2mib = :binary.copy(<<1, 2, 3, 4>>, 512 * 1024)
      t0 = System.monotonic_time(:microsecond)
      bright = PureInline.brighten!(big_2mib, 10)
      dt = System.monotonic_time(:microsecond) - t0
      assert byte_size(bright) == byte_size(big_2mib)
      assert binary_part(bright, 0, 8) == <<11, 12, 13, 14, 11, 12, 13, 14>>
      IO.puts("\n  [Zigris Auto-SHM] 2 MiB pure []const u8 -> []u8 brighten: #{dt} us")

      # Reusable ShmBuf passed straight into a pure Zig `[]const u8` function
      {:ok, shm} = ShmBuf.from_binary(big_2mib)

      try do
        assert 10 * 512 * 1024 == PureInline.sum_bytes!(shm)
      after
        ShmBuf.close(shm)
      end

      # Default lazy pool reports live stats
      {:ok, %{pool_size: 2}} = PureInline.stats()
    after
      PureInline.stop()
    end
  end

  test "2. OTP supervision child_spec + Resource(T) + direct *T/*const T + automatic handle affinity + Elixir struct hydration" do
    # Standard OTP Supervisor placement: `children = [{SupervisedOps, size: 4}]`
    {:ok, app_sup} = Supervisor.start_link([{SupervisedOps, size: 4}], strategy: :one_for_one)

    try do
      assert {:error, :empty_seed} == SupervisedOps.create_buf("")

      # Allocate 8 stateful resources distributed across all 4 workers in the pool
      handles =
        for i <- 1..8 do
          {:ok, %Handle{type: "OwnedBuf"} = h} = SupervisedOps.create_buf("seed_#{i}")
          h
        end

      # Verify resources actually spread across multiple workers and auto-route via handle affinity!
      unique_workers = handles |> Enum.map(& &1.worker) |> Enum.uniq()
      assert length(unique_workers) == 4

      # Call direct `*OwnedBuf` and `*const OwnedBuf` functions with ZERO worker PID!
      for {h, idx} <- Enum.with_index(handles, 1) do
        expected_seed = "seed_#{idx}"
        expected_sum = expected_seed |> :binary.bin_to_list() |> Enum.sum()

        # Automatically hydrated into real `%Zigris.DxTest.FrameInfo{}` Elixir struct!
        assert {:ok, %FrameInfo{length: len, checksum: ^expected_sum, tag: "run#1"}} =
                 SupervisedOps.append_and_info(h, "run")

        assert len == byte_size(expected_seed)
        assert {:ok, 1} == SupervisedOps.buf_edits(h)
        assert %FrameInfo{tag: "run#2"} = SupervisedOps.append_and_info!(h, "run")
        assert 2 == SupervisedOps.buf_edits!(h)
      end

      # Drop via 1-arg drop_handle(handle) without passing any worker PID
      for h <- handles do
        assert :ok == SupervisedOps.drop_handle(h)
        assert {:error, :stale_handle} == SupervisedOps.buf_edits(h)
      end

      {:ok, %{pool_size: 4, active_handles: 0}} = SupervisedOps.stats()
    after
      Supervisor.stop(app_sup, :normal)
    end
  end

  test "3. comptime ABI firewall still rejects unregistered raw pointers (*i32)" do
    tmp =
      Path.join(System.tmp_dir!(), "zigris_bad_ptr_#{:erlang.unique_integer([:positive])}.zig")

    File.write!(tmp, """
    pub fn bad_ptr(p: *i32) i32 {
        return p.*;
    }
    """)

    try do
      assert {:error, {:zig_compile_failed, _code, msg}} = Compiler.compile(tmp, force: true)
      assert msg =~ "forbids raw pointers"
    after
      File.rm(tmp)
    end
  end
end

# Run with: mix run examples/02_resources_and_crashes.exs

defmodule Demo.FrameInfo do
  defstruct [:length, :checksum]
end

defmodule Demo.Buffer do
  use Zigris.Worker, structs: [Demo.FrameInfo]

  ~Z"""
  const std = @import("std");
  const zigris = @import("zigris");

  pub const FrameInfo = struct {
      length: u32,
      checksum: u64,
  };

  pub const OwnedBuf = struct {
      data: []u8,

      pub fn deinit(self: *OwnedBuf, alloc: std.mem.Allocator) void {
          alloc.free(self.data);
      }
  };

  pub fn create(allocator: std.mem.Allocator, seed: []const u8) !zigris.Resource(OwnedBuf) {
      if (seed.len == 0) return error.EmptySeed;
      return zigris.own(OwnedBuf{ .data = try allocator.dupe(u8, seed) });
  }

  pub fn info(buf: *const OwnedBuf) FrameInfo {
      var sum: u64 = 0;
      for (buf.data) |b| sum += b;
      return .{ .length = @intCast(buf.data.len), .checksum = sum };
  }

  pub fn trigger_panic(idx: u32) u8 {
      const arr = [_]u8{ 1, 2, 3 };
      return arr[idx];
  }

  pub fn spin_forever() u32 {
      var x: u64 = 0;
      while (true) {
          std.mem.doNotOptimizeAway(&x);
          x +%= 1;
      }
  }
  """
end

{:ok, sup} = Supervisor.start_link([{Demo.Buffer, size: 2}], strategy: :one_for_one)

try do
  # 1. Stateful resource + Elixir struct hydration + automatic handle affinity
  handle = Demo.Buffer.create!("hello")
  IO.inspect(Demo.Buffer.info(handle), label: "info(handle)")
  :ok = Demo.Buffer.drop_handle(handle)

  # 2. Zig panic is isolated to the worker process; BEAM stays alive and worker respawns
  try do
    Demo.Buffer.trigger_panic(99)
  rescue
    e in Zigris.CrashError ->
      IO.puts("Rescued CrashError at #{e.crash.location}: #{e.crash.message}")
  end

  # 3. Infinite loop hits the call timeout; hung worker is killed and replaced cleanly
  try do
    Demo.Buffer.spin_forever(timeout: 150)
  rescue
    e in Zigris.TimeoutError ->
      IO.puts("Rescued TimeoutError after #{e.timeout_ms} ms (restarted=#{e.worker_restarted?})")
  end

  # Pool is immediately healthy again
  handle2 = Demo.Buffer.create!("recovered")
  IO.inspect(Demo.Buffer.info(handle2), label: "after recovery")
  :ok = Demo.Buffer.drop_handle(handle2)
after
  Supervisor.stop(sup, :normal)
end

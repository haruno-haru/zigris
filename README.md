# Zigris

[![Package](https://img.shields.io/badge/hex.pm-package-important)](https://hex.pm/packages/zigris)
[![Docs](https://img.shields.io/badge/hex.pm-docs-8e7ce6.svg)](https://hexdocs.pm/zigris)

<!-- Docs -->

Process-isolated Zig workers for Elixir and Nerves.

Zigris compiles Zig code into isolated OS worker processes and generates typed
Elixir functions directly from Zig's compile-time reflection (`@typeInfo`), with
no Zig syntax parser in Elixir and no Zig toolchain required in production
releases.

Unlike NIFs, a segfault, panic, or infinite loop in Zig cannot crash the BEAM.
The worker terminates, surfaces a structured `Zigris.CrashError` or
`Zigris.TimeoutError`, and restarts cleanly under OTP supervision. The trade-off
is an IPC boundary (around 5 us per call on local pipes). Large binaries and
`Nx.Tensor` payloads (`>= 64 KiB`) automatically cross over zero-copy shared
memory (`SCM_RIGHTS`), keeping bulk image, audio, and numerical workloads fast.

## Installation

Add `:zigris` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:zigris, "~> 0.1.0"}
  ]
end
```

Or in IEx / Livebook:

```elixir
Mix.install([
  {:zigris, "~> 0.1.0"}
])
```

Zigris automatically downloads and caches its pinned Zig toolchain (`0.17.1`,
verified by SHA-256) on first compile. You do not need a system Zig installation.
Post-quantum artifact signing (`:mldsa87` / `:slh_dsa_*`) uses Erlang/OTP `:crypto`
built against OpenSSL 3.5+ (OTP 28+ / 29).

## Quick start

Write standard Zig inline with `~Z` (no `@import("zigris")` required for pure
functions) and call the module like ordinary Elixir:

```elixir
defmodule MyApp.Image do
  use Zigris.Worker

  ~Z"""
  const std = @import("std");

  pub fn add(a: i64, b: i64) i64 {
      return a + b;
  }

  // Binaries >= 64 KiB automatically transfer via zero-copy shared memory.
  pub fn brighten(allocator: std.mem.Allocator, pixels: []const u8, delta: u8) ![]u8 {
      const out = try allocator.alloc(u8, pixels.len);
      for (pixels, 0..) |p, i| out[i] = p +| delta;
      return out;
  }
  """
end

MyApp.Image.add(19, 23)
#=> 42

MyApp.Image.brighten(<<10, 250, 0>>, 10)
#=> {:ok, <<20, 255, 10>>}

MyApp.Image.brighten!(<<10, 250, 0>>, 10)
#=> <<20, 255, 10>>
```

For larger Zig codebases, point at an external file instead:

```elixir
defmodule MyApp.Image do
  use Zigris.Worker, zig: "zig/image.zig"
end
```

## Errors, crashes, and timeouts

Generated return types follow your Zig function signature directly:

- `pub fn f(...) T` returns `value` (no redundant `f!` generated)
- `pub fn f(...) void` returns `:ok`
- `pub fn f(...) !T` returns `{:ok, value} | {:error, atom}` and generates `f!`
- `pub fn f(...) !void` returns `:ok | {:error, atom}` and generates `f!`

Calls default to a `5_000` ms timeout (configurable per module via `timeout:` or
per call). Infrastructure failures raise structured exceptions so you can let
them crash under OTP supervision or rescue them explicitly at boundaries:

```elixir
try do
  MyApp.Image.brighten!(frame, 10, timeout: 2_000)
rescue
  e in Zigris.TimeoutError ->
    # Worker was killed and restarted cleanly after e.timeout_ms
    {:error, {:timeout, e.timeout_ms}}

  e in Zigris.CrashError ->
    # Contains signal, fault_addr, Zig file:line, stacktrace, and stderr_tail
    {:error, {:crashed, e.crash.location}}
end
```

## Stateful resources and supervision

Add a worker module directly to your OTP supervision tree with
`children = [{MyApp.Buffer, size: 4}]`. Return `zigris.Resource(T)` via
`zigris.own(...)` and accept `*T` or `*const T` directly in subsequent calls:

```elixir
defmodule MyApp.FrameInfo do
  defstruct [:length, :checksum]
end

defmodule MyApp.Buffer do
  use Zigris.Worker, structs: [MyApp.FrameInfo]

  ~Z"""
  const std = @import("std");
  const zigris = @import("zigris");

  pub const FrameInfo = struct { length: u32, checksum: u64 };

  pub const OwnedBuf = struct {
      data: []u8,

      pub fn deinit(self: *OwnedBuf, alloc: std.mem.Allocator) void {
          alloc.free(self.data);
      }
  };

  pub fn create(allocator: std.mem.Allocator, seed: []const u8) !zigris.Resource(OwnedBuf) {
      return zigris.own(OwnedBuf{ .data = try allocator.dupe(u8, seed) });
  }

  pub fn info(buf: *const OwnedBuf) FrameInfo {
      var sum: u64 = 0;
      for (buf.data) |b| sum += b;
      return .{ .length = @intCast(buf.data.len), .checksum = sum };
  }
  """
end

{:ok, _sup} = Supervisor.start_link([{MyApp.Buffer, size: 4}], strategy: :one_for_one)

handle = MyApp.Buffer.create!("hello")
MyApp.Buffer.info(handle)
#=> %MyApp.FrameInfo{length: 5, checksum: 532}

MyApp.Buffer.drop_handle(handle)
#=> :ok
```

Calls carrying a handle automatically route to the pool worker that owns it. If
the Elixir process that created a handle exits without dropping it, the worker
reclaims it automatically.

## Working with Nx

`:nx` is an optional dependency (`optional: true`). When `:nx` is present in
your project, `zigris.Tensor(T)` (`u8..u64`, `i8..i64`, `f16`, `f32`, `f64`)
accepts and returns `%Nx.Tensor{}` directly, with automatic zero-copy shared
memory (`>= 64 KiB`, page-aligned for `@Vector` SIMD):

```elixir
defmodule MyApp.Vision do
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
      for (x.data, out) |v, *dst| {
          dst.* = if (v > 0.0) v * alpha else 0.0;
      }
      return x.like(out);
  }
  """
end

t = Nx.tensor([[1.0, -2.0], [3.0, -4.0]], type: :f32)
MyApp.Vision.relu_scale!(t, 2.5)
#=> #Nx.Tensor<
#=>   f32[2][2]
#=>   [
#=>     [2.5, 0.0],
#=>     [7.5, 0.0]
#=>   ]
#=> >
```

Projects that do not depend on `:nx` do not download or compile it; `zigris.Tensor(T)`
falls back to `%Zigris.Tensor{type, shape, data}`.

## Releases and edge deployment

Production releases, Burrito executables, and Nerves firmware never need a Zig
compiler on target machines.

Generate a CNSA 2.0 ML-DSA-87 signing keypair (outside `priv/` so the private
signing key is never packaged into releases) and bundle cross-compiled workers
into your release:

```sh
mix zigris.keygen --out keys --alg mldsa87
```

```elixir
# mix.exs
releases: [
  my_app: [
    steps: [:assemble, &Zigris.Release.bundle/1]
  ]
]

# config/config.exs
config :zigris,
  profiles: [
    arm64_linux: [target: "aarch64-linux-musl", cpu: "generic+neon+crc+crypto"],
    x86_64_linux: [target: "x86_64-linux-musl", cpu: "x86_64_v2"]
  ],
  release_workers: [{MyApp.Vision, [:arm64_linux, :x86_64_linux]}],
  release_signing_key: "keys/signing.key.json"
```

Configure `otp_app:` and `trusted_keys:` (pointing to `trusted.pub.json`) on your
worker module so production nodes verify the PQC signature and pick the best-fit
binary from `priv/zigris/workers/` at boot.

To push a signed worker live to an edge node (such as a Nerves ARM64 board)
without reflashing firmware, run `Zigris.Edge.Receiver` on the device and push
from your build host:

```elixir
# On the edge node (in your Application supervision tree)
children = [
  {Zigris.Edge.Receiver,
   trusted_keys: ["/etc/zigris/trusted.pub.json"],
   policy: :pure}
]

# From your build host: probes edge CPU, cross-compiles, signs (ML-DSA-87), and hot-swaps
{:ok, _info} =
  Zigris.Edge.push(:"nerves@nerves.local", MyApp.Vision,
    name: :vision,
    pqc_key_path: "keys/signing.key.json"
  )

Zigris.Edge.call!(:"nerves@nerves.local", :vision, "relu_scale", [tensor, 2.5])
```

On Linux, workers default to a deny-by-default `Policy.pure` sandbox backed by
Linux Landlock when supported by the kernel.

## How it works

At compile time, Zigris compiles your Zig module against a small Zig reflection
wrapper that inspects exported functions via `@typeInfo` and embeds a
SHA-256-verified JSON manifest directly in the binary's read-only data section.
Elixir extracts that manifest straight from the compiled bytes without executing
the binary, so cross-compiling for ARM64, x86_64, RISC-V, or Windows works
identically to native builds.

At runtime, each worker runs inside a supervised `Zigris.Session` managing an
isolated OS process over a framed little-endian binary protocol. Standard
`stdout` from C/Zig libraries is redirected into a crash capture ring so stray
`printf` calls can never corrupt RPC frames. When a payload is `>= 64 KiB`, an
authenticated `AF_UNIX` `SCM_RIGHTS` sideband transfers shared memory
(kernel-sealed `memfd` on Linux, `shm_open` on macOS) instead of copying bytes
over pipes.

## Examples

Runnable standalone scripts are in [`examples/`](https://github.com/haruno-haru/zigris/tree/main/examples):

- [`examples/01_basic.exs`](https://github.com/haruno-haru/zigris/blob/main/examples/01_basic.exs) - pure Zig `~Z`, direct returns, and automatic `>= 64 KiB` zero-copy
- [`examples/02_resources_and_crashes.exs`](https://github.com/haruno-haru/zigris/blob/main/examples/02_resources_and_crashes.exs) - OTP supervision, `Resource(T)`, Elixir structs, crash and timeout recovery
- [`examples/03_nx_simd.exs`](https://github.com/haruno-haru/zigris/blob/main/examples/03_nx_simd.exs) - `Nx.Tensor` zero-copy interop with Zig `@Vector` SIMD
- [`examples/04_edge_pqc_push.exs`](https://github.com/haruno-haru/zigris/blob/main/examples/04_edge_pqc_push.exs) - ML-DSA-87 signed edge push, zero-downtime hot-swap, and cleanup

Run any example with `mix run examples/01_basic.exs`.

<!-- Docs -->

## License

MIT License. See [LICENSE](LICENSE) for details.

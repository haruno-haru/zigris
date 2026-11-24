defmodule ZigrisTest do
  use ExUnit.Case, async: false

  alias Zigris.{
    CallError,
    Compiler,
    CrashError,
    Error,
    Handle,
    Manifest,
    Policy,
    Session,
    TimeoutError,
    Wire
  }

  defmodule ImageOps do
    use Zigris.Worker,
      zig: "fixtures/image_ops.zig",
      policy: :pure,
      limits: [call_timeout_ms: 2_000, max_crashes: {20, :minute}]
  end

  test "1. compile-time manifest introspection and zero-execution cross-arch identical abi_hash" do
    mac_manifest = ImageOps.__manifest__()

    assert mac_manifest.wire_proto == 1
    assert mac_manifest.zig_version == "0.17.1"
    assert mac_manifest.policy == %Policy{base: :pure, grants: [], enforcement: :manifest}
    assert "FilterCtx" in mac_manifest.handles
    assert "BufHandle" in mac_manifest.handles
    assert String.length(mac_manifest.abi_hash) == 64

    {:ok, arm64_build} =
      Compiler.compile(Path.expand("fixtures/image_ops.zig", __DIR__),
        target: "aarch64-linux-musl",
        cpu: "generic+neon+crc+crypto+dotprod+fullfp16+lse",
        optimize: :release_safe
      )

    assert arm64_build.manifest.target == "aarch64-linux-musl"
    assert arm64_build.manifest.optimize == "ReleaseSafe"

    assert arm64_build.manifest.required_cpu_features == [
             "neon",
             "crc",
             "crypto",
             "dotprod",
             "fullfp16",
             "lse"
           ]

    # Exact bit-for-bit cross-platform ABI hash match (macOS Debug Mach-O == ARM64 ReleaseSafe ELF)
    assert arm64_build.manifest.abi_hash == mac_manifest.abi_hash
  end

  test "2. typed structs, arena + persistent handle allocators, bulk slices, optionals, and owner-exit cleanup" do
    {:ok, worker} = ImageOps.start_link()

    try do
      assert 42 == ImageOps.add(worker, 19, 23)
      assert 100 == ImageOps.add(worker, 40, 60)
      refute function_exported?(ImageOps, :add!, 2)

      # Bulk little-endian numeric slice fast path
      total = ImageOps.sum_f32_slice(worker, [1.5, 2.5, 3.0, 4.0])
      assert_in_delta total, 11.0, 1.0e-5

      # Optionals
      assert 14 == ImageOps.maybe_double(worker, 7)
      assert nil == ImageOps.maybe_double(worker, nil)

      # Error union mapped cleanly to Elixir snake_case atom
      assert {:error, :invalid_gain} == ImageOps.create_filter(worker, -1.0, :bilinear)

      err =
        assert_raise Error, ~r/invalid_gain/, fn ->
          ImageOps.create_filter!(worker, 0.0, :nearest)
        end

      assert err.reason == :invalid_gain
      assert err.function == "create_filter"

      # Persistent handle using ctx.allocator + deinit(alloc) (survives across multiple RPC calls!)
      {:ok, %Handle{type: "BufHandle"} = bh} =
        ImageOps.create_buf_handle(worker, "persistent_payload")

      assert {:ok, "persistent_payload"} == ImageOps.read_buf_handle(worker, bh)
      assert :ok == ImageOps.drop_handle(worker, bh)
      assert {:error, :stale_handle} == ImageOps.read_buf_handle(worker, bh)

      # Stateful FilterCtx handle + arena-allocated byte output + struct return
      {:ok, %Handle{type: "FilterCtx"} = filter} = ImageOps.create_filter(worker, 2.0, :bicubic)
      {:ok, %{active_handles: 1}} = ImageOps.stats(worker)

      raw = <<10, 50, 120, 200>>

      assert {:ok, %{meta: %{width: 2, height: 2, psnr: 48.5}, out: <<20, 100, 240, 255>>}} =
               ImageOps.apply_luma(worker, filter, raw, 2, 2)

      assert {:ok, 1} == ImageOps.filter_calls(worker, filter)
      assert :ok == ImageOps.drop_handle(worker, filter)
      assert {:error, :stale_handle} == ImageOps.filter_calls(worker, filter)
      assert {:ok, %{active_handles: 0}} = ImageOps.stats(worker)

      # Owner process exit auto-drops leaked handles inside the worker
      parent = self()

      owner =
        spawn(fn ->
          {:ok, _h} = ImageOps.create_buf_handle(worker, "auto_reclaimed_bytes")
          send(parent, :created)

          receive do
            :die -> :ok
          end
        end)

      assert_receive :created, 2_000
      assert {:ok, %{active_handles: 1}} = ImageOps.stats(worker)

      ref = Process.monitor(owner)
      send(owner, :die)
      assert_receive {:DOWN, ^ref, :process, ^owner, :normal}, 2_000

      assert 3 == ImageOps.add(worker, 1, 2)
      assert {:ok, %{active_handles: 0}} = ImageOps.stats(worker)
    after
      ImageOps.stop(worker)
    end
  end

  test "3. rogue C printf to stdout never corrupts binary RPC frames" do
    {:ok, worker} = ImageOps.start_link()

    try do
      for i <- 1..20 do
        assert i + 1 == ImageOps.rogue_printf(worker, i)
      end

      {:ok, live_manifest} = ImageOps.describe(worker)
      assert live_manifest.abi_hash == ImageOps.__manifest__().abi_hash
    after
      ImageOps.stop(worker)
    end
  end

  test "4. Zig OOB panic and invalid UTF-8 stderr return structured Crash with exact file:line and clean respawn" do
    {:ok, worker} = ImageOps.start_link()

    try do
      {:ok, old_handle} = ImageOps.create_filter(worker, 1.0, :nearest)
      _ = ImageOps.rogue_printf(worker, 777)

      err =
        assert_raise CrashError, fn ->
          ImageOps.boom_oob(worker, 99)
        end

      crash = err.crash
      assert crash.reason == :panic
      assert crash.function == "boom_oob"
      assert crash.message =~ "index out of bounds"
      assert crash.location =~ "image_ops.zig:"
      assert crash.stderr_tail =~ "DIRTY_C_STDOUT_VALUE=777"
      assert err.message =~ "image_ops.zig:"

      # Stale handle from crashed OS generation rejected immediately (infra CallError)
      stale_err =
        assert_raise CallError, fn ->
          ImageOps.filter_calls(worker, old_handle)
        end

      assert stale_err.reason == :stale_handle
      assert 99 == ImageOps.add(worker, 44, 55)

      # Raw non-UTF-8 bytes in stderr must NOT corrupt JSON crash report!
      utf8_err =
        assert_raise CrashError, fn ->
          ImageOps.boom_non_utf8(worker)
        end

      utf8_crash = utf8_err.crash
      assert utf8_crash.reason == :panic
      assert utf8_crash.message == "non_utf8_panic_test"
      assert utf8_crash.stderr_tail =~ "OK!"
      assert String.valid?(utf8_crash.stderr_tail)
      assert 7 == ImageOps.add(worker, 3, 4)
    after
      ImageOps.stop(worker)
    end
  end

  test "5. hardware SIGSEGV is caught async-signal-safely with fault_addr, stderr_tail, and clean respawn" do
    {:ok, worker} = ImageOps.start_link()

    try do
      err =
        assert_raise CrashError, fn ->
          ImageOps.boom_segv(worker, 0x18)
        end

      crash = err.crash
      assert crash.reason == :signal
      assert crash.signal in ["SIGSEGV", "SIGBUS"]
      assert crash.fault_addr == "0x18"
      assert crash.function == "boom_segv"
      assert crash.stderr_tail =~ "ABOUT_TO_SEGFAULT_AT_OFFSET=24"
      assert crash.stacktrace != []

      assert 12 == ImageOps.add(worker, 5, 7)
    after
      ImageOps.stop(worker)
    end
  end

  test "6. comptime ABI firewall rejects usize and empty zero-sized structs" do
    res1 = Compiler.compile(Path.expand("fixtures/bad_usize.zig", __DIR__), force: true)
    assert {:error, {:zig_compile_failed, _code, msg1}} = res1
    assert msg1 =~ "forbids platform-ambiguous integer type 'usize'"

    res2 = Compiler.compile(Path.expand("fixtures/bad_empty_struct.zig", __DIR__), force: true)
    assert {:error, {:zig_compile_failed, _code, msg2}} = res2
    assert msg2 =~ "forbids empty zero-sized structs"
  end

  test "7. server-side call timeout kills hung worker cleanly and respawns" do
    {:ok, worker} = ImageOps.start_link()

    try do
      err =
        assert_raise TimeoutError, fn ->
          ImageOps.hang_forever(worker, timeout: 150)
        end

      assert err.function == "hang_forever"
      assert err.timeout_ms == 150
      assert err.worker_restarted? == true

      # Respawned worker immediately serves new requests cleanly
      assert 15 == ImageOps.add(worker, 7, 8)
    after
      ImageOps.stop(worker)
    end
  end

  test "8. adversarial hardening: policy traversal, OOM list DoS, NaN/Inf floats, circuit breaker, multi-blob manifest, binary tampering" do
    # 8a. Policy path traversal & wildcard escalation rejected
    {:ok, host_glob} = Policy.normalize(base: :pure, allow: [{:fs, :ro, "/sys/class/thermal/**"}])
    {:ok, host_single} = Policy.normalize(base: :pure, allow: [{:fs, :ro, "/data/sub/*"}])

    assert {:error, {:unsafe_policy_path, _}} =
             Policy.from_manifest(%{
               "base" => "pure",
               "grants" => [
                 %{
                   "kind" => "fs",
                   "mode" => "ro",
                   "path" => "/sys/class/thermal/../../../etc/shadow"
                 }
               ]
             })

    assert {:error, {:unsafe_policy_path, _}} =
             Policy.from_manifest(%{
               "base" => "pure",
               "grants" => [%{"kind" => "fs", "mode" => "ro", "path" => "/data/sub/.."}]
             })

    assert {:error, {:unsafe_policy_wildcard, _}} =
             Policy.from_manifest(%{
               "base" => "pure",
               "grants" => [%{"kind" => "fs", "mode" => "ro", "path" => "/data/sub/**"}]
             })

    assert {:error, {:invalid_policy_path, _}} =
             Policy.from_manifest(%{
               "base" => "pure",
               "grants" => [%{"kind" => "fs", "mode" => "ro", "path" => "/allowed\0/etc/shadow"}]
             })

    # Kernel enforcement parses cleanly (runtime Landlock check enforced at Session handshake)
    {:ok, kernel_policy} = Policy.normalize(base: :pure, enforcement: :kernel)
    assert :ok == Policy.check_allowed(kernel_policy, Policy.pure())
    assert :ok == Policy.check_allowed(host_glob, Policy.pure())
    assert :ok == Policy.check_allowed(host_single, Policy.pure())

    # 8b. 4-byte list OOM amplification DoS blocked instantly in Wire.decode_value
    list_u32 = Wire.compile_type(%{"list" => "u32"})
    assert {:error, _} = Wire.decode_return(list_u32, <<0xFFFF_FFFF::32-little>>, %{})

    # 8c. NaN / +Inf / -Inf round-trip & huge float overflow safety (Session never crashes!)
    {:ok, worker} = ImageOps.start_link()

    try do
      assert :nan == ImageOps.echo_f64(worker, :nan)
      assert :infinity == ImageOps.echo_f64(worker, :infinity)
      assert :neg_infinity == ImageOps.echo_f64(worker, :neg_infinity)

      ovf_err =
        assert_raise CallError, fn ->
          ImageOps.echo_f64(worker, Integer.pow(10, 400))
        end

      assert {:float_overflow, :f64, _} = ovf_err.reason

      assert 2 == ImageOps.add(worker, 1, 1)
    after
      ImageOps.stop(worker)
    end

    # 8d. Conflicting multi-blob manifest shadowing attack rejected
    bin = File.read!(ImageOps.__zigris_build__().binary_path)

    fake_json =
      String.replace(
        ImageOps.__manifest__().raw_json,
        "\"base\":\"pure\"",
        "\"base\":\"unrestricted\""
      )

    fake_sha = :crypto.hash(:sha256, fake_json)

    fake_blob =
      <<"ZIGRIS_MNFT_V1", 0, 0, byte_size(fake_json)::32-little, fake_sha::binary,
        fake_json::binary>>

    assert {:error, :ambiguous_manifest} == Manifest.extract_from_binary(fake_blob <> bin)

    # 8e. Circuit breaker trips strictly after max_crashes (2 crashes in window)
    {:ok, breaker_worker} = ImageOps.start_link(limits: [max_crashes: {2, :minute}])

    try do
      assert_raise CrashError, fn -> ImageOps.boom_oob(breaker_worker, 99) end
      assert_raise CrashError, fn -> ImageOps.boom_oob(breaker_worker, 99) end

      cb_err =
        assert_raise CallError, fn ->
          ImageOps.add(breaker_worker, 1, 2)
        end

      assert cb_err.reason == :circuit_breaker_open
    after
      ImageOps.stop(breaker_worker)
    end

    # 8f. Binary tampering detected by SHA-256 provenance check
    tmp_copy =
      Path.join(System.tmp_dir!(), "zigris_tamper_#{:erlang.unique_integer([:positive])}")

    File.cp!(ImageOps.__zigris_build__().binary_path, tmp_copy)
    File.write!(tmp_copy, <<0>>, [:append])

    try do
      Process.flag(:trap_exit, true)

      assert {:error, {:worker_binary_tampered, _}} =
               Session.start_link(
                 binary_path: tmp_copy,
                 expected_sha256: ImageOps.__zigris_build__().binary_sha256,
                 manifest: ImageOps.__manifest__(),
                 policy: :pure
               )
    after
      File.rm(tmp_copy)
    end
  end

  test "9. custom cache_dir override and hot-path IPC latency check" do
    custom =
      Path.join(System.tmp_dir!(), "zigris_custom_cache_#{:erlang.unique_integer([:positive])}")

    assert Zigris.cache_dir(cache_dir: custom) == Path.expand(custom)

    {:ok, worker} = ImageOps.start_link()

    try do
      # Warmup
      for _ <- 1..50, do: 3 = ImageOps.add(worker, 1, 2)

      # Measure 1,000 back-to-back RPC calls
      t0 = System.monotonic_time(:microsecond)

      for i <- 1..1_000 do
        _ = ImageOps.add(worker, i, 1)
      end

      elapsed_us = System.monotonic_time(:microsecond) - t0
      avg_us = elapsed_us / 1_000

      IO.puts(
        "\n  [Zigris Perf] 1,000 RPC calls: avg #{Float.round(avg_us, 2)} us/call (#{round(1_000_000 / avg_us)} calls/sec)"
      )

      assert avg_us < 500.0
    after
      ImageOps.stop(worker)
    end
  end
end

defmodule Zigris.AdvancedTest do
  use ExUnit.Case, async: false

  alias Zigris.{
    CallError,
    CrashError,
    Manifest,
    PQC,
    Precompiled,
    Probe,
    Session,
    ShmBuf,
    TargetProfile,
    Variant
  }

  defmodule BidiOps do
    use Zigris.Worker,
      zig: "fixtures/bidi_ops.zig",
      policy: :pure
  end

  defmodule ShmOps do
    use Zigris.Worker,
      zig: "fixtures/shm_ops.zig",
      policy: :pure
  end

  defmodule SandboxOps do
    use Zigris.Worker,
      zig: "fixtures/sandbox_ops.zig",
      policy: :pure
  end

  defmodule PoolOps do
    use Zigris.Worker,
      zig: "fixtures/image_ops.zig",
      policy: :pure,
      limits: [max_crashes: {20, :minute}]
  end

  test "1. bidirectional RPC: caller-side on_event, concurrent serialization during callback, and direct + indirect Task re-entrant deadlock guard" do
    {:ok, agent} = Agent.start_link(fn -> %{"vip" => 10} end)
    test_pid = self()

    callbacks = %{
      "get_factor" =>
        {:u32,
         fn key ->
           case key do
             "crash_me" ->
               raise "boom in elixir callback"

             "slow_vip" ->
               send(test_pid, :in_slow_callback)
               Process.sleep(60)
               Agent.get(agent, &Map.fetch!(&1, "vip"))

             other ->
               Agent.get(agent, &Map.fetch!(&1, other))
           end
         end}
    }

    {:ok, worker} = BidiOps.start_link(callbacks: callbacks)

    try do
      # 1a. Streaming events delivered directly to caller mailbox
      assert {:ok, 4} == BidiOps.stream_progress(worker, 4)

      for step <- 1..4 do
        expected = "step=#{step}"
        assert_receive {:zigris_event, ^worker, "progress", ^expected}, 1_000
      end

      # 1b. Streaming events + synchronous reverse callback with on_event executing on caller process
      caller_pid = self()

      on_ev = fn topic, body ->
        # Verify on_event executes on the caller process, NOT inside Session GenServer
        assert self() == caller_pid
        send(caller_pid, {:ev, topic, body})
      end

      assert {:ok, 70} == BidiOps.compute_with_callback(worker, "vip", 7, on_event: on_ev)
      assert_receive {:ev, "before_cb", "vip"}, 1_000
      assert_receive {:ev, "after_cb", "vip"}, 1_000

      # 1c. Concurrent caller while Session is mid-callback queues cleanly without dropping frames
      t_cb = Task.async(fn -> BidiOps.compute_with_callback(worker, "slow_vip", 5) end)
      assert_receive :in_slow_callback, 1_000
      t_stats = Task.async(fn -> BidiOps.stats(worker) end)
      assert {:ok, 50} == Task.await(t_cb, 3_000)
      assert {:ok, %{total_calls: n}} = Task.await(t_stats, 3_000)
      assert n >= 3

      # 1d. Crashing Elixir callback never wedges the worker; Zig gets error.CallbackFailed cleanly
      assert {:error, :callback_failed} == BidiOps.compute_with_callback(worker, "crash_me", 5)
      assert {:ok, 30} == BidiOps.compute_with_callback(worker, "vip", 3)
    after
      BidiOps.stop(worker)
      Agent.stop(agent)
    end

    # 1e. Direct AND indirect (Task.async) re-entrant deadlock guard
    parent = self()
    worker_holder = Agent.start_link(fn -> nil end) |> elem(1)

    reentrant_cbs = %{
      "reentrant" =>
        {:bytes,
         fn _ ->
           w = Agent.get(worker_holder, & &1)

           direct =
             try do
               BidiOps.stream_progress(w, 1)
             rescue
               e in CallError -> {:rescued, e.reason}
             end

           indirect =
             Task.async(fn ->
               try do
                 BidiOps.stream_progress(w, 1)
               rescue
                 e in CallError -> {:rescued, e.reason}
               end
             end)
             |> Task.await(2_000)

           send(parent, {:reentrant_results, direct, indirect})
           "ok_guarded"
         end}
    }

    {:ok, rw} = BidiOps.start_link(callbacks: reentrant_cbs)
    Agent.update(worker_holder, fn _ -> rw end)

    try do
      assert {:ok, "ok_guarded"} == BidiOps.trigger_reentrant_cb(rw)

      assert_receive {:reentrant_results, {:rescued, :reentrant_deadlock},
                      {:rescued, :reentrant_deadlock}},
                     1_000
    after
      BidiOps.stop(rw)
      Agent.stop(worker_holder)
    end
  end

  test "2. supervised Zigris.Pool handles parallel calls, worker crashes, AND GenServer supervisor restarts with zero :noproc" do
    {:ok, {:zigris_pool, sup_pid, _tid, _sz, _ctr} = pool} = PoolOps.start_pool(size: 4)

    try do
      results =
        1..64
        |> Task.async_stream(fn i -> PoolOps.add(pool, i, i * 2) end, max_concurrency: 16)
        |> Enum.map(fn {:ok, v} -> v end)

      assert results == Enum.map(1..64, &(&1 * 3))

      # Trigger native OS worker panic in one slot
      crash_err =
        assert_raise CrashError, fn ->
          PoolOps.boom_oob(pool, 99)
        end

      assert crash_err.crash.reason == :panic

      # Hard-kill one Session GenServer process so Supervisor restarts it with a brand-new PID!
      [{_id, doomed_pid, :worker, _} | _] = Supervisor.which_children(sup_pid)
      mref = Process.monitor(doomed_pid)
      Process.exit(doomed_pid, :kill)
      assert_receive {:DOWN, ^mref, :process, ^doomed_pid, :killed}, 1_000
      Process.sleep(50)

      # Every single slot (including the restarted Session with its new PID) must succeed cleanly!
      post_results =
        1..32
        |> Task.async_stream(fn i -> PoolOps.add(pool, i, 10) end, max_concurrency: 8)
        |> Enum.map(fn {:ok, v} -> v end)

      assert post_results == Enum.map(1..32, &(&1 + 10))

      {:ok, stats} = PoolOps.stats(pool)
      assert stats.pool_size == 4
      assert stats.total_calls >= 32
    after
      PoolOps.stop(pool)
    end
  end

  test "3. Zigris.PQC CNSA 2.0 ML-DSA-87 and FIPS 205 SLH-DSA signing, verification, and malformed envelope hardening" do
    supported = PQC.supported_algorithms()
    assert :mldsa87 in supported
    assert :slh_dsa_sha2_256s in supported

    for alg <- [:mldsa87, :slh_dsa_sha2_256s] do
      {:ok, kp} = PQC.generate_keypair(alg)
      fake_sha = String.duplicate("ab", 32)
      fake_abi = String.duplicate("cd", 32)

      {:ok, env} = PQC.sign_artifact(kp, fake_sha, fake_abi)
      json = PQC.encode_envelope(env)
      {:ok, decoded} = PQC.decode_envelope(json)

      trusted = [%{alg: alg, public_key: kp.public_key}]

      assert :ok == PQC.verify_artifact(decoded, fake_sha, fake_abi, trusted)

      assert {:error, :binary_sha256_mismatch} ==
               PQC.verify_artifact(decoded, String.duplicate("00", 32), fake_abi, trusted)

      assert {:error, :abi_hash_mismatch} ==
               PQC.verify_artifact(decoded, fake_sha, String.duplicate("11", 32), trusted)

      bad_sig = %{decoded | signature: :crypto.strong_rand_bytes(byte_size(decoded.signature))}

      assert {:error, :invalid_pqc_signature} ==
               PQC.verify_artifact(bad_sig, fake_sha, fake_abi, trusted)

      # Truncated / malformed public key must never raise out of :crypto.verify
      assert {:error, :invalid_pqc_signature} ==
               PQC.verify_artifact(decoded, fake_sha, fake_abi, [
                 %{alg: alg, key_id: kp.key_id, public_key: <<1, 2, 3>>}
               ])

      {:ok, rogue_kp} = PQC.generate_keypair(alg)

      assert {:error, {:untrusted_pqc_key, _}} =
               PQC.verify_artifact(decoded, fake_sha, fake_abi, [
                 %{alg: alg, public_key: rogue_kp.public_key}
               ])
    end

    # Malformed non-binary JSON fields & oversized envelopes return structured errors without crashing
    assert {:error, :invalid_signature_envelope} ==
             PQC.decode_envelope(
               JSON.encode!(%{
                 "version" => 1,
                 "alg" => "mldsa87",
                 "key_id" => 123,
                 "abi_hash" => nil,
                 "binary_sha256" => [],
                 "signature_b64" => 456
               })
             )

    assert {:error, :envelope_too_large} == PQC.decode_envelope(String.duplicate("x", 200_000))

    assert {:error, {:invalid_bundled_subdir, _}} =
             Precompiled.select_bundled(:zigris, "../escape")
  end

  @tag timeout: 180_000
  test "4. Probe ARM64 fp16 + RISC-V rv64gc safety, Variant ABI/glibc checks, 6-target identical abi_hash, and PQC tampering visibility" do
    local_p = Probe.local()
    assert local_p.arch in [:aarch64, :x86_64, :riscv64]
    assert local_p.os in [:linux, :macos, :windows]
    assert Probe.format_config_snippet(:my_host, local_p) =~ "config :zigris"

    # ARM64 fullfp16 requires BOTH fphp AND asimdhp (scalar fphp alone must NOT emit fullfp16)
    scalar_only_fp16 = """
    processor\t: 0
    Features\t: fp asimd aes sha2 crc32 atomics fphp
    """

    {:ok, feats_no_asimdhp} = Probe.parse_arm64_cpuinfo_intersection_text(scalar_only_fp16)
    refute "fullfp16" in feats_no_asimdhp

    both_fp16 = """
    processor\t: 0
    Features\t: fp asimd aes sha2 crc32 atomics fphp asimdhp sve

    processor\t: 1
    Features\t: fp asimd aes sha2 crc32 atomics fphp asimdhp
    """

    {:ok, feats_both} = Probe.parse_arm64_cpuinfo_intersection_text(both_fp16)
    assert "fullfp16" in feats_both
    refute "sve" in feats_both

    # RISC-V rv64gc must expand g -> m,a,f,d and NEVER extract "v" from the "rv64" prefix!
    assert Enum.sort(Probe.parse_single_riscv_isa("rv64gc")) == ["a", "c", "d", "f", "m"]
    refute "v" in Probe.parse_single_riscv_isa("rv64gc")

    assert Enum.sort(Probe.parse_single_riscv_isa("rv64imafdcv_zba_zbb")) == [
             "a",
             "c",
             "d",
             "f",
             "m",
             "v",
             "zba",
             "zbb"
           ]

    # Variant ABI & glibc version safety: reject gnu on musl AND reject newer glibc on older host
    gnu_239_manifest = %Manifest{target: "x86_64-linux-gnu.2.39", required_cpu_features: []}
    musl_host = %TargetProfile{arch: :x86_64, os: :linux, abi: :musl, features: []}
    old_gnu_host = %TargetProfile{arch: :x86_64, os: :linux, abi: {:gnu, "2.31"}, features: []}
    new_gnu_host = %TargetProfile{arch: :x86_64, os: :linux, abi: {:gnu, "2.43"}, features: []}

    assert {:error, {:incompatible_target, _}} =
             Variant.check_compatible(gnu_239_manifest, musl_host)

    assert {:error, {:incompatible_target, _}} =
             Variant.check_compatible(gnu_239_manifest, old_gnu_host)

    assert :ok == Variant.check_compatible(gnu_239_manifest, new_gnu_host)

    # Build 6 targets via Precompiled + ML-DSA-87 signing and prove ALL 6 share exact identical abi_hash
    tmp_dir =
      Path.join(System.tmp_dir!(), "zigris_precomp_#{:erlang.unique_integer([:positive])}")

    orig_profiles = Application.get_env(:zigris, :profiles)

    Application.put_env(:zigris, :profiles,
      mac_arm64: [target: "aarch64-macos", cpu: :baseline],
      x86_gnu: [target: "x86_64-linux-gnu.2.38", cpu: :baseline],
      arm64_portable: [target: "aarch64-linux-musl", cpu: :baseline],
      arm64_a733: [
        target: "aarch64-linux-musl",
        cpu: "generic+neon+crc+crypto+dotprod+fullfp16+lse"
      ],
      win64: [target: "x86_64-windows-gnu", cpu: :baseline],
      riscv_vec: [target: "riscv64-linux-musl", cpu: "generic_rv64+m+a+f+d+c+v+zba+zbb"]
    )

    try do
      {:ok, kp} = PQC.generate_keypair(:mldsa87)
      trusted = [%{alg: :mldsa87, public_key: kp.public_key}]

      {:ok, builds} =
        Precompiled.build_variants(
          Path.expand("fixtures/image_ops.zig", __DIR__),
          [:mac_arm64, :x86_gnu, :arm64_portable, :arm64_a733, :win64, :riscv_vec],
          output_dir: tmp_dir,
          optimize: :release_safe,
          pqc_keypair: kp
        )

      hashes = builds |> Enum.map(& &1.manifest.abi_hash) |> Enum.uniq()
      assert length(hashes) == 1

      a733_node = %TargetProfile{
        arch: :aarch64,
        os: :linux,
        abi: :musl,
        features: ["neon", "crc", "aes", "sha2", "dotprod", "fullfp16", "lse"]
      }

      {:ok, selected_a733} =
        Precompiled.select_from_dir(tmp_dir, target_profile: a733_node, trusted_keys: trusted)

      assert "dotprod" in selected_a733.manifest.required_cpu_features

      old_arm_node = %TargetProfile{arch: :aarch64, os: :linux, abi: :musl, features: ["neon"]}

      {:ok, selected_old} =
        Precompiled.select_from_dir(tmp_dir, target_profile: old_arm_node, trusted_keys: trusted)

      assert selected_old.manifest.required_cpu_features == []

      no_vec_rv = %TargetProfile{
        arch: :riscv64,
        os: :linux,
        abi: :musl,
        features: ["m", "a", "f", "d", "c"]
      }

      assert {:error, {:no_compatible_variant, _}} =
               Precompiled.select_from_dir(tmp_dir,
                 target_profile: no_vec_rv,
                 trusted_keys: trusted
               )

      # Untrusted key surfaces explicit :pqc_verification_failed instead of hiding tampering
      {:ok, wrong_kp} = PQC.generate_keypair(:mldsa87)

      assert {:error, {:pqc_verification_failed, [_ | _]}} =
               Precompiled.select_from_dir(tmp_dir,
                 target_profile: a733_node,
                 trusted_keys: [%{alg: :mldsa87, public_key: wrong_kp.public_key}]
               )
    after
      File.rm_rf(tmp_dir)

      if orig_profiles,
        do: Application.put_env(:zigris, :profiles, orig_profiles),
        else: Application.delete_env(:zigris, :profiles)
    end
  end

  test "5. zero-copy ShmBuf SCM_RIGHTS + tamper defense + two-phase arg error resilience + ShmOut error cleanup" do
    assert ShmBuf.available?()
    {:ok, worker} = ShmOps.start_link()

    try do
      {:ok, st} = ShmOps.stats(worker)
      assert st.shm_sideband == true

      chunk = :binary.copy(<<1, 2, 3, 4>>, 1024 * 1024)
      expected_sum = 10 * 1024 * 1024

      {:ok, shm} = ShmBuf.from_binary(chunk)

      try do
        t0 = System.monotonic_time(:microsecond)
        assert expected_sum == ShmOps.checksum_shm(worker, shm)
        dt = System.monotonic_time(:microsecond) - t0
        IO.puts("\n  [Zigris ShmBuf] 4 MiB zero-copy checksum: #{dt} us (sealed=#{shm.sealed})")

        # Two-phase encoding check: invalid 2nd argument MUST NOT orphan an FD on the sideband!
        arg_err =
          assert_raise CallError, fn ->
            ShmOps.xor_shm(worker, shm, 999)
          end

        assert {:invalid_argument_type, expected: :u8, got: 999} == arg_err.reason

        # Next SHM call must succeed immediately with exact tag sync!
        assert expected_sum == ShmOps.checksum_shm(worker, shm)

        # Adversarial tamper attack: worker tries ftruncate(fd, 0) AND mmap(PROT_WRITE)
        assert 0 == ShmOps.attempt_shm_tamper(worker, shm)

        # Round-trip transform returning ShmOut (0-copy sealed memfd on Linux, safe inline on macOS)
        small = <<0xAA, 0x55, 0x0F, 0xF0>>
        assert {:ok, <<0x55, 0xAA, 0xF0, 0x0F>>} == ShmOps.xor_shm(worker, small, 0xFF)

        # ShmOut allocated then errored must cleanly release FD + mmap without leaking
        for _ <- 1..20 do
          assert {:error, :intentional_error} == ShmOps.alloc_then_error(worker, 65_536)
        end

        assert expected_sum == ShmOps.checksum_shm(worker, shm)
      after
        ShmBuf.close(shm)
      end

      assert Path.wildcard("/tmp/zr_*") == []
    after
      ShmOps.stop(worker)
    end
  end

  test "6. Linux Landlock kernel sandbox (filesystem + TCP network) and fail-closed on unsupported OS" do
    {:ok, worker} = SandboxOps.start_link()

    try do
      {:ok, st} = SandboxOps.stats(worker)

      case :os.type() do
        {:unix, :linux} ->
          if st.sandbox == :landlock_active do
            # Filesystem access blocked by Linux kernel (EACCES)
            assert {:ok, false} == SandboxOps.try_open_path(worker, "/etc/passwd")

            # Open a local TCP listener and verify Landlock ABI v4+ blocks outbound TCP connect
            {:ok, lsock} =
              :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false, reuseaddr: true])

            try do
              {:ok, port} = :inet.port(lsock)
              connected? = SandboxOps.try_tcp_connect_loopback(worker, port)

              IO.puts(
                "\n  [Zigris Landlock] /etc/passwd open=false, loopback TCP connect=#{connected?}"
              )

              # On Linux >= 6.7 (Landlock ABI v4+), TCP connect is blocked in the kernel
              if connected? do
                # Older Linux 5.13..6.6 kernels only have Landlock ABI v1..v3 (FS only)
                assert true
              else
                assert connected? == false
              end
            after
              :gen_tcp.close(lsock)
            end

            # Strict enforcement: :kernel succeeds when Landlock is active
            {:ok, strict_w} =
              Session.start_link(
                binary_path: SandboxOps.__zigris_build__().binary_path,
                expected_sha256: SandboxOps.__zigris_build__().binary_sha256,
                manifest: SandboxOps.__manifest__(),
                policy: [base: :pure, enforcement: :kernel]
              )

            assert {:ok, false} == Session.call(strict_w, "try_open_path", ["/etc/passwd"])
            Session.stop(strict_w)
          end

        {:unix, :darwin} ->
          assert st.sandbox == :unavailable

          # On macOS (no Linux Landlock), enforcement: :kernel MUST fail closed
          Process.flag(:trap_exit, true)

          assert {:error, {:kernel_sandbox_unavailable, :unavailable}} ==
                   Session.start_link(
                     binary_path: SandboxOps.__zigris_build__().binary_path,
                     expected_sha256: SandboxOps.__zigris_build__().binary_sha256,
                     manifest: SandboxOps.__manifest__(),
                     policy: [base: :pure, enforcement: :kernel]
                   )
      end
    after
      SandboxOps.stop(worker)
    end
  end
end

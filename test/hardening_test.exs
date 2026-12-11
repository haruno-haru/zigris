defmodule Zigris.HardeningTest do
  use ExUnit.Case, async: false

  alias Zigris.{
    CallError,
    Compiler,
    Manifest,
    Pool,
    PQC,
    Probe,
    Session,
    ShmBuf,
    TargetProfile,
    Tensor,
    Variant,
    Wire
  }

  defmodule MutatorAndEnumWorker do
    use Zigris.Worker, policy: :pure

    ~Z"""
    const std = @import("std");
    const zigris = @import("zigris");

    pub const Role = enum { user, logger, admin };

    pub const Growable = struct {
        data: []u8,

        pub fn deinit(self: *Growable, alloc: std.mem.Allocator) void {
            alloc.free(self.data);
        }
    };

    pub fn role_code(r: Role) u32 {
        return switch (r) {
            .user => 101,
            .logger => 202,
            .admin => 303,
        };
    }

    pub fn make_buf(allocator: std.mem.Allocator, seed: []const u8) !zigris.Resource(Growable) {
        return zigris.own(Growable{ .data = try allocator.dupe(u8, seed) });
    }

    // Mutates a managed *Growable resource using injected allocator: MUST use persistent
    // handle allocator (NOT per-call scratch arena) so data survives subsequent requests.
    pub fn append_buf(allocator: std.mem.Allocator, g: *Growable, extra: []const u8) !void {
        const next = try allocator.alloc(u8, g.data.len + extra.len);
        @memcpy(next[0..g.data.len], g.data);
        @memcpy(next[g.data.len..], extra);
        allocator.free(g.data);
        g.data = next;
    }

    pub fn read_buf(allocator: std.mem.Allocator, g: *const Growable) ![]u8 {
        return try allocator.dupe(u8, g.data);
    }

    // Allocates and discards scratch memory to reset/churn the per-request arena.
    pub fn churn_arena(allocator: std.mem.Allocator, n: u32) !u32 {
        const tmp = try allocator.alloc(u8, n);
        @memset(tmp, 0xAA);
        return @intCast(tmp.len);
    }
    """
  end

  defmodule DevLaptopWithProdKeysWorker do
    use Zigris.Worker,
      otp_app: :zigris,
      bundled: "nonexistent_dev_laptop_subdir",
      trusted_keys: ["/nonexistent/prod/trusted.pub.json"],
      require_bundled: false

    ~Z"""
    pub fn answer() u32 {
        return 42;
    }
    """
  end

  defmodule StrictBundledWorker do
    use Zigris.Worker,
      otp_app: :zigris,
      bundled: "strict_missing_subdir",
      require_bundled: true

    ~Z"""
    pub fn one() u32 {
        return 1;
    }
    """
  end

  defmodule CallbackExitWorker do
    use Zigris.Worker, policy: :pure

    ~Z"""
    const zigris = @import("zigris");

    pub fn invoke_cb(ctx: *zigris.Ctx, name: []const u8) ![]const u8 {
        return ctx.callElixir([]const u8, name, "ping");
    }
    """
  end

  test "1. managed *T mutator uses persistent allocator (survives arena reset) and cross-pool handles fail closed" do
    {:ok, _sup} = MutatorAndEnumWorker.start_supervised(name: :zigris_named_pool_test, size: 2)

    try do
      # Named pool stats/1 and describe/1 must route via Pool without crashing Supervisor
      assert {:ok, stats} = MutatorAndEnumWorker.stats(:zigris_named_pool_test)
      assert stats.pool_size == 2
      assert {:ok, %Manifest{}} = MutatorAndEnumWorker.describe(:zigris_named_pool_test)

      # Enum atom matching registered BEAM process (:user / :logger) + call_opts must dispatch to Zig
      assert 101 == MutatorAndEnumWorker.role_code(:user, timeout: 2_000)
      assert 202 == MutatorAndEnumWorker.role_code(:logger, timeout: 2_000)

      # Unknown atom target raises CallError rather than messaging an unrelated process
      assert_raise CallError, fn ->
        MutatorAndEnumWorker.role_code(:nonexistent_zigris_atom, :user)
      end

      # Persistent allocator check on *Growable mutator
      h = MutatorAndEnumWorker.make_buf!("hello")
      assert :ok == MutatorAndEnumWorker.append_buf!(h, "_world_persistent_heap_check")
      assert 65_536 == MutatorAndEnumWorker.churn_arena!(65_536)
      assert "hello_world_persistent_heap_check" == MutatorAndEnumWorker.read_buf!(h)

      # Cross-pool handle isolation: handle from default pool rejected by separate pool
      {:ok, other_pool} = MutatorAndEnumWorker.start_pool(size: 1)

      try do
        assert_raise CallError, ~r/wrong_worker_handle/, fn ->
          MutatorAndEnumWorker.read_buf!(other_pool, h)
        end
      after
        Pool.stop(other_pool)
      end

      assert :ok == MutatorAndEnumWorker.drop_handle(h)
    after
      MutatorAndEnumWorker.stop(:zigris_named_pool_test)
      MutatorAndEnumWorker.stop()
    end
  end

  test "2. Worker fail-closed trusted_keys, require_bundled, dev-laptop lazy key loading, and single-key map" do
    # Dev laptop with require_bundled: false & nonexistent prod key path boots cleanly from dev cache
    assert 42 == DevLaptopWithProdKeysWorker.answer()
    DevLaptopWithProdKeysWorker.stop()

    # Module-pinned trusted_keys cannot be overridden or cleared at runtime
    assert {:error, :trusted_keys_locked_by_module} ==
             DevLaptopWithProdKeysWorker.start_link(
               precompiled_dir: System.tmp_dir!(),
               trusted_keys: nil
             )

    # require_bundled: true rejects runtime precompiled_dir override
    assert {:error, :precompiled_dir_disallowed_when_require_bundled} ==
             StrictBundledWorker.start_link(precompiled_dir: System.tmp_dir!())

    # Dynamic trusted_keys fun returning nil fails closed
    assert {:error, :no_trusted_pqc_keys} ==
             MutatorAndEnumWorker.start_link(
               precompiled_dir: System.tmp_dir!(),
               trusted_keys: fn -> nil end
             )

    # Single public-key map works directly in PQC.verify_artifact/4
    {:ok, kp} = PQC.generate_keypair(:mldsa87)
    sha = String.duplicate("a", 64)
    abi = String.duplicate("b", 64)
    {:ok, env} = PQC.sign_artifact(kp, sha, abi)
    assert :ok == PQC.verify_artifact(env, sha, abi, PQC.public_key_entry(kp))
    assert {:error, :invalid_trusted_keys} == PQC.validate_trusted_keys(%{garbage: 1})
  end

  @tag timeout: 180_000
  test "3. Manifest marker-flood cap, size/depth limits, and Compiler freshness + CPU feature subtraction" do
    # 65 fake @magic markers rejected immediately without hashing 65 payloads
    magic = <<"ZIGRIS_MNFT_V1", 0, 0>>
    flood = :binary.copy(magic <> <<0::32-little>>, 65)
    assert {:error, :too_many_manifest_markers} == Manifest.extract_from_binary(flood)

    # Oversized manifest JSON rejected before JSON.decode
    assert {:error, :manifest_too_large} ==
             Manifest.parse_json(String.duplicate(" ", 4 * 1024 * 1024 + 1))

    # Deeply nested JSON schema rejected
    nested = Enum.reduce(1..40, %{"a" => 1}, fn _, acc -> %{"k" => acc} end)

    deep_json =
      JSON.encode!(%{
        "wire_proto" => 1,
        "abi_hash" => String.duplicate("0", 64),
        "structs" => nested,
        "enums" => %{},
        "functions" => []
      })

    assert {:error, :manifest_schema_too_deep} == Manifest.parse_json(deep_json)

    # Compiler freshness when output_dir is reused without --force + `-feat` subtraction
    tmp_dir =
      Path.join(System.tmp_dir!(), "zigris_fresh_#{:erlang.unique_integer([:positive])}")

    out_dir = Path.join(tmp_dir, "out")
    zig_file = Path.join(tmp_dir, "fresh_mod.zig")
    File.mkdir_p!(out_dir)

    try do
      File.write!(zig_file, "pub fn val() u32 { return 10; }\n")

      {:ok, b_cpu} =
        Compiler.compile(zig_file,
          target: "aarch64-linux-musl",
          cpu: "generic+neon+crc-crc",
          optimize: :release_safe
        )

      assert b_cpu.manifest.required_cpu_features == ["neon"]

      {:ok, b1} =
        Compiler.compile(zig_file,
          output_dir: out_dir,
          target: "aarch64-linux-musl",
          optimize: :release_safe
        )

      # Modify source file and recompile into SAME output_dir (identical filename) WITHOUT force: true
      File.write!(zig_file, "pub fn val() u32 { return 20; }\n")

      {:ok, b2} =
        Compiler.compile(zig_file,
          output_dir: out_dir,
          target: "aarch64-linux-musl",
          optimize: :release_safe
        )

      assert b1.binary_path == b2.binary_path
      assert b1.binary_sha256 != b2.binary_sha256
      assert b2.manifest.source_hash != b1.manifest.source_hash
    after
      File.rm_rf(tmp_dir)
    end
  end

  test "4. Probe x86_64 multiline cpuinfo, Variant fail-closed checks, Tensor & Wire safety, and keygen priv/ guard" do
    # Probe x86_64 multiline cpuinfo parsing
    x86_cpuinfo = """
    processor\t: 0
    vendor_id\t: AuthenticAMD
    flags\t\t: fpu sse4_2 popcnt aes avx avx2 fma bmi1 bmi2

    processor\t: 1
    vendor_id\t: AuthenticAMD
    flags\t\t: fpu sse4_2 popcnt aes avx avx2
    """

    assert Regex.match?(~r/^flags\s*:/m, x86_cpuinfo)

    feats =
      Probe.parse_cpuinfo_intersection_text(x86_cpuinfo, "flags", %{
        "sse4_2" => "sse4_2",
        "avx2" => "avx2",
        "fma" => "fma"
      })

    assert Enum.sort(feats) == ["avx2", "sse4_2"]

    # Variant fail-closed on :unknown arch/os and nil glibc version, plus versioned macOS & ARM gnueabihf
    m_gnu = %Manifest{target: "x86_64-linux-gnu.2.38", required_cpu_features: []}
    unknown_glibc = %TargetProfile{arch: :x86_64, os: :linux, abi: {:gnu, nil}, features: []}
    assert {:error, {:incompatible_target, _}} = Variant.check_compatible(m_gnu, unknown_glibc)

    unknown_arch = %TargetProfile{arch: :unknown, os: :linux, abi: :musl, features: []}
    m_arm = %Manifest{target: "aarch64-linux-musl", required_cpu_features: []}
    assert {:error, {:incompatible_target, _}} = Variant.check_compatible(m_arm, unknown_arch)

    m_mac = %Manifest{target: "aarch64-macos.14.0", required_cpu_features: []}
    mac_prof = %TargetProfile{arch: :aarch64, os: :macos, abi: :none, features: []}
    assert :ok == Variant.check_compatible(m_mac, mac_prof)

    m_armhf = %Manifest{target: "arm-linux-gnueabihf.2.31", required_cpu_features: []}
    arm_prof = %TargetProfile{arch: :arm, os: :linux, abi: {:gnu, "2.35"}, features: []}
    assert :ok == Variant.check_compatible(m_armhf, arm_prof)

    # Tensor rejects vectorized Nx tensors and u64-overflow shapes
    if Code.ensure_loaded?(Nx) do
      vec = Nx.vectorize(Nx.tensor([[1.0, 2.0]], type: :f32), :batch)
      assert {:error, :vectorized_tensor_not_supported} = Tensor.extract_input(vec, {:f, 32}, 4)
    end

    huge_t = Tensor.new({:u, 8}, {0x1_0000_0000_0000_0000}, <<>>)
    assert {:error, {:invalid_tensor_shape, _}} = Tensor.extract_input(huge_t, {:u, 8}, 1)

    # ShmBuf passed to :bytes without sideband returns :shm_sideband_unavailable
    fake_shm = %ShmBuf{resource: make_ref(), size: 16, sealed: false}
    assert {:error, :shm_sideband_unavailable} == Wire.encode_value(:bytes, fake_shm, %{})

    # mix zigris.keygen refuses writing private key inside priv/
    assert_raise Mix.Error, ~r/Refusing to write private signing key inside priv/, fn ->
      Mix.Tasks.Zigris.Keygen.run(["--out", "priv/zigris/keys"])
    end
  end

  test "5. Session callback early :normal exit does not wedge Zig and reentrant stats/1 fails fast" do
    parent = self()

    callbacks = %{
      "early_normal_exit" => fn _ ->
        Process.exit(self(), :normal)
      end,
      "reentrant_stats" => fn _ ->
        res = Session.stats(Process.get(:target_worker) || parent)
        send(parent, {:reentrant_stats_res, res})
        "ok"
      end
    }

    {:ok, w} = CallbackExitWorker.start_link(callbacks: callbacks, timeout: 1_500)

    try do
      # Early :normal exit in callback must reply with error to Zig immediately (not hang until timeout)
      t0 = System.monotonic_time(:millisecond)
      assert {:error, :callback_failed} == CallbackExitWorker.invoke_cb(w, "early_normal_exit")
      elapsed = System.monotonic_time(:millisecond) - t0
      assert elapsed < 1_000

      # Direct reentrant stats/1 from inside callback task must fail fast with :reentrant_deadlock
      {:ok, w2} =
        CallbackExitWorker.start_link(
          callbacks: %{
            "call_stats" => fn _ ->
              send(parent, {:cb_stats, Session.stats(w)})
              "ok"
            end
          }
        )

      try do
        # Non-reentrant stats on a DIFFERENT worker succeeds
        assert {:ok, "ok"} == CallbackExitWorker.invoke_cb(w2, "call_stats")
        assert_receive {:cb_stats, {:ok, %{active_handles: _}}}, 1_000
      after
        CallbackExitWorker.stop(w2)
      end

      # Same-worker reentrant stats via ETS/Process registry
      reg_name = :"zigris_reentrant_stats_#{:erlang.unique_integer([:positive])}"

      {:ok, w3} =
        CallbackExitWorker.start_link(
          name: reg_name,
          callbacks: %{
            "self_stats" => fn _ ->
              send(parent, {:self_stats, Session.stats(reg_name)})
              "ok"
            end
          }
        )

      try do
        assert {:ok, "ok"} == CallbackExitWorker.invoke_cb(w3, "self_stats")
        assert_receive {:self_stats, {:error, :reentrant_deadlock}}, 1_000
      after
        CallbackExitWorker.stop(w3)
      end
    after
      CallbackExitWorker.stop(w)
    end
  end
end

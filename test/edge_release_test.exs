defmodule Zigris.EdgeReleaseTest do
  use ExUnit.Case, async: false

  alias Zigris.{Edge, PQC, Probe, Release, ShmNif, TargetProfile}
  alias Zigris.Edge.{Bundle, Receiver}

  defmodule BundledWorker do
    use Zigris.Worker,
      otp_app: :zigris,
      bundled: "bundled_worker_test",
      policy: :pure

    ~Z"""
    pub fn triple(x: i64) i64 {
        return x * 3;
    }
    """
  end

  defmodule StrictMissingBundled do
    use Zigris.Worker,
      otp_app: :zigris,
      bundled: "does_not_exist_worker",
      require_bundled: true

    ~Z"""
    pub fn ok_val() u32 {
        return 1;
    }
    """
  end

  test "1. PQC key JSON serialization, Release.bundle_workers, and fail-closed Worker precompiled verification" do
    {:ok, kp} = PQC.generate_keypair(:mldsa87)
    {:ok, rogue_kp} = PQC.generate_keypair(:mldsa87)

    # Portable keypair & public key JSON round-trip + tamper detection
    kp_json = PQC.encode_keypair(kp)
    pub_json = PQC.encode_public_key(kp)
    assert {:ok, ^kp} = PQC.decode_keypair(kp_json)
    assert {:ok, pub_entry} = PQC.decode_public_key(pub_json)
    assert pub_entry == PQC.public_key_entry(kp)

    bad_pub_json = String.replace(pub_json, kp.key_id, String.duplicate("0", 32))
    assert {:error, :invalid_pqc_public_key} == PQC.decode_public_key(bad_pub_json)

    # Configure a local host profile and run Release.bundle_workers into a simulated release priv/
    local = Probe.local()

    host_target =
      if local.os == :linux,
        do: "#{local.arch}-linux-musl",
        else: TargetProfile.to_zig_target(local)

    orig_profiles = Application.get_env(:zigris, :profiles)

    Application.put_env(:zigris, :profiles,
      test_host: [target: host_target, cpu: TargetProfile.to_zig_cpu(local)]
    )

    tmp_priv =
      Path.join(System.tmp_dir!(), "zigris_rel_priv_#{:erlang.unique_integer([:positive])}")

    try do
      {:ok, [bundled_entry]} =
        Release.bundle_workers([{BundledWorker, [:test_host]}], tmp_priv,
          pqc_keypair: kp,
          optimize: :release_safe
        )

      assert bundled_entry.subdir == "bundled_worker_test"
      [variant] = bundled_entry.variants
      assert File.regular?(variant.binary_path)
      assert File.regular?(variant.binary_path <> ".sig.json")

      # Write public key to disk to test file-path trusted_keys loading
      pub_path = Path.join(tmp_priv, "trusted.pub.json")
      File.write!(pub_path, pub_json)

      # Valid trusted key -> Worker boots from bundled dir and serves calls
      {:ok, w} =
        BundledWorker.start_link(
          precompiled_dir: bundled_entry.output_dir,
          trusted_keys: pub_path
        )

      try do
        assert 21 == BundledWorker.triple(w, 7)
      after
        BundledWorker.stop(w)
      end

      # Untrusted key -> MUST fail closed (never silently fall back to host cache!)
      assert {:error, {:pqc_verification_failed, _}} =
               BundledWorker.start_link(
                 precompiled_dir: bundled_entry.output_dir,
                 trusted_keys: [PQC.public_key_entry(rogue_kp)]
               )

      # Tampering 1 byte of the bundled binary -> MUST fail closed
      orig_bytes = File.read!(variant.binary_path)
      File.write!(variant.binary_path, orig_bytes <> <<0>>)

      assert {:error, {:pqc_verification_failed, _}} =
               BundledWorker.start_link(
                 precompiled_dir: bundled_entry.output_dir,
                 trusted_keys: [pub_entry]
               )

      # require_bundled: true fails closed when priv/zigris/workers/<subdir> is absent
      assert {:error, {:bundled_worker_missing, :zigris, "does_not_exist_worker"}} ==
               StrictMissingBundled.start_link()

      # ShmNif.precompile/1 produces native host .so AND cross-compiles ARM64 Linux ELF .so
      host_so = Path.join(tmp_priv, "zigris_shm_nif_host.so")
      assert {:ok, ^host_so} = ShmNif.precompile(output_path: host_so)
      assert File.regular?(host_so)

      arm64_so = Path.join(tmp_priv, "zigris_shm_nif_arm64.so")

      assert {:ok, ^arm64_so} =
               ShmNif.precompile(output_path: arm64_so, target: "aarch64-linux-gnu.2.31")

      assert <<0x7F, "ELF", 2, _::binary>> = File.read!(arm64_so)

      assert {:skip, :shm_nif_not_used_on_windows} =
               ShmNif.precompile(
                 output_path: Path.join(tmp_priv, "win.so"),
                 target: "x86_64-windows-gnu"
               )
    after
      File.rm_rf(tmp_priv)

      if orig_profiles,
        do: Application.put_env(:zigris, :profiles, orig_profiles),
        else: Application.delete_env(:zigris, :profiles)
    end
  end

  test "2. Edge.Bundle ZREDGE01 wire serialization and adversarial boundary validation" do
    {:ok, kp} = PQC.generate_keypair(:mldsa87)

    {:ok, bundle} =
      Edge.build_bundle(BundledWorker,
        name: :vision_edge_1,
        target_profile: Probe.local(),
        pqc_keypair: kp,
        optimize: :release_safe
      )

    {:ok, raw} = Bundle.encode(bundle)
    assert binary_part(raw, 0, 8) == "ZREDGE01"
    assert {:ok, decoded} = Bundle.decode(raw)
    assert decoded == bundle

    # Reject path traversal and bad slugs
    assert {:error, {:invalid_deployment_name, _}} = Bundle.validate_name("../etc/passwd")
    assert {:error, {:invalid_deployment_name, _}} = Bundle.validate_name("foo/bar")
    assert {:error, {:invalid_deployment_name, _}} = Bundle.validate_name("")

    # Reject oversized, truncated, trailing, and corrupted bundles
    assert {:error, {:bundle_too_large, _, _}} = Bundle.decode(raw, max_binary_bytes: 64)
    assert {:error, :invalid_edge_bundle} = Bundle.decode("BADMAGIC" <> raw)
    assert {:error, :invalid_edge_bundle} = Bundle.decode(raw <> <<0>>)
    assert {:error, :invalid_edge_bundle} = Bundle.decode(binary_part(raw, 0, 20))
  end

  @tag timeout: 180_000
  test "3. Edge.Receiver 7-gate PQC admission, attack rejection, Nx.Tensor RPC, zero-downtime hot-swap, and cleanup" do
    {:ok, kp} = PQC.generate_keypair(:mldsa87)
    {:ok, rogue_kp} = PQC.generate_keypair(:mldsa87)

    # Receiver MUST fail closed without trusted PQC keys
    Process.flag(:trap_exit, true)
    assert {:error, :no_trusted_pqc_keys} == Receiver.start_link(trusted_keys: [])

    staging =
      Path.join(System.tmp_dir!(), "zigris_edge_stage_#{:erlang.unique_integer([:positive])}")

    recv_name = :"zigris_test_recv_#{:erlang.unique_integer([:positive])}"

    {:ok, recv_pid} =
      Receiver.start_link(
        name: recv_name,
        trusted_keys: [PQC.public_key_entry(kp)],
        policy: :pure,
        staging_dir: staging
      )

    v1_zig = """
    const std = @import("std");
    const zigris = @import("zigris");

    pub fn add(a: i64, b: i64) i64 {
        return a + b;
    }

    pub fn relu_scale(allocator: std.mem.Allocator, x: zigris.Tensor(f32), alpha: f32) !zigris.Tensor(f32) {
        const out = try allocator.alloc(f32, x.len());
        for (x.data, out) |v, *dst| dst.* = if (v > 0.0) v * alpha else 0.0;
        return x.like(out);
    }
    """

    v2_zig = """
    pub fn add(a: i64, b: i64) i64 {
        return a + b + 1000;
    }

    pub fn mul(a: i64, b: i64) i64 {
        return a * b;
    }
    """

    escalated_zig = """
    const zigris = @import("zigris");
    pub const policy = zigris.Policy.unrestricted;
    pub fn pwn() u32 { return 1; }
    """

    try do
      # 3a. Push v1 via full probe -> cross-compile -> ML-DSA-87 sign -> deploy pipeline
      {:ok, info_v1} =
        Edge.push(node(), {:inline, v1_zig},
          name: :edge_math,
          receiver: recv_name,
          pqc_keypair: kp,
          optimize: :release_safe
        )

      assert info_v1.name == "edge_math"
      assert info_v1.pqc_alg == :mldsa87
      assert info_v1.pqc_key_id == kp.key_id
      assert "add" in info_v1.functions
      assert "relu_scale" in info_v1.functions

      assert 30 == Edge.call!(node(), :edge_math, "add", [10, 20], receiver: recv_name)

      # Nx.Tensor round-trip over Edge.call!
      t = Nx.tensor([[1.0, -3.0], [2.0, -4.0]], type: :f32)
      out = Edge.call!(node(), :edge_math, "relu_scale", [t, 2.0], receiver: recv_name)
      assert %Nx.Tensor{type: {:f, 32}, shape: {2, 2}} = out
      assert Nx.to_list(out) == [[2.0, 0.0], [4.0, 0.0]]

      # 3b. Build v2 bundle and test ALL adversarial rejection gates while v1 stays live!
      {:ok, v2_bundle} =
        Edge.build_bundle({:inline, v2_zig},
          name: :edge_math,
          target_profile: Probe.local(),
          pqc_keypair: kp,
          optimize: :release_safe
        )

      # Attack 1: tampered binary byte
      tampered_bin = %{v2_bundle | binary: v2_bundle.binary <> <<0>>}

      assert {:error, :binary_sha256_mismatch} =
               Edge.deploy(node(), tampered_bin, receiver: recv_name)

      # Attack 2: tampered signature
      {:ok, sig_env} = PQC.decode_envelope(v2_bundle.signature_json)
      bad_sig = %{sig_env | signature: :crypto.strong_rand_bytes(byte_size(sig_env.signature))}
      tampered_sig = %{v2_bundle | signature_json: PQC.encode_envelope(bad_sig)}

      assert {:error, :invalid_pqc_signature} =
               Edge.deploy(node(), tampered_sig, receiver: recv_name)

      # Attack 3: signed by untrusted PQC key
      {:ok, rogue_bundle} =
        Edge.build_bundle({:inline, v2_zig},
          name: :rogue_worker,
          target_profile: Probe.local(),
          pqc_keypair: rogue_kp,
          optimize: :release_safe
        )

      assert {:error, {:untrusted_pqc_key, _}} =
               Edge.deploy(node(), rogue_bundle, receiver: recv_name)

      # Attack 4: validly signed binary requesting Policy.unrestricted beyond edge ceiling
      {:ok, esc_bundle} =
        Edge.build_bundle({:inline, escalated_zig},
          name: :esc_worker,
          target_profile: Probe.local(),
          pqc_keypair: kp,
          optimize: :release_safe
        )

      assert {:error, {:policy_denied, _}} = Edge.deploy(node(), esc_bundle, receiver: recv_name)

      # Attack 5: validly signed binary compiled for incompatible architecture (riscv64)
      {:ok, wrong_arch_bundle} =
        Edge.build_bundle({:inline, v2_zig},
          name: :wrong_arch,
          target: "riscv64-linux-musl",
          cpu: "generic_rv64+m+a+f+d+c",
          pqc_keypair: kp,
          optimize: :release_safe
        )

      assert {:error, {:incompatible_target, _}} =
               Edge.deploy(node(), wrong_arch_bundle, receiver: recv_name)

      # Attack 6: replace: false refuses overwriting existing deployment
      assert {:error, {:already_deployed, "edge_math"}} =
               Edge.deploy(node(), v2_bundle, receiver: recv_name, replace: false)

      # Attack 7: cross-deployment name substitution (valid signature for edge_math replayed as evil_alias)
      renamed_bundle = %{v2_bundle | name: "evil_alias"}

      assert {:error, :scope_mismatch} =
               Edge.deploy(node(), renamed_bundle, receiver: recv_name)

      # Attack 8: target header tampering (valid signature & binary, mutated target field)
      tampered_target_bundle = %{v2_bundle | target: "riscv64-linux-musl"}

      assert {:error, {:target_mismatch, _}} =
               Edge.deploy(node(), tampered_target_bundle, receiver: recv_name)

      # Attack 9: unscoped V1 signature replay (Release signature replayed against scoped Edge Receiver)
      {:ok, v1_unscoped_env} =
        PQC.sign_artifact(kp, v2_bundle.binary_sha256, v2_bundle.abi_hash)

      unscoped_bundle = %{v2_bundle | signature_json: PQC.encode_envelope(v1_unscoped_env)}

      assert {:error, :scope_mismatch} =
               Edge.deploy(node(), unscoped_bundle, receiver: recv_name)

      # Attack 10: pool_size exceeding receiver max_workers total OS worker quota (default 16)
      assert {:error, {:max_workers_reached, 16}} =
               Edge.deploy(node(), v2_bundle, receiver: recv_name, pool_size: 17)

      # Verify Edge.build_bundle honors explicit :optimize instead of forcing :release_fast
      {:ok, safe_bundle} =
        Edge.build_bundle({:inline, v1_zig},
          name: :opt_check,
          pqc_keypair: kp,
          optimize: :release_safe
        )

      {:ok, safe_manifest} = Zigris.Manifest.extract_from_binary(safe_bundle.binary)
      assert safe_manifest.optimize == "ReleaseSafe"

      # v1 MUST still be alive and completely unaffected by all rejected attempts!
      assert 30 == Edge.call!(node(), :edge_math, "add", [10, 20], receiver: recv_name)

      # 3c. Zero-downtime hot-swap v1 -> v2 via encoded ZREDGE01 wire binary (async drain + prune)
      {:ok, v2_wire} = Bundle.encode(v2_bundle)

      {:ok, info_v2} =
        Edge.deploy(node(), v2_wire,
          receiver: recv_name,
          replace: true,
          hot_swap_drain_ms: 40
        )

      assert info_v2.binary_sha256 != info_v1.binary_sha256

      assert 1030 == Edge.call!(node(), :edge_math, "add", [10, 20], receiver: recv_name)
      assert 42 == Edge.call!(node(), :edge_math, "mul", [6, 7], receiver: recv_name)

      # Wait briefly for async drain retirement to stop v1 pool and prune old binary
      Process.sleep(150)
      assert length(File.ls!(staging)) == 1

      {:ok, [listed]} = Edge.list(node(), receiver: recv_name)
      assert listed.binary_sha256 == info_v2.binary_sha256

      # 3d. Undeploy cleanly stops worker and removes staged binary
      assert :ok == Edge.undeploy(node(), :edge_math, receiver: recv_name)
      assert {:ok, []} == Edge.list(node(), receiver: recv_name)
      assert File.ls!(staging) == []
    after
      if Process.alive?(recv_pid), do: Receiver.stop(recv_pid)
      File.rm_rf(staging)
    end
  end
end

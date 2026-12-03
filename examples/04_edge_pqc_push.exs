# Run with: mix run examples/04_edge_pqc_push.exs

alias Zigris.{Edge, PQC}
alias Zigris.Edge.Receiver

# 1. Generate a CNSA 2.0 ML-DSA-87 signing keypair
{:ok, kp} = PQC.generate_keypair(:mldsa87)

# 2. Start a fail-closed Receiver trusting only the public key (in production, runs on the edge node)
{:ok, recv} =
  Receiver.start_link(
    name: :demo_edge_receiver,
    trusted_keys: [PQC.public_key_entry(kp)],
    policy: :pure
  )

v1_zig = """
pub fn compute(a: i64, b: i64) i64 {
    return a + b;
}
"""

v2_zig = """
pub fn compute(a: i64, b: i64) i64 {
    return a * b;
}
"""

try do
  # 3. Probe target hardware, compile, sign with ML-DSA-87, and deploy v1
  {:ok, info_v1} =
    Edge.push(node(), {:inline, v1_zig},
      name: :calc,
      receiver: :demo_edge_receiver,
      pqc_keypair: kp
    )

  IO.puts("Deployed v1 (pqc=#{info_v1.pqc_alg}, target=#{info_v1.target})")

  IO.inspect(Edge.call!(node(), :calc, "compute", [6, 7], receiver: :demo_edge_receiver),
    label: "v1 compute(6, 7)"
  )

  # 4. Zero-downtime hot-swap to v2 under the same deployment name
  {:ok, info_v2} =
    Edge.push(node(), {:inline, v2_zig},
      name: :calc,
      receiver: :demo_edge_receiver,
      pqc_keypair: kp
    )

  IO.puts("Hot-swapped to v2 (sha=#{binary_part(info_v2.binary_sha256, 0, 12)})")

  IO.inspect(Edge.call!(node(), :calc, "compute", [6, 7], receiver: :demo_edge_receiver),
    label: "v2 compute(6, 7)"
  )

  # 5. Undeploy and remove staged binaries cleanly
  :ok = Edge.undeploy(node(), :calc, receiver: :demo_edge_receiver)
after
  Receiver.stop(recv)
end

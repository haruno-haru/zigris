defmodule Mix.Tasks.Zigris.Keygen do
  @shortdoc "Generates a CNSA 2.0 PQC keypair (ML-DSA-87 / SLH-DSA) for signing Zigris artifacts"
  @moduledoc """
  Generates a Post-Quantum Cryptographic keypair for signing precompiled Release
  binaries and Edge live-push bundles.

  ## Usage

      mix zigris.keygen --out priv/zigris/keys [--alg mldsa87] [--force]

  Writes two files:
  - `signing.key.json` (`0600` permissions, keep strictly on build/CI hosts, never ship to devices)
  - `trusted.pub.json` (`0644` permissions, safe to embed in Nerves firmware / Release configs)
  """

  use Mix.Task

  alias Zigris.PQC

  @impl true
  def run(args) do
    {opts, _pos, _} =
      OptionParser.parse(args,
        strict: [out: :string, alg: :string, force: :boolean]
      )

    out_dir = opts[:out] || Path.join(["priv", "zigris", "keys"])
    alg = parse_alg!(opts[:alg])
    force? = opts[:force] == true

    priv_path = Path.join(out_dir, "signing.key.json")
    pub_path = Path.join(out_dir, "trusted.pub.json")

    if not force? and (File.exists?(priv_path) or File.exists?(pub_path)) do
      Mix.raise(
        "Key files already exist in #{out_dir} (#{priv_path}). Pass --force to overwrite."
      )
    end

    case PQC.generate_keypair(alg) do
      {:ok, kp} ->
        File.mkdir_p!(out_dir)
        File.write!(priv_path, PQC.encode_keypair(kp))
        File.chmod!(priv_path, 0o600)
        File.write!(pub_path, PQC.encode_public_key(kp))
        File.chmod!(pub_path, 0o644)

        Mix.shell().info("Generated Zigris PQC keypair (#{kp.alg}, key_id=#{kp.key_id}):")
        Mix.shell().info("  Private signing key (0600, keep secret): #{priv_path}")
        Mix.shell().info("  Public trusted key (safe to ship):       #{pub_path}")

      {:error, reason} ->
        Mix.raise("Failed to generate PQC keypair: #{inspect(reason)}")
    end
  end

  defp parse_alg!(nil), do: PQC.default_alg()

  defp parse_alg!(str) do
    case Enum.find(PQC.supported_algorithms(), &(Atom.to_string(&1) == str)) do
      nil ->
        supported = Enum.map_join(PQC.supported_algorithms(), ", ", &Atom.to_string/1)
        Mix.raise("Unsupported PQC algorithm #{inspect(str)}. Supported: #{supported}")

      alg ->
        alg
    end
  end
end

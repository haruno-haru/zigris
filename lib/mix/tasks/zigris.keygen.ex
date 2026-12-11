defmodule Mix.Tasks.Zigris.Keygen do
  @shortdoc "Generates a CNSA 2.0 PQC keypair (ML-DSA-87 / SLH-DSA) for signing Zigris artifacts"
  @moduledoc """
  Generates a Post-Quantum Cryptographic keypair for signing precompiled Release
  binaries and Edge live-push bundles.

  ## Usage

      mix zigris.keygen [--out keys] [--alg mldsa87] [--force]

  Writes two files (outside `priv/`, which OTP/Nerves packages into releases):
  - `signing.key.json` (`0600` permissions, keep strictly on build/CI hosts, never ship to devices)
  - `trusted.pub.json` (`0644` permissions, safe to embed in Nerves firmware / Release configs)
  """

  use Mix.Task

  alias Zigris.PQC

  @impl true
  def run(args) do
    {opts, _pos} =
      OptionParser.parse!(args,
        strict: [out: :string, alg: :string, force: :boolean]
      )

    out_dir = opts[:out] || "keys"
    reject_priv_output!(out_dir)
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
        write_secret_file!(priv_path, PQC.encode_keypair(kp))
        File.write!(pub_path, PQC.encode_public_key(kp))
        File.chmod!(pub_path, 0o644)

        Mix.shell().info("Generated Zigris PQC keypair (#{kp.alg}, key_id=#{kp.key_id}):")
        Mix.shell().info("  Private signing key (0600, keep secret): #{priv_path}")
        Mix.shell().info("  Public trusted key (safe to ship):       #{pub_path}")

      {:error, reason} ->
        Mix.raise("Failed to generate PQC keypair: #{inspect(reason)}")
    end
  end

  defp reject_priv_output!(out_dir) do
    expanded = Path.expand(out_dir)
    priv_root = Path.expand("priv")

    if expanded == priv_root or String.starts_with?(expanded, priv_root <> "/") do
      Mix.raise(
        "Refusing to write private signing key inside priv/ (#{out_dir}): " <>
          "OTP releases and Nerves firmware copy priv/ verbatim. " <>
          "Use an excluded directory such as `--out keys` and copy only `trusted.pub.json` into priv/ or /etc/zigris/."
      )
    end
  end

  # Creates an empty exclusive file, locks mode to 0600 BEFORE writing any secret bytes,
  # then atomically renames into place so key material is never exposed under default umask.
  defp write_secret_file!(dest_path, content) do
    nonce = Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)
    tmp_path = Path.join(Path.dirname(dest_path), ".signing.key.tmp.#{nonce}")

    try do
      {:ok, io} = File.open(tmp_path, [:write, :binary, :exclusive])
      File.close(io)
      File.chmod!(tmp_path, 0o600)
      File.write!(tmp_path, content)
      File.rename!(tmp_path, dest_path)
    after
      File.rm(tmp_path)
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

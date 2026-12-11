defmodule Zigris.Edge.Bundle do
  @moduledoc """
  Portable, transport-agnostic, PQC-signed deployment bundle for pushing a
  compiled Zigris worker to a remote edge node (e.g., Nerves ARM64/RISC-V).

  Serialized with a strict, bounded length-prefixed binary format (`ZREDGE01`)
  instead of `:erlang.binary_to_term/1`, making it safe to receive over untrusted
  network transports (HTTP, WebSocket, MQTT, NervesHub, SSH, or Erlang distribution).
  """

  alias Zigris.{Manifest, PQC}

  @magic "ZREDGE01"
  @default_max_binary_bytes 32 * 1024 * 1024
  @valid_name_regex ~r/\A[a-z][a-z0-9_-]{0,63}\z/
  @hex64_regex ~r/\A[0-9a-fA-F]{64}\z/

  @type t :: %__MODULE__{
          version: pos_integer(),
          name: String.t(),
          target: String.t(),
          abi_hash: String.t(),
          binary_sha256: String.t(),
          signature_json: String.t(),
          binary: binary()
        }

  @enforce_keys [:name, :target, :abi_hash, :binary_sha256, :signature_json, :binary]
  defstruct version: 1,
            name: "",
            target: "",
            abi_hash: "",
            binary_sha256: "",
            signature_json: "",
            binary: <<>>

  @doc """
  Validates a logical edge deployment name (strict slug: `\\A[a-z][a-z0-9_-]{0,63}\\z`).
  """
  @spec validate_name(atom() | String.t()) :: {:ok, String.t()} | {:error, term()}
  def validate_name(name) when is_atom(name) and not is_nil(name) and not is_boolean(name) do
    name |> Atom.to_string() |> validate_name()
  end

  def validate_name(name) when is_binary(name) do
    if Regex.match?(@valid_name_regex, name) do
      {:ok, name}
    else
      {:error, {:invalid_deployment_name, name}}
    end
  end

  def validate_name(other), do: {:error, {:invalid_deployment_name, other}}

  @doc """
  Creates and PQC-signs a `%Zigris.Edge.Bundle{}` from a compiled worker binary file.
  """
  @spec from_file(atom() | String.t(), String.t(), PQC.keypair()) ::
          {:ok, t()} | {:error, term()}
  def from_file(name, binary_path, pqc_keypair)
      when is_binary(binary_path) and is_map(pqc_keypair) do
    with {:ok, slug} <- validate_name(name),
         {:ok, bin} <- File.read(binary_path),
         {:ok, manifest} <- Manifest.extract_from_binary(bin),
         sha = :crypto.hash(:sha256, bin) |> Base.encode16(case: :lower),
         {:ok, env} <- PQC.sign_artifact(pqc_keypair, sha, manifest.abi_hash, scope: slug) do
      {:ok,
       %__MODULE__{
         version: 1,
         name: slug,
         target: manifest.target,
         abi_hash: manifest.abi_hash,
         binary_sha256: sha,
         signature_json: PQC.encode_envelope(env),
         binary: bin
       }}
    end
  end

  @doc """
  Encodes a `%Zigris.Edge.Bundle{}` into the portable `ZREDGE01` binary wire format.
  """
  @spec encode(t()) :: {:ok, binary()} | {:error, term()}
  def encode(%__MODULE__{
        version: 1,
        name: name,
        target: target,
        abi_hash: abi_hash,
        binary_sha256: sha,
        signature_json: sig_json,
        binary: bin
      })
      when is_binary(name) and is_binary(target) and is_binary(abi_hash) and
             is_binary(sha) and is_binary(sig_json) and is_binary(bin) do
    with {:ok, _} <- validate_name(name),
         true <- byte_size(target) in 1..255 || {:error, :invalid_target_length},
         true <- Regex.match?(@hex64_regex, abi_hash) || {:error, :invalid_abi_hash},
         true <- Regex.match?(@hex64_regex, sha) || {:error, :invalid_binary_sha256},
         true <-
           byte_size(sig_json) <= PQC.max_envelope_bytes() || {:error, :envelope_too_large},
         true <- byte_size(bin) > 0 || {:error, :empty_bundle_binary} do
      encoded =
        IO.iodata_to_binary([
          @magic,
          <<1::16-little>>,
          <<byte_size(name)::16-little>>,
          name,
          <<byte_size(target)::16-little>>,
          target,
          String.downcase(abi_hash),
          String.downcase(sha),
          <<byte_size(sig_json)::32-little>>,
          sig_json,
          <<byte_size(bin)::32-little>>,
          bin
        ])

      {:ok, encoded}
    end
  end

  def encode(_), do: {:error, :invalid_bundle}

  @doc """
  Decodes a `ZREDGE01` binary envelope strictly validating lengths and bounds before
  returning `%Zigris.Edge.Bundle{}`.
  """
  @spec decode(binary(), keyword()) :: {:ok, t()} | {:error, term()}
  def decode(raw, opts \\ []) when is_binary(raw) and is_list(opts) do
    max_bin =
      case Keyword.get(opts, :max_binary_bytes, @default_max_binary_bytes) do
        n when is_integer(n) and n > 0 -> n
        _ -> @default_max_binary_bytes
      end

    max_sig = PQC.max_envelope_bytes()

    with <<@magic, 1::16-little, name_len::16-little, rest::binary>> <- raw,
         true <- name_len > 0 and name_len <= 64 and byte_size(rest) >= name_len + 2,
         <<name::binary-size(^name_len), tgt_len::16-little, rest2::binary>> <- rest,
         {:ok, _} <- validate_name(name),
         true <- tgt_len > 0 and tgt_len <= 255 and byte_size(rest2) >= tgt_len + 128 + 4,
         <<target::binary-size(^tgt_len), abi_hash::binary-size(64), sha::binary-size(64),
           sig_len::32-little, rest3::binary>> <- rest2,
         true <- Regex.match?(@hex64_regex, abi_hash) and Regex.match?(@hex64_regex, sha),
         true <- sig_len > 0 and sig_len <= max_sig and byte_size(rest3) >= sig_len + 4,
         <<sig_json::binary-size(^sig_len), bin_len::32-little, rest4::binary>> <- rest3,
         true <-
           (if bin_len > max_bin do
              {:error, {:bundle_too_large, bin_len, max: max_bin}}
            else
              true
            end),
         true <- bin_len > 0 and byte_size(rest4) == bin_len do
      {:ok,
       %__MODULE__{
         version: 1,
         name: name,
         target: target,
         abi_hash: String.downcase(abi_hash),
         binary_sha256: String.downcase(sha),
         signature_json: sig_json,
         binary: rest4
       }}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_edge_bundle}
    end
  end
end

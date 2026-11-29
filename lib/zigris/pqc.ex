defmodule Zigris.PQC do
  @moduledoc """
  Post-Quantum Cryptographic (PQC) artifact signing and verification for Zigris
  precompiled binaries and remote dispatch packages.

  Built directly on Erlang/OTP `:crypto` (OpenSSL 3.5+ / 4.x) with zero external
  native dependencies:
  - Default: `:mldsa87` (NIST FIPS 204 ML-DSA-87, NIST Level 5 / NSA CNSA 2.0)
  - Supported agile algorithms: `:mldsa87`, `:mldsa65`, `:mldsa44`,
    `:slh_dsa_sha2_256s`, `:slh_dsa_sha2_256f`, `:slh_dsa_shake_256s`, `:slh_dsa_shake_256f`
  """

  @default_alg :mldsa87
  @max_envelope_bytes 131_072
  @hex64_regex ~r/^[0-9a-fA-F]{64}$/

  @supported_algs [
    :mldsa87,
    :mldsa65,
    :mldsa44,
    :slh_dsa_sha2_256s,
    :slh_dsa_sha2_256f,
    :slh_dsa_shake_256s,
    :slh_dsa_shake_256f
  ]

  @domain_sep "ZIGRIS_PQC_ARTIFACT_V1\0"

  @type alg ::
          :mldsa87
          | :mldsa65
          | :mldsa44
          | :slh_dsa_sha2_256s
          | :slh_dsa_sha2_256f
          | :slh_dsa_shake_256s
          | :slh_dsa_shake_256f

  @type keypair :: %{
          alg: alg(),
          key_id: String.t(),
          public_key: binary(),
          private_key: binary()
        }

  @type envelope :: %{
          version: pos_integer(),
          alg: alg(),
          key_id: String.t(),
          abi_hash: String.t(),
          binary_sha256: String.t(),
          signature: binary()
        }

  @doc """
  Returns the default CNSA 2.0 PQC algorithm (`:mldsa87`).
  """
  @spec default_alg() :: alg()
  def default_alg, do: @default_alg

  @doc """
  Maximum allowed byte size of a JSON-encoded PQC signature envelope.
  """
  @spec max_envelope_bytes() :: pos_integer()
  def max_envelope_bytes, do: @max_envelope_bytes

  @doc """
  Returns PQC signature algorithms supported by the running OTP `:crypto` backend.
  """
  @spec supported_algorithms() :: [alg()]
  def supported_algorithms do
    available = :crypto.supports(:public_keys)
    Enum.filter(@supported_algs, &(&1 in available))
  end

  @doc """
  Generates a fresh PQC keypair (defaults to `:mldsa87`).
  """
  @spec generate_keypair(alg()) :: {:ok, keypair()} | {:error, term()}
  def generate_keypair(alg \\ @default_alg) do
    with :ok <- ensure_supported(alg) do
      {pub, priv} = :crypto.generate_key(alg, [])
      key_id = key_fingerprint(alg, pub)
      {:ok, %{alg: alg, key_id: key_id, public_key: pub, private_key: priv}}
    end
  end

  @doc """
  Computes a deterministic 128-bit SHA-256 key identifier for a public key.
  """
  @spec key_fingerprint(alg(), binary()) :: String.t()
  def key_fingerprint(alg, pub_key) when is_atom(alg) and is_binary(pub_key) do
    :crypto.hash(:sha256, [Atom.to_string(alg), ":", pub_key])
    |> Base.encode16(case: :lower)
    |> binary_part(0, 32)
  end

  @doc """
  Signs a compiled worker artifact (`binary_sha256` + `abi_hash` + `alg` domain binding).
  """
  @spec sign_artifact(keypair(), String.t(), String.t()) :: {:ok, envelope()} | {:error, term()}
  def sign_artifact(%{alg: alg, public_key: pub, private_key: priv} = kp, binary_sha256, abi_hash)
      when is_binary(pub) and is_binary(priv) and is_binary(binary_sha256) and is_binary(abi_hash) do
    with :ok <- ensure_supported(alg),
         :ok <- validate_hex64(binary_sha256, :invalid_binary_sha256),
         :ok <- validate_hex64(abi_hash, :invalid_abi_hash) do
      msg = signing_payload(alg, binary_sha256, abi_hash)
      sig = :crypto.sign(alg, :none, msg, priv)
      key_id = Map.get(kp, :key_id) || key_fingerprint(alg, pub)

      {:ok,
       %{
         version: 1,
         alg: alg,
         key_id: key_id,
         abi_hash: String.downcase(abi_hash),
         binary_sha256: String.downcase(binary_sha256),
         signature: sig
       }}
    end
  end

  def sign_artifact(_, _, _), do: {:error, :invalid_signing_arguments}

  @doc """
  Verifies a signed artifact envelope against a trusted public key allowlist
  (list of `%{alg: alg, public_key: bin}` or `%{key_id => %{alg: ..., public_key: ...}}`).
  """
  @spec verify_artifact(envelope(), String.t(), String.t(), [map()] | map()) ::
          :ok | {:error, term()}
  def verify_artifact(
        %{
          version: 1,
          alg: alg,
          key_id: key_id,
          abi_hash: env_abi,
          binary_sha256: env_sha,
          signature: sig
        },
        actual_binary_sha256,
        actual_abi_hash,
        trusted_keys
      )
      when is_binary(key_id) and is_binary(env_abi) and is_binary(env_sha) and
             is_binary(sig) and is_binary(actual_binary_sha256) and is_binary(actual_abi_hash) do
    with :ok <- ensure_supported(alg),
         :ok <- validate_hex64(env_sha, :invalid_signature_envelope),
         :ok <- validate_hex64(env_abi, :invalid_signature_envelope),
         :ok <- validate_hex64(actual_binary_sha256, :invalid_binary_sha256),
         :ok <- validate_hex64(actual_abi_hash, :invalid_abi_hash),
         :ok <- verify_equal(env_sha, actual_binary_sha256, :binary_sha256_mismatch),
         :ok <- verify_equal(env_abi, actual_abi_hash, :abi_hash_mismatch),
         {:ok, pub_keys} <- lookup_trusted_keys(trusted_keys, alg, key_id) do
      msg = signing_payload(alg, actual_binary_sha256, actual_abi_hash)

      if Enum.any?(pub_keys, &safe_crypto_verify(alg, msg, sig, &1)) do
        :ok
      else
        {:error, :invalid_pqc_signature}
      end
    end
  end

  def verify_artifact(_, _, _, _), do: {:error, :invalid_signature_envelope}

  @doc """
  Encodes a PQC signature envelope into a portable JSON string.
  """
  @spec encode_envelope(envelope()) :: String.t()
  def encode_envelope(%{
        version: v,
        alg: alg,
        key_id: kid,
        abi_hash: abi,
        binary_sha256: sha,
        signature: sig
      }) do
    JSON.encode!(%{
      "version" => v,
      "alg" => Atom.to_string(alg),
      "key_id" => kid,
      "abi_hash" => abi,
      "binary_sha256" => sha,
      "signature_b64" => Base.encode64(sig)
    })
  end

  @doc """
  Decodes a JSON-encoded PQC signature envelope safely (bounded size, strict types,
  zero untrusted atom creation).
  """
  @spec decode_envelope(String.t()) :: {:ok, envelope()} | {:error, term()}
  def decode_envelope(json) when is_binary(json) and byte_size(json) <= @max_envelope_bytes do
    with {:ok,
          %{
            "version" => 1,
            "alg" => alg_str,
            "key_id" => kid,
            "abi_hash" => abi,
            "binary_sha256" => sha,
            "signature_b64" => sig_b64
          }} <- JSON.decode(json),
         true <- is_binary(kid) and is_binary(abi) and is_binary(sha) and is_binary(sig_b64),
         {:ok, alg} <- parse_alg(alg_str),
         :ok <- validate_hex64(abi, :invalid_signature_envelope),
         :ok <- validate_hex64(sha, :invalid_signature_envelope),
         {:ok, sig} <- Base.decode64(sig_b64) do
      {:ok,
       %{
         version: 1,
         alg: alg,
         key_id: kid,
         abi_hash: String.downcase(abi),
         binary_sha256: String.downcase(sha),
         signature: sig
       }}
    else
      _ -> {:error, :invalid_signature_envelope}
    end
  end

  def decode_envelope(json) when is_binary(json), do: {:error, :envelope_too_large}
  def decode_envelope(_), do: {:error, :invalid_signature_envelope}

  @doc """
  Extracts the public verification entry (`%{alg, key_id, public_key}`) from a keypair.
  """
  @spec public_key_entry(keypair() | map()) :: %{
          alg: alg(),
          key_id: String.t(),
          public_key: binary()
        }
  def public_key_entry(%{alg: alg, public_key: pub} = kp) when is_atom(alg) and is_binary(pub) do
    %{alg: alg, key_id: Map.get(kp, :key_id) || key_fingerprint(alg, pub), public_key: pub}
  end

  @doc """
  Encodes a PQC keypair (public + private key) into a portable JSON string.
  Store the resulting file with strict `0600` permissions on build/CI hosts only.
  """
  @spec encode_keypair(keypair()) :: String.t()
  def encode_keypair(%{alg: alg, key_id: kid, public_key: pub, private_key: priv}) do
    JSON.encode!(%{
      "version" => 1,
      "kind" => "zigris_pqc_keypair",
      "alg" => Atom.to_string(alg),
      "key_id" => kid,
      "public_key_b64" => Base.encode64(pub),
      "private_key_b64" => Base.encode64(priv)
    })
  end

  @doc """
  Decodes a JSON-encoded PQC keypair safely (validates algorithm and key_id fingerprint).
  """
  @spec decode_keypair(String.t()) :: {:ok, keypair()} | {:error, term()}
  def decode_keypair(json) when is_binary(json) and byte_size(json) <= @max_envelope_bytes do
    with {:ok,
          %{
            "version" => 1,
            "kind" => "zigris_pqc_keypair",
            "alg" => alg_str,
            "key_id" => kid,
            "public_key_b64" => pub_b64,
            "private_key_b64" => priv_b64
          }} <- JSON.decode(json),
         true <- is_binary(kid) and is_binary(pub_b64) and is_binary(priv_b64),
         {:ok, alg} <- parse_alg(alg_str),
         {:ok, pub} <- Base.decode64(pub_b64),
         {:ok, priv} <- Base.decode64(priv_b64),
         true <- key_fingerprint(alg, pub) == kid do
      {:ok, %{alg: alg, key_id: kid, public_key: pub, private_key: priv}}
    else
      _ -> {:error, :invalid_pqc_keypair}
    end
  end

  def decode_keypair(_), do: {:error, :invalid_pqc_keypair}

  @doc """
  Loads and validates a JSON-encoded PQC keypair file from disk.
  """
  @spec load_keypair(String.t()) :: {:ok, keypair()} | {:error, term()}
  def load_keypair(path) when is_binary(path) do
    with {:ok, %File.Stat{size: sz}} <- File.stat(path),
         true <- sz <= @max_envelope_bytes || {:error, :envelope_too_large},
         {:ok, json} <- File.read(path) do
      decode_keypair(json)
    end
  end

  @doc """
  Encodes a PQC public key (safe to embed in Nerves firmware / Release configs) into JSON.
  """
  @spec encode_public_key(keypair() | map()) :: String.t()
  def encode_public_key(%{alg: alg, public_key: pub} = kp) do
    kid = Map.get(kp, :key_id) || key_fingerprint(alg, pub)

    JSON.encode!(%{
      "version" => 1,
      "kind" => "zigris_pqc_public_key",
      "alg" => Atom.to_string(alg),
      "key_id" => kid,
      "public_key_b64" => Base.encode64(pub)
    })
  end

  @doc """
  Decodes a JSON-encoded PQC public key (validates algorithm and key_id fingerprint).
  """
  @spec decode_public_key(String.t()) ::
          {:ok, %{alg: alg(), key_id: String.t(), public_key: binary()}} | {:error, term()}
  def decode_public_key(json) when is_binary(json) and byte_size(json) <= @max_envelope_bytes do
    with {:ok,
          %{
            "version" => 1,
            "kind" => "zigris_pqc_public_key",
            "alg" => alg_str,
            "key_id" => kid,
            "public_key_b64" => pub_b64
          }} <- JSON.decode(json),
         true <- is_binary(kid) and is_binary(pub_b64),
         {:ok, alg} <- parse_alg(alg_str),
         {:ok, pub} <- Base.decode64(pub_b64),
         true <- key_fingerprint(alg, pub) == kid do
      {:ok, %{alg: alg, key_id: kid, public_key: pub}}
    else
      _ -> {:error, :invalid_pqc_public_key}
    end
  end

  def decode_public_key(_), do: {:error, :invalid_pqc_public_key}

  @doc """
  Loads a PQC public key JSON file from disk.
  """
  @spec load_public_key(String.t()) ::
          {:ok, %{alg: alg(), key_id: String.t(), public_key: binary()}} | {:error, term()}
  def load_public_key(path) when is_binary(path) do
    with {:ok, %File.Stat{size: sz}} <- File.stat(path),
         true <- sz <= @max_envelope_bytes || {:error, :envelope_too_large},
         {:ok, json} <- File.read(path) do
      decode_public_key(json)
    end
  end

  defp safe_crypto_verify(alg, msg, sig, pub_key) when is_binary(pub_key) do
    try do
      :crypto.verify(alg, :none, msg, sig, pub_key) == true
    rescue
      _ -> false
    catch
      _, _ -> false
    end
  end

  defp safe_crypto_verify(_, _, _, _), do: false

  defp validate_hex64(str, err) do
    if Regex.match?(@hex64_regex, str), do: :ok, else: {:error, err}
  end

  defp ensure_supported(alg) when alg in @supported_algs do
    if alg in :crypto.supports(:public_keys) do
      :ok
    else
      {:error, {:pqc_algorithm_unavailable_in_otp, alg}}
    end
  end

  defp ensure_supported(other), do: {:error, {:unsupported_pqc_algorithm, other}}

  defp parse_alg(str) when is_binary(str) do
    case Enum.find(@supported_algs, &(Atom.to_string(&1) == str)) do
      nil -> {:error, {:unsupported_pqc_algorithm, str}}
      alg -> {:ok, alg}
    end
  end

  defp parse_alg(_), do: {:error, :invalid_alg}

  defp signing_payload(alg, binary_sha256, abi_hash) do
    alg_str = Atom.to_string(alg)
    sha_low = String.downcase(binary_sha256)
    abi_low = String.downcase(abi_hash)

    IO.iodata_to_binary([
      @domain_sep,
      <<byte_size(alg_str)::16-little>>,
      alg_str,
      <<byte_size(sha_low)::16-little>>,
      sha_low,
      <<byte_size(abi_low)::16-little>>,
      abi_low
    ])
  end

  defp verify_equal(a, b, err) do
    a_low = String.downcase(a)
    b_low = String.downcase(b)

    if byte_size(a_low) == byte_size(b_low) and :crypto.hash_equals(a_low, b_low) do
      :ok
    else
      {:error, err}
    end
  end

  defp lookup_trusted_keys(keys, alg, key_id) when is_list(keys) do
    matches =
      Enum.flat_map(keys, fn
        %{alg: ^alg, public_key: pub} = entry when is_binary(pub) ->
          entry_id = Map.get(entry, :key_id) || key_fingerprint(alg, pub)
          if entry_id == key_id, do: [pub], else: []

        _ ->
          []
      end)

    case matches do
      [] -> {:error, {:untrusted_pqc_key, key_id}}
      pubs -> {:ok, pubs}
    end
  end

  defp lookup_trusted_keys(keys, alg, key_id) when is_map(keys) do
    case Map.get(keys, key_id) do
      %{alg: ^alg, public_key: pub} when is_binary(pub) -> {:ok, [pub]}
      _ -> {:error, {:untrusted_pqc_key, key_id}}
    end
  end

  defp lookup_trusted_keys(_, _, key_id), do: {:error, {:untrusted_pqc_key, key_id}}
end

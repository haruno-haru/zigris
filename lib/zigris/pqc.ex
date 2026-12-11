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
  @hex64_regex ~r/\A[0-9a-fA-F]{64}\z/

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
  @domain_sep_scoped "ZIGRIS_PQC_ARTIFACT_V2\0"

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
          required(:version) => pos_integer(),
          required(:alg) => alg(),
          required(:key_id) => String.t(),
          required(:abi_hash) => String.t(),
          required(:binary_sha256) => String.t(),
          required(:signature) => binary(),
          optional(:scope) => String.t()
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

  Pass `scope: slug` to produce a V2 scoped envelope that cryptographically binds an
  additional deployment scope (such as a `Zigris.Edge.Bundle` deployment name).
  """
  @spec sign_artifact(keypair(), String.t(), String.t(), keyword()) ::
          {:ok, envelope()} | {:error, term()}
  def sign_artifact(kp, binary_sha256, abi_hash, opts \\ [])

  def sign_artifact(
        %{alg: alg, public_key: pub, private_key: priv} = kp,
        binary_sha256,
        abi_hash,
        opts
      )
      when is_binary(pub) and is_binary(priv) and is_binary(binary_sha256) and
             is_binary(abi_hash) and is_list(opts) do
    scope = Keyword.get(opts, :scope)

    with :ok <- ensure_supported(alg),
         :ok <- validate_hex64(binary_sha256, :invalid_binary_sha256),
         :ok <- validate_hex64(abi_hash, :invalid_abi_hash),
         :ok <- validate_optional_scope(scope) do
      {version, msg} =
        case scope do
          nil -> {1, signing_payload(alg, binary_sha256, abi_hash)}
          s -> {2, signing_payload_scoped(alg, binary_sha256, abi_hash, s)}
        end

      sig = :crypto.sign(alg, :none, msg, priv)
      key_id = Map.get(kp, :key_id) || key_fingerprint(alg, pub)

      env = %{
        version: version,
        alg: alg,
        key_id: key_id,
        abi_hash: String.downcase(abi_hash),
        binary_sha256: String.downcase(binary_sha256),
        signature: sig
      }

      {:ok, if(scope != nil, do: Map.put(env, :scope, scope), else: env)}
    end
  end

  def sign_artifact(_, _, _, _), do: {:error, :invalid_signing_arguments}

  @doc """
  Verifies a signed artifact envelope against a trusted public key allowlist
  (list of `%{alg: alg, public_key: bin}`, single public key map, or
  `%{key_id => %{alg: ..., public_key: ...}}`).

  Pass `expected_scope: slug` when verifying a scoped V2 envelope (e.g. edge bundles).
  Scoped and unscoped envelopes are strictly domain-separated and never interchangeable.
  """
  @spec verify_artifact(envelope(), String.t(), String.t(), [map()] | map(), keyword()) ::
          :ok | {:error, term()}
  def verify_artifact(env, actual_binary_sha256, actual_abi_hash, trusted_keys, opts \\ [])

  def verify_artifact(
        %{
          version: version,
          alg: alg,
          key_id: key_id,
          abi_hash: env_abi,
          binary_sha256: env_sha,
          signature: sig
        } = env,
        actual_binary_sha256,
        actual_abi_hash,
        trusted_keys,
        opts
      )
      when version in [1, 2] and is_binary(key_id) and is_binary(env_abi) and is_binary(env_sha) and
             is_binary(sig) and is_binary(actual_binary_sha256) and is_binary(actual_abi_hash) and
             is_list(opts) do
    expected_scope = Keyword.get(opts, :expected_scope)

    with :ok <- ensure_supported(alg),
         :ok <- validate_hex64(env_sha, :invalid_signature_envelope),
         :ok <- validate_hex64(env_abi, :invalid_signature_envelope),
         :ok <- validate_hex64(actual_binary_sha256, :invalid_binary_sha256),
         :ok <- validate_hex64(actual_abi_hash, :invalid_abi_hash),
         :ok <- verify_equal(env_sha, actual_binary_sha256, :binary_sha256_mismatch),
         :ok <- verify_equal(env_abi, actual_abi_hash, :abi_hash_mismatch),
         {:ok, msg} <-
           build_verified_payload(
             version,
             env,
             expected_scope,
             alg,
             actual_binary_sha256,
             actual_abi_hash
           ),
         {:ok, pub_keys} <- lookup_trusted_keys(trusted_keys, alg, key_id) do
      if Enum.any?(pub_keys, &safe_crypto_verify(alg, msg, sig, &1)) do
        :ok
      else
        {:error, :invalid_pqc_signature}
      end
    end
  end

  def verify_artifact(_, _, _, _, _), do: {:error, :invalid_signature_envelope}

  @doc """
  Validates that `trusted_keys` contains at least one well-formed PQC public key entry
  and no malformed entries.
  """
  @spec validate_trusted_keys(term()) :: :ok | {:error, term()}
  def validate_trusted_keys(nil), do: {:error, :no_trusted_pqc_keys}
  def validate_trusted_keys([]), do: {:error, :no_trusted_pqc_keys}

  def validate_trusted_keys(%{alg: alg, public_key: pub}) do
    if valid_public_key_entry?(%{alg: alg, public_key: pub}) do
      :ok
    else
      {:error, :invalid_trusted_keys}
    end
  end

  def validate_trusted_keys(map) when is_map(map) do
    if map_size(map) == 0 do
      {:error, :no_trusted_pqc_keys}
    else
      valid? =
        Enum.all?(map, fn {k, v} ->
          is_binary(k) and valid_public_key_entry?(v)
        end)

      if valid?, do: :ok, else: {:error, :invalid_trusted_keys}
    end
  end

  def validate_trusted_keys(list) when is_list(list) do
    if Enum.all?(list, &valid_public_key_entry?/1) do
      :ok
    else
      {:error, :invalid_trusted_keys}
    end
  end

  def validate_trusted_keys(_), do: {:error, :invalid_trusted_keys}

  @doc """
  Encodes a PQC signature envelope into a portable JSON string.
  """
  @spec encode_envelope(envelope()) :: String.t()
  def encode_envelope(
        %{
          version: v,
          alg: alg,
          key_id: kid,
          abi_hash: abi,
          binary_sha256: sha,
          signature: sig
        } = env
      ) do
    base = %{
      "version" => v,
      "alg" => Atom.to_string(alg),
      "key_id" => kid,
      "abi_hash" => abi,
      "binary_sha256" => sha,
      "signature_b64" => Base.encode64(sig)
    }

    payload =
      case Map.get(env, :scope) do
        s when is_binary(s) -> Map.put(base, "scope", s)
        _ -> base
      end

    JSON.encode!(payload)
  end

  @doc """
  Decodes a JSON-encoded PQC signature envelope safely (bounded size, strict types,
  zero untrusted atom creation).
  """
  @spec decode_envelope(String.t()) :: {:ok, envelope()} | {:error, term()}
  def decode_envelope(json) when is_binary(json) and byte_size(json) <= @max_envelope_bytes do
    with {:ok,
          %{
            "version" => v,
            "alg" => alg_str,
            "key_id" => kid,
            "abi_hash" => abi,
            "binary_sha256" => sha,
            "signature_b64" => sig_b64
          } = decoded}
         when v in [1, 2] <- JSON.decode(json),
         true <- is_binary(kid) and is_binary(abi) and is_binary(sha) and is_binary(sig_b64),
         {:ok, scope} <- decode_envelope_scope(v, decoded),
         {:ok, alg} <- parse_alg(alg_str),
         :ok <- validate_hex64(abi, :invalid_signature_envelope),
         :ok <- validate_hex64(sha, :invalid_signature_envelope),
         {:ok, sig} <- Base.decode64(sig_b64) do
      env = %{
        version: v,
        alg: alg,
        key_id: kid,
        abi_hash: String.downcase(abi),
        binary_sha256: String.downcase(sha),
        signature: sig
      }

      {:ok, if(scope != nil, do: Map.put(env, :scope, scope), else: env)}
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
    with {:ok, %File.Stat{type: :regular, size: sz}} <- stat_regular(path),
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
    with {:ok, %File.Stat{type: :regular, size: sz}} <- stat_regular(path),
         true <- sz <= @max_envelope_bytes || {:error, :envelope_too_large},
         {:ok, json} <- File.read(path) do
      decode_public_key(json)
    end
  end

  defp stat_regular(path) do
    case File.stat(path) do
      {:ok, %File.Stat{type: :regular} = st} -> {:ok, st}
      {:ok, %File.Stat{type: other}} -> {:error, {:not_a_regular_file, other}}
      {:error, _} = err -> err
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

  defp validate_optional_scope(nil), do: :ok

  defp validate_optional_scope(scope)
       when is_binary(scope) and byte_size(scope) >= 1 and byte_size(scope) <= 255 do
    if String.contains?(scope, <<0>>), do: {:error, :invalid_signing_scope}, else: :ok
  end

  defp validate_optional_scope(_), do: {:error, :invalid_signing_scope}

  defp decode_envelope_scope(1, decoded) do
    if Map.has_key?(decoded, "scope"), do: {:error, :invalid_signature_envelope}, else: {:ok, nil}
  end

  defp decode_envelope_scope(2, %{"scope" => scope}) do
    case validate_optional_scope(scope) do
      :ok -> {:ok, scope}
      {:error, _} -> {:error, :invalid_signature_envelope}
    end
  end

  defp decode_envelope_scope(_, _), do: {:error, :invalid_signature_envelope}

  defp build_verified_payload(1, _env, nil, alg, sha, abi) do
    {:ok, signing_payload(alg, sha, abi)}
  end

  defp build_verified_payload(1, _env, _expected_scope, _alg, _sha, _abi) do
    {:error, :scope_mismatch}
  end

  defp build_verified_payload(2, _env, nil, _alg, _sha, _abi) do
    {:error, :unexpected_scoped_envelope}
  end

  defp build_verified_payload(2, %{scope: env_scope}, expected_scope, alg, sha, abi)
       when is_binary(env_scope) and is_binary(expected_scope) do
    with :ok <- validate_optional_scope(env_scope),
         :ok <- validate_optional_scope(expected_scope),
         :ok <- verify_equal_exact(env_scope, expected_scope, :scope_mismatch) do
      {:ok, signing_payload_scoped(alg, sha, abi, expected_scope)}
    end
  end

  defp build_verified_payload(2, _env, _expected_scope, _alg, _sha, _abi) do
    {:error, :scope_mismatch}
  end

  defp valid_public_key_entry?(%{alg: alg, public_key: pub})
       when alg in @supported_algs and is_binary(pub) and byte_size(pub) > 0,
       do: true

  defp valid_public_key_entry?(_), do: false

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

  defp signing_payload_scoped(alg, binary_sha256, abi_hash, scope) do
    alg_str = Atom.to_string(alg)
    sha_low = String.downcase(binary_sha256)
    abi_low = String.downcase(abi_hash)

    IO.iodata_to_binary([
      @domain_sep_scoped,
      <<byte_size(alg_str)::16-little>>,
      alg_str,
      <<byte_size(sha_low)::16-little>>,
      sha_low,
      <<byte_size(abi_low)::16-little>>,
      abi_low,
      <<byte_size(scope)::16-little>>,
      scope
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

  defp verify_equal_exact(a, b, err) do
    if byte_size(a) == byte_size(b) and :crypto.hash_equals(a, b) do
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

  defp lookup_trusted_keys(%{alg: alg, public_key: pub} = entry, alg, key_id)
       when is_binary(pub) do
    entry_id = Map.get(entry, :key_id) || key_fingerprint(alg, pub)
    if entry_id == key_id, do: {:ok, [pub]}, else: {:error, {:untrusted_pqc_key, key_id}}
  end

  defp lookup_trusted_keys(keys, alg, key_id) when is_map(keys) do
    case Map.get(keys, key_id) do
      %{alg: ^alg, public_key: pub} = entry when is_binary(pub) ->
        entry_id = Map.get(entry, :key_id) || key_fingerprint(alg, pub)
        if entry_id == key_id, do: {:ok, [pub]}, else: {:error, {:untrusted_pqc_key, key_id}}

      _ ->
        {:error, {:untrusted_pqc_key, key_id}}
    end
  end

  defp lookup_trusted_keys(_, _, key_id), do: {:error, {:untrusted_pqc_key, key_id}}
end

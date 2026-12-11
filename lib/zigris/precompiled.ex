defmodule Zigris.Precompiled do
  @moduledoc """
  Release-safe binary resolution and PQC-signed precompiled variant management.

  Works identically in standard `mix release`, Nerves SquashFS firmware, and
  Burrito single-file executables by resolving bundled worker artifacts via
  `Application.app_dir/2` with zero runtime dependency on `Mix` or a Zig compiler.
  """

  alias Zigris.{Compiler, Manifest, PQC, Probe, Variant}

  @valid_subdir_regex ~r/\A[a-zA-Z0-9][a-zA-Z0-9._-]*\z/

  @doc """
  Compiles a Zig source file across a list of named preset profiles (configured under
  `config :zigris, :profiles`), writes binaries into `output_dir`, and optionally
  signs every variant with a PQC keypair (`:mldsa87` default).
  """
  @spec build_variants(String.t(), [atom()], keyword()) ::
          {:ok, [map()]} | {:error, term()}
  def build_variants(zig_path, profile_names, opts \\ [])
      when is_binary(zig_path) and is_list(profile_names) do
    output_dir = Keyword.fetch!(opts, :output_dir)
    pqc_keypair = Keyword.get(opts, :pqc_keypair)
    optimize = Keyword.get(opts, :optimize, :release_safe)
    File.mkdir_p!(output_dir)

    profile_names
    |> Enum.reduce_while({:ok, []}, fn profile_name, {:ok, acc} ->
      compile_opts =
        opts
        |> Keyword.take([:zig_version, :cache_dir, :watch_files, :force])
        |> Keyword.merge(profile: profile_name, optimize: optimize, output_dir: output_dir)

      with {:ok, build} <- Compiler.compile(zig_path, compile_opts),
           {:ok, sig_env} <- maybe_sign(pqc_keypair, build) do
        entry = Map.merge(build, %{profile: profile_name, pqc_signature: sig_env})
        {:cont, {:ok, [entry | acc]}}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, list} -> {:ok, Enum.reverse(list)}
      err -> err
    end
  end

  @doc """
  Discovers all precompiled worker binaries bundled inside an OTP application's
  `priv/zigris/workers/<subdir>` directory (Burrito & Nerves compatible),
  verifies optional PQC signatures against `trusted_keys`, and selects the
  best-fit compatible variant for the running machine (or supplied `TargetProfile`).
  """
  @spec select_bundled(atom(), String.t(), keyword()) :: {:ok, map()} | {:error, term()}
  def select_bundled(otp_app, subdir, opts \\ []) when is_atom(otp_app) and is_binary(subdir) do
    with :ok <- validate_safe_subdir(subdir) do
      priv_dir = Path.join([Application.app_dir(otp_app, "priv"), "zigris", "workers", subdir])
      select_from_dir(priv_dir, opts)
    end
  end

  @doc """
  Scans a directory of precompiled worker binaries, extracts their SHA-256-verified
  manifests without executing them, enforces optional PQC signature verification,
  and picks the best-fit variant for `opts[:target_profile] || Zigris.Probe.local()`.
  """
  @spec select_from_dir(String.t(), keyword()) :: {:ok, map()} | {:error, term()}
  def select_from_dir(dir, opts \\ []) when is_binary(dir) do
    target_profile = Keyword.get(opts, :target_profile) || Probe.local()
    trusted_keys = Keyword.get(opts, :trusted_keys)

    if not File.dir?(dir) do
      {:error, {:precompiled_dir_not_found, dir}}
    else
      candidates =
        dir
        |> File.ls!()
        |> Enum.reject(&String.ends_with?(&1, [".sig.json", ".pdb", ".zig"]))
        |> Enum.map(&Path.join(dir, &1))
        |> Enum.filter(&File.regular?/1)

      {variants, pqc_failures} =
        Enum.reduce(candidates, {[], []}, fn path, {ok_acc, pqc_err_acc} ->
          with {:ok, bin} <- File.read(path),
               {:ok, manifest} <- Manifest.extract_from_binary(bin),
               sha = :crypto.hash(:sha256, bin) |> Base.encode16(case: :lower) do
            case verify_optional_pqc(path, sha, manifest.abi_hash, trusted_keys) do
              :ok ->
                {[%{binary_path: path, binary_sha256: sha, manifest: manifest} | ok_acc],
                 pqc_err_acc}

              {:error, reason} ->
                {ok_acc, [{path, reason} | pqc_err_acc]}
            end
          else
            _ -> {ok_acc, pqc_err_acc}
          end
        end)

      case {Enum.reverse(variants), Enum.reverse(pqc_failures)} do
        {[], [_ | _] = failures} ->
          {:error, {:pqc_verification_failed, failures}}

        {valid_variants, failures} ->
          case Variant.select(valid_variants, target_profile) do
            {:ok, _} = ok ->
              ok

            {:error, {:no_compatible_variant, details}} when failures != [] ->
              {:error, {:no_compatible_variant, Map.put(details, :pqc_failures, failures)}}

            other ->
              other
          end
      end
    end
  end

  defp validate_safe_subdir(subdir) when is_binary(subdir) do
    if Regex.match?(@valid_subdir_regex, subdir) do
      :ok
    else
      {:error, {:invalid_bundled_subdir, subdir}}
    end
  end

  defp maybe_sign(nil, _build), do: {:ok, nil}

  defp maybe_sign(kp, build) do
    with {:ok, env} <- PQC.sign_artifact(kp, build.binary_sha256, build.manifest.abi_hash) do
      sig_path = build.binary_path <> ".sig.json"
      nonce = Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)
      tmp_sig = "#{sig_path}.tmp.#{nonce}"

      try do
        File.write!(tmp_sig, PQC.encode_envelope(env))
        File.rename!(tmp_sig, sig_path)
      after
        File.rm(tmp_sig)
      end

      {:ok, env}
    end
  end

  defp verify_optional_pqc(_path, _sha, _abi, nil), do: :ok

  defp verify_optional_pqc(path, sha, abi, trusted_keys) do
    sig_path = path <> ".sig.json"

    with {:ok, %File.Stat{type: :regular, size: sz}} <- File.stat(sig_path),
         true <- sz <= PQC.max_envelope_bytes() || {:error, :envelope_too_large},
         {:ok, json} <- File.read(sig_path),
         {:ok, env} <- PQC.decode_envelope(json) do
      PQC.verify_artifact(env, sha, abi, trusted_keys)
    else
      {:ok, %File.Stat{type: other}} -> {:error, {:not_a_regular_file, other}}
      {:error, :enoent} -> {:error, {:missing_pqc_signature, sig_path}}
      {:error, _} = err -> err
    end
  end
end

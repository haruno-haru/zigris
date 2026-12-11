defmodule Zigris.Release do
  @moduledoc """
  Zero-toolchain production release packaging for `mix release`, Nerves firmware,
  and Burrito single-file executables.

  Add `&Zigris.Release.bundle/1` after `:assemble` in your `mix.exs` release
  steps to:
  1. Cross-compile and optionally PQC-sign configured `Zigris.Worker` modules
     directly into `<release>/lib/<app>-<vsn>/priv/zigris/workers/<subdir>/`.
  2. Precompile `zigris_shm_nif.so` directly into `<release>/lib/zigris-<vsn>/priv/`
     so zero-copy `SCM_RIGHTS` shared memory and DMA-BUF transfers work out of
     the box on target machines with no Zig compiler and no cache directory.

  ## Example (`mix.exs`)

      releases: [
        my_app: [
          steps: [:assemble, &Zigris.Release.bundle/1]
        ]
      ]

  And in `config/config.exs`:

      config :zigris,
        profiles: [
          orangepi_zero3w: [target: "aarch64-linux-musl", cpu: "generic+neon+crc+crypto+dotprod+fullfp16+lse"],
          x86_64_linux: [target: "x86_64-linux-musl", cpu: "x86_64_v2"]
        ],
        release_workers: [
          {MyApp.Vision, [:orangepi_zero3w, :x86_64_linux]}
        ],
        release_signing_key: "keys/signing.key.json"
  """

  alias Zigris.{PQC, Precompiled, ShmNif}

  @valid_subdir_regex ~r/\A[a-zA-Z0-9][a-zA-Z0-9._-]*\z/

  @doc """
  `Mix.Release` step that builds and bundles configured Zigris worker variants
  and precompiles `zigris_shm_nif.so` into the assembled release.

  ## Options
  - `:workers` - override `config :zigris, :release_workers`
  - `:pqc_keypair` / `:pqc_key_path` - override `config :zigris, :release_signing_key`
  - `:optimize` - override worker optimization mode (defaults to each worker's own build mode)
  - `:bundle_shm_nif` - precompile `zigris_shm_nif.so` into `:zigris`'s `priv/` (default `true`)
  - `:nif_target` - Zig `-target` triple for cross-compiling `zigris_shm_nif.so` (defaults to `ZIGRIS_NIF_TARGET` env var or native host)
  - `:erts_include_dir` - target ERTS include dir containing `erl_nif.h` (auto-detects `ERTS_INCLUDE_DIR`, `release.erts_source`, or host ERTS)
  """
  @spec bundle(struct(), keyword()) :: struct()
  def bundle(%{name: app_name, path: release_path, applications: apps} = release, opts \\ []) do
    workers =
      Keyword.get(opts, :workers) ||
        Application.get_env(:zigris, :release_workers, [])

    priv_resolver = fn worker_mod ->
      target_app =
        case worker_otp_app(worker_mod) do
          a when is_atom(a) and not is_nil(a) ->
            if Map.has_key?(apps, a), do: a, else: app_name

          _ ->
            app_name
        end

      vsn = app_version(apps, target_app, release.version)
      Path.join([release_path, "lib", "#{target_app}-#{vsn}", "priv"])
    end

    with {:ok, _manifest_entries} <- bundle_workers(workers, priv_resolver, opts),
         :ok <- maybe_bundle_shm_nif(release, apps, release_path, opts) do
      release
    else
      {:error, reason} ->
        raise "Zigris.Release.bundle/2 failed: #{inspect(reason)}"
    end
  end

  @doc """
  Cross-compiles and optionally PQC-signs a list of `Zigris.Worker` modules (or
  `{worker_module, profile_names}` tuples) into `<priv_root>/zigris/workers/<subdir>/`.
  """
  @spec bundle_workers(
          [module() | {module(), [atom()]}],
          String.t() | (module() -> String.t()),
          keyword()
        ) ::
          {:ok, [map()]} | {:error, term()}
  def bundle_workers(workers, priv_root_or_fn, opts \\ [])
      when is_list(workers) and (is_binary(priv_root_or_fn) or is_function(priv_root_or_fn, 1)) do
    explicit_opt = Keyword.get(opts, :optimize)

    with {:ok, pqc_keypair} <- resolve_signing_keypair(opts) do
      Enum.reduce_while(workers, {:ok, []}, fn entry, {:ok, acc} ->
        with {:ok, worker_mod, profiles} <- normalize_worker_entry(entry, opts),
             {:ok, source_path, subdir, worker_opt} <- extract_worker_source(worker_mod),
             priv_root =
               if(is_function(priv_root_or_fn, 1),
                 do: priv_root_or_fn.(worker_mod),
                 else: priv_root_or_fn
               ),
             out_dir = Path.join([priv_root, "zigris", "workers", subdir]),
             build_opts =
               opts
               |> Keyword.take([:zig_version, :cache_dir, :force])
               |> Keyword.merge(
                 output_dir: out_dir,
                 optimize: explicit_opt || worker_opt || :release_safe,
                 pqc_keypair: pqc_keypair
               ),
             {:ok, variants} <- Precompiled.build_variants(source_path, profiles, build_opts) do
          entry_res = %{
            module: worker_mod,
            subdir: subdir,
            output_dir: out_dir,
            variants: variants
          }

          {:cont, {:ok, [entry_res | acc]}}
        else
          {:error, _} = err -> {:halt, err}
        end
      end)
      |> case do
        {:ok, list} -> {:ok, Enum.reverse(list)}
        err -> err
      end
    end
  end

  defp worker_otp_app(mod) do
    case Code.ensure_loaded(mod) do
      {:module, ^mod} ->
        if function_exported?(mod, :__zigris_otp_app__, 0),
          do: mod.__zigris_otp_app__(),
          else: nil

      _ ->
        nil
    end
  end

  defp maybe_bundle_shm_nif(release, apps, release_path, opts) do
    bundle_nif? =
      Keyword.get(opts, :bundle_shm_nif, Application.get_env(:zigris, :bundle_shm_nif, true))

    if bundle_nif? do
      case Map.get(apps, :zigris) do
        zigris_opts when is_list(zigris_opts) ->
          zigris_vsn = Keyword.fetch!(zigris_opts, :vsn)

          so_path =
            Path.join([release_path, "lib", "zigris-#{zigris_vsn}", "priv", "zigris_shm_nif.so"])

          nif_target =
            Keyword.get(opts, :nif_target) ||
              Application.get_env(:zigris, :nif_target) ||
              System.get_env("ZIGRIS_NIF_TARGET") ||
              infer_nerves_nif_target()

          erts_inc =
            Keyword.get(opts, :erts_include_dir) ||
              release_erts_include(release)

          nif_opts =
            opts
            |> Keyword.take([:zig_version, :cache_dir])
            |> Keyword.put(:output_path, so_path)
            |> then(fn acc ->
              if nif_target, do: Keyword.put(acc, :target, nif_target), else: acc
            end)
            |> then(fn acc ->
              if erts_inc, do: Keyword.put(acc, :erts_include_dir, erts_inc), else: acc
            end)

          case ShmNif.precompile(nif_opts) do
            {:ok, _path} -> :ok
            {:skip, _reason} -> :ok
            {:error, _} = err -> err
          end

        _ ->
          :ok
      end
    else
      :ok
    end
  end

  defp release_erts_include(release) do
    raw = Map.get(release, :erts_source)

    dir =
      cond do
        is_binary(raw) -> raw
        is_list(raw) and raw != [] -> List.to_string(raw)
        true -> nil
      end

    case dir do
      d when is_binary(d) ->
        inc = Path.join(d, "include")
        if File.regular?(Path.join(inc, "erl_nif.h")), do: inc, else: nil

      _ ->
        nil
    end
  end

  defp infer_nerves_nif_target do
    case System.get_env("CROSSCOMPILE") do
      prefix when is_binary(prefix) and prefix != "" ->
        base = Path.basename(prefix)
        musl? = String.contains?(base, "musl")
        abi = if musl?, do: "musl", else: "gnu.2.31"

        cond do
          String.starts_with?(base, "aarch64-") ->
            "aarch64-linux-#{abi}"

          String.starts_with?(base, "x86_64-") ->
            "x86_64-linux-#{abi}"

          String.starts_with?(base, "riscv64-") ->
            "riscv64-linux-#{abi}"

          String.starts_with?(base, "arm-") or String.starts_with?(base, "armv") ->
            hf? = String.contains?(base, "eabihf")

            case {musl?, hf?} do
              {true, true} -> "arm-linux-musleabihf"
              {true, false} -> "arm-linux-musleabi"
              {false, true} -> "arm-linux-gnueabihf.2.31"
              {false, false} -> "arm-linux-gnueabi.2.31"
            end

          true ->
            nil
        end

      _ ->
        nil
    end
  end

  defp app_version(apps, app_name, fallback) do
    case Map.get(apps, app_name) do
      app_opts when is_list(app_opts) -> Keyword.fetch!(app_opts, :vsn)
      _ -> fallback
    end
  end

  defp normalize_worker_entry({mod, profiles}, _opts) when is_atom(mod) and is_list(profiles) do
    if profiles == [] do
      {:error, {:no_profiles_for_worker, mod}}
    else
      {:ok, mod, profiles}
    end
  end

  defp normalize_worker_entry(mod, opts) when is_atom(mod) do
    profiles =
      Keyword.get(opts, :profiles) ||
        if(function_exported?(mod, :__zigris_profiles__, 0),
          do: mod.__zigris_profiles__(),
          else: []
        )

    if is_list(profiles) and profiles != [] do
      {:ok, mod, profiles}
    else
      {:error, {:no_profiles_for_worker, mod}}
    end
  end

  defp normalize_worker_entry(other, _opts), do: {:error, {:invalid_release_worker, other}}

  defp extract_worker_source(mod) do
    case Code.ensure_loaded(mod) do
      {:module, ^mod} ->
        if function_exported?(mod, :__zigris_build__, 0) do
          build = mod.__zigris_build__()

          subdir =
            if function_exported?(mod, :__zigris_bundle_subdir__, 0) do
              mod.__zigris_bundle_subdir__()
            else
              mod |> Module.split() |> List.last() |> Macro.underscore()
            end

          if is_binary(subdir) and Regex.match?(@valid_subdir_regex, subdir) do
            {:ok, build.source_path, subdir, Map.get(build, :optimize)}
          else
            {:error, {:invalid_bundled_subdir, subdir}}
          end
        else
          {:error, {:not_a_zigris_worker, mod}}
        end

      {:error, reason} ->
        {:error, {:worker_module_not_loaded, mod, reason}}
    end
  end

  defp resolve_signing_keypair(opts) do
    cond do
      is_map(Keyword.get(opts, :pqc_keypair)) ->
        {:ok, Keyword.fetch!(opts, :pqc_keypair)}

      is_binary(Keyword.get(opts, :pqc_key_path)) ->
        PQC.load_keypair(Keyword.fetch!(opts, :pqc_key_path))

      is_binary(Application.get_env(:zigris, :release_signing_key)) ->
        PQC.load_keypair(Application.get_env(:zigris, :release_signing_key))

      true ->
        {:ok, nil}
    end
  end
end

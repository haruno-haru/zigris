defmodule Zigris.Release do
  @moduledoc """
  Zero-toolchain production release packaging for `mix release`, Nerves firmware,
  and Burrito single-file executables.

  Add `&Zigris.Release.bundle/1` after `:assemble` in your `mix.exs` release
  steps to cross-compile and optionally PQC-sign configured `Zigris.Worker`
  modules directly into the assembled release's `priv/zigris/workers/` directory
  without shipping the Zig compiler or host build cache.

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
        release_signing_key: "priv/zigris/keys/signing.key.json"
  """

  alias Zigris.{PQC, Precompiled}

  @doc """
  `Mix.Release` step that builds and bundles configured Zigris worker variants
  into `<release.path>/lib/<app>-<vsn>/priv/zigris/workers/<subdir>/`.
  """
  @spec bundle(struct(), keyword()) :: struct()
  def bundle(%{name: app_name, path: release_path, applications: apps} = release, opts \\ []) do
    vsn =
      case Map.get(apps, app_name) do
        app_opts when is_list(app_opts) -> Keyword.fetch!(app_opts, :vsn)
        _ -> release.version
      end

    priv_root = Path.join([release_path, "lib", "#{app_name}-#{vsn}", "priv"])

    workers =
      Keyword.get(opts, :workers) ||
        Application.get_env(:zigris, :release_workers, [])

    case bundle_workers(workers, priv_root, opts) do
      {:ok, _manifest_entries} ->
        release

      {:error, reason} ->
        raise "Zigris.Release.bundle/2 failed: #{inspect(reason)}"
    end
  end

  @doc """
  Cross-compiles and optionally PQC-signs a list of `Zigris.Worker` modules (or
  `{worker_module, profile_names}` tuples) into `<priv_root>/zigris/workers/<subdir>/`.
  """
  @spec bundle_workers([module() | {module(), [atom()]}], String.t(), keyword()) ::
          {:ok, [map()]} | {:error, term()}
  def bundle_workers(workers, priv_root, opts \\ [])
      when is_list(workers) and is_binary(priv_root) do
    optimize = Keyword.get(opts, :optimize, :release_safe)

    with {:ok, pqc_keypair} <- resolve_signing_keypair(opts) do
      Enum.reduce_while(workers, {:ok, []}, fn entry, {:ok, acc} ->
        with {:ok, worker_mod, profiles} <- normalize_worker_entry(entry, opts),
             {:ok, source_path, subdir} <- extract_worker_source(worker_mod),
             out_dir = Path.join([priv_root, "zigris", "workers", subdir]),
             build_opts =
               opts
               |> Keyword.take([:zig_version, :cache_dir, :force])
               |> Keyword.merge(
                 output_dir: out_dir,
                 optimize: optimize,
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

          {:ok, build.source_path, subdir}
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

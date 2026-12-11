defmodule Mix.Tasks.Zigris.Build do
  @shortdoc "Cross-compiles and optionally PQC-signs Zigris workers for configured target profiles"
  @moduledoc """
  Compiles a Zig worker source file or `Zigris.Worker` module for one or more
  named target/CPU profiles configured under `config :zigris, :profiles` into
  `priv/zigris/workers/`, optionally signing every variant with a CNSA 2.0 PQC
  keypair (`:mldsa87` / `:slh_dsa_*`).

  ## Usage

      mix zigris.build zig/image_ops.zig --profiles orangepi_zero3w,arm64_portable --sign keys/signing.key.json
      mix zigris.build MyApp.Vision --profiles orangepi_zero3w --optimize release_fast --sign keys/signing.key.json
      mix zigris.build --nif [--target aarch64-linux-gnu.2.31] [--erts-include /path/to/erts/include] [--out path/to/zigris_shm_nif.so]
  """

  use Mix.Task

  @requirements ["app.config"]

  alias Zigris.{PQC, Precompiled, ShmNif}

  @valid_subdir_regex ~r/\A[a-zA-Z0-9][a-zA-Z0-9._-]*\z/

  @impl true
  def run(args) do
    {opts, pos} =
      OptionParser.parse!(args,
        strict: [
          profiles: :string,
          out: :string,
          optimize: :string,
          sign: :string,
          force: :boolean,
          nif: :boolean,
          target: :string,
          erts_include: :string
        ]
      )

    if opts[:nif] == true do
      run_nif_build(opts)
    else
      run_worker_build(opts, pos)
    end
  end

  defp run_nif_build(opts) do
    out_path = opts[:out] || Path.join(Application.app_dir(:zigris, "priv"), "zigris_shm_nif.so")

    nif_opts =
      [output_path: out_path]
      |> then(fn acc ->
        if opts[:target], do: Keyword.put(acc, :target, opts[:target]), else: acc
      end)
      |> then(fn acc ->
        if opts[:erts_include],
          do: Keyword.put(acc, :erts_include_dir, opts[:erts_include]),
          else: acc
      end)

    case ShmNif.precompile(nif_opts) do
      {:ok, path} ->
        Mix.shell().info("Built Zigris SHM NIF: #{path} (target=#{opts[:target] || "host"})")

      {:skip, reason} ->
        Mix.shell().info("Skipped Zigris SHM NIF: #{inspect(reason)}")

      {:error, reason} ->
        Mix.raise("Zigris SHM NIF build failed: #{inspect(reason)}")
    end
  end

  defp run_worker_build(opts, pos) do
    target_arg =
      case pos do
        [arg] ->
          arg

        _ ->
          Mix.raise(
            "Usage: mix zigris.build <path/to/worker.zig | ModuleName> [--profiles p1,p2] [--out dir] [--sign key.json]"
          )
      end

    {zig_path, default_subdir, default_profiles} = resolve_target_arg!(target_arg)

    profile_names =
      case opts[:profiles] do
        nil ->
          if default_profiles == [] do
            Mix.raise(
              "--profiles is required (comma-separated keys from config :zigris, :profiles)"
            )
          else
            default_profiles
          end

        str ->
          str |> String.split(",", trim: true) |> Enum.map(&String.to_atom/1)
      end

    out_dir =
      case opts[:out] do
        dir when is_binary(dir) ->
          dir

        nil ->
          unless is_binary(default_subdir) and Regex.match?(@valid_subdir_regex, default_subdir) do
            Mix.raise(
              "Invalid worker subdirectory #{inspect(default_subdir)}; pass --out explicitly."
            )
          end

          Path.join(["priv", "zigris", "workers", default_subdir])
      end

    optimize =
      case opts[:optimize] do
        nil -> :release_safe
        "debug" -> :debug
        "release_safe" -> :release_safe
        "release_fast" -> :release_fast
        "release_small" -> :release_small
        other -> Mix.raise("Invalid --optimize mode: #{other}")
      end

    pqc_keypair =
      case opts[:sign] do
        nil ->
          nil

        key_path ->
          case PQC.load_keypair(key_path) do
            {:ok, kp} ->
              kp

            {:error, reason} ->
              Mix.raise("Failed to load PQC signing key #{key_path}: #{inspect(reason)}")
          end
      end

    case Precompiled.build_variants(zig_path, profile_names,
           output_dir: out_dir,
           optimize: optimize,
           pqc_keypair: pqc_keypair,
           force: opts[:force] == true
         ) do
      {:ok, builds} ->
        for b <- builds do
          sig_note =
            if b.pqc_signature != nil,
              do: ", pqc=#{b.pqc_signature.alg}:#{binary_part(b.pqc_signature.key_id, 0, 12)}",
              else: ""

          Mix.shell().info(
            "Built #{b.profile}: #{b.binary_path} (target=#{b.target}, abi=#{binary_part(b.manifest.abi_hash, 0, 12)}#{sig_note})"
          )
        end

      {:error, reason} ->
        Mix.raise("Zigris build failed: #{inspect(reason)}")
    end
  end

  defp resolve_target_arg!(arg) do
    if File.regular?(arg) or String.ends_with?(arg, ".zig") do
      {arg, Path.basename(arg, ".zig"), []}
    else
      Mix.Task.run("compile")
      mod = Module.concat([arg])

      case Code.ensure_loaded(mod) do
        {:module, ^mod} ->
          if function_exported?(mod, :__zigris_build__, 0) do
            build = mod.__zigris_build__()

            subdir =
              if function_exported?(mod, :__zigris_bundle_subdir__, 0),
                do: mod.__zigris_bundle_subdir__(),
                else: mod |> Module.split() |> List.last() |> Macro.underscore()

            profiles =
              if function_exported?(mod, :__zigris_profiles__, 0),
                do: mod.__zigris_profiles__(),
                else: []

            {build.source_path, subdir, profiles}
          else
            Mix.raise("#{inspect(mod)} is not a Zigris.Worker module")
          end

        {:error, reason} ->
          Mix.raise("Could not find file or load module #{inspect(arg)}: #{inspect(reason)}")
      end
    end
  end
end

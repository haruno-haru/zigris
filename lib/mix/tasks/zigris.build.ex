defmodule Mix.Tasks.Zigris.Build do
  @shortdoc "Cross-compiles Zigris workers for configured target profiles"
  @moduledoc """
  Compiles a Zig worker source file for one or more named target/CPU profiles
  configured under `config :zigris, :profiles` into `priv/zigris/workers/`.

  ## Usage

      mix zigris.build zig/image_ops.zig --profiles orangepi_zero3w,arm64_portable --out priv/zigris/workers/image_ops
  """

  use Mix.Task

  alias Zigris.Precompiled

  @impl true
  def run(args) do
    {opts, pos, _} =
      OptionParser.parse(args,
        strict: [profiles: :string, out: :string, optimize: :string, force: :boolean]
      )

    zig_path =
      case pos do
        [path] ->
          path

        _ ->
          Mix.raise("Usage: mix zigris.build <path/to/worker.zig> --profiles p1,p2 [--out dir]")
      end

    profile_names =
      case opts[:profiles] do
        nil ->
          Mix.raise(
            "--profiles is required (comma-separated keys from config :zigris, :profiles)"
          )

        str ->
          str |> String.split(",", trim: true) |> Enum.map(&String.to_atom/1)
      end

    out_dir =
      opts[:out] || Path.join(["priv", "zigris", "workers", Path.basename(zig_path, ".zig")])

    optimize =
      case opts[:optimize] do
        nil -> :release_safe
        "debug" -> :debug
        "release_safe" -> :release_safe
        "release_fast" -> :release_fast
        "release_small" -> :release_small
        other -> Mix.raise("Invalid --optimize mode: #{other}")
      end

    case Precompiled.build_variants(zig_path, profile_names,
           output_dir: out_dir,
           optimize: optimize,
           force: opts[:force] == true
         ) do
      {:ok, builds} ->
        for b <- builds do
          Mix.shell().info(
            "Built #{b.profile}: #{b.binary_path} (target=#{b.target}, abi=#{binary_part(b.manifest.abi_hash, 0, 12)})"
          )
        end

      {:error, reason} ->
        Mix.raise("Zigris build failed: #{inspect(reason)}")
    end
  end
end

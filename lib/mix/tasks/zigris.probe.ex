defmodule Mix.Tasks.Zigris.Probe do
  @shortdoc "Probes local or remote CPU/OS features and prints a config.exs profile"
  @moduledoc """
  Probes the local host or a connected Erlang/Nerves node and outputs a
  ready-to-paste `config :zigris, profiles: [...]` block using the verified
  multi-core CPU feature intersection.

  ## Usage

      mix zigris.probe
      elixir --name probe@127.0.0.1 --cookie <cookie> -S mix zigris.probe --name edge_arm64 --node nerves@nerves.local
  """

  use Mix.Task

  alias Zigris.{Probe, TargetProfile}

  @impl true
  def run(args) do
    {opts, _pos} =
      OptionParser.parse!(args,
        strict: [name: :string, node: :string]
      )

    profile_name = String.to_atom(opts[:name] || "local_target")

    profile =
      case opts[:node] do
        nil ->
          Probe.local()

        node_str ->
          unless Node.alive?() do
            Mix.raise(
              "Local node is not distributed; cannot probe remote node #{node_str}.\n" <>
                "Run with distribution enabled:\n" <>
                "  elixir --name probe@127.0.0.1 --cookie <cookie> -S mix zigris.probe --node #{node_str}"
            )
          end

          node_atom = String.to_atom(node_str)

          case Probe.remote(node_atom) do
            {:ok, p} ->
              p

            {:error, reason} ->
              Mix.raise("Failed to probe remote node #{node_str}: #{inspect(reason)}")
          end
      end

    Mix.shell().info(
      "# Probed target: #{TargetProfile.to_zig_target(profile)} (#{profile.core_count} cores)"
    )

    Mix.shell().info(Probe.format_config_snippet(profile_name, profile))
  end
end

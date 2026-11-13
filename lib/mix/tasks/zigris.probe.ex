defmodule Mix.Tasks.Zigris.Probe do
  @shortdoc "Probes local or remote CPU/OS features and prints a config.exs profile"
  @moduledoc """
  Probes the local host or a connected Erlang/Nerves node and outputs a
  ready-to-paste `config :zigris, profiles: [...]` block using the verified
  multi-core CPU feature intersection.

  ## Usage

      mix zigris.probe
      mix zigris.probe --name orangepi_zero3w --node nerves@172.31.27.241
  """

  use Mix.Task

  alias Zigris.{Probe, TargetProfile}

  @impl true
  def run(args) do
    {opts, _, _} =
      OptionParser.parse(args,
        strict: [name: :string, node: :string]
      )

    profile_name = String.to_atom(opts[:name] || "local_target")

    profile =
      case opts[:node] do
        nil ->
          Probe.local()

        node_str ->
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

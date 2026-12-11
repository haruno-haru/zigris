defmodule Zigris.Application do
  @moduledoc false

  use Application

  @named_pools_table :zigris_named_pools
  @sessions_table :zigris_sessions
  @edge_deployments_table :zigris_edge_deployments

  def named_pools_table, do: @named_pools_table
  def sessions_table, do: @sessions_table
  def edge_deployments_table, do: @edge_deployments_table

  @impl true
  def start(_type, _args) do
    for table <- [@named_pools_table, @sessions_table, @edge_deployments_table] do
      if :ets.whereis(table) == :undefined do
        :ets.new(table, [:named_table, :set, :public, read_concurrency: true])
      end
    end

    children = [
      {DynamicSupervisor, name: Zigris.DefaultPoolSupervisor, strategy: :one_for_one}
    ]

    Supervisor.start_link(children, strategy: :one_for_one, name: Zigris.Supervisor)
  end
end

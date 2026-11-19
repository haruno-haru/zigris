defmodule Zigris.Application do
  @moduledoc false

  use Application

  @named_pools_table :zigris_named_pools

  def named_pools_table, do: @named_pools_table

  @impl true
  def start(_type, _args) do
    if :ets.whereis(@named_pools_table) == :undefined do
      :ets.new(@named_pools_table, [:named_table, :set, :public, read_concurrency: true])
    end

    children = [
      {DynamicSupervisor, name: Zigris.DefaultPoolSupervisor, strategy: :one_for_one}
    ]

    Supervisor.start_link(children, strategy: :one_for_one, name: Zigris.Supervisor)
  end
end

defmodule Zigris.Pool do
  @moduledoc """
  Supervised multi-worker pool for high-throughput parallel stateless Zigris calls.

  Dispatches requests lock-free across `size` independent `Zigris.Session` OS
  workers using an `:atomics` round-robin counter and an ETS slot table owned by
  the pool supervisor (`read_concurrency: true`). Whenever a worker crashes or
  its `Session` restarts under supervision, the restarted `Session` automatically
  re-registers its new PID in its slot so calls never target stale dead PIDs.
  """

  use Supervisor

  alias Zigris.Session

  @type pool_ref :: {:zigris_pool, pid(), :ets.tid(), pos_integer(), :atomics.atomics_ref()}

  @doc """
  Starts a supervised pool of `size` isolated worker sessions.
  Returns `{:ok, pool_ref}` which can be passed directly to any generated
  `MyWorker.fn(pool, ...)` function.
  """
  @spec start_link(keyword()) :: {:ok, pool_ref()} | {:error, term()}
  def start_link(opts) when is_list(opts) do
    size = Keyword.get(opts, :size, max(System.schedulers_online(), 2))

    if not is_integer(size) or size < 1 do
      {:error, {:invalid_pool_size, size}}
    else
      {sup_opts, worker_opts} = Keyword.split(opts, [:name, :size])

      case Supervisor.start_link(__MODULE__, {size, worker_opts}, Keyword.take(sup_opts, [:name])) do
        {:ok, sup_pid} ->
          [{_id, first_pid, :worker, _} | _] = Supervisor.which_children(sup_pid)
          {:ok, slot_table} = Session.pool_table(first_pid)
          counter = :atomics.new(1, signed: false)
          {:ok, {:zigris_pool, sup_pid, slot_table, size, counter}}

        {:error, _} = err ->
          err
      end
    end
  end

  @doc """
  Stops the worker pool and all child worker OS processes cleanly.
  """
  @spec stop(pool_ref()) :: :ok
  def stop({:zigris_pool, sup_pid, _slot_table, _size, _counter}) do
    Supervisor.stop(sup_pid, :normal)
  end

  @doc """
  Dispatches a function call to the next live worker in the pool (O(1) lock-free).
  """
  @spec call(pool_ref(), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:error, term()}
  def call({:zigris_pool, _sup_pid, slot_table, size, counter}, fn_name, args, opts \\ []) do
    idx = rem(:atomics.add_get(counter, 1, 1), size)
    dispatch_with_retry(slot_table, idx, size, fn_name, args, opts, 2)
  end

  @doc """
  Returns aggregated runtime statistics across all live workers in the pool.
  """
  @spec stats(pool_ref()) :: {:ok, map()} | {:error, term()}
  def stats({:zigris_pool, _sup_pid, slot_table, size, _counter}) do
    per_worker =
      for idx <- 0..(size - 1) do
        case lookup_slot(slot_table, idx) do
          {:ok, pid} ->
            try do
              Session.stats(pid)
            catch
              :exit, reason -> {:error, {:worker_unavailable, idx, reason}}
            end

          :error ->
            {:error, {:worker_unavailable, idx, :not_registered}}
        end
      end

    case Enum.find(per_worker, &match?({:error, _}, &1)) do
      {:error, _} = err ->
        err

      nil ->
        maps = Enum.map(per_worker, fn {:ok, m} -> m end)

        {:ok,
         %{
           pool_size: size,
           active_handles: Enum.sum(Enum.map(maps, & &1.active_handles)),
           total_calls: Enum.sum(Enum.map(maps, & &1.total_calls)),
           arena_peak_bytes: Enum.max(Enum.map(maps, & &1.arena_peak_bytes), fn -> 0 end),
           workers: maps
         }}
    end
  end

  @impl true
  def init({size, worker_opts}) do
    # Owned by this Supervisor: automatically cleaned up when the pool stops
    slot_table = :ets.new(:zigris_pool_slots, [:set, :public, read_concurrency: true])

    children =
      for i <- 0..(size - 1) do
        child_opts = Keyword.put(worker_opts, :pool_slot, {slot_table, i})
        Supervisor.child_spec({Session, child_opts}, id: {:zigris_worker, i})
      end

    Supervisor.init(children, strategy: :one_for_one, max_restarts: size * 5, max_seconds: 10)
  end

  defp dispatch_with_retry(slot_table, idx, size, fn_name, args, opts, retries) do
    case lookup_slot(slot_table, idx) do
      {:ok, worker} ->
        try do
          Session.call(worker, fn_name, args, opts)
        catch
          :exit, {:noproc, _} when retries > 0 ->
            Process.sleep(5)

            dispatch_with_retry(
              slot_table,
              rem(idx + 1, size),
              size,
              fn_name,
              args,
              opts,
              retries - 1
            )

          :exit, {{:nodedown, _}, _} = reason ->
            {:error, reason}

          :exit, reason ->
            {:error, {:pool_worker_exit, reason}}
        end

      :error when retries > 0 ->
        Process.sleep(5)

        dispatch_with_retry(
          slot_table,
          rem(idx + 1, size),
          size,
          fn_name,
          args,
          opts,
          retries - 1
        )

      :error ->
        {:error, :pool_unavailable}
    end
  end

  defp lookup_slot(slot_table, idx) do
    try do
      case :ets.lookup(slot_table, idx) do
        [{^idx, pid}] when is_pid(pid) -> {:ok, pid}
        _ -> :error
      end
    rescue
      ArgumentError -> :error
    end
  end
end

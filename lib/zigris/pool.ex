defmodule Zigris.Pool do
  @moduledoc """
  Supervised multi-worker pool for high-throughput parallel stateless Zigris calls.

  Dispatches requests lock-free across `size` independent `Zigris.Session` OS
  workers using an `:atomics` round-robin counter and an ETS slot table owned by
  the pool supervisor (`read_concurrency: true`). Whenever a worker crashes or
  its `Session` restarts under supervision, the restarted `Session` automatically
  re-registers its new PID in its slot so calls never target stale dead PIDs.

  Supports both explicit `pool_ref` handles (`start_link/1`) and OTP-supervised
  named module pools (`start_supervised/1`, `children = [MyApp.Worker]`) with
  automatic handle-affinity routing.
  """

  use Supervisor

  alias Zigris.{Application, Session, Wire}

  @type pool_ref :: {:zigris_pool, pid(), :ets.tid(), pos_integer(), :atomics.atomics_ref()}

  defmodule Registrar do
    @moduledoc false
    use GenServer

    def start_link(arg), do: GenServer.start_link(__MODULE__, arg)

    @impl true
    def init({name, pool_ref}) do
      Process.flag(:trap_exit, true)
      :ets.insert(Application.named_pools_table(), {name, pool_ref})
      {:ok, {name, pool_ref}}
    end

    @impl true
    def terminate(_reason, {name, pool_ref}) do
      table = Application.named_pools_table()

      if :ets.whereis(table) != :undefined do
        :ets.delete_object(table, {name, pool_ref})
      end

      :ok
    end
  end

  @doc """
  Starts a supervised pool of `size` isolated worker sessions and returns
  `{:ok, pool_ref}` for explicit handle-based calls.
  """
  @spec start_link(keyword()) :: {:ok, pool_ref()} | {:error, term()}
  def start_link(opts) when is_list(opts) do
    size = Keyword.get(opts, :size, default_pool_size())

    if not is_integer(size) or size < 1 do
      {:error, {:invalid_pool_size, size}}
    else
      {sup_opts, worker_opts} = Keyword.split(opts, [:name, :size])
      reg_name = Keyword.get(sup_opts, :name)

      if is_atom(reg_name) and not is_nil(reg_name) do
        ensure_application_started!()
      end

      case Supervisor.start_link(
             __MODULE__,
             {size, reg_name, worker_opts},
             Keyword.take(sup_opts, [:name])
           ) do
        {:ok, sup_pid} ->
          {:ok, build_pool_ref(sup_pid, size, reg_name)}

        {:error, _} = err ->
          err
      end
    end
  end

  @doc """
  OTP-Supervisor-compliant entry point returning `{:ok, sup_pid}` and registering
  the pool under `opts[:name]` in the wait-free named pool table.
  """
  @spec start_supervised(keyword()) :: Supervisor.on_start()
  def start_supervised(opts) when is_list(opts) do
    size = Keyword.get(opts, :size, default_pool_size())

    if not is_integer(size) or size < 1 do
      {:error, {:invalid_pool_size, size}}
    else
      ensure_application_started!()
      {sup_opts, worker_opts} = Keyword.split(opts, [:name, :size])
      reg_name = Keyword.get(sup_opts, :name)

      Supervisor.start_link(
        __MODULE__,
        {size, reg_name, worker_opts},
        Keyword.take(sup_opts, [:name])
      )
    end
  end

  @doc """
  Looks up a registered named pool (O(1) wait-free ETS lookup).
  """
  @spec whereis(atom()) :: {:ok, pool_ref()} | :error
  def whereis(name) when is_atom(name) do
    table = Application.named_pools_table()

    if :ets.whereis(table) == :undefined do
      :error
    else
      case :ets.lookup(table, name) do
        [{^name, {:zigris_pool, sup_pid, _, _, _} = pool_ref}] ->
          if Process.alive?(sup_pid), do: {:ok, pool_ref}, else: :error

        _ ->
          :error
      end
    end
  end

  @doc """
  Stops a worker pool (by `pool_ref` or registered module name) cleanly.
  """
  @spec stop(pool_ref() | atom()) :: :ok
  def stop({:zigris_pool, sup_pid, _slot_table, _size, _counter}) do
    safe_stop_sup(sup_pid)
  end

  def stop(name) when is_atom(name) do
    case whereis(name) do
      {:ok, {:zigris_pool, sup_pid, _, _, _}} ->
        if Process.whereis(Zigris.DefaultPoolSupervisor) do
          case DynamicSupervisor.terminate_child(Zigris.DefaultPoolSupervisor, sup_pid) do
            :ok -> :ok
            {:error, :not_found} -> safe_stop_sup(sup_pid)
          end
        else
          safe_stop_sup(sup_pid)
        end

      :error ->
        :ok
    end
  end

  defp safe_stop_sup(sup_pid) do
    try do
      Supervisor.stop(sup_pid, :normal)
    catch
      :exit, {:noproc, _} -> :ok
      :exit, {:normal, _} -> :ok
      :exit, {:shutdown, _} -> :ok
    end
  end

  @doc """
  Dispatches a function call to the default supervised pool for `mod`, automatically
  routing calls containing a `%Zigris.Handle{}` directly to the owning worker PID
  and lazily starting a supervised pool on first call when not already in a supervision tree.
  """
  @spec call_default(atom(), (-> keyword()), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:error, term()}
  def call_default(mod, runtime_opts_fun, fn_name, args, opts \\ [])
      when is_atom(mod) and is_function(runtime_opts_fun, 0) do
    normalize_typed(call_default_typed(mod, runtime_opts_fun, fn_name, args, opts))
  end

  @doc false
  @spec call_default_typed(atom(), (-> keyword()), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:zig_error, term()} | {:infra_error, term()}
  def call_default_typed(mod, runtime_opts_fun, fn_name, args, opts \\ [])
      when is_atom(mod) and is_function(runtime_opts_fun, 0) do
    case resolve_handle_affinity(args) do
      {:handle_worker, worker_pid} ->
        case whereis(mod) do
          {:ok, {:zigris_pool, _, slot_table, size, _}} ->
            case check_pool_membership(slot_table, size, worker_pid) do
              :ok -> Session.call_typed(worker_pid, fn_name, args, opts)
              {:error, reason} -> {:infra_error, reason}
            end

          :error ->
            if node(worker_pid) == node() and not Process.alive?(worker_pid) do
              {:infra_error, :stale_handle}
            else
              {:infra_error, :wrong_worker_handle}
            end
        end

      {:error, reason} ->
        {:infra_error, reason}

      :none ->
        case ensure_default_pool(mod, runtime_opts_fun) do
          {:ok, pool_ref} -> call_typed(pool_ref, fn_name, args, opts)
          {:error, reason} -> {:infra_error, reason}
        end
    end
  end

  @doc """
  Returns aggregated stats for a registered default module pool.
  """
  @spec stats_default(atom(), (-> keyword())) :: {:ok, map()} | {:error, term()}
  def stats_default(mod, runtime_opts_fun) when is_atom(mod) do
    case ensure_default_pool(mod, runtime_opts_fun) do
      {:ok, pool_ref} -> stats(pool_ref)
      {:error, _} = err -> err
    end
  end

  @doc """
  Dispatches a function call to the next live worker in the pool (O(1) lock-free).
  """
  @spec call(pool_ref(), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:error, term()}
  def call(pool_ref, fn_name, args, opts \\ []) do
    normalize_typed(call_typed(pool_ref, fn_name, args, opts))
  end

  @doc false
  @spec call_typed(pool_ref(), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:zig_error, term()} | {:infra_error, term()}
  def call_typed({:zigris_pool, _sup_pid, slot_table, size, counter}, fn_name, args, opts \\ []) do
    case resolve_handle_affinity(args) do
      {:handle_worker, worker_pid} ->
        case check_pool_membership(slot_table, size, worker_pid) do
          :ok -> Session.call_typed(worker_pid, fn_name, args, opts)
          {:error, reason} -> {:infra_error, reason}
        end

      {:error, reason} ->
        {:infra_error, reason}

      :none ->
        idx = rem(:atomics.add_get(counter, 1, 1), size)
        dispatch_with_retry_typed(slot_table, idx, size, fn_name, args, opts, 2)
    end
  end

  @doc """
  Returns aggregated runtime statistics across all live workers in the pool.
  """
  @spec stats(pool_ref() | atom()) :: {:ok, map()} | {:error, term()}
  def stats(name) when is_atom(name) do
    case whereis(name) do
      {:ok, pool_ref} -> stats(pool_ref)
      :error -> {:error, :pool_unavailable}
    end
  end

  def stats({:zigris_pool, _sup_pid, slot_table, size, _counter}) do
    per_worker =
      for idx <- 0..(size - 1) do
        case lookup_slot(slot_table, idx) do
          {:ok, pid} ->
            try do
              case Session.stats(pid) do
                {:ok, m} when is_map(m) -> {:ok, m}
                {:error, reason} -> {:error, {:worker_stats_failed, idx, reason}}
                other -> {:error, {:worker_stats_failed, idx, other}}
              end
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

  @doc """
  Queries a live worker in the pool for its runtime `%Zigris.Manifest{}`.
  """
  @spec describe(pool_ref() | atom()) :: {:ok, Zigris.Manifest.t()} | {:error, term()}
  def describe(name) when is_atom(name) do
    case whereis(name) do
      {:ok, pool_ref} -> describe(pool_ref)
      :error -> {:error, :pool_unavailable}
    end
  end

  def describe({:zigris_pool, _sup_pid, slot_table, size, _counter}) do
    Enum.find_value(0..(size - 1), {:error, :pool_unavailable}, fn idx ->
      case lookup_slot(slot_table, idx) do
        {:ok, pid} ->
          try do
            Session.describe(pid)
          catch
            :exit, _ -> nil
          end

        :error ->
          nil
      end
    end)
  end

  @impl true
  def init({size, reg_name, worker_opts}) do
    # Owned by this Supervisor: automatically cleaned up when the pool stops
    slot_table = :ets.new(:zigris_pool_slots, [:set, :public, read_concurrency: true])
    counter = :atomics.new(1, signed: false)

    workers =
      for i <- 0..(size - 1) do
        child_opts = Keyword.put(worker_opts, :pool_slot, {slot_table, i})
        Supervisor.child_spec({Session, child_opts}, id: {:zigris_worker, i})
      end

    children =
      if is_atom(reg_name) and not is_nil(reg_name) do
        pool_ref = {:zigris_pool, self(), slot_table, size, counter}

        workers ++
          [Supervisor.child_spec({Registrar, {reg_name, pool_ref}}, id: :zigris_pool_registrar)]
      else
        workers
      end

    Supervisor.init(children, strategy: :one_for_one, max_restarts: size * 5, max_seconds: 10)
  end

  defp ensure_default_pool(mod, runtime_opts_fun) do
    case whereis(mod) do
      {:ok, pool_ref} ->
        {:ok, pool_ref}

      :error ->
        ensure_application_started!()

        :global.trans(
          {{:zigris_lazy_pool, mod}, self()},
          fn ->
            case whereis(mod) do
              {:ok, pool_ref} ->
                {:ok, pool_ref}

              :error ->
                case normalize_runtime_opts(runtime_opts_fun.()) do
                  {:ok, resolved_opts} ->
                    opts = Keyword.put(resolved_opts, :name, mod)

                    spec = %{
                      id: mod,
                      start: {__MODULE__, :start_supervised, [opts]},
                      type: :supervisor,
                      restart: :transient
                    }

                    case DynamicSupervisor.start_child(Zigris.DefaultPoolSupervisor, spec) do
                      {:ok, _sup_pid} ->
                        case whereis(mod) do
                          {:ok, pool_ref} -> {:ok, pool_ref}
                          :error -> {:error, :pool_registration_failed}
                        end

                      {:error, {:already_started, _}} ->
                        whereis(mod) |> normalize_whereis()

                      {:error, _} = err ->
                        err
                    end

                  {:error, _} = err ->
                    err
                end
            end
          end,
          [node()]
        )
    end
  end

  defp normalize_runtime_opts({:ok, opts}) when is_list(opts), do: {:ok, opts}
  defp normalize_runtime_opts({:error, _} = err), do: err
  defp normalize_runtime_opts(opts) when is_list(opts), do: {:ok, opts}

  defp normalize_whereis({:ok, _} = ok), do: ok
  defp normalize_whereis(:error), do: {:error, :pool_unavailable}

  defp ensure_application_started! do
    if :ets.whereis(Application.named_pools_table()) == :undefined or
         Process.whereis(Zigris.DefaultPoolSupervisor) == nil do
      {:ok, _} = Elixir.Application.ensure_all_started(:zigris)
    end

    :ok
  end

  defp build_pool_ref(sup_pid, size, reg_name) do
    named_ref =
      if is_atom(reg_name) and not is_nil(reg_name) do
        whereis(reg_name)
      else
        :error
      end

    case named_ref do
      {:ok, pool_ref} ->
        pool_ref

      _ ->
        {_, first_pid, :worker, _} =
          sup_pid
          |> Supervisor.which_children()
          |> Enum.find(fn {id, _, _, _} -> match?({:zigris_worker, _}, id) end)

        {:ok, slot_table} = Session.pool_table(first_pid)
        counter = :atomics.new(1, signed: false)
        {:zigris_pool, sup_pid, slot_table, size, counter}
    end
  end

  defp resolve_handle_affinity(args) do
    case Wire.collect_handles(args) do
      [] ->
        :none

      handles ->
        workers = handles |> Enum.map(& &1.worker) |> Enum.uniq()

        case workers do
          [single_pid] when is_pid(single_pid) -> {:handle_worker, single_pid}
          [_non_pid] -> {:error, :invalid_handle}
          [_ | _] -> {:error, :cross_worker_handles}
        end
    end
  end

  defp check_pool_membership(slot_table, size, worker_pid) do
    cond do
      node(worker_pid) != node() -> {:error, :wrong_worker_handle}
      worker_in_pool?(slot_table, size, worker_pid) -> :ok
      not Process.alive?(worker_pid) -> {:error, :stale_handle}
      true -> {:error, :wrong_worker_handle}
    end
  end

  defp worker_in_pool?(slot_table, size, worker_pid) do
    Enum.any?(0..(size - 1), fn idx ->
      lookup_slot(slot_table, idx) == {:ok, worker_pid}
    end)
  end

  defp default_pool_size do
    min(max(System.schedulers_online(), 2), 8)
  end

  defp normalize_typed({:ok, _} = ok), do: ok
  defp normalize_typed({:zig_error, reason}), do: {:error, reason}
  defp normalize_typed({:infra_error, reason}), do: {:error, reason}

  defp dispatch_with_retry_typed(slot_table, idx, size, fn_name, args, opts, retries) do
    case lookup_slot(slot_table, idx) do
      {:ok, worker} ->
        case Session.call_typed(worker, fn_name, args, opts) do
          {:infra_error, :worker_not_running} when retries > 0 ->
            Process.sleep(5)

            dispatch_with_retry_typed(
              slot_table,
              rem(idx + 1, size),
              size,
              fn_name,
              args,
              opts,
              retries - 1
            )

          other ->
            other
        end

      :error when retries > 0 ->
        Process.sleep(5)

        dispatch_with_retry_typed(
          slot_table,
          rem(idx + 1, size),
          size,
          fn_name,
          args,
          opts,
          retries - 1
        )

      :error ->
        {:infra_error, :pool_unavailable}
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

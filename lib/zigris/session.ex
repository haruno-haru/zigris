defmodule Zigris.Session do
  @moduledoc """
  Isolated single-worker GenServer managing an OS Zigris worker process.

  Capabilities:
  - SHA-256 binary provenance re-verification on initial start and every respawn.
  - Policy capability gate plus Linux Landlock `:kernel` sandbox handshake verification.
  - Serialized single-worker wire framing with O(N) chunked frame assembly.
  - Full-duplex bidirectional RPC: caller-side streaming `EVENT` callbacks (`ctx.emit`)
    and Task-isolated synchronous reverse `CALLBACK_CALL` (`ctx.callElixir`) with
    direct and indirect (`$callers`) re-entrant deadlock detection.
  - Two-phase zero-copy `ShmBuf` / `DMA-BUF` transfer over authenticated `AF_UNIX`
    `SCM_RIGHTS` sideband (`SO_PEERCRED` / `LOCAL_PEERPID`).
  - Cooperative `CANCEL` + hard `SIGKILL` timeout enforcement and circuit breaker.
  """

  use GenServer
  require Logger

  alias Zigris.{Application, Crash, Handle, Manifest, Policy, ShmNif, Wire}

  @default_call_timeout 5_000
  @default_max_crashes {5, 60_000}
  @crash_exit_grace_ms 150
  @max_u32 0xFFFF_FFFF

  @frame_hello_ack Wire.frame_hello_ack()
  @frame_reply_ok Wire.frame_reply_ok()
  @frame_reply_err Wire.frame_reply_err()
  @frame_event Wire.frame_event()
  @frame_callback_call Wire.frame_callback_call()
  @frame_crash Wire.frame_crash()

  @builtin_error_atoms MapSet.new([
                         :invalid_frame_header,
                         :invalid_wire_data,
                         :truncated_wire_data,
                         :trailing_wire_bytes,
                         :unknown_frame_type,
                         :unsupported_frame_type,
                         :unknown_function,
                         :stale_handle,
                         :invalid_handle_type,
                         :out_of_memory,
                         :frame_too_large,
                         :frame_queue_overflow,
                         :callback_failed,
                         :cancelled,
                         :shm_sideband_unavailable,
                         :fd_recv_failed,
                         :fd_send_failed,
                         :mmap_failed,
                         :memfd_seal_failed,
                         :too_many_shm_buffers,
                         :invalid_shm_out,
                         :access_denied,
                         :permission_denied,
                         :invalid_tensor_shape
                       ])

  defstruct [
    :binary_path,
    :expected_sha256,
    :manifest,
    :host_policy,
    :fn_by_name,
    :allowed_errors,
    :uses_shm?,
    :callbacks,
    :pool_slot,
    :pool_table,
    :port,
    :os_pid,
    :sideband,
    :sandbox_status,
    :session_gen,
    :next_req_id,
    :rx_chunks,
    :rx_bytes,
    :rx_needed,
    :in_flight,
    :wait_queue,
    :pending_crash,
    :crash_grace_timer,
    :active_cb_tasks,
    :cb_monitors,
    :handle_owners,
    :handle_to_owner,
    :owner_monitors,
    :crash_timestamps,
    :max_crashes,
    :call_timeout_ms
  ]

  @doc """
  Starts an isolated `Zigris.Session` GenServer backed by a dedicated OS worker process.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) when is_list(opts) do
    {gen_opts, worker_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, worker_opts, gen_opts)
  end

  @doc """
  Stops the worker session cleanly, terminating its OS worker process.
  """
  @spec stop(GenServer.server()) :: :ok
  def stop(server), do: GenServer.stop(server, :normal)

  @doc false
  @spec session_process?(term()) :: boolean()
  def session_process?(target) do
    pid =
      case target do
        p when is_pid(p) -> p
        a when is_atom(a) -> Process.whereis(a)
        {:via, _, _} = v -> GenServer.whereis(v)
        {:global, _} = g -> GenServer.whereis(g)
        _ -> nil
      end

    table = Application.sessions_table()

    is_pid(pid) and :ets.whereis(table) != :undefined and :ets.member(table, pid)
  end

  @doc false
  @spec pool_table(GenServer.server()) :: {:ok, :ets.tid() | nil}
  def pool_table(server), do: GenServer.call(server, :__pool_table__, 5_000)

  @doc """
  Invokes an exported Zig function on the session, returning `{:ok, value} | {:error, reason}`.
  """
  @spec call(GenServer.server(), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:error, term()}
  def call(server, fn_name, args, opts \\ []) do
    case call_typed(server, fn_name, args, opts) do
      {:ok, _} = ok -> ok
      {:zig_error, reason} -> {:error, reason}
      {:infra_error, reason} -> {:error, reason}
    end
  end

  @doc false
  @spec call_typed(GenServer.server(), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:zig_error, term()} | {:infra_error, term()}
  def call_typed(server, fn_name, args, opts \\ []) do
    req_timeout = Keyword.get(opts, :timeout)
    on_event = Keyword.get(opts, :on_event)

    cond do
      not valid_req_timeout?(req_timeout) ->
        {:infra_error, {:invalid_timeout, req_timeout}}

      on_event != nil and not is_function(on_event, 2) ->
        {:infra_error, {:invalid_on_event, on_event}}

      true ->
        callers = [self() | List.wrap(Process.get(:"$callers"))]

        gen_timeout =
          case req_timeout do
            :infinity -> :infinity
            ms when is_integer(ms) and ms > 0 -> ms + 2_000
            nil -> :infinity
          end

        raw =
          try do
            if is_function(on_event, 2) do
              call_with_event_callback(
                server,
                to_string(fn_name),
                args,
                callers,
                req_timeout,
                gen_timeout,
                on_event
              )
            else
              GenServer.call(
                server,
                {:rpc_call, to_string(fn_name), args, self(), callers, req_timeout},
                gen_timeout
              )
            end
          catch
            :exit, {:timeout, _} -> {:infra_error, {:call_timeout, req_timeout}}
            :exit, {:noproc, _} -> {:infra_error, :worker_not_running}
            :exit, {reason, _} -> {:infra_error, {:worker_exited, reason}}
          end

        case raw do
          {:ok, _} = ok -> ok
          {:zig_error, _} = zerr -> zerr
          {:infra_error, _} = ierr -> ierr
          {:error, reason} -> {:infra_error, reason}
        end
    end
  end

  defp valid_req_timeout?(nil), do: true
  defp valid_req_timeout?(:infinity), do: true
  defp valid_req_timeout?(ms) when is_integer(ms) and ms > 0, do: true
  defp valid_req_timeout?(_), do: false

  defp call_with_event_callback(
         server,
         fn_name,
         args,
         callers,
         req_timeout,
         gen_timeout,
         on_event
       ) do
    target =
      case server do
        p when is_pid(p) -> p
        {name, node} when is_atom(name) and is_atom(node) -> {name, node}
        other -> GenServer.whereis(other)
      end

    if is_nil(target) do
      exit({:noproc, {__MODULE__, :call, [server]}})
    end

    call_ref = make_ref()
    mref = Process.monitor(target)

    GenServer.cast(
      target,
      {:rpc_call_stream, call_ref, fn_name, args, self(), callers, req_timeout}
    )

    deadline =
      case gen_timeout do
        :infinity -> :infinity
        ms -> System.monotonic_time(:millisecond) + ms
      end

    try do
      receive_stream_loop(target, mref, call_ref, deadline, on_event)
    after
      Process.demonitor(mref, [:flush])
    end
  end

  defp receive_stream_loop(target, mref, call_ref, deadline, on_event) do
    wait_ms =
      case deadline do
        :infinity -> :infinity
        d -> max(d - System.monotonic_time(:millisecond), 0)
      end

    receive do
      {:zigris_event, ^call_ref, topic, body} ->
        on_event.(topic, body)
        receive_stream_loop(target, mref, call_ref, deadline, on_event)

      {:zigris_reply, ^call_ref, reply} ->
        reply

      {:DOWN, ^mref, :process, _monitored, reason} ->
        exit({reason, {__MODULE__, :call, [target]}})
    after
      wait_ms ->
        exit({:timeout, {__MODULE__, :call, [target]}})
    end
  end

  @doc """
  Releases an opaque `%Zigris.Handle{}` on its owning worker session.
  """
  @spec drop_handle(Handle.t()) :: :ok | {:error, term()}
  def drop_handle(%Handle{worker: worker} = handle) when is_pid(worker) do
    drop_handle(worker, handle)
  end

  @doc """
  Releases an opaque `%Zigris.Handle{}` on `server`.
  """
  @spec drop_handle(GenServer.server(), Handle.t()) :: :ok | {:error, term()}
  def drop_handle(server, %Handle{} = handle) do
    callers = [self() | List.wrap(Process.get(:"$callers"))]
    GenServer.call(server, {:drop_handle, handle, callers}, @default_call_timeout + 1_000)
  end

  @doc """
  Returns live runtime metrics (active handles, total calls, arena peak, sandbox and SHM status).
  """
  @spec stats(GenServer.server()) :: {:ok, map()} | {:error, term()}
  def stats(server) do
    callers = [self() | List.wrap(Process.get(:"$callers"))]
    GenServer.call(server, {:sys_stats, callers}, @default_call_timeout + 1_000)
  end

  @doc """
  Fetches the live `%Zigris.Manifest{}` directly from the running worker process.
  """
  @spec describe(GenServer.server()) :: {:ok, Manifest.t()} | {:error, term()}
  def describe(server) do
    callers = [self() | List.wrap(Process.get(:"$callers"))]
    GenServer.call(server, {:sys_describe, callers}, @default_call_timeout + 1_000)
  end

  # -- GenServer callbacks --

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)

    pool_slot =
      case Keyword.get(opts, :pool_slot) do
        {tid, slot_idx} when is_integer(slot_idx) -> {tid, slot_idx}
        _ -> nil
      end

    pool_table =
      case pool_slot do
        {tid, _} -> tid
        nil -> nil
      end

    binary_path = Keyword.fetch!(opts, :binary_path)
    manifest = Keyword.fetch!(opts, :manifest)
    expected_sha256 = Keyword.get(opts, :expected_sha256)

    with {:ok, host_policy} <- Policy.normalize(Keyword.get(opts, :policy, :pure)),
         :ok <- Policy.check_allowed(host_policy, manifest.policy),
         limits = Keyword.merge(host_policy.limits, Keyword.get(opts, :limits, [])),
         {:ok, max_crashes} <-
           normalize_max_crashes(Keyword.get(limits, :max_crashes, @default_max_crashes)),
         {:ok, callbacks} <- normalize_callbacks(Keyword.get(opts, :callbacks, %{})),
         raw_timeout =
           Keyword.get(opts, :timeout) ||
             Keyword.get(limits, :call_timeout_ms, @default_call_timeout),
         {:ok, call_timeout_ms} <- normalize_call_timeout(raw_timeout) do
      struct_map = Wire.normalize_struct_map(Keyword.get(opts, :structs))
      compiled_fns = Enum.map(manifest.functions, &Wire.compile_fn_spec(&1, struct_map))
      fn_by_name = Map.new(compiled_fns, &{&1.name, &1})
      uses_shm? = Enum.any?(compiled_fns, & &1.uses_shm?)

      allowed_errors =
        Enum.reduce(compiled_fns, @builtin_error_atoms, fn f, acc ->
          MapSet.union(acc, f.declared_errors)
        end)

      state = %__MODULE__{
        binary_path: binary_path,
        expected_sha256: expected_sha256,
        manifest: manifest,
        host_policy: host_policy,
        fn_by_name: fn_by_name,
        allowed_errors: allowed_errors,
        uses_shm?: uses_shm?,
        callbacks: callbacks,
        pool_slot: pool_slot,
        pool_table: pool_table,
        port: nil,
        os_pid: nil,
        sideband: nil,
        sandbox_status: :none,
        session_gen: 0,
        next_req_id: 1,
        rx_chunks: [],
        rx_bytes: 0,
        rx_needed: nil,
        in_flight: nil,
        wait_queue: :queue.new(),
        pending_crash: nil,
        crash_grace_timer: nil,
        active_cb_tasks: %{},
        cb_monitors: %{},
        handle_owners: %{},
        handle_to_owner: %{},
        owner_monitors: %{},
        crash_timestamps: [],
        max_crashes: max_crashes,
        call_timeout_ms: call_timeout_ms
      }

      case spawn_and_handshake(state) do
        {:ok, ready_state} ->
          register_session!()

          case pool_slot do
            {tid, slot_idx} -> :ets.insert(tid, {slot_idx, self()})
            nil -> :ok
          end

          {:ok, ready_state}

        {:error, reason} ->
          {:stop, reason}
      end
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  defp normalize_call_timeout(:infinity), do: {:ok, :infinity}
  defp normalize_call_timeout(ms) when is_integer(ms) and ms > 0, do: {:ok, ms}
  defp normalize_call_timeout(other), do: {:error, {:invalid_timeout, other}}

  defp register_session! do
    table = Application.sessions_table()

    if :ets.whereis(table) == :undefined do
      _ = Elixir.Application.ensure_all_started(:zigris)
    end

    if :ets.whereis(table) != :undefined do
      :ets.insert(table, {self(), true})
    end

    :ok
  end

  defp unregister_session(pool_slot) do
    table = Application.sessions_table()

    if :ets.whereis(table) != :undefined do
      :ets.delete(table, self())
    end

    case pool_slot do
      {tid, slot_idx} ->
        try do
          :ets.delete_object(tid, {slot_idx, self()})
        rescue
          ArgumentError -> :ok
        end

      nil ->
        :ok
    end

    :ok
  end

  @impl true
  def handle_call(:__pool_table__, _from, state) do
    {:reply, {:ok, state.pool_table}, state}
  end

  def handle_call({:rpc_call, fn_name, args, caller_pid, callers, req_timeout}, from, state) do
    if reentrant_caller?(callers, state.active_cb_tasks) do
      {:reply, {:error, :reentrant_deadlock}, state}
    else
      req = {:rpc_call, fn_name, args, caller_pid, nil, req_timeout, {:gen, from}}
      {:noreply, enqueue_or_dispatch(req, state)}
    end
  end

  def handle_call({:drop_handle, %Handle{} = h, callers}, from, state) do
    if reentrant_caller?(callers, state.active_cb_tasks) do
      {:reply, {:error, :reentrant_deadlock}, state}
    else
      req = {:drop_handle, h, {:gen, from}}
      {:noreply, enqueue_or_dispatch(req, state)}
    end
  end

  def handle_call({:sys_stats, callers}, from, state) do
    if reentrant_caller?(callers, state.active_cb_tasks) do
      {:reply, {:error, :reentrant_deadlock}, state}
    else
      req = {:sys_stats, {:gen, from}}
      {:noreply, enqueue_or_dispatch(req, state)}
    end
  end

  def handle_call({:sys_describe, callers}, from, state) do
    if reentrant_caller?(callers, state.active_cb_tasks) do
      {:reply, {:error, :reentrant_deadlock}, state}
    else
      req = {:sys_describe, {:gen, from}}
      {:noreply, enqueue_or_dispatch(req, state)}
    end
  end

  @impl true
  def handle_cast(
        {:rpc_call_stream, call_ref, fn_name, args, caller_pid, callers, req_timeout},
        state
      ) do
    if reentrant_caller?(callers, state.active_cb_tasks) do
      send(caller_pid, {:zigris_reply, call_ref, {:error, :reentrant_deadlock}})
      {:noreply, state}
    else
      req =
        {:rpc_call, fn_name, args, caller_pid, call_ref, req_timeout,
         {:stream, caller_pid, call_ref}}

      {:noreply, enqueue_or_dispatch(req, state)}
    end
  end

  @impl true
  def handle_info({port, {:data, chunk}}, %{port: port} = state) do
    orig_gen = state.session_gen

    case ingest_rx_chunk(state, chunk) do
      {:ok, frames, state} ->
        state =
          Enum.reduce_while(frames, state, fn frame, acc ->
            if acc.session_gen == orig_gen and acc.port == port do
              {:cont, handle_frame(frame, acc)}
            else
              {:halt, acc}
            end
          end)

        {:noreply, state}

      {:error, reason} ->
        crash = %Crash{
          reason: :eof,
          message: "Wire protocol violation: #{inspect(reason)}"
        }

        {:noreply, handle_worker_death(state, crash, force_kill?: true)}
    end
  end

  def handle_info({port, {:exit_status, status}}, %{port: port} = state) do
    crash =
      case state.pending_crash do
        %Crash{} = c -> %{c | exit_status: status}
        nil -> crash_from_exit_status(status)
      end

    # OS process has already exited and been reaped: skip kill -9 to avoid PID-reuse race
    {:noreply, handle_worker_death(state, crash, already_exited?: true)}
  end

  def handle_info({:call_timeout, req_id}, state) do
    case state.in_flight do
      %{req_id: ^req_id} = entry ->
        if state.port != nil do
          {:ok, cancel_frame} = Wire.encode_frame(Wire.frame_cancel(), req_id, <<>>)
          _ = safe_port_command(state.port, cancel_frame)
        end

        fn_name =
          case entry do
            %{fn_spec: %{name: name}} -> name
            _ -> nil
          end

        crash = %Crash{
          reason: :timeout_killed,
          req_id: req_id,
          function: fn_name,
          timeout_ms: Map.get(entry, :timeout_ms),
          message: "Worker killed after call timed out (req_id=#{req_id})"
        }

        {:noreply, handle_worker_death(state, crash, force_kill?: true)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:crash_exit_grace, session_gen}, %{session_gen: session_gen} = state) do
    case state.pending_crash do
      %Crash{} = crash -> {:noreply, handle_worker_death(state, crash, force_kill?: true)}
      nil -> {:noreply, state}
    end
  end

  def handle_info({:cb_task_done, task_pid, session_gen, cb_id, result}, state) do
    state = cleanup_cb_task(state, task_pid)

    if state.session_gen == session_gen and state.port != nil do
      reply_payload =
        case result do
          {:ok, encoded_bin} -> [<<0>>, encoded_bin]
          {:error, _} -> <<1>>
        end

      frame_to_send =
        case Wire.encode_frame(Wire.frame_callback_reply(), cb_id, reply_payload) do
          {:ok, frame} ->
            frame

          {:error, _} ->
            {:ok, err_frame} = Wire.encode_frame(Wire.frame_callback_reply(), cb_id, <<1>>)
            err_frame
        end

      _ = safe_port_command(state.port, frame_to_send)
    end

    {:noreply, state}
  end

  def handle_info({:EXIT, port, _reason}, %{port: port} = state) do
    {:noreply, state}
  end

  def handle_info({:DOWN, ref, :process, pid, _reason}, state) do
    cond do
      # Callback Task exited before sending :cb_task_done (including :normal early exit):
      # always send error CALLBACK_REPLY so Zig does not wedge waiting for a reply.
      Map.has_key?(state.cb_monitors, ref) ->
        {cb_info, cb_monitors} = Map.pop(state.cb_monitors, ref)
        active_cb_tasks = Map.delete(state.active_cb_tasks, pid)
        state = %{state | cb_monitors: cb_monitors, active_cb_tasks: active_cb_tasks}

        if state.session_gen == cb_info.session_gen and state.port != nil do
          {:ok, frame} = Wire.encode_frame(Wire.frame_callback_reply(), cb_info.cb_id, <<1>>)
          _ = safe_port_command(state.port, frame)
        end

        {:noreply, state}

      # Handle owner process exited: enqueue auto-drop for all handles owned by it
      Map.get(state.owner_monitors, pid) == ref ->
        {handles_to_drop, state} = pop_owner_handles(state, pid)

        state =
          Enum.reduce(handles_to_drop, state, fn {id, gen}, acc ->
            enqueue_or_dispatch({:auto_drop_handle, id, gen, acc.session_gen}, acc)
          end)

        {:noreply, state}

      true ->
        {:noreply, state}
    end
  end

  def handle_info(_other, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    unregister_session(state.pool_slot)

    Enum.each(state.cb_monitors, fn {ref, %{pid: cb_pid}} ->
      Process.demonitor(ref, [:flush])
      Process.exit(cb_pid, :kill)
    end)

    # Force-kill if a request is wedged in flight; otherwise close port for graceful EOF exit
    force_kill? = state.in_flight != nil
    terminate_worker(state.port, state.os_pid, state.sideband, force_kill?)
    :ok
  end

  # -- Serialized request queue & dispatch --

  defp reentrant_caller?(callers, active_cb_tasks) do
    map_size(active_cb_tasks) > 0 and Enum.any?(callers, &Map.has_key?(active_cb_tasks, &1))
  end

  defp enqueue_or_dispatch(req, %{in_flight: nil} = state) do
    dispatch_request(req, state)
  end

  defp enqueue_or_dispatch(req, state) do
    %{state | wait_queue: :queue.in(req, state.wait_queue)}
  end

  defp drain_wait_queue(%{in_flight: nil} = state) do
    case :queue.out(state.wait_queue) do
      {{:value, req}, rest} ->
        state = %{state | wait_queue: rest}
        state = dispatch_request(req, state)
        if state.in_flight == nil, do: drain_wait_queue(state), else: state

      {:empty, _} ->
        state
    end
  end

  defp drain_wait_queue(state), do: state

  defp reply_to({:gen, from}, msg), do: GenServer.reply(from, msg)

  defp reply_to({:stream, caller_pid, call_ref}, msg),
    do: send(caller_pid, {:zigris_reply, call_ref, msg})

  defp reply_to(:noreply, _msg), do: :ok

  defp dispatch_request(
         {:rpc_call, fn_name, args, caller_pid, event_ref, req_timeout, target},
         state
       ) do
    case Map.fetch(state.fn_by_name, fn_name) do
      :error ->
        reply_to(target, {:error, {:unknown_function, fn_name}})
        state

      {:ok, fn_spec} ->
        case ensure_running(state) do
          {:error, reason, state} ->
            reply_to(target, {:error, reason})
            state

          {:ok, state} ->
            ctx = %{
              worker: self(),
              session_gen: state.session_gen,
              sideband: state.sideband
            }

            case Wire.encode_args_deferred(fn_spec.arg_types, args, ctx) do
              {:error, reason} ->
                reply_to(target, {:error, reason})
                state

              {:ok, encoded_args, pending_fds} ->
                req_id = state.next_req_id
                payload = [<<fn_spec.id::16-little>>, encoded_args]

                try do
                  case Wire.encode_frame(Wire.frame_call(), req_id, payload) do
                    {:error, reason} ->
                      reply_to(target, {:error, reason})
                      state

                    {:ok, frame} ->
                      case Wire.commit_pending_fds(state.sideband, pending_fds) do
                        :ok ->
                          case safe_port_command(state.port, frame) do
                            :ok ->
                              eff_timeout = req_timeout || state.call_timeout_ms
                              timer_ref = start_call_timer(req_id, eff_timeout)

                              entry = %{
                                kind: :call,
                                reply_to: target,
                                caller_pid: caller_pid,
                                event_ref: event_ref,
                                fn_spec: fn_spec,
                                req_id: req_id,
                                timeout_ms: eff_timeout,
                                timer_ref: timer_ref
                              }

                              %{state | next_req_id: bump_req_id(req_id), in_flight: entry}

                            {:error, :port_closed} ->
                              crash = %Crash{
                                reason: :eof,
                                function: fn_spec.name,
                                message: "Worker port closed while sending request"
                              }

                              state = handle_worker_death(state, crash, force_kill?: true)
                              reply_to(target, {:error, crash})
                              state
                          end

                        {:error, reason, sent_any?} ->
                          if sent_any? or state.sideband != nil do
                            # Sideband error may leave the Unix socket broken or desynced -> respawn clean worker
                            crash = %Crash{
                              reason: :eof,
                              function: fn_spec.name,
                              message: "Sideband FD transfer failed: #{inspect(reason)}"
                            }

                            state = handle_worker_death(state, crash, force_kill?: true)
                            reply_to(target, {:error, reason})
                            state
                          else
                            reply_to(target, {:error, reason})
                            state
                          end
                      end
                  end
                after
                  Wire.release_pending_fds(pending_fds)
                end
            end
        end
    end
  end

  defp dispatch_request({:drop_handle, %Handle{} = h, target}, state) do
    cond do
      h.worker != self() ->
        reply_to(target, {:error, :wrong_worker_handle})
        state

      h.session_gen != state.session_gen or is_nil(state.port) ->
        reply_to(target, {:error, :stale_handle})
        state

      true ->
        req_id = state.next_req_id
        payload = <<h.id::32-little, h.generation::32-little>>
        {:ok, frame} = Wire.encode_frame(Wire.frame_drop_handle(), req_id, payload)

        case safe_port_command(state.port, frame) do
          :ok ->
            state = untrack_handle(state, {h.id, h.generation})
            timer_ref = start_call_timer(req_id, @default_call_timeout)
            entry = %{kind: :drop_handle, reply_to: target, req_id: req_id, timer_ref: timer_ref}
            %{state | next_req_id: bump_req_id(req_id), in_flight: entry}

          {:error, _} ->
            crash = %Crash{reason: :eof, message: "Worker port closed while dropping handle"}
            state = handle_worker_death(state, crash, force_kill?: true)
            reply_to(target, {:error, :stale_handle})
            state
        end
    end
  end

  defp dispatch_request({:auto_drop_handle, id, gen, orig_session_gen}, state) do
    if state.port != nil and state.session_gen == orig_session_gen do
      req_id = state.next_req_id

      {:ok, frame} =
        Wire.encode_frame(Wire.frame_drop_handle(), req_id, <<id::32-little, gen::32-little>>)

      case safe_port_command(state.port, frame) do
        :ok ->
          timer_ref = start_call_timer(req_id, @default_call_timeout)
          entry = %{kind: :drop_handle, reply_to: :noreply, req_id: req_id, timer_ref: timer_ref}
          %{state | next_req_id: bump_req_id(req_id), in_flight: entry}

        {:error, _} ->
          crash = %Crash{reason: :eof, message: "Worker port closed during handle auto-drop"}
          handle_worker_death(state, crash, force_kill?: true)
      end
    else
      state
    end
  end

  defp dispatch_request({:sys_stats, target}, state) do
    case ensure_running(state) do
      {:error, reason, state} ->
        reply_to(target, {:error, reason})
        state

      {:ok, state} ->
        req_id = state.next_req_id
        {:ok, frame} = Wire.encode_frame(Wire.frame_sys_stats(), req_id, <<>>)

        case safe_port_command(state.port, frame) do
          :ok ->
            timer_ref = start_call_timer(req_id, @default_call_timeout)
            entry = %{kind: :sys_stats, reply_to: target, req_id: req_id, timer_ref: timer_ref}
            %{state | next_req_id: bump_req_id(req_id), in_flight: entry}

          {:error, reason} ->
            crash = %Crash{reason: :eof, message: "Worker port closed while fetching stats"}
            state = handle_worker_death(state, crash, force_kill?: true)
            reply_to(target, {:error, reason})
            state
        end
    end
  end

  defp dispatch_request({:sys_describe, target}, state) do
    case ensure_running(state) do
      {:error, reason, state} ->
        reply_to(target, {:error, reason})
        state

      {:ok, state} ->
        req_id = state.next_req_id
        {:ok, frame} = Wire.encode_frame(Wire.frame_sys_describe(), req_id, <<>>)

        case safe_port_command(state.port, frame) do
          :ok ->
            timer_ref = start_call_timer(req_id, @default_call_timeout)
            entry = %{kind: :sys_describe, reply_to: target, req_id: req_id, timer_ref: timer_ref}
            %{state | next_req_id: bump_req_id(req_id), in_flight: entry}

          {:error, reason} ->
            crash = %Crash{reason: :eof, message: "Worker port closed while fetching manifest"}
            state = handle_worker_death(state, crash, force_kill?: true)
            reply_to(target, {:error, reason})
            state
        end
    end
  end

  # -- O(N) chunked frame assembly (never flattens large payloads until full frame arrives) --

  defp ingest_rx_chunk(state, chunk) do
    chunks = [chunk | state.rx_chunks]
    total = state.rx_bytes + byte_size(chunk)

    cond do
      total < 12 ->
        {:ok, [], %{state | rx_chunks: chunks, rx_bytes: total}}

      is_integer(state.rx_needed) and total < state.rx_needed ->
        {:ok, [], %{state | rx_chunks: chunks, rx_bytes: total}}

      true ->
        case state.rx_needed do
          nil ->
            # Determine frame length from the leading 12 bytes before accumulating large bodies
            flat = chunks |> Enum.reverse() |> IO.iodata_to_binary()

            case Wire.peek_frame_size(flat) do
              {:ok, needed} when byte_size(flat) < needed ->
                {:ok, [],
                 %{state | rx_chunks: [flat], rx_bytes: byte_size(flat), rx_needed: needed}}

              {:ok, _needed} ->
                decode_accumulated(flat, state)

              :more ->
                {:ok, [], %{state | rx_chunks: [flat], rx_bytes: byte_size(flat), rx_needed: nil}}

              {:error, _} = err ->
                err
            end

          _needed ->
            flat = chunks |> Enum.reverse() |> IO.iodata_to_binary()
            decode_accumulated(flat, state)
        end
    end
  end

  defp decode_accumulated(flat, state) do
    case Wire.decode_frames(flat) do
      {:ok, frames, <<>>} ->
        {:ok, frames, %{state | rx_chunks: [], rx_bytes: 0, rx_needed: nil}}

      {:ok, frames, rest} ->
        case Wire.peek_frame_size(rest) do
          {:ok, next_needed} ->
            {:ok, frames,
             %{state | rx_chunks: [rest], rx_bytes: byte_size(rest), rx_needed: next_needed}}

          :more ->
            {:ok, frames, %{state | rx_chunks: [rest], rx_bytes: byte_size(rest), rx_needed: nil}}

          {:error, _} = err ->
            err
        end

      {:error, _} = err ->
        err
    end
  end

  # -- Frame handling --

  defp handle_frame({@frame_crash, _flags, req_id, payload}, state) do
    crash = decode_crash_payload(payload, req_id, state)

    if state.in_flight != nil do
      cancel_timer(Map.get(state.in_flight, :timer_ref))
    end

    cancel_timer(state.crash_grace_timer)

    grace =
      Process.send_after(self(), {:crash_exit_grace, state.session_gen}, @crash_exit_grace_ms)

    %{state | pending_crash: crash, crash_grace_timer: grace}
  end

  defp handle_frame({@frame_event, _flags, req_id, payload}, state) do
    case {payload, state.in_flight} do
      {<<tlen::16-little, topic::binary-size(tlen), body::binary>>,
       %{req_id: ^req_id, caller_pid: caller_pid, event_ref: event_ref}} ->
        if event_ref != nil do
          send(caller_pid, {:zigris_event, event_ref, topic, body})
        else
          send(caller_pid, {:zigris_event, self(), topic, body})
        end

      _ ->
        :ok
    end

    state
  end

  defp handle_frame({@frame_callback_call, _flags, cb_id, payload}, state) do
    case payload do
      <<parent_req_id::32-little, nlen::16-little, name::binary-size(nlen), args_bin::binary>> ->
        dispatch_elixir_callback(cb_id, parent_req_id, name, args_bin, state)

      _ ->
        send_cb_error(state.port, cb_id)
        state
    end
  end

  defp handle_frame({@frame_reply_ok, _flags, req_id, payload}, state) do
    handle_reply_ok(req_id, payload, state)
  end

  defp handle_frame({@frame_reply_err, flags, req_id, payload}, state) do
    handle_reply_err(flags, req_id, payload, state)
  end

  defp handle_frame(_other, state), do: state

  defp send_cb_error(nil, _cb_id), do: :ok

  defp send_cb_error(port, cb_id) do
    {:ok, frame} = Wire.encode_frame(Wire.frame_callback_reply(), cb_id, <<1>>)
    _ = safe_port_command(port, frame)
    :ok
  end

  defp dispatch_elixir_callback(cb_id, parent_req_id, name, args_bin, state) do
    valid_parent? =
      match?(%{kind: :call, req_id: ^parent_req_id}, state.in_flight)

    cond do
      # Bound concurrent callback tasks strictly to 1 per single-threaded worker & valid active call
      not valid_parent? or map_size(state.active_cb_tasks) >= 1 ->
        send_cb_error(state.port, cb_id)
        state

      true ->
        case Map.fetch(state.callbacks, name) do
          :error ->
            send_cb_error(state.port, cb_id)
            state

          {:ok, {ret_type, fun}} ->
            session_pid = self()
            sgen = state.session_gen
            enc_ctx = %{worker: session_pid, session_gen: sgen}

            {task_pid, ref} =
              spawn_monitor(fn ->
                res =
                  try do
                    val = fun.(args_bin)

                    case val do
                      {:error, _} = err -> err
                      {:ok, inner} -> Wire.encode_value(ret_type, inner, enc_ctx)
                      other -> Wire.encode_value(ret_type, other, enc_ctx)
                    end
                  rescue
                    e -> {:error, e}
                  catch
                    kind, reason -> {:error, {kind, reason}}
                  end

                send(session_pid, {:cb_task_done, self(), sgen, cb_id, res})
              end)

            %{
              state
              | active_cb_tasks:
                  Map.put(state.active_cb_tasks, task_pid, %{
                    ref: ref,
                    parent_req_id: parent_req_id
                  }),
                cb_monitors:
                  Map.put(state.cb_monitors, ref, %{
                    cb_id: cb_id,
                    session_gen: sgen,
                    pid: task_pid
                  })
            }
        end
    end
  end

  defp cleanup_cb_task(state, task_pid) do
    case Map.pop(state.active_cb_tasks, task_pid) do
      {nil, _} ->
        state

      {%{ref: ref}, active} ->
        Process.demonitor(ref, [:flush])
        %{state | active_cb_tasks: active, cb_monitors: Map.delete(state.cb_monitors, ref)}
    end
  end

  defp handle_reply_ok(req_id, payload, state) do
    case state.in_flight do
      %{
        kind: :call,
        req_id: ^req_id,
        reply_to: target,
        caller_pid: caller_pid,
        fn_spec: fn_spec,
        timer_ref: tref
      } ->
        cancel_timer(tref)
        ctx = %{worker: self(), session_gen: state.session_gen, sideband: state.sideband}
        state = %{state | in_flight: nil}

        case Wire.decode_return(fn_spec.return_type, payload, ctx) do
          {:ok, value} ->
            state =
              if fn_spec.return_has_handles? do
                track_handles(state, caller_pid, Wire.collect_handles(value))
              else
                state
              end

            reply_to(target, {:ok, value})
            drain_wait_queue(state)

          {:error, reason} ->
            if fn_spec.uses_shm? and state.sideband != nil do
              # Any decode failure on an SHM-capable call may leave unread FDs in sideband -> respawn
              crash = %Crash{
                reason: :eof,
                req_id: req_id,
                function: fn_spec.name,
                message: "Sideband SHM decode failed: #{inspect(reason)}"
              }

              state = handle_worker_death(state, crash, force_kill?: true)
              reply_to(target, {:error, reason})
              state
            else
              reply_to(target, {:error, reason})
              drain_wait_queue(state)
            end
        end

      %{kind: :drop_handle, req_id: ^req_id, reply_to: target, timer_ref: tref} ->
        cancel_timer(tref)
        reply_to(target, :ok)
        drain_wait_queue(%{state | in_flight: nil})

      %{kind: :sys_stats, req_id: ^req_id, reply_to: target, timer_ref: tref} ->
        cancel_timer(tref)

        reply =
          case payload do
            <<active::32-little, calls::64-little, arena_peak::64-little, sb_code::64-little>> ->
              {:ok,
               %{
                 active_handles: active,
                 total_calls: calls,
                 arena_peak_bytes: arena_peak,
                 sandbox: decode_sandbox_status(sb_code),
                 shm_sideband: state.sideband != nil
               }}

            _ ->
              {:error, :invalid_stats_payload}
          end

        reply_to(target, reply)
        drain_wait_queue(%{state | in_flight: nil})

      %{kind: :sys_describe, req_id: ^req_id, reply_to: target, timer_ref: tref} ->
        cancel_timer(tref)
        reply_to(target, Manifest.parse_json(payload))
        drain_wait_queue(%{state | in_flight: nil})

      _ ->
        state
    end
  end

  defp handle_reply_err(flags, req_id, payload, state) do
    case state.in_flight do
      %{kind: :call, req_id: ^req_id, reply_to: target, fn_spec: fn_spec, timer_ref: tref} ->
        cancel_timer(tref)
        fn_allowed = MapSet.union(@builtin_error_atoms, fn_spec.declared_errors)
        reason = safe_error_reason(payload, fn_allowed)

        reply =
          if flags == 1 and fn_spec.fallible? do
            {:zig_error, reason}
          else
            {:error, reason}
          end

        reply_to(target, reply)
        drain_wait_queue(%{state | in_flight: nil})

      %{req_id: ^req_id, reply_to: target, timer_ref: tref} ->
        cancel_timer(tref)
        reason = safe_error_reason(payload, @builtin_error_atoms)
        reply_to(target, {:error, reason})
        drain_wait_queue(%{state | in_flight: nil})

      _ ->
        state
    end
  end

  defp safe_error_reason(payload, allowed_errors)
       when is_binary(payload) and byte_size(payload) > 0 and byte_size(payload) <= 255 do
    try do
      atom = String.to_existing_atom(payload)
      if MapSet.member?(allowed_errors, atom), do: atom, else: {:worker_error, payload}
    rescue
      ArgumentError -> {:worker_error, payload}
    end
  end

  defp safe_error_reason(payload, _allowed) when is_binary(payload) do
    {:worker_error, binary_part(payload, 0, min(byte_size(payload), 255))}
  end

  defp decode_crash_payload(payload, req_id, state) do
    fn_name =
      case state.in_flight do
        %{req_id: ^req_id, fn_spec: %{name: name}} -> name
        %{fn_spec: %{name: name}} -> name
        _ -> nil
      end

    case JSON.decode(payload) do
      {:ok, map} when is_map(map) ->
        reason =
          case Map.get(map, "reason") do
            "panic" -> :panic
            "signal" -> :signal
            _ -> :eof
          end

        raw_trace = if is_binary(map["raw_trace"]), do: map["raw_trace"], else: ""
        trace_lines = String.split(raw_trace, "\n", trim: true)

        %Crash{
          reason: reason,
          signal: if(is_binary(map["signal"]), do: map["signal"]),
          fault_addr: if(is_binary(map["fault_addr"]), do: map["fault_addr"]),
          message: if(is_binary(map["message"]), do: map["message"], else: ""),
          location: extract_first_location(trace_lines),
          stacktrace: trace_lines,
          req_id: if(is_integer(map["req_id"]), do: map["req_id"], else: req_id),
          function: fn_name,
          stderr_tail: if(is_binary(map["stderr_tail"]), do: map["stderr_tail"], else: "")
        }

      _ ->
        %Crash{
          reason: :eof,
          req_id: req_id,
          function: fn_name,
          message: "Malformed crash report frame"
        }
    end
  end

  defp crash_from_exit_status(137),
    do: %Crash{
      reason: :killed,
      signal: "SIGKILL",
      exit_status: 137,
      message: "Worker killed by SIGKILL"
    }

  defp crash_from_exit_status(status) when is_integer(status) and status > 128 do
    sig = signal_name_from_num(status - 128)

    %Crash{
      reason: :signal,
      signal: sig,
      exit_status: status,
      message: "Worker terminated by signal #{sig}"
    }
  end

  defp crash_from_exit_status(status),
    do: %Crash{
      reason: :eof,
      exit_status: status,
      message: "Worker process exited with status #{status}"
    }

  defp signal_name_from_num(4), do: "SIGILL"
  defp signal_name_from_num(6), do: "SIGABRT"
  defp signal_name_from_num(7), do: "SIGBUS"
  defp signal_name_from_num(8), do: "SIGFPE"
  defp signal_name_from_num(9), do: "SIGKILL"
  defp signal_name_from_num(10), do: "SIGBUS"
  defp signal_name_from_num(11), do: "SIGSEGV"
  defp signal_name_from_num(15), do: "SIGTERM"
  defp signal_name_from_num(n), do: "SIG#{n}"

  defp extract_first_location(lines) do
    Enum.find_value(lines, fn line ->
      case Regex.run(~r/([^\s:]+\.zig:\d+:\d+)/, line) do
        [_, loc] -> loc
        _ -> nil
      end
    end)
  end

  defp handle_worker_death(state, crash, opts) do
    cancel_timer(state.crash_grace_timer)

    force_kill? =
      Keyword.get(opts, :force_kill?, false) and not Keyword.get(opts, :already_exited?, false)

    terminate_worker(state.port, state.os_pid, state.sideband, force_kill?)

    case state.in_flight do
      %{req_id: req_id, reply_to: target, timer_ref: tref} = entry ->
        cancel_timer(tref)

        fn_name =
          case entry do
            %{fn_spec: %{name: name}} -> name
            _ -> crash.function
          end

        enriched = %{crash | req_id: crash.req_id || req_id, function: crash.function || fn_name}
        reply_to(target, {:error, enriched})

      nil ->
        :ok
    end

    Enum.each(state.owner_monitors, fn {_pid, ref} -> Process.demonitor(ref, [:flush]) end)

    Enum.each(state.cb_monitors, fn {ref, %{pid: cb_pid}} ->
      Process.demonitor(ref, [:flush])
      Process.exit(cb_pid, :kill)
    end)

    recent = record_crash(state.crash_timestamps, state.max_crashes)

    dead_state = %{
      state
      | port: nil,
        os_pid: nil,
        sideband: nil,
        rx_chunks: [],
        rx_bytes: 0,
        rx_needed: nil,
        in_flight: nil,
        pending_crash: nil,
        crash_grace_timer: nil,
        active_cb_tasks: %{},
        cb_monitors: %{},
        handle_owners: %{},
        handle_to_owner: %{},
        owner_monitors: %{},
        crash_timestamps: recent
    }

    if circuit_open?(recent, state.max_crashes) do
      Logger.warning("Zigris worker circuit breaker open")
      fail_queued_requests(dead_state, :circuit_breaker_open)
    else
      case spawn_and_handshake(dead_state) do
        {:ok, respawned} -> drain_wait_queue(respawned)
        {:error, reason} -> fail_queued_requests(dead_state, reason)
      end
    end
  end

  defp fail_queued_requests(state, reason) do
    state.wait_queue
    |> :queue.to_list()
    |> Enum.each(fn
      {:rpc_call, _, _, _, _, _, target} -> reply_to(target, {:error, reason})
      {:drop_handle, _, target} -> reply_to(target, {:error, :stale_handle})
      {:sys_stats, target} -> reply_to(target, {:error, reason})
      {:sys_describe, target} -> reply_to(target, {:error, reason})
      {:auto_drop_handle, _, _, _} -> :ok
    end)

    %{state | wait_queue: :queue.new()}
  end

  # -- Spawning, optional SCM_RIGHTS sideband & synchronous handshake --

  defp ensure_running(%{port: port} = state) when is_port(port), do: {:ok, state}

  defp ensure_running(state) do
    if circuit_open?(state.crash_timestamps, state.max_crashes) do
      {:error, :circuit_breaker_open, state}
    else
      case spawn_and_handshake(state) do
        {:ok, ready} -> {:ok, ready}
        {:error, reason} -> {:error, reason, state}
      end
    end
  end

  defp spawn_and_handshake(state) do
    with :ok <- verify_binary_provenance(state.binary_path, state.expected_sha256),
         {:ok, listen_sock, env_list} <- maybe_setup_sideband(state.uses_shm?) do
      case safe_port_open(state.binary_path, env_list) do
        {:error, _} = err ->
          close_sideband_quietly(listen_sock)
          err

        {:ok, port, os_pid} ->
          case accept_sideband_if_needed(listen_sock, os_pid) do
            {:error, reason} ->
              terminate_worker(port, os_pid, listen_sock, true)
              {:error, {:sideband_accept_failed, reason}}

            {:ok, sideband_conn} ->
              do_hello_handshake(port, os_pid, sideband_conn, state)
          end
      end
    end
  end

  defp maybe_setup_sideband(false) do
    {:ok, nil, [{~c"ZIGRIS_PARENT_PID", String.to_charlist(System.pid())}]}
  end

  defp maybe_setup_sideband(true) do
    base_env = [{~c"ZIGRIS_PARENT_PID", String.to_charlist(System.pid())}]

    case ShmNif.ensure_loaded() do
      :ok ->
        try do
          case ShmNif.sideband_listen() do
            {:ok, listen_sock, env_spec} ->
              {:ok, listen_sock, [{~c"ZIGRIS_FD_SOCK", String.to_charlist(env_spec)} | base_env]}

            {:error, _} ->
              {:ok, nil, base_env}
          end
        rescue
          ErlangError -> {:ok, nil, base_env}
        end

      {:error, _} ->
        {:ok, nil, base_env}
    end
  end

  defp accept_sideband_if_needed(nil, _os_pid), do: {:ok, nil}

  defp accept_sideband_if_needed(listen_sock, os_pid) when is_integer(os_pid) and os_pid > 0 do
    case ShmNif.sideband_accept(listen_sock, os_pid, 2_000) do
      {:ok, conn} -> {:ok, conn}
      {:error, _} = err -> err
    end
  end

  defp accept_sideband_if_needed(listen_sock, _invalid_pid) do
    close_sideband_quietly(listen_sock)
    {:error, :missing_worker_os_pid}
  end

  defp do_hello_handshake(port, os_pid, sideband_conn, state) do
    req_id = state.next_req_id
    abi_bytes = state.manifest.abi_hash

    hello_payload =
      <<Zigris.wire_proto_version()::16-little, byte_size(abi_bytes)::16-little,
        abi_bytes::binary>>

    {:ok, frame} = Wire.encode_frame(Wire.frame_hello(), req_id, hello_payload)

    case safe_port_command(port, frame) do
      :ok ->
        deadline = System.monotonic_time(:millisecond) + 5_000

        case recv_sync_frame(port, <<>>, deadline) do
          {:ok, {@frame_hello_ack, _flags, ^req_id, payload}, rest} ->
            handle_hello_ack(payload, port, os_pid, sideband_conn, rest, req_id, state)

          {:ok, other_frame, _rest} ->
            terminate_worker(port, os_pid, sideband_conn, true)
            {:error, {:unexpected_handshake_frame, elem(other_frame, 0)}}

          {:error, reason} ->
            terminate_worker(port, os_pid, sideband_conn, true)
            {:error, {:handshake_failed, reason}}
        end

      {:error, reason} ->
        terminate_worker(port, os_pid, sideband_conn, true)
        {:error, {:handshake_send_failed, reason}}
    end
  end

  defp handle_hello_ack(
         <<0, worker_proto::16-little, sb_byte::8, hlen::16-little,
           worker_hash::binary-size(hlen)>>,
         port,
         os_pid,
         sideband_conn,
         rest,
         req_id,
         state
       ) do
    expected_proto = Zigris.wire_proto_version()
    expected_hash = state.manifest.abi_hash
    sandbox_status = decode_sandbox_status(sb_byte)

    cond do
      worker_proto != expected_proto ->
        terminate_worker(port, os_pid, sideband_conn, true)
        {:error, {:wire_proto_mismatch, expected: expected_proto, got: worker_proto}}

      byte_size(worker_hash) != byte_size(expected_hash) or
          not :crypto.hash_equals(worker_hash, expected_hash) ->
        terminate_worker(port, os_pid, sideband_conn, true)

        {:error,
         {:abi_mismatch, expected: expected_hash, got: worker_hash, diff: "echoed hash mismatch"}}

      state.host_policy.enforcement == :kernel and state.host_policy.base == :pure and
          sandbox_status != :landlock_active ->
        terminate_worker(port, os_pid, sideband_conn, true)
        {:error, {:kernel_sandbox_unavailable, sandbox_status}}

      true ->
        {rx_chunks, rx_bytes, rx_needed} =
          if byte_size(rest) > 0 do
            needed =
              case Wire.peek_frame_size(rest) do
                {:ok, n} -> n
                _ -> nil
              end

            {[rest], byte_size(rest), needed}
          else
            {[], 0, nil}
          end

        {:ok,
         %{
           state
           | port: port,
             os_pid: os_pid,
             sideband: sideband_conn,
             sandbox_status: sandbox_status,
             session_gen: state.session_gen + 1,
             next_req_id: bump_req_id(req_id),
             rx_chunks: rx_chunks,
             rx_bytes: rx_bytes,
             rx_needed: rx_needed
         }}
    end
  end

  defp handle_hello_ack(
         <<1, worker_proto::16-little, _::binary>>,
         port,
         os_pid,
         sb,
         _rest,
         _req_id,
         _state
       ) do
    terminate_worker(port, os_pid, sb, true)
    {:error, {:wire_proto_mismatch, expected: Zigris.wire_proto_version(), got: worker_proto}}
  end

  defp handle_hello_ack(
         <<2, _worker_proto::16-little, _sb::8, hlen::16-little, worker_hash::binary-size(hlen),
           _::binary>>,
         port,
         os_pid,
         sb,
         rest,
         req_id,
         state
       ) do
    diff = fetch_mismatch_diff(port, rest, bump_req_id(req_id), state.manifest)
    terminate_worker(port, os_pid, sb, true)
    {:error, {:abi_mismatch, expected: state.manifest.abi_hash, got: worker_hash, diff: diff}}
  end

  defp handle_hello_ack(other, port, os_pid, sb, _rest, _req_id, _state) do
    terminate_worker(port, os_pid, sb, true)
    {:error, {:invalid_hello_ack, other}}
  end

  defp decode_sandbox_status(0), do: :none
  defp decode_sandbox_status(1), do: :landlock_active
  defp decode_sandbox_status(_), do: :unavailable

  defp fetch_mismatch_diff(port, buf, req_id, expected_manifest) do
    {:ok, frame} = Wire.encode_frame(Wire.frame_sys_describe(), req_id, <<>>)

    with :ok <- safe_port_command(port, frame),
         deadline = System.monotonic_time(:millisecond) + 2_000,
         {:ok, {@frame_reply_ok, _flags, ^req_id, json}, _} <-
           recv_sync_frame(port, buf, deadline),
         {:ok, actual} <- Manifest.parse_json(json) do
      Manifest.diff_summary(expected_manifest, actual)
    else
      _ -> "unable to fetch worker manifest"
    end
  end

  defp recv_sync_frame(port, init_buf, deadline_ms) do
    chunks = if byte_size(init_buf) > 0, do: [init_buf], else: []
    do_recv_sync_frame(port, chunks, byte_size(init_buf), nil, deadline_ms)
  end

  defp do_recv_sync_frame(port, chunks, total, needed, deadline_ms) do
    cond do
      total >= 12 and (is_nil(needed) or total >= needed) ->
        flat = chunks |> Enum.reverse() |> IO.iodata_to_binary()

        case Wire.decode_one_frame(flat) do
          {:ok, frame, rest} ->
            {:ok, frame, rest}

          :more ->
            case Wire.peek_frame_size(flat) do
              {:ok, next_needed} ->
                wait_sync_chunk(port, [flat], byte_size(flat), next_needed, deadline_ms)

              :more ->
                wait_sync_chunk(port, [flat], byte_size(flat), nil, deadline_ms)

              {:error, reason} ->
                {:error, reason}
            end

          {:error, reason} ->
            {:error, reason}
        end

      true ->
        wait_sync_chunk(port, chunks, total, needed, deadline_ms)
    end
  end

  defp wait_sync_chunk(port, chunks, total, needed, deadline_ms) do
    remaining = deadline_ms - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:error, :handshake_timeout}
    else
      receive do
        {^port, {:data, chunk}} ->
          do_recv_sync_frame(
            port,
            [chunk | chunks],
            total + byte_size(chunk),
            needed,
            deadline_ms
          )

        {^port, {:exit_status, status}} ->
          {:error, {:exited_during_handshake, status}}
      after
        remaining ->
          {:error, :handshake_timeout}
      end
    end
  end

  defp safe_port_open(binary_path, env_list) do
    try do
      port =
        Port.open({:spawn_executable, binary_path}, [
          :binary,
          :exit_status,
          :use_stdio,
          :stream,
          env: env_list
        ])

      os_pid =
        case Port.info(port, :os_pid) do
          {:os_pid, pid} -> pid
          _ -> nil
        end

      {:ok, port, os_pid}
    rescue
      e in [ErlangError, ArgumentError] -> {:error, {:spawn_failed, e}}
    end
  end

  defp safe_port_command(nil, _data), do: {:error, :port_closed}

  defp safe_port_command(port, data) do
    try do
      true = Port.command(port, data)
      :ok
    rescue
      ArgumentError -> {:error, :port_closed}
    end
  end

  defp close_sideband_quietly(nil), do: :ok

  defp close_sideband_quietly(sb) do
    try do
      ShmNif.sideband_close(sb)
    catch
      _, _ -> :ok
    end

    :ok
  end

  defp terminate_worker(port, os_pid, sideband, force_kill?) do
    close_sideband_quietly(sideband)

    # Kill BEFORE closing the port so BEAM cannot reap os_pid and expose a PID-reuse race
    if force_kill? and is_integer(os_pid) and os_pid > 0 do
      kill_os_pid(os_pid)
    end

    if is_port(port) do
      try do
        Port.close(port)
      catch
        _, _ -> :ok
      end
    end

    :ok
  end

  defp kill_os_pid(os_pid) do
    case :os.type() do
      {:unix, _} ->
        if kill_bin = System.find_executable("kill") do
          try do
            System.cmd(kill_bin, ["-9", Integer.to_string(os_pid)], stderr_to_stdout: true)
          catch
            _, _ -> :ok
          end
        end

      {:win32, _} ->
        if tk = System.find_executable("taskkill") do
          try do
            System.cmd(tk, ["/F", "/PID", Integer.to_string(os_pid)], stderr_to_stdout: true)
          catch
            _, _ -> :ok
          end
        end
    end

    :ok
  end

  # -- O(1) Handle ownership tracking --

  defp track_handles(state, _caller_pid, []), do: state

  defp track_handles(state, caller_pid, handles) do
    {owner_monitors, _ref} =
      case Map.fetch(state.owner_monitors, caller_pid) do
        {:ok, ref} ->
          {state.owner_monitors, ref}

        :error ->
          ref = Process.monitor(caller_pid)
          {Map.put(state.owner_monitors, caller_pid, ref), ref}
      end

    existing = Map.get(state.handle_owners, caller_pid, MapSet.new())

    {updated_set, handle_to_owner} =
      Enum.reduce(handles, {existing, state.handle_to_owner}, fn %Handle{id: id, generation: gen},
                                                                 {s, rev} ->
        key = {id, gen}
        {MapSet.put(s, key), Map.put(rev, key, caller_pid)}
      end)

    %{
      state
      | owner_monitors: owner_monitors,
        handle_owners: Map.put(state.handle_owners, caller_pid, updated_set),
        handle_to_owner: handle_to_owner
    }
  end

  defp untrack_handle(state, key) do
    case Map.pop(state.handle_to_owner, key) do
      {nil, _} ->
        state

      {owner_pid, handle_to_owner} ->
        case Map.get(state.handle_owners, owner_pid) do
          nil ->
            %{state | handle_to_owner: handle_to_owner}

          set ->
            next_set = MapSet.delete(set, key)

            if MapSet.size(next_set) == 0 do
              {ref, owner_monitors} = Map.pop(state.owner_monitors, owner_pid)
              if ref, do: Process.demonitor(ref, [:flush])

              %{
                state
                | handle_to_owner: handle_to_owner,
                  handle_owners: Map.delete(state.handle_owners, owner_pid),
                  owner_monitors: owner_monitors
              }
            else
              %{
                state
                | handle_to_owner: handle_to_owner,
                  handle_owners: Map.put(state.handle_owners, owner_pid, next_set)
              }
            end
        end
    end
  end

  defp pop_owner_handles(state, owner_pid) do
    {set, handle_owners} = Map.pop(state.handle_owners, owner_pid, MapSet.new())
    owner_monitors = Map.delete(state.owner_monitors, owner_pid)
    keys = MapSet.to_list(set)
    handle_to_owner = Map.drop(state.handle_to_owner, keys)

    {keys,
     %{
       state
       | handle_owners: handle_owners,
         handle_to_owner: handle_to_owner,
         owner_monitors: owner_monitors
     }}
  end

  # -- Helpers --

  defp normalize_callbacks(map) when is_map(map) do
    Enum.reduce_while(map, {:ok, %{}}, fn {k, spec}, {:ok, acc} ->
      name = to_string(k)

      case spec do
        fun when is_function(fun, 1) ->
          {:cont, {:ok, Map.put(acc, name, {:bytes, fun})}}

        {ret_schema, fun} when is_function(fun, 1) ->
          case safe_compile_cb_type(ret_schema) do
            {:ok, compiled} -> {:cont, {:ok, Map.put(acc, name, {compiled, fun})}}
            :error -> {:halt, {:error, {:invalid_callback_spec, name, ret_schema}}}
          end

        other ->
          {:halt, {:error, {:invalid_callback_spec, name, other}}}
      end
    end)
  end

  defp normalize_callbacks(other), do: {:error, {:invalid_callbacks, other}}

  defp safe_compile_cb_type(ret_schema)
       when ret_schema in [
              :void,
              :bool,
              :u8,
              :u16,
              :u32,
              :u64,
              :i8,
              :i16,
              :i32,
              :i64,
              :f32,
              :f64,
              :bytes
            ] do
    {:ok, ret_schema}
  end

  defp safe_compile_cb_type(ret_schema) do
    try do
      {:ok, Wire.compile_type(ret_schema)}
    rescue
      _ -> :error
    end
  end

  defp bump_req_id(id), do: rem(id, @max_u32) + 1
  defp start_call_timer(_req_id, :infinity), do: nil

  defp start_call_timer(req_id, ms) when is_integer(ms) and ms > 0 do
    Process.send_after(self(), {:call_timeout, req_id}, ms)
  end

  defp cancel_timer(nil), do: :ok
  defp cancel_timer(ref), do: Process.cancel_timer(ref)

  defp record_crash(timestamps, {_max_count, window_ms}) do
    now = System.monotonic_time(:millisecond)
    [now | Enum.filter(timestamps, &(now - &1 <= window_ms))]
  end

  defp circuit_open?(timestamps, {max_count, window_ms}) do
    now = System.monotonic_time(:millisecond)
    Enum.count(timestamps, &(now - &1 <= window_ms)) >= max_count
  end

  defp verify_binary_provenance(path, nil) do
    if File.regular?(path), do: :ok, else: {:error, {:worker_binary_not_found, path}}
  end

  defp verify_binary_provenance(path, expected_sha256) when is_binary(expected_sha256) do
    if File.regular?(path) do
      try do
        actual =
          File.stream!(path, 65_536)
          |> Enum.reduce(:crypto.hash_init(:sha256), fn chunk, acc ->
            :crypto.hash_update(acc, chunk)
          end)
          |> :crypto.hash_final()
          |> Base.encode16(case: :lower)

        if byte_size(actual) == byte_size(expected_sha256) and
             :crypto.hash_equals(actual, String.downcase(expected_sha256)) do
          :ok
        else
          {:error, {:worker_binary_tampered, expected: expected_sha256, actual: actual}}
        end
      rescue
        e in File.Error -> {:error, {:worker_binary_read_failed, path, e.reason}}
      end
    else
      {:error, {:worker_binary_not_found, path}}
    end
  end

  defp normalize_max_crashes({count, :minute}) when is_integer(count) and count > 0,
    do: {:ok, {count, 60_000}}

  defp normalize_max_crashes({count, :second}) when is_integer(count) and count > 0,
    do: {:ok, {count, 1_000}}

  defp normalize_max_crashes({count, ms})
       when is_integer(count) and count > 0 and is_integer(ms) and ms > 0,
       do: {:ok, {count, ms}}

  defp normalize_max_crashes(other), do: {:error, {:invalid_max_crashes, other}}
end

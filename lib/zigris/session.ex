defmodule Zigris.Session do
  @moduledoc """
  Isolated single-worker GenServer managing an OS Zigris worker process.

  Hardened safety and performance properties:
  - Re-verifies worker binary SHA-256 provenance (streaming) on initial start AND
    every respawn, plus Policy gate check before spawn.
  - Enforces per-call server-side timeout timers that forcefully kill hung OS workers
    (`SIGKILL`) and return `%Zigris.Crash{reason: :timeout_killed}` before respawning.
  - Protects the BEAM atom table by never calling `String.to_atom/1` on untrusted wire data.
  - Enforces crash circuit breaker on both crash respawn and subsequent `ensure_running`.
  - Uses O(1) RX chunk accumulation, O(1) handle ownership tracking, and zero-copy iodata TX.
  """

  use GenServer
  require Logger

  alias Zigris.{Crash, Handle, Manifest, Policy, Wire}

  @default_call_timeout 5_000
  @default_max_crashes {5, 60_000}
  @crash_exit_grace_ms 150
  @max_u32 0xFFFF_FFFF

  @frame_hello_ack Wire.frame_hello_ack()
  @frame_reply_ok Wire.frame_reply_ok()
  @frame_reply_err Wire.frame_reply_err()
  @frame_crash Wire.frame_crash()

  # Pre-interned built-in protocol error atoms so `String.to_existing_atom/1` always succeeds safely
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
                         :frame_too_large
                       ])

  defstruct [
    :binary_path,
    :expected_sha256,
    :manifest,
    :host_policy,
    :fn_by_name,
    :allowed_errors,
    :port,
    :os_pid,
    :session_gen,
    :next_req_id,
    :rx_chunks,
    :rx_bytes,
    :pending,
    :pending_crash,
    :crash_grace_timer,
    :handle_owners,
    :handle_to_owner,
    :owner_monitors,
    :crash_timestamps,
    :max_crashes,
    :call_timeout_ms
  ]

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) when is_list(opts) do
    {gen_opts, worker_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, worker_opts, gen_opts)
  end

  @spec stop(GenServer.server()) :: :ok
  def stop(server), do: GenServer.stop(server, :normal)

  @spec call(GenServer.server(), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:error, term()}
  def call(server, fn_name, args, opts \\ []) do
    req_timeout = Keyword.get(opts, :timeout)

    gen_timeout =
      case req_timeout do
        :infinity -> :infinity
        ms when is_integer(ms) and ms > 0 -> ms + 2_000
        nil -> :infinity
      end

    GenServer.call(
      server,
      {:rpc_call, to_string(fn_name), args, self(), req_timeout},
      gen_timeout
    )
  end

  @spec drop_handle(GenServer.server(), Handle.t()) :: :ok | {:error, term()}
  def drop_handle(server, %Handle{} = handle) do
    GenServer.call(server, {:drop_handle, handle}, @default_call_timeout + 1_000)
  end

  @spec stats(GenServer.server()) :: {:ok, map()} | {:error, term()}
  def stats(server) do
    GenServer.call(server, :sys_stats, @default_call_timeout + 1_000)
  end

  @spec describe(GenServer.server()) :: {:ok, Manifest.t()} | {:error, term()}
  def describe(server) do
    GenServer.call(server, :sys_describe, @default_call_timeout + 1_000)
  end

  # -- GenServer callbacks --

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)

    binary_path = Keyword.fetch!(opts, :binary_path)
    manifest = Keyword.fetch!(opts, :manifest)
    expected_sha256 = Keyword.get(opts, :expected_sha256)

    with {:ok, host_policy} <- Policy.normalize(Keyword.get(opts, :policy, :pure)),
         :ok <- Policy.check_allowed(host_policy, manifest.policy),
         {:ok, max_crashes} <-
           normalize_max_crashes(
             Keyword.get(
               Keyword.merge(host_policy.limits, Keyword.get(opts, :limits, [])),
               :max_crashes,
               @default_max_crashes
             )
           ) do
      compiled_fns = Enum.map(manifest.functions, &Wire.compile_fn_spec/1)
      fn_by_name = Map.new(compiled_fns, &{&1.name, &1})

      allowed_errors =
        Enum.reduce(compiled_fns, @builtin_error_atoms, fn f, acc ->
          MapSet.union(acc, f.declared_errors)
        end)

      limits = Keyword.merge(host_policy.limits, Keyword.get(opts, :limits, []))
      call_timeout_ms = Keyword.get(limits, :call_timeout_ms, @default_call_timeout)

      state = %__MODULE__{
        binary_path: binary_path,
        expected_sha256: expected_sha256,
        manifest: manifest,
        host_policy: host_policy,
        fn_by_name: fn_by_name,
        allowed_errors: allowed_errors,
        port: nil,
        os_pid: nil,
        session_gen: 0,
        next_req_id: 1,
        rx_chunks: [],
        rx_bytes: 0,
        pending: %{},
        pending_crash: nil,
        crash_grace_timer: nil,
        handle_owners: %{},
        handle_to_owner: %{},
        owner_monitors: %{},
        crash_timestamps: [],
        max_crashes: max_crashes,
        call_timeout_ms: call_timeout_ms
      }

      case spawn_and_handshake(state) do
        {:ok, ready_state} -> {:ok, ready_state}
        {:error, reason} -> {:stop, reason}
      end
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  @impl true
  def handle_call({:rpc_call, fn_name, args, caller_pid, req_timeout}, from, state) do
    case Map.fetch(state.fn_by_name, fn_name) do
      :error ->
        {:reply, {:error, {:unknown_function, fn_name}}, state}

      {:ok, fn_spec} ->
        case ensure_running(state) do
          {:error, reason, state} ->
            {:reply, {:error, reason}, state}

          {:ok, state} ->
            ctx = %{worker: self(), session_gen: state.session_gen}

            with {:ok, encoded_args} <- Wire.encode_args(fn_spec.arg_types, args, ctx),
                 req_id = state.next_req_id,
                 payload = [<<fn_spec.id::16-little>>, encoded_args],
                 {:ok, frame} <- Wire.encode_frame(Wire.frame_call(), req_id, payload),
                 :ok <- safe_port_command(state.port, frame) do
              eff_timeout = req_timeout || state.call_timeout_ms
              timer_ref = start_call_timer(req_id, eff_timeout)

              pending_entry = %{
                kind: :call,
                from: from,
                caller_pid: caller_pid,
                fn_spec: fn_spec,
                req_id: req_id,
                timer_ref: timer_ref
              }

              state = %{
                state
                | next_req_id: bump_req_id(req_id),
                  pending: Map.put(state.pending, req_id, pending_entry)
              }

              {:noreply, state}
            else
              {:error, :port_closed} ->
                crash = %Crash{
                  reason: :eof,
                  function: fn_spec.name,
                  message: "Worker port closed while sending request"
                }

                state = handle_worker_death(state, crash)
                {:reply, {:error, crash}, state}

              {:error, reason} ->
                {:reply, {:error, reason}, state}
            end
        end
    end
  end

  def handle_call({:drop_handle, %Handle{} = h}, from, state) do
    cond do
      h.worker != self() ->
        {:reply, {:error, :wrong_worker_handle}, state}

      h.session_gen != state.session_gen ->
        {:reply, {:error, :stale_handle}, state}

      is_nil(state.port) ->
        {:reply, {:error, :stale_handle}, state}

      true ->
        req_id = state.next_req_id
        payload = <<h.id::32-little, h.generation::32-little>>
        {:ok, frame} = Wire.encode_frame(Wire.frame_drop_handle(), req_id, payload)

        case safe_port_command(state.port, frame) do
          :ok ->
            state = untrack_handle(state, {h.id, h.generation})
            timer_ref = start_call_timer(req_id, @default_call_timeout)
            entry = %{kind: :drop_handle, from: from, req_id: req_id, timer_ref: timer_ref}

            {:noreply,
             %{
               state
               | next_req_id: bump_req_id(req_id),
                 pending: Map.put(state.pending, req_id, entry)
             }}

          {:error, _} ->
            {:reply, {:error, :stale_handle}, state}
        end
    end
  end

  def handle_call(:sys_stats, from, state) do
    case ensure_running(state) do
      {:error, reason, state} ->
        {:reply, {:error, reason}, state}

      {:ok, state} ->
        req_id = state.next_req_id
        {:ok, frame} = Wire.encode_frame(Wire.frame_sys_stats(), req_id, <<>>)

        case safe_port_command(state.port, frame) do
          :ok ->
            timer_ref = start_call_timer(req_id, @default_call_timeout)
            entry = %{kind: :sys_stats, from: from, req_id: req_id, timer_ref: timer_ref}

            {:noreply,
             %{
               state
               | next_req_id: bump_req_id(req_id),
                 pending: Map.put(state.pending, req_id, entry)
             }}

          {:error, reason} ->
            {:reply, {:error, reason}, state}
        end
    end
  end

  def handle_call(:sys_describe, from, state) do
    case ensure_running(state) do
      {:error, reason, state} ->
        {:reply, {:error, reason}, state}

      {:ok, state} ->
        req_id = state.next_req_id
        {:ok, frame} = Wire.encode_frame(Wire.frame_sys_describe(), req_id, <<>>)

        case safe_port_command(state.port, frame) do
          :ok ->
            timer_ref = start_call_timer(req_id, @default_call_timeout)
            entry = %{kind: :sys_describe, from: from, req_id: req_id, timer_ref: timer_ref}

            {:noreply,
             %{
               state
               | next_req_id: bump_req_id(req_id),
                 pending: Map.put(state.pending, req_id, entry)
             }}

          {:error, reason} ->
            {:reply, {:error, reason}, state}
        end
    end
  end

  @impl true
  def handle_info({port, {:data, chunk}}, %{port: port} = state) do
    chunks = [chunk | state.rx_chunks]
    total = state.rx_bytes + byte_size(chunk)

    case drain_rx_frames(chunks, total) do
      {:ok, frames, rem_chunks, rem_bytes} ->
        state = %{state | rx_chunks: rem_chunks, rx_bytes: rem_bytes}
        state = Enum.reduce(frames, state, &handle_frame/2)
        {:noreply, state}

      {:error, reason} ->
        crash = %Crash{
          reason: :eof,
          message: "Wire protocol violation: #{inspect(reason)}"
        }

        {:noreply, handle_worker_death(state, crash)}
    end
  end

  def handle_info({port, {:exit_status, status}}, %{port: port} = state) do
    crash =
      case state.pending_crash do
        %Crash{} = c ->
          %{c | exit_status: status}

        nil ->
          crash_from_exit_status(status)
      end

    {:noreply, handle_worker_death(state, crash)}
  end

  def handle_info({:call_timeout, req_id}, state) do
    case Map.get(state.pending, req_id) do
      nil ->
        {:noreply, state}

      entry ->
        fn_name =
          case entry do
            %{fn_spec: %{name: name}} -> name
            _ -> nil
          end

        crash = %Crash{
          reason: :timeout_killed,
          req_id: req_id,
          function: fn_name,
          message: "Worker killed after call timed out (req_id=#{req_id})"
        }

        {:noreply, handle_worker_death(state, crash)}
    end
  end

  def handle_info({:crash_exit_grace, session_gen}, %{session_gen: session_gen} = state) do
    case state.pending_crash do
      %Crash{} = crash ->
        {:noreply, handle_worker_death(state, crash)}

      nil ->
        {:noreply, state}
    end
  end

  def handle_info({:EXIT, port, _reason}, %{port: port} = state) do
    {:noreply, state}
  end

  def handle_info({:DOWN, _ref, :process, owner_pid, _reason}, state) do
    {handles_to_drop, state} = pop_owner_handles(state, owner_pid)

    state =
      if state.port != nil do
        Enum.reduce(handles_to_drop, state, fn {id, gen}, acc ->
          req_id = acc.next_req_id

          {:ok, frame} =
            Wire.encode_frame(Wire.frame_drop_handle(), req_id, <<id::32-little, gen::32-little>>)

          _ = safe_port_command(acc.port, frame)
          %{acc | next_req_id: bump_req_id(req_id)}
        end)
      else
        state
      end

    {:noreply, state}
  end

  def handle_info(_other, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    terminate_worker(state.port, state.os_pid)
    :ok
  end

  # -- Frame handling --

  defp handle_frame({@frame_crash, _flags, req_id, payload}, state) do
    crash = decode_crash_payload(payload, req_id, state)
    cancel_timer(state.crash_grace_timer)

    grace =
      Process.send_after(self(), {:crash_exit_grace, state.session_gen}, @crash_exit_grace_ms)

    %{state | pending_crash: crash, crash_grace_timer: grace}
  end

  defp handle_frame({@frame_reply_ok, _flags, req_id, payload}, state) do
    handle_reply_ok(req_id, payload, state)
  end

  defp handle_frame({@frame_reply_err, _flags, req_id, payload}, state) do
    handle_reply_err(req_id, payload, state)
  end

  defp handle_frame(_other, state), do: state

  defp handle_reply_ok(req_id, payload, state) do
    case Map.pop(state.pending, req_id) do
      {nil, _} ->
        state

      {%{kind: :call, from: from, caller_pid: caller_pid, fn_spec: fn_spec, timer_ref: tref},
       pending} ->
        cancel_timer(tref)
        ctx = %{worker: self(), session_gen: state.session_gen}

        case Wire.decode_return(fn_spec.return_type, payload, ctx) do
          {:ok, value} ->
            state =
              if fn_spec.return_has_handles? do
                track_handles(
                  %{state | pending: pending},
                  caller_pid,
                  Wire.collect_handles(value)
                )
              else
                %{state | pending: pending}
              end

            GenServer.reply(from, {:ok, value})
            state

          {:error, reason} ->
            GenServer.reply(from, {:error, reason})
            %{state | pending: pending}
        end

      {%{kind: :drop_handle, from: from, timer_ref: tref}, pending} ->
        cancel_timer(tref)
        GenServer.reply(from, :ok)
        %{state | pending: pending}

      {%{kind: :sys_stats, from: from, timer_ref: tref}, pending} ->
        cancel_timer(tref)

        case payload do
          <<active::32-little, calls::64-little, arena_peak::64-little, _res::64-little>> ->
            GenServer.reply(
              from,
              {:ok, %{active_handles: active, total_calls: calls, arena_peak_bytes: arena_peak}}
            )

          _ ->
            GenServer.reply(from, {:error, :invalid_stats_payload})
        end

        %{state | pending: pending}

      {%{kind: :sys_describe, from: from, timer_ref: tref}, pending} ->
        cancel_timer(tref)
        GenServer.reply(from, Manifest.parse_json(payload))
        %{state | pending: pending}
    end
  end

  defp handle_reply_err(req_id, payload, state) do
    case Map.pop(state.pending, req_id) do
      {nil, _} ->
        state

      {%{from: from, timer_ref: tref}, pending} ->
        cancel_timer(tref)
        reason = safe_error_reason(payload, state.allowed_errors)
        GenServer.reply(from, {:error, reason})
        %{state | pending: pending}
    end
  end

  # Never calls `String.to_atom/1` on untrusted worker payloads!
  defp safe_error_reason(payload, allowed_errors)
       when is_binary(payload) and byte_size(payload) > 0 and byte_size(payload) <= 255 do
    try do
      atom = String.to_existing_atom(payload)

      if MapSet.member?(allowed_errors, atom) do
        atom
      else
        {:worker_error, payload}
      end
    rescue
      ArgumentError -> {:worker_error, payload}
    end
  end

  defp safe_error_reason(payload, _allowed) when is_binary(payload) do
    {:worker_error, binary_part(payload, 0, min(byte_size(payload), 255))}
  end

  defp decode_crash_payload(payload, req_id, state) do
    fn_name =
      case Map.get(state.pending, req_id) do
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

        raw_trace =
          case Map.get(map, "raw_trace") do
            s when is_binary(s) -> s
            _ -> ""
          end

        trace_lines = String.split(raw_trace, "\n", trim: true)
        location = extract_first_location(trace_lines)

        msg =
          case Map.get(map, "message") do
            s when is_binary(s) -> s
            _ -> ""
          end

        stderr_tail =
          case Map.get(map, "stderr_tail") do
            s when is_binary(s) -> s
            _ -> ""
          end

        sig =
          case Map.get(map, "signal") do
            s when is_binary(s) -> s
            _ -> nil
          end

        fault =
          case Map.get(map, "fault_addr") do
            s when is_binary(s) -> s
            _ -> nil
          end

        rid =
          case Map.get(map, "req_id") do
            n when is_integer(n) -> n
            _ -> req_id
          end

        %Crash{
          reason: reason,
          signal: sig,
          fault_addr: fault,
          message: msg,
          location: location,
          stacktrace: trace_lines,
          req_id: rid,
          function: fn_name,
          stderr_tail: stderr_tail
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

  defp crash_from_exit_status(137) do
    %Crash{
      reason: :killed,
      signal: "SIGKILL",
      exit_status: 137,
      message: "Worker killed by SIGKILL"
    }
  end

  defp crash_from_exit_status(status) when is_integer(status) and status > 128 do
    sig = signal_name_from_num(status - 128)

    %Crash{
      reason: :signal,
      signal: sig,
      exit_status: status,
      message: "Worker terminated by signal #{sig} (exit status #{status})"
    }
  end

  defp crash_from_exit_status(status) do
    %Crash{
      reason: :eof,
      exit_status: status,
      message: "Worker process exited with status #{status}"
    }
  end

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

  defp handle_worker_death(state, crash) do
    cancel_timer(state.crash_grace_timer)
    terminate_worker(state.port, state.os_pid)

    Enum.each(state.pending, fn {req_id, entry} ->
      cancel_timer(entry.timer_ref)

      fn_name =
        case entry do
          %{fn_spec: %{name: name}} -> name
          _ -> crash.function
        end

      enriched = %{crash | req_id: crash.req_id || req_id, function: crash.function || fn_name}
      GenServer.reply(entry.from, {:error, enriched})
    end)

    Enum.each(state.owner_monitors, fn {_pid, ref} -> Process.demonitor(ref, [:flush]) end)

    recent = record_crash(state.crash_timestamps, state.max_crashes)

    dead_state = %{
      state
      | port: nil,
        os_pid: nil,
        rx_chunks: [],
        rx_bytes: 0,
        pending: %{},
        pending_crash: nil,
        crash_grace_timer: nil,
        handle_owners: %{},
        handle_to_owner: %{},
        owner_monitors: %{},
        crash_timestamps: recent
    }

    if circuit_open?(recent, state.max_crashes) do
      Logger.warning("Zigris worker circuit breaker open")
      dead_state
    else
      case spawn_and_handshake(dead_state) do
        {:ok, respawned} -> respawned
        {:error, _} -> dead_state
      end
    end
  end

  # -- Spawning & synchronous handshake --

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
         {:ok, port, os_pid} <- safe_port_open(state.binary_path) do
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
              handle_hello_ack(payload, port, os_pid, rest, req_id, state)

            {:ok, other_frame, _rest} ->
              terminate_worker(port, os_pid)
              {:error, {:unexpected_handshake_frame, elem(other_frame, 0)}}

            {:error, reason} ->
              terminate_worker(port, os_pid)
              {:error, {:handshake_failed, reason}}
          end

        {:error, reason} ->
          terminate_worker(port, os_pid)
          {:error, {:handshake_send_failed, reason}}
      end
    end
  end

  defp handle_hello_ack(
         <<0, _worker_proto::16-little, _hlen::16-little, _hash::binary>>,
         port,
         os_pid,
         rest,
         req_id,
         state
       ) do
    {rx_chunks, rx_bytes} = if byte_size(rest) > 0, do: {[rest], byte_size(rest)}, else: {[], 0}

    {:ok,
     %{
       state
       | port: port,
         os_pid: os_pid,
         session_gen: state.session_gen + 1,
         next_req_id: bump_req_id(req_id),
         rx_chunks: rx_chunks,
         rx_bytes: rx_bytes
     }}
  end

  defp handle_hello_ack(
         <<1, worker_proto::16-little, _::binary>>,
         port,
         os_pid,
         _rest,
         _req_id,
         _state
       ) do
    terminate_worker(port, os_pid)
    {:error, {:wire_proto_mismatch, expected: Zigris.wire_proto_version(), got: worker_proto}}
  end

  defp handle_hello_ack(
         <<2, _worker_proto::16-little, hlen::16-little, worker_hash::binary-size(hlen),
           _::binary>>,
         port,
         os_pid,
         rest,
         req_id,
         state
       ) do
    diff = fetch_mismatch_diff(port, rest, bump_req_id(req_id), state.manifest)
    terminate_worker(port, os_pid)
    {:error, {:abi_mismatch, expected: state.manifest.abi_hash, got: worker_hash, diff: diff}}
  end

  defp handle_hello_ack(other, port, os_pid, _rest, _req_id, _state) do
    terminate_worker(port, os_pid)
    {:error, {:invalid_hello_ack, other}}
  end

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

  defp recv_sync_frame(port, buf, deadline_ms) do
    case Wire.decode_one_frame(buf) do
      {:ok, frame, rest} ->
        {:ok, frame, rest}

      :more ->
        remaining = deadline_ms - System.monotonic_time(:millisecond)

        if remaining <= 0 do
          {:error, :handshake_timeout}
        else
          receive do
            {^port, {:data, chunk}} ->
              recv_sync_frame(port, buf <> chunk, deadline_ms)

            {^port, {:exit_status, status}} ->
              {:error, {:exited_during_handshake, status}}
          after
            remaining ->
              {:error, :handshake_timeout}
          end
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  # -- O(1) RX chunk framing --

  defp drain_rx_frames(chunks, total) when total < 12, do: {:ok, [], chunks, total}

  defp drain_rx_frames(chunks, _total) do
    flat = chunks |> Enum.reverse() |> IO.iodata_to_binary()

    case Wire.decode_frames(flat) do
      {:ok, frames, <<>>} ->
        {:ok, frames, [], 0}

      {:ok, frames, rest} ->
        {:ok, frames, [rest], byte_size(rest)}

      {:error, _} = err ->
        err
    end
  end

  # -- Port & OS process management --

  defp safe_port_open(binary_path) do
    try do
      port =
        Port.open({:spawn_executable, binary_path}, [
          :binary,
          :exit_status,
          :use_stdio,
          :stream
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

  defp terminate_worker(nil, nil), do: :ok

  defp terminate_worker(port, os_pid) do
    if is_port(port) do
      try do
        Port.close(port)
      catch
        _, _ -> :ok
      end
    end

    if is_integer(os_pid) and os_pid > 0 do
      kill_os_pid(os_pid)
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
    recent_count = Enum.count(timestamps, &(now - &1 <= window_ms))
    recent_count > max_count
  end

  defp verify_binary_provenance(path, nil) do
    if File.regular?(path), do: :ok, else: {:error, {:worker_binary_not_found, path}}
  end

  defp verify_binary_provenance(path, expected_sha256) when is_binary(expected_sha256) do
    if File.regular?(path) do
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

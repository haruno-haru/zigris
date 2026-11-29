defmodule Zigris.Edge.Receiver do
  @moduledoc """
  Fail-closed OTP receiver running on edge nodes (e.g., Nerves ARM64/RISC-V devices)
  to accept, PQC-verify, stage, sandbox, and hot-swap pushed Zigris workers.

  ## Security guarantees (7-gate admission pipeline)
  1. **Fail-closed PQC**: Refuses to start without at least one trusted PQC public key
     (`:mldsa87` / `:slh_dsa_*`). Unsigned bundles are always rejected.
  2. **Strict bounds & slug check**: Enforces `max_bundle_bytes` (default 32 MiB),
     `max_workers` (default 16), and strict deployment slug validation; staged filenames
     are derived solely from the verified SHA-256 hex digest.
  3. **Local SHA-256 recomputation**: Never trusts sender-supplied hashes.
  4. **Zero-execution manifest verification**: Extracts SHA-256-verified embedded
     manifest (rejecting corrupt or dual-blob shadowed manifests) before touching disk.
  5. **CNSA 2.0 PQC signature verification**: Verifies ML-DSA-87 / SLH-DSA signature
     binding `(alg, actual_sha256, manifest.abi_hash)` against `trusted_keys`.
  6. **Hardware/ABI compatibility gate**: Rejects binaries targeting wrong architecture,
     missing CPU ISA features, or incompatible libc before spawning.
  7. **Capability policy ceiling + Nerves `noexec`-safe staging**: Enforces the edge
     node's maximum allowed `Policy` (including Linux Landlock when configured), auto-selects
     an executable writable mount (skipping `noexec` `/tmp` on Nerves), writes `0500`
     content-addressed binaries atomically, and launches a supervised `Zigris.Pool`.
  """

  use GenServer

  alias Zigris.{Manifest, Policy, Pool, PQC, Probe, Variant}
  alias Zigris.Edge.Bundle

  @default_max_bundle_bytes 32 * 1024 * 1024
  @default_max_workers 16

  defstruct [
    :trusted_keys,
    :policy,
    :local_profile,
    :staging_dir,
    :max_bundle_bytes,
    :max_workers,
    :default_timeout,
    :default_limits,
    deployments: %{}
  ]

  @doc """
  Starts a `Zigris.Edge.Receiver` under OTP supervision.

  ## Required options
  - `:trusted_keys` - non-empty list (or map/file path/0-arity fun/MFA) of trusted
    PQC public keys (`%{alg: :mldsa87, public_key: bin}`). Startup fails closed
    with `{:error, :no_trusted_pqc_keys}` if empty or missing.

  ## Optional options
  - `:name` - GenServer registration name (defaults to `Zigris.Edge.Receiver` when started via `child_spec/1`)
  - `:policy` - maximum capability policy allowed for pushed workers (default `:pure`)
  - `:staging_dir` - executable writable directory for staged worker binaries (auto-detects writable non-`noexec` mount when omitted)
  - `:target_profile` - override local `%Zigris.TargetProfile{}` (defaults to `Zigris.Probe.local/0`)
  - `:max_bundle_bytes` - max accepted binary payload size (default `32 MiB`)
  - `:max_workers` - max concurrent deployed workers (default `16`)
  - `:timeout` - default RPC call timeout in ms (default `5_000`)
  - `:limits` - default worker session limits (e.g. `max_crashes: {5, :minute}`)
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) when is_list(opts) do
    {gen_opts, init_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, init_opts, gen_opts)
  end

  @spec child_spec(keyword()) :: Supervisor.child_spec()
  def child_spec(opts) do
    opts = Keyword.put_new(opts, :name, __MODULE__)

    %{
      id: Keyword.get(opts, :name, __MODULE__),
      start: {__MODULE__, :start_link, [opts]},
      type: :worker
    }
  end

  @doc """
  Stops the receiver, terminating all deployed workers and removing staged binaries.
  """
  @spec stop(GenServer.server()) :: :ok
  def stop(server \\ __MODULE__), do: GenServer.stop(server, :normal)

  @doc """
  Verifies and deploys a PQC-signed `%Zigris.Edge.Bundle{}` (or encoded `ZREDGE01` binary).

  ## Options
  - `:replace` - allow zero-downtime hot-swap over an existing deployment with the same name (default `true`)
  - `:pool_size` - number of supervised OS workers in the pool (default `1`)
  - `:timeout` - per-deployment default call timeout in ms
  - `:limits` - per-deployment session limits
  - `:callbacks` - Elixir reverse callbacks map
  - `:structs` - struct hydration map/list
  """
  @spec deploy(GenServer.server(), Bundle.t() | binary(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def deploy(server \\ __MODULE__, bundle_or_bin, opts \\ []) do
    GenServer.call(
      server,
      {:deploy, bundle_or_bin, opts},
      Keyword.get(opts, :deploy_timeout, 30_000)
    )
  end

  @doc """
  Calls an exported Zig function on a deployed worker, returning `{:ok, value} | {:error, reason}`.
  Dispatches outside the Receiver GenServer for full caller concurrency.
  """
  @spec call(GenServer.server(), atom() | String.t(), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:error, term()}
  def call(server \\ __MODULE__, name, fn_name, args, opts \\ []) do
    case call_typed(server, name, fn_name, args, opts) do
      {:ok, _} = ok -> ok
      {:zig_error, reason} -> {:error, reason}
      {:infra_error, reason} -> {:error, reason}
    end
  end

  @doc false
  @spec call_typed(
          GenServer.server(),
          atom() | String.t(),
          String.t() | atom(),
          [term()],
          keyword()
        ) ::
          {:ok, term()} | {:zig_error, term()} | {:infra_error, term()}
  def call_typed(server \\ __MODULE__, name, fn_name, args, opts \\ []) do
    with {:ok, slug} <- Bundle.validate_name(name),
         {:ok, pool_ref} <- lookup_pool(server, slug) do
      Pool.call_typed(pool_ref, fn_name, args, opts)
    else
      {:error, reason} -> {:infra_error, reason}
    end
  end

  @doc """
  Calls an exported Zig function on a deployed worker, returning the value directly or
  raising `Zigris.CrashError` / `Zigris.TimeoutError` / `Zigris.Error` / `Zigris.CallError`.
  """
  @spec call!(GenServer.server(), atom() | String.t(), String.t() | atom(), [term()], keyword()) ::
          term()
  def call!(server \\ __MODULE__, name, fn_name, args, opts \\ []) do
    call_typed(server, name, fn_name, args, opts)
    |> Zigris.Worker.unwrap_direct!(to_string(fn_name))
  end

  @doc """
  Lists metadata for all currently active edge deployments.
  """
  @spec list(GenServer.server()) :: [map()]
  def list(server \\ __MODULE__) do
    GenServer.call(server, :list, 5_000)
  end

  @doc """
  Returns live runtime stats for a named deployment.
  """
  @spec stats(GenServer.server(), atom() | String.t()) :: {:ok, map()} | {:error, term()}
  def stats(server \\ __MODULE__, name) do
    with {:ok, slug} <- Bundle.validate_name(name),
         {:ok, pool_ref} <- lookup_pool(server, slug) do
      Pool.stats(pool_ref)
    end
  end

  @doc """
  Undeploys a named worker, stopping its OS processes and deleting its staged binary
  if no other deployment references it.
  """
  @spec undeploy(GenServer.server(), atom() | String.t()) :: :ok | {:error, term()}
  def undeploy(server \\ __MODULE__, name) do
    with {:ok, slug} <- Bundle.validate_name(name) do
      GenServer.call(server, {:undeploy, slug}, 10_000)
    end
  end

  @doc """
  Resolves a writable, executable staging directory (automatically avoiding `noexec`
  mounts such as `/tmp` on Nerves systems).
  """
  @spec resolve_staging_dir(String.t() | nil) :: {:ok, String.t()} | {:error, term()}
  def resolve_staging_dir(explicit_dir) when is_binary(explicit_dir) do
    dir = Path.expand(explicit_dir)

    cond do
      noexec_mount?(dir) ->
        {:error, {:staging_dir_noexec, dir}}

      true ->
        ensure_writable_exec_dir(dir)
    end
  end

  def resolve_staging_dir(nil) do
    candidates =
      [
        Application.get_env(:zigris, :edge_staging_dir),
        Path.join(Zigris.cache_dir(), "edge_staging"),
        if(File.dir?("/data"), do: "/data/zigris_edge"),
        if(File.dir?("/root"), do: "/root/.cache/zigris/edge_staging"),
        Path.join(System.tmp_dir!(), "zigris_edge")
      ]
      |> Enum.reject(&is_nil/1)
      |> Enum.map(&Path.expand/1)
      |> Enum.uniq()

    Enum.find_value(candidates, {:error, :no_executable_staging_dir}, fn dir ->
      if noexec_mount?(dir) do
        nil
      else
        case ensure_writable_exec_dir(dir) do
          {:ok, ready} -> {:ok, ready}
          {:error, _} -> nil
        end
      end
    end)
  end

  def resolve_staging_dir(other), do: {:error, {:invalid_staging_dir, other}}

  # -- GenServer callbacks --

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)

    with {:ok, trusted_keys} <- resolve_required_trusted_keys(Keyword.get(opts, :trusted_keys)),
         {:ok, policy} <- Policy.normalize(Keyword.get(opts, :policy, :pure)),
         {:ok, staging_dir} <- resolve_staging_dir(Keyword.get(opts, :staging_dir)) do
      local_profile = Keyword.get(opts, :target_profile) || Probe.local()

      state = %__MODULE__{
        trusted_keys: trusted_keys,
        policy: policy,
        local_profile: local_profile,
        staging_dir: staging_dir,
        max_bundle_bytes: Keyword.get(opts, :max_bundle_bytes, @default_max_bundle_bytes),
        max_workers: Keyword.get(opts, :max_workers, @default_max_workers),
        default_timeout: Keyword.get(opts, :timeout),
        default_limits: Keyword.get(opts, :limits, []),
        deployments: %{}
      }

      {:ok, state}
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  @impl true
  def handle_call({:lookup, slug}, _from, state) do
    case Map.fetch(state.deployments, slug) do
      {:ok, %{pool: pool}} -> {:reply, {:ok, pool}, state}
      :error -> {:reply, {:error, {:unknown_deployment, slug}}, state}
    end
  end

  def handle_call(:list, _from, state) do
    items =
      state.deployments
      |> Map.values()
      |> Enum.map(&public_deployment_summary/1)
      |> Enum.sort_by(& &1.name)

    {:reply, items, state}
  end

  def handle_call({:deploy, bundle_or_bin, opts}, _from, state) do
    case do_deploy(bundle_or_bin, opts, state) do
      {:ok, summary, new_state} -> {:reply, {:ok, summary}, new_state}
      {:error, reason} -> {:reply, {:error, reason}, state}
    end
  end

  def handle_call({:undeploy, slug}, _from, state) do
    case Map.pop(state.deployments, slug) do
      {nil, _} ->
        {:reply, {:error, {:unknown_deployment, slug}}, state}

      {entry, remaining} ->
        safe_stop_pool(entry.pool)
        maybe_cleanup_staged_binary(entry.binary_path, remaining)
        {:reply, :ok, %{state | deployments: remaining}}
    end
  end

  @impl true
  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    Enum.each(state.deployments, fn {_name, entry} ->
      safe_stop_pool(entry.pool)
      File.rm(entry.binary_path)
    end)

    :ok
  end

  # -- 7-gate verified deployment pipeline --

  defp do_deploy(bundle_or_bin, opts, state) do
    replace? = Keyword.get(opts, :replace, true)
    pool_size = Keyword.get(opts, :pool_size, 1)

    with {:ok, %Bundle{} = bundle} <- decode_if_binary(bundle_or_bin, state.max_bundle_bytes),
         {:ok, slug} <- Bundle.validate_name(bundle.name),
         :ok <- check_capacity_and_replace(slug, replace?, state),
         :ok <- check_bundle_size(bundle.binary, state.max_bundle_bytes),
         {:ok, actual_sha} <- verify_sha256(bundle.binary, bundle.binary_sha256),
         {:ok, manifest} <- Manifest.extract_from_binary(bundle.binary),
         :ok <- verify_abi_match(bundle.abi_hash, manifest.abi_hash),
         {:ok, sig_env} <- PQC.decode_envelope(bundle.signature_json),
         :ok <- PQC.verify_artifact(sig_env, actual_sha, manifest.abi_hash, state.trusted_keys),
         :ok <- Variant.check_compatible(manifest, state.local_profile),
         :ok <- Policy.check_allowed(state.policy, manifest.policy),
         {:ok, staged_path} <-
           stage_binary_atomically(state.staging_dir, actual_sha, bundle.binary) do
      start_opts =
        [
          size: pool_size,
          binary_path: staged_path,
          expected_sha256: actual_sha,
          manifest: manifest,
          policy: state.policy,
          limits: Keyword.merge(state.default_limits, Keyword.get(opts, :limits, [])),
          callbacks: Keyword.get(opts, :callbacks, %{}),
          structs: Keyword.get(opts, :structs)
        ]
        |> then(fn acc ->
          case Keyword.get(opts, :timeout, state.default_timeout) do
            nil -> acc
            t -> Keyword.put(acc, :timeout, t)
          end
        end)

      case Pool.start_link(start_opts) do
        {:ok, new_pool} ->
          old_entry = Map.get(state.deployments, slug)
          {:ok, pool_stats} = Pool.stats(new_pool)

          entry = %{
            name: slug,
            pool: new_pool,
            pool_size: pool_size,
            binary_path: staged_path,
            binary_sha256: actual_sha,
            abi_hash: manifest.abi_hash,
            target: manifest.target,
            pqc_alg: sig_env.alg,
            pqc_key_id: sig_env.key_id,
            sandbox: get_sandbox_status(pool_stats),
            shm_sideband: get_shm_status(pool_stats),
            functions: Enum.map(manifest.functions, & &1["name"]),
            deployed_at: DateTime.utc_now()
          }

          new_deployments = Map.put(state.deployments, slug, entry)

          if old_entry != nil do
            safe_stop_pool(old_entry.pool)
            maybe_cleanup_staged_binary(old_entry.binary_path, new_deployments)
          end

          {:ok, public_deployment_summary(entry), %{state | deployments: new_deployments}}

        {:error, reason} ->
          maybe_cleanup_staged_binary(staged_path, state.deployments)
          {:error, reason}
      end
    end
  end

  defp lookup_pool(server, slug) do
    try do
      GenServer.call(server, {:lookup, slug}, 5_000)
    catch
      :exit, {:noproc, _} -> {:error, :receiver_not_running}
      :exit, {:timeout, _} -> {:error, :receiver_timeout}
    end
  end

  defp decode_if_binary(%Bundle{} = b, _max_bytes), do: {:ok, b}

  defp decode_if_binary(raw, max_bytes) when is_binary(raw) do
    Bundle.decode(raw, max_binary_bytes: max_bytes)
  end

  defp decode_if_binary(_, _), do: {:error, :invalid_edge_bundle}

  defp check_capacity_and_replace(slug, replace?, state) do
    exists? = Map.has_key?(state.deployments, slug)

    cond do
      exists? and not replace? ->
        {:error, {:already_deployed, slug}}

      not exists? and map_size(state.deployments) >= state.max_workers ->
        {:error, {:max_workers_reached, state.max_workers}}

      true ->
        :ok
    end
  end

  defp check_bundle_size(bin, max_bytes) when is_binary(bin) do
    sz = byte_size(bin)

    cond do
      sz == 0 -> {:error, :empty_bundle_binary}
      sz > max_bytes -> {:error, {:bundle_too_large, sz, max: max_bytes}}
      true -> :ok
    end
  end

  defp verify_sha256(bin, claimed) do
    actual = :crypto.hash(:sha256, bin) |> Base.encode16(case: :lower)

    if is_binary(claimed) and String.downcase(claimed) == actual do
      {:ok, actual}
    else
      {:error, :binary_sha256_mismatch}
    end
  end

  defp verify_abi_match(claimed, actual) do
    if is_binary(claimed) and String.downcase(claimed) == String.downcase(actual) do
      :ok
    else
      {:error, :abi_hash_mismatch}
    end
  end

  defp stage_binary_atomically(staging_dir, sha256, bin) do
    final_path = Path.join(staging_dir, "zigris_edge_#{sha256}")

    if File.regular?(final_path) and file_sha256_matches?(final_path, sha256) do
      _ = File.chmod(final_path, 0o500)
      {:ok, final_path}
    else
      nonce = Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)
      tmp_path = Path.join(staging_dir, ".tmp_#{sha256}_#{nonce}")

      try do
        with :ok <- File.write(tmp_path, bin),
             :ok <- File.chmod(tmp_path, 0o500),
             :ok <- File.rename(tmp_path, final_path) do
          {:ok, final_path}
        end
      rescue
        e ->
          File.rm(tmp_path)
          {:error, {:staging_write_failed, e}}
      end
    end
  end

  defp file_sha256_matches?(path, expected_sha) do
    case File.read(path) do
      {:ok, bytes} ->
        actual = :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
        actual == expected_sha

      _ ->
        false
    end
  end

  defp maybe_cleanup_staged_binary(path, active_deployments) do
    still_used? =
      active_deployments
      |> Map.values()
      |> Enum.any?(&(&1.binary_path == path))

    unless still_used? do
      # Make owner-writable before rm on stricter filesystems
      _ = File.chmod(path, 0o600)
      _ = File.rm(path)
    end

    :ok
  end

  defp safe_stop_pool(pool) do
    try do
      Pool.stop(pool)
    catch
      _, _ -> :ok
    end
  end

  defp get_sandbox_status(%{workers: [%{sandbox: sb} | _]}), do: sb
  defp get_sandbox_status(_), do: :unknown

  defp get_shm_status(%{workers: [%{shm_sideband: shm} | _]}), do: shm
  defp get_shm_status(_), do: false

  defp public_deployment_summary(entry) do
    %{
      name: entry.name,
      pool_size: entry.pool_size,
      binary_sha256: entry.binary_sha256,
      abi_hash: entry.abi_hash,
      target: entry.target,
      pqc_alg: entry.pqc_alg,
      pqc_key_id: entry.pqc_key_id,
      sandbox: entry.sandbox,
      shm_sideband: entry.shm_sideband,
      functions: entry.functions,
      deployed_at: entry.deployed_at
    }
  end

  defp resolve_required_trusted_keys(nil), do: {:error, :no_trusted_pqc_keys}
  defp resolve_required_trusted_keys([]), do: {:error, :no_trusted_pqc_keys}

  defp resolve_required_trusted_keys(map) when is_map(map) do
    if map_size(map) == 0, do: {:error, :no_trusted_pqc_keys}, else: {:ok, map}
  end

  defp resolve_required_trusted_keys(fun) when is_function(fun, 0),
    do: resolve_required_trusted_keys(fun.())

  defp resolve_required_trusted_keys({m, f, a})
       when is_atom(m) and is_atom(f) and is_list(a),
       do: resolve_required_trusted_keys(apply(m, f, a))

  defp resolve_required_trusted_keys(path) when is_binary(path) do
    with {:ok, key} <- PQC.load_public_key(path) do
      {:ok, [key]}
    end
  end

  defp resolve_required_trusted_keys(list) when is_list(list) do
    Enum.reduce_while(list, {:ok, []}, fn
      path, {:ok, acc} when is_binary(path) ->
        case PQC.load_public_key(path) do
          {:ok, key} -> {:cont, {:ok, [key | acc]}}
          {:error, _} = err -> {:halt, err}
        end

      key, {:ok, acc} when is_map(key) ->
        {:cont, {:ok, [key | acc]}}

      other, _ ->
        {:halt, {:error, {:invalid_trusted_key_entry, other}}}
    end)
    |> case do
      {:ok, []} -> {:error, :no_trusted_pqc_keys}
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      err -> err
    end
  end

  defp resolve_required_trusted_keys(other), do: {:error, {:invalid_trusted_keys, other}}

  defp noexec_mount?(dir) do
    case :os.type() do
      {:unix, :linux} ->
        case File.read("/proc/mounts") do
          {:ok, content} ->
            dir_clean = String.trim_trailing(Path.expand(dir), "/")

            best_mount =
              content
              |> String.split("\n", trim: true)
              |> Enum.reduce(nil, fn line, best ->
                case String.split(line, " ") do
                  [_dev, raw_mp, _fs, opts_str | _] ->
                    mp = String.replace(raw_mp, "\\040", " ")
                    mp_clean = if mp == "/", do: "", else: String.trim_trailing(mp, "/")

                    matches? =
                      mp == "/" or dir_clean == mp_clean or
                        String.starts_with?(dir_clean, mp_clean <> "/")

                    if matches? do
                      mp_len = byte_size(mp)

                      if best == nil or mp_len > elem(best, 0) do
                        {mp_len, opts_str}
                      else
                        best
                      end
                    else
                      best
                    end

                  _ ->
                    best
                end
              end)

            case best_mount do
              {_len, opts_str} -> "noexec" in String.split(opts_str, ",")
              nil -> false
            end

          _ ->
            false
        end

      _ ->
        false
    end
  end

  defp ensure_writable_exec_dir(dir) do
    with :ok <- File.mkdir_p(dir),
         :ok <- File.chmod(dir, 0o700) do
      probe = Path.join(dir, ".zigris_probe_#{:erlang.unique_integer([:positive])}")

      case File.write(probe, "ok") do
        :ok ->
          File.rm(probe)
          {:ok, dir}

        {:error, reason} ->
          {:error, {:staging_dir_not_writable, dir, reason}}
      end
    else
      {:error, reason} -> {:error, {:staging_dir_init_failed, dir, reason}}
    end
  end
end

defmodule Zigris.Edge do
  @moduledoc """
  Control-plane API for probing remote edge hardware, cross-compiling Zig workers
  for the exact target CPU feature intersection, signing with CNSA 2.0 PQC
  (`:mldsa87` / `:slh_dsa_*`), pushing signed bundles to remote `Zigris.Edge.Receiver`
  nodes, and invoking deployed edge workers.

  ## End-to-end example

      # 1. Probe edge hardware, cross-compile locally, sign with ML-DSA-87, and deploy
      {:ok, info} =
        Zigris.Edge.push(:"nerves@nerves.local", MyApp.Vision,
          name: :vision,
          pqc_keypair: keypair,
          optimize: :release_fast
        )

      # 2. Invoke the deployed ARM64 worker directly
      out = Zigris.Edge.call!(:"nerves@nerves.local", :vision, "relu_scale", [tensor, 2.0])
  """

  alias Zigris.{Compiler, PQC, Probe, TargetProfile, Worker}
  alias Zigris.Edge.{Bundle, Receiver}

  @default_erpc_timeout 30_000

  @doc """
  Probes the hardware architecture, OS/ABI, and multi-core CPU feature intersection
  of `target_node` (local or remote over Erlang distribution).
  """
  @spec probe(node(), keyword()) :: {:ok, TargetProfile.t()} | {:error, term()}
  def probe(target_node, opts \\ []) when is_atom(target_node) do
    if target_node == node() do
      {:ok, Probe.local()}
    else
      timeout = Keyword.get(opts, :timeout, 10_000)

      try do
        {:ok, :erpc.call(target_node, Probe, :local, [], timeout)}
      catch
        kind, reason -> {:error, {:edge_probe_failed, target_node, {kind, reason}}}
      end
    end
  end

  @doc """
  Cross-compiles a Zig source file, inline `{:inline, zig_code}`, or `Zigris.Worker`
  module for the specified target and signs it into a portable `%Zigris.Edge.Bundle{}`.

  ## Options
  - `:pqc_keypair` or `:pqc_key_path` - **required** PQC signing keypair (`:mldsa87` / `:slh_dsa_*`)
  - `:name` - logical deployment slug (defaults to worker subdir or `.zig` basename)
  - `:target_profile` - `%Zigris.TargetProfile{}` (e.g. from `Zigris.Edge.probe/1`). For Linux targets, defaults to static `musl` (`<arch>-linux-musl`) for maximum libc portability unless `abi: :native` is passed.
  - `:profile` - named preset from `config :zigris, :profiles`
  - `:target` / `:cpu` - explicit Zig `-target` / `-mcpu` strings
  - `:optimize` - `:release_fast` (default), `:release_safe`, `:release_small`, or `:debug`
  """
  @spec build_bundle(module() | String.t() | {:inline, String.t()}, keyword()) ::
          {:ok, Bundle.t()} | {:error, term()}
  def build_bundle(source_or_mod, opts \\ []) when is_list(opts) do
    with {:ok, keypair} <- resolve_signing_key(opts),
         {:ok, source_path, default_name} <- resolve_source(source_or_mod, opts),
         name = Keyword.get(opts, :name, default_name),
         {:ok, slug} <- Bundle.validate_name(name),
         compile_opts = build_compile_opts(opts),
         {:ok, build} <- Compiler.compile(source_path, compile_opts) do
      Bundle.from_file(slug, build.binary_path, keypair)
    end
  end

  @doc """
  Deploys a pre-built `%Zigris.Edge.Bundle{}` (or encoded `ZREDGE01` binary) to
  `target_node`'s `Zigris.Edge.Receiver`.
  """
  @spec deploy(node(), Bundle.t() | binary(), keyword()) :: {:ok, map()} | {:error, term()}
  def deploy(target_node, bundle_or_bin, opts \\ []) when is_atom(target_node) do
    receiver = Keyword.get(opts, :receiver, Receiver)
    erpc_timeout = Keyword.get(opts, :erpc_timeout, @default_erpc_timeout)

    deploy_opts =
      Keyword.take(opts, [
        :replace,
        :pool_size,
        :timeout,
        :limits,
        :callbacks,
        :structs,
        :deploy_timeout,
        :hot_swap_drain_ms
      ])

    if target_node == node() do
      safe_local_call(fn -> Receiver.deploy(receiver, bundle_or_bin, deploy_opts) end)
    else
      with {:ok, wire_bin} <- encode_for_wire(bundle_or_bin) do
        try do
          :erpc.call(
            target_node,
            Receiver,
            :deploy,
            [receiver, wire_bin, deploy_opts],
            erpc_timeout
          )
        catch
          kind, reason -> {:error, {:edge_deploy_failed, target_node, {kind, reason}}}
        end
      end
    end
  end

  @doc """
  One-step edge push: probes `target_node` (unless `:target_profile`, `:profile`, or
  `:target` is explicitly supplied), cross-compiles locally, PQC-signs with ML-DSA-87 /
  SLH-DSA, and deploys to `target_node`'s `Zigris.Edge.Receiver`.
  """
  @spec push(node(), module() | String.t() | {:inline, String.t()}, keyword()) ::
          {:ok, map()} | {:error, term()}
  def push(target_node, source_or_mod, opts \\ []) when is_atom(target_node) do
    with {:ok, build_opts} <- maybe_probe_target(target_node, opts),
         {:ok, bundle} <- build_bundle(source_or_mod, build_opts) do
      deploy(target_node, bundle, opts)
    end
  end

  @doc """
  Invokes an exported function on a deployed edge worker, returning `{:ok, value} | {:error, reason}`.
  """
  @spec call(node(), atom() | String.t(), String.t() | atom(), [term()], keyword()) ::
          {:ok, term()} | {:error, term()}
  def call(target_node, name, fn_name, args, opts \\ []) when is_atom(target_node) do
    case call_typed(target_node, name, fn_name, args, opts) do
      {:ok, _} = ok -> ok
      {:zig_error, reason} -> {:error, reason}
      {:infra_error, reason} -> {:error, reason}
    end
  end

  @doc """
  Invokes an exported function on a deployed edge worker, returning the result directly
  or raising `Zigris.CrashError` / `Zigris.TimeoutError` / `Zigris.Error` / `Zigris.CallError`.
  """
  @spec call!(node(), atom() | String.t(), String.t() | atom(), [term()], keyword()) :: term()
  def call!(target_node, name, fn_name, args, opts \\ []) when is_atom(target_node) do
    call_typed(target_node, name, fn_name, args, opts)
    |> Worker.unwrap_direct!(to_string(fn_name))
  end

  @doc """
  Lists active deployments on `target_node`.
  """
  @spec list(node(), keyword()) :: {:ok, [map()]} | {:error, term()}
  def list(target_node, opts \\ []) when is_atom(target_node) do
    receiver = Keyword.get(opts, :receiver, Receiver)
    timeout = Keyword.get(opts, :timeout, 10_000)

    if target_node == node() do
      safe_local_call(fn -> {:ok, Receiver.list(receiver)} end)
    else
      try do
        {:ok, :erpc.call(target_node, Receiver, :list, [receiver], timeout)}
      catch
        kind, reason -> {:error, {:edge_rpc_failed, target_node, {kind, reason}}}
      end
    end
  end

  @doc """
  Returns runtime statistics for a deployed worker on `target_node`.
  """
  @spec stats(node(), atom() | String.t(), keyword()) :: {:ok, map()} | {:error, term()}
  def stats(target_node, name, opts \\ []) when is_atom(target_node) do
    receiver = Keyword.get(opts, :receiver, Receiver)
    timeout = Keyword.get(opts, :timeout, 10_000)

    if target_node == node() do
      safe_local_call(fn -> Receiver.stats(receiver, name) end)
    else
      try do
        :erpc.call(target_node, Receiver, :stats, [receiver, name], timeout)
      catch
        kind, reason -> {:error, {:edge_rpc_failed, target_node, {kind, reason}}}
      end
    end
  end

  @doc """
  Undeploys a named worker from `target_node`, stopping its OS processes and removing
  its staged binary.
  """
  @spec undeploy(node(), atom() | String.t(), keyword()) :: :ok | {:error, term()}
  def undeploy(target_node, name, opts \\ []) when is_atom(target_node) do
    receiver = Keyword.get(opts, :receiver, Receiver)
    timeout = Keyword.get(opts, :timeout, 10_000)

    if target_node == node() do
      safe_local_call(fn -> Receiver.undeploy(receiver, name) end)
    else
      try do
        :erpc.call(target_node, Receiver, :undeploy, [receiver, name], timeout)
      catch
        kind, reason -> {:error, {:edge_rpc_failed, target_node, {kind, reason}}}
      end
    end
  end

  defp call_typed(target_node, name, fn_name, args, opts) do
    receiver = Keyword.get(opts, :receiver, Receiver)
    call_opts = Keyword.take(opts, [:timeout, :on_event])

    if target_node == node() do
      Receiver.call_typed(receiver, name, fn_name, args, call_opts)
    else
      erpc_timeout =
        case Keyword.get(opts, :timeout) do
          :infinity -> :infinity
          ms when is_integer(ms) and ms > 0 -> ms + 5_000
          _ -> @default_erpc_timeout
        end

      try do
        :erpc.call(
          target_node,
          Receiver,
          :call_typed,
          [receiver, name, fn_name, args, call_opts],
          erpc_timeout
        )
      catch
        kind, reason -> {:infra_error, {:edge_rpc_failed, target_node, {kind, reason}}}
      end
    end
  end

  defp maybe_probe_target(target_node, opts) do
    has_explicit_target? =
      Keyword.has_key?(opts, :target_profile) or Keyword.has_key?(opts, :profile) or
        Keyword.has_key?(opts, :target)

    if has_explicit_target? do
      {:ok, opts}
    else
      with {:ok, tp} <- probe(target_node, opts) do
        {:ok, Keyword.put(opts, :target_profile, tp)}
      end
    end
  end

  defp resolve_signing_key(opts) do
    cond do
      is_map(Keyword.get(opts, :pqc_keypair)) ->
        {:ok, Keyword.fetch!(opts, :pqc_keypair)}

      is_binary(Keyword.get(opts, :pqc_key_path)) ->
        PQC.load_keypair(Keyword.fetch!(opts, :pqc_key_path))

      true ->
        {:error, :pqc_signing_key_required}
    end
  end

  defp resolve_source({:inline, code}, opts) when is_binary(code) do
    name = Keyword.get(opts, :name, "inline_edge")
    path = Worker.write_inline_zig!(Zigris.Edge.Inline, [code], opts)
    {:ok, path, to_string(name)}
  end

  defp resolve_source(path, _opts) when is_binary(path) do
    expanded = Path.expand(path)

    if File.regular?(expanded) do
      {:ok, expanded, Path.basename(expanded, ".zig")}
    else
      {:error, {:zig_source_not_found, expanded}}
    end
  end

  defp resolve_source(mod, _opts) when is_atom(mod) do
    case Code.ensure_loaded(mod) do
      {:module, ^mod} ->
        if function_exported?(mod, :__zigris_build__, 0) do
          build = mod.__zigris_build__()

          default_name =
            if function_exported?(mod, :__zigris_bundle_subdir__, 0) do
              mod.__zigris_bundle_subdir__()
            else
              mod |> Module.split() |> List.last() |> Macro.underscore()
            end

          {:ok, build.source_path, default_name}
        else
          {:error, {:not_a_zigris_worker, mod}}
        end

      {:error, reason} ->
        {:error, {:worker_module_not_loaded, mod, reason}}
    end
  end

  defp resolve_source(other, _opts), do: {:error, {:invalid_edge_source, other}}

  defp build_compile_opts(opts) do
    base =
      opts
      |> Keyword.take([:profile, :target, :cpu, :optimize, :zig_version, :cache_dir, :force])
      |> Keyword.put_new(:optimize, :release_fast)

    case Keyword.get(opts, :target_profile) do
      %TargetProfile{} = tp ->
        # Static musl binaries run on both musl (Nerves/Alpine) and glibc Linux systems
        # without libc version drift; pass `abi: :native` to force glibc dynamic linking.
        zig_target =
          case {tp.os, Keyword.get(opts, :abi, :portable)} do
            {:linux, :portable} -> "#{tp.arch}-linux-musl"
            _ -> TargetProfile.to_zig_target(tp)
          end

        base
        |> Keyword.put_new(:target, zig_target)
        |> Keyword.put_new(:cpu, TargetProfile.to_zig_cpu(tp))

      _ ->
        base
    end
  end

  defp encode_for_wire(%Bundle{} = bundle), do: Bundle.encode(bundle)
  defp encode_for_wire(raw) when is_binary(raw), do: {:ok, raw}
  defp encode_for_wire(_), do: {:error, :invalid_edge_bundle}

  defp safe_local_call(fun) do
    try do
      fun.()
    catch
      :exit, {:noproc, _} -> {:error, :receiver_not_running}
      :exit, {:timeout, _} -> {:error, :receiver_timeout}
      :exit, reason -> {:error, {:receiver_exit, reason}}
    end
  end
end

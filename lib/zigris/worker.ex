defmodule Zigris.Worker do
  @moduledoc """
  Zero-parser macro generating strongly-typed Elixir functions, OTP `child_spec/1`,
  and `@spec`s directly from a compiled Zig worker's SHA-256-verified Manifest.

  Supports both external `.zig` files (`zig: "vision.zig"`) and inline `~Z\"\"\"...\"\"\"`
  blocks (written by content hash to cache and compiled through the exact same
  Zig comptime reflection pipeline with zero syntax parsing).

  Generated functions work seamlessly in three ways:
  - **Zero-PID default calls** (`MyWorker.add(1, 2)`): dispatches to the module's
    OTP-supervised pool (`children = [MyWorker]`), or lazily starts a supervised
    pool on first call in IEx/Livebook/scripts. Calls passing a `%Zigris.Handle{}`
    automatically route to the owning worker PID (transparent handle affinity).
  - **Explicit pool calls** (`MyWorker.add(pool, 1, 2)`).
  - **Isolated session calls** (`MyWorker.add(session, 1, 2)`).

  ## Options
  - `:zig` - path to a `.zig` file (relative to the module file or project root); mutually exclusive with `~Z`
  - `:policy` - capability policy (`:pure` default, `:unrestricted`, or `[base: :pure, allow: [...], enforcement: :manifest | :best_effort | :kernel]`)
  - `:optimize` - Zig optimization mode (`:release_safe` default, `:release_fast`, `:release_small`, `:debug`)
  - `:pool_size` - default worker count for supervised / lazy pools (positive integer)
  - `:timeout` - default RPC call timeout in ms or `:infinity` (default `5_000`)
  - `:limits` - session limits such as `[max_crashes: {5, :minute}]`
  - `:structs` - Elixir struct modules to hydrate matching Zig struct returns
  - `:profiles` - list of target profile keys from `config :zigris, :profiles` for `mix zigris.build` / `Zigris.Release`
  - `:otp_app` - OTP application name owning `priv/zigris/workers/<subdir>` in production releases
  - `:bundled` - custom subdirectory name under `priv/zigris/workers/` (defaults to underscored module name)
  - `:require_bundled` - when `true`, fails closed if precompiled bundled binaries are absent (disallows dev cache and runtime `:precompiled_dir` overrides)
  - `:trusted_keys` - PQC public key allowlist (list/map/file path/0-arity fun/MFA) pinned at module level for bundled binary verification
  - `:watch_files` - additional files tracked via `@external_resource` for recompilation
  - `:zig_version` - Zig compiler version override
  """

  alias Zigris.{Compiler, Handle, Policy, Pool, Precompiled, PQC, Session, Wire}

  @reserved_names MapSet.new([
                    "child_spec",
                    "start_supervised",
                    "start_link",
                    "start_pool",
                    "stop",
                    "stats",
                    "describe",
                    "drop_handle",
                    "sigil_Z",
                    "__manifest__",
                    "__zigris_build__",
                    "__zigris_profiles__",
                    "__zigris_bundle_subdir__",
                    "__zigris_otp_app__"
                  ])

  @valid_fn_ident ~r/\A[a-z][a-z0-9_]*\z/
  @valid_subdir_regex ~r/\A[a-zA-Z0-9][a-zA-Z0-9._-]*\z/
  @valid_call_opt_keys [:timeout, :on_event]

  @doc """
  Inline Zig source block sigil (zero syntax parsing; compiled identically to `.zig` files).
  """
  defmacro sigil_Z({:<<>>, _, [code]}, _modifiers) when is_binary(code) do
    quote do
      @zigris_inline_blocks unquote(code)
    end
  end

  defmacro sigil_Z(_, _) do
    raise CompileError,
      description:
        "Zigris ~Z sigil requires a literal Zig source string without Elixir \#{...} interpolation."
  end

  @doc false
  def dispatch_call_typed({:zigris_pool, _, _, _, _} = pool, fn_name, args, opts) do
    Pool.call_typed(pool, fn_name, args, opts)
  end

  def dispatch_call_typed(worker, fn_name, args, opts) do
    case is_atom(worker) and Pool.whereis(worker) do
      {:ok, pool_ref} -> Pool.call_typed(pool_ref, fn_name, args, opts)
      _ -> Session.call_typed(worker, fn_name, args, opts)
    end
  end

  @doc false
  def dispatch_zero_arg_typed(mod, opts_fun, fn_name, target_or_opts) do
    if Keyword.keyword?(target_or_opts) do
      Pool.call_default_typed(mod, opts_fun, fn_name, [], target_or_opts)
    else
      dispatch_call_typed(target_or_opts, fn_name, [], [])
    end
  end

  @doc false
  def dispatch_ambiguous_typed(mod, opts_fun, fn_name, [first | rest] = all_args) do
    last = List.last(rest)

    cond do
      explicit_target?(first) ->
        dispatch_call_typed(first, fn_name, rest, [])

      valid_call_opts?(last) ->
        wire_args = Enum.slice(all_args, 0, length(all_args) - 1)
        Pool.call_default_typed(mod, opts_fun, fn_name, wire_args, last)

      true ->
        {:infra_error, {:invalid_call_target_or_options, first, last}}
    end
  end

  defp valid_call_opts?([]), do: true

  defp valid_call_opts?(list) when is_list(list) do
    Keyword.keyword?(list) and Enum.all?(list, fn {k, _} -> k in @valid_call_opt_keys end)
  end

  defp valid_call_opts?(_), do: false

  @doc false
  def unwrap_direct!({:ok, value}, _fn_name), do: value

  def unwrap_direct!({:zig_error, reason}, fn_name),
    do: raise(Zigris.Error, reason: reason, function: fn_name)

  def unwrap_direct!({:infra_error, err}, fn_name), do: raise_infra!(err, fn_name)

  @doc false
  def unwrap_fallible!({:ok, _} = ok, _fn_name), do: ok
  def unwrap_fallible!({:zig_error, reason}, _fn_name), do: {:error, reason}
  def unwrap_fallible!({:infra_error, err}, fn_name), do: raise_infra!(err, fn_name)

  @doc false
  def unwrap_fallible_void!({:ok, :ok}, _fn_name), do: :ok
  def unwrap_fallible_void!({:zig_error, reason}, _fn_name), do: {:error, reason}
  def unwrap_fallible_void!({:infra_error, err}, fn_name), do: raise_infra!(err, fn_name)

  @doc false
  def unwrap_bang!({:ok, value}, _fn_name), do: value

  def unwrap_bang!({:zig_error, reason}, fn_name),
    do: raise(Zigris.Error, reason: reason, function: fn_name)

  def unwrap_bang!({:infra_error, err}, fn_name), do: raise_infra!(err, fn_name)

  defp raise_infra!(%Zigris.Crash{reason: :timeout_killed} = crash, fn_name) do
    raise Zigris.TimeoutError,
      function: crash.function || fn_name,
      timeout_ms: crash.timeout_ms,
      worker_restarted?: true,
      crash: crash
  end

  defp raise_infra!({:call_timeout, timeout_ms}, fn_name) do
    raise Zigris.TimeoutError,
      function: fn_name,
      timeout_ms: timeout_ms,
      worker_restarted?: false
  end

  defp raise_infra!(%Zigris.Crash{} = crash, _fn_name) do
    raise Zigris.CrashError, crash
  end

  defp raise_infra!(reason, fn_name) do
    raise Zigris.CallError, reason: reason, function: fn_name
  end

  defp explicit_target?(x) when is_pid(x), do: true
  defp explicit_target?({:zigris_pool, _, _, _, _}), do: true
  defp explicit_target?({:via, _, _}), do: true
  defp explicit_target?({:global, _}), do: true

  defp explicit_target?(x) when is_atom(x) and not is_nil(x) and not is_boolean(x) do
    match?({:ok, _}, Pool.whereis(x)) or Session.session_process?(x)
  end

  defp explicit_target?(_), do: false

  @doc false
  def resolve_runtime_artifact(
        build,
        host_policy,
        otp_app,
        bundle_subdir,
        require_bundled?,
        mod_trusted_keys,
        safe_opts
      ) do
    has_precompiled_dir? = Keyword.has_key?(safe_opts, :precompiled_dir)

    cond do
      require_bundled? and has_precompiled_dir? ->
        {:error, :precompiled_dir_disallowed_when_require_bundled}

      has_precompiled_dir? ->
        dir = Keyword.fetch!(safe_opts, :precompiled_dir)

        if is_binary(dir) do
          with {:ok, resolved_keys} <- resolve_effective_trusted_keys(mod_trusted_keys, safe_opts),
               select_opts = build_select_opts(resolved_keys, safe_opts),
               {:ok, selected} <- Precompiled.select_from_dir(dir, select_opts),
               :ok <- verify_selected_contract(selected, build.manifest, host_policy) do
            {:ok, selected.binary_path, selected.binary_sha256, selected.manifest}
          end
        else
          {:error, {:invalid_precompiled_dir, dir}}
        end

      is_atom(otp_app) and not is_nil(otp_app) and bundled_dir_present?(otp_app, bundle_subdir) ->
        with {:ok, resolved_keys} <- resolve_effective_trusted_keys(mod_trusted_keys, safe_opts),
             select_opts = build_select_opts(resolved_keys, safe_opts),
             {:ok, selected} <- Precompiled.select_bundled(otp_app, bundle_subdir, select_opts),
             :ok <- verify_selected_contract(selected, build.manifest, host_policy) do
          {:ok, selected.binary_path, selected.binary_sha256, selected.manifest}
        end

      require_bundled? ->
        {:error, {:bundled_worker_missing, otp_app, bundle_subdir}}

      true ->
        {:ok, build.binary_path, build.binary_sha256, build.manifest}
    end
  end

  defp build_select_opts(resolved_keys, safe_opts) do
    [trusted_keys: resolved_keys]
    |> then(fn acc ->
      case Keyword.fetch(safe_opts, :target_profile) do
        {:ok, tp} -> Keyword.put(acc, :target_profile, tp)
        :error -> acc
      end
    end)
  end

  defp resolve_effective_trusted_keys(mod_trusted_keys, safe_opts) do
    app_trusted_keys = Application.get_env(:zigris, :trusted_keys)
    has_runtime_key? = Keyword.has_key?(safe_opts, :trusted_keys)
    runtime_keys = Keyword.get(safe_opts, :trusted_keys)

    cond do
      # Module-pinned trusted_keys cannot be overridden or cleared at runtime
      mod_trusted_keys != nil and has_runtime_key? ->
        {:error, :trusted_keys_locked_by_module}

      mod_trusted_keys != nil ->
        resolve_non_empty_trusted_keys(mod_trusted_keys)

      # App-env trusted_keys cannot be weakened/cleared to nil/empty at runtime
      app_trusted_keys != nil and has_runtime_key? and runtime_keys in [nil, [], %{}] ->
        {:error, :no_trusted_pqc_keys}

      has_runtime_key? ->
        if runtime_keys == nil do
          {:error, :no_trusted_pqc_keys}
        else
          resolve_non_empty_trusted_keys(runtime_keys)
        end

      app_trusted_keys != nil ->
        resolve_non_empty_trusted_keys(app_trusted_keys)

      true ->
        {:ok, nil}
    end
  end

  defp resolve_non_empty_trusted_keys(nil), do: {:error, :no_trusted_pqc_keys}
  defp resolve_non_empty_trusted_keys([]), do: {:error, :no_trusted_pqc_keys}

  defp resolve_non_empty_trusted_keys(fun) when is_function(fun, 0),
    do: resolve_non_empty_trusted_keys(fun.())

  defp resolve_non_empty_trusted_keys({m, f, a})
       when is_atom(m) and is_atom(f) and is_list(a),
       do: resolve_non_empty_trusted_keys(apply(m, f, a))

  defp resolve_non_empty_trusted_keys(path) when is_binary(path) do
    with {:ok, key} <- PQC.load_public_key(path),
         :ok <- PQC.validate_trusted_keys([key]) do
      {:ok, [key]}
    end
  end

  defp resolve_non_empty_trusted_keys(keys) when is_map(keys) do
    with :ok <- PQC.validate_trusted_keys(keys) do
      {:ok, keys}
    end
  end

  defp resolve_non_empty_trusted_keys(list) when is_list(list) do
    Enum.reduce_while(list, {:ok, []}, fn
      path, {:ok, acc} when is_binary(path) ->
        case PQC.load_public_key(path) do
          {:ok, key} -> {:cont, {:ok, [key | acc]}}
          {:error, _} = err -> {:halt, err}
        end

      key, {:ok, acc} when is_map(key) ->
        case PQC.validate_trusted_keys(key) do
          :ok -> {:cont, {:ok, [key | acc]}}
          {:error, _} -> {:halt, {:error, {:invalid_trusted_key_entry, key}}}
        end

      other, _ ->
        {:halt, {:error, {:invalid_trusted_key_entry, other}}}
    end)
    |> case do
      {:ok, []} -> {:error, :no_trusted_pqc_keys}
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      err -> err
    end
  end

  defp resolve_non_empty_trusted_keys(other), do: {:error, {:invalid_trusted_keys, other}}

  defp bundled_dir_present?(otp_app, subdir) do
    try do
      priv = Application.app_dir(otp_app, "priv")
      File.dir?(Path.join([priv, "zigris", "workers", subdir]))
    rescue
      _ -> false
    end
  end

  defp verify_selected_contract(selected, expected_manifest, host_policy) do
    if selected.manifest.abi_hash != expected_manifest.abi_hash do
      {:error,
       {:abi_hash_mismatch,
        expected: expected_manifest.abi_hash,
        actual: selected.manifest.abi_hash,
        diff: Zigris.Manifest.diff_summary(expected_manifest, selected.manifest)}}
    else
      Policy.check_allowed(host_policy, selected.manifest.policy)
    end
  end

  @doc false
  def validate_exported_fn_name!(name, file, line) do
    cond do
      MapSet.member?(@reserved_names, name) ->
        raise CompileError,
          file: file,
          line: line,
          description:
            "Zig function `#{name}` collides with reserved Zigris.Worker function name."

      not Regex.match?(@valid_fn_ident, name) ->
        raise CompileError,
          file: file,
          line: line,
          description:
            "Zig function `#{name}` is not a valid Elixir function identifier (must match ^[a-z][a-z0-9_]*$)."

      true ->
        :ok
    end
  end

  @doc false
  def type_to_spec_ast(type, struct_map \\ %{})
  def type_to_spec_ast("void", _), do: :ok
  def type_to_spec_ast("bool", _), do: quote(do: boolean())
  def type_to_spec_ast("u8", _), do: quote(do: non_neg_integer())
  def type_to_spec_ast("u16", _), do: quote(do: non_neg_integer())
  def type_to_spec_ast("u32", _), do: quote(do: non_neg_integer())
  def type_to_spec_ast("u64", _), do: quote(do: non_neg_integer())
  def type_to_spec_ast("i8", _), do: quote(do: integer())
  def type_to_spec_ast("i16", _), do: quote(do: integer())
  def type_to_spec_ast("i32", _), do: quote(do: integer())
  def type_to_spec_ast("i64", _), do: quote(do: integer())
  def type_to_spec_ast("f32", _), do: quote(do: float() | :nan | :infinity | :neg_infinity)
  def type_to_spec_ast("f64", _), do: quote(do: float() | :nan | :infinity | :neg_infinity)
  def type_to_spec_ast("bytes", _), do: quote(do: binary() | Zigris.ShmBuf.t())
  def type_to_spec_ast("shm_slice", _), do: quote(do: Zigris.ShmBuf.t() | binary())
  def type_to_spec_ast("shm_out", _), do: quote(do: binary())
  def type_to_spec_ast("dmabuf_fd", _), do: quote(do: Zigris.DmaBuf.t())
  def type_to_spec_ast(%{"handle" => _}, _), do: quote(do: Zigris.Handle.t())
  def type_to_spec_ast(%{"tensor" => _}, _), do: quote(do: Zigris.Tensor.t() | struct())

  def type_to_spec_ast(%{"optional" => inner}, sm) do
    inner_ast = type_to_spec_ast(inner, sm)
    quote(do: unquote(inner_ast) | nil)
  end

  def type_to_spec_ast(%{"list" => inner}, sm) do
    inner_ast = type_to_spec_ast(inner, sm)
    quote(do: [unquote(inner_ast)])
  end

  def type_to_spec_ast(%{"enum" => variants}, _) when is_list(variants) do
    variants
    |> Enum.map(&String.to_atom/1)
    |> Enum.reduce(fn a, acc -> quote(do: unquote(acc) | unquote(a)) end)
  end

  def type_to_spec_ast(%{"struct" => %{"name" => sname}}, sm) do
    case Map.get(sm, sname) do
      nil -> quote(do: map())
      mod -> quote(do: %unquote(mod){} | map())
    end
  end

  def type_to_spec_ast(%{"struct" => _}, _), do: quote(do: map())
  def type_to_spec_ast(_, _), do: quote(do: term())

  @doc false
  def write_inline_zig!(module, blocks, opts) do
    code = Enum.join(blocks, "\n\n") <> "\n"
    hash = :crypto.hash(:sha256, code) |> Base.encode16(case: :lower) |> binary_part(0, 16)

    mod_slug =
      module
      |> Module.split()
      |> Enum.map_join("_", &Macro.underscore/1)
      |> String.replace(~r/[^a-z0-9_]/, "_")

    inline_dir = Path.join([Zigris.cache_dir(opts), "inline"])
    File.mkdir_p!(inline_dir)
    path = Path.join(inline_dir, "#{mod_slug}_#{hash}.zig")

    unless File.regular?(path) and File.read(path) == {:ok, code} do
      nonce = Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)
      tmp = "#{path}.tmp.#{nonce}"
      File.write!(tmp, code)
      File.rename!(tmp, path)
    end

    path
  end

  defmacro __using__(opts) do
    quote do
      import Zigris.Worker, only: [sigil_Z: 2]
      Module.register_attribute(__MODULE__, :zigris_inline_blocks, accumulate: true)
      @zigris_opts unquote(opts)
      @zigris_source_file __ENV__.file
      @zigris_source_line __ENV__.line
      @before_compile Zigris.Worker
    end
  end

  defmacro __before_compile__(env) do
    opts = Module.get_attribute(env.module, :zigris_opts) || []
    inline_blocks = Module.get_attribute(env.module, :zigris_inline_blocks) |> Enum.reverse()
    src_file = Module.get_attribute(env.module, :zigris_source_file) || env.file
    src_line = Module.get_attribute(env.module, :zigris_source_line) || env.line

    {zig_path, external_resources} =
      case {Keyword.get(opts, :zig), inline_blocks} do
        {nil, []} ->
          raise CompileError,
            file: src_file,
            line: src_line,
            description:
              "`use Zigris.Worker` requires either `zig: \"path/to/file.zig\"` or an inline `~Z\"\"\"...\"\"\"` block."

        {zig_rel, [_ | _]} when is_binary(zig_rel) ->
          raise CompileError,
            file: src_file,
            line: src_line,
            description:
              "Specify either `zig: \"#{zig_rel}\"` or inline `~Z\"\"\"...\"\"\"`, not both."

        {zig_rel, []} when is_binary(zig_rel) ->
          zig_abs = Path.expand(zig_rel, Path.dirname(src_file))
          path = if File.regular?(zig_abs), do: zig_abs, else: Path.expand(zig_rel)

          watched =
            Enum.map(Keyword.get(opts, :watch_files, []), &Path.expand(&1, Path.dirname(path)))

          {path, [path | watched]}

        {nil, blocks} ->
          path = Zigris.Worker.write_inline_zig!(env.module, blocks, opts)
          {path, []}
      end

    host_policy =
      case Policy.normalize(Keyword.get(opts, :policy, :pure)) do
        {:ok, p} ->
          p

        {:error, reason} ->
          raise CompileError,
            file: src_file,
            line: src_line,
            description: "Invalid Zigris policy: #{inspect(reason)}"
      end

    compile_opts =
      Keyword.take(opts, [
        :optimize,
        :zig_version,
        :cache_dir,
        :target,
        :cpu,
        :profile,
        :watch_files
      ])

    build =
      case Compiler.compile(zig_path, compile_opts) do
        {:ok, b} ->
          b

        {:error, {:zig_compile_failed, code, stderr}} ->
          raise CompileError,
            file: src_file,
            line: src_line,
            description: "Zig compilation failed (exit #{code}) for #{zig_path}:\n#{stderr}"

        {:error, reason} ->
          raise CompileError,
            file: src_file,
            line: src_line,
            description: "Zigris build failed for #{zig_path}: #{inspect(reason)}"
      end

    case Policy.check_allowed(host_policy, build.manifest.policy) do
      :ok ->
        :ok

      {:error, {:policy_denied, detail}} ->
        raise CompileError,
          file: src_file,
          line: src_line,
          description: Policy.format_denial(detail)
    end

    struct_map = Wire.normalize_struct_map(Keyword.get(opts, :structs))
    default_pool_size = Keyword.get(opts, :pool_size)
    module_timeout = Keyword.get(opts, :timeout)
    otp_app = Keyword.get(opts, :otp_app)

    if default_pool_size != nil and (not is_integer(default_pool_size) or default_pool_size < 1) do
      raise CompileError,
        file: src_file,
        line: src_line,
        description:
          "Invalid Zigris `pool_size:` option #{inspect(default_pool_size)} (expected positive integer)."
    end

    if module_timeout != nil and module_timeout != :infinity and
         (not is_integer(module_timeout) or module_timeout < 1) do
      raise CompileError,
        file: src_file,
        line: src_line,
        description:
          "Invalid Zigris `timeout:` option #{inspect(module_timeout)} (expected positive integer or :infinity)."
    end

    bundle_subdir =
      Keyword.get(opts, :bundled) ||
        env.module
        |> Module.split()
        |> List.last()
        |> Macro.underscore()

    unless is_binary(bundle_subdir) and Regex.match?(@valid_subdir_regex, bundle_subdir) do
      raise CompileError,
        file: src_file,
        line: src_line,
        description:
          "Invalid Zigris `bundled:` subdirectory #{inspect(bundle_subdir)} (must match \\A[a-zA-Z0-9][a-zA-Z0-9._-]*\\z)."
    end

    require_bundled? = Keyword.get(opts, :require_bundled, false) == true
    mod_trusted_keys = Keyword.get(opts, :trusted_keys)

    base_limits =
      case module_timeout do
        ms when (is_integer(ms) and ms > 0) or ms == :infinity ->
          Keyword.put_new(Keyword.get(opts, :limits, []), :call_timeout_ms, ms)

        nil ->
          Keyword.get(opts, :limits, [])
      end

    default_pool_base_opts =
      if is_integer(default_pool_size) and default_pool_size > 0,
        do: [size: default_pool_size],
        else: []

    fn_defs =
      for func <- build.manifest.functions do
        Zigris.Worker.validate_exported_fn_name!(func["name"], src_file, src_line)
        generate_fn_ast(env.module, func, struct_map)
      end

    ext_res_asts =
      for path <- external_resources do
        quote do
          @external_resource unquote(path)
        end
      end

    quote do
      unquote_splicing(ext_res_asts)

      @zigris_build unquote(Macro.escape(build))
      @zigris_host_policy unquote(Macro.escape(host_policy))
      @zigris_limits unquote(Macro.escape(base_limits))
      @zigris_profiles unquote(Macro.escape(Keyword.get(opts, :profiles, [])))
      @zigris_structs unquote(Macro.escape(struct_map))
      @zigris_default_pool_base_opts unquote(Macro.escape(default_pool_base_opts))
      @zigris_otp_app unquote(otp_app)
      @zigris_bundle_subdir unquote(bundle_subdir)
      @zigris_require_bundled unquote(require_bundled?)
      @zigris_trusted_keys unquote(Macro.escape(mod_trusted_keys))

      @spec __manifest__() :: Zigris.Manifest.t()
      def __manifest__, do: @zigris_build.manifest

      @spec __zigris_build__() :: map()
      def __zigris_build__, do: @zigris_build

      @spec __zigris_profiles__() :: [atom()]
      def __zigris_profiles__, do: @zigris_profiles

      @spec __zigris_bundle_subdir__() :: String.t()
      def __zigris_bundle_subdir__, do: @zigris_bundle_subdir

      @spec __zigris_otp_app__() :: atom() | nil
      def __zigris_otp_app__, do: @zigris_otp_app

      @doc """
      OTP supervision child specification. Add `#{inspect(__MODULE__)}` (or
      `{#{inspect(__MODULE__)}, size: 4}`) directly to your `Application` children
      to enable zero-PID calls (`#{inspect(__MODULE__)}.my_fn(...)`).
      """
      @spec child_spec(keyword()) :: Supervisor.child_spec()
      def child_spec(start_opts \\ []) do
        %{
          id: Keyword.get(start_opts, :name, __MODULE__),
          start: {__MODULE__, :start_supervised, [start_opts]},
          type: :supervisor
        }
      end

      @spec start_supervised(keyword()) :: Supervisor.on_start()
      def start_supervised(pool_opts \\ []) do
        safe_opts =
          @zigris_default_pool_base_opts
          |> Keyword.merge(
            Keyword.take(pool_opts, [
              :name,
              :size,
              :pool_size,
              :timeout,
              :limits,
              :callbacks,
              :structs,
              :precompiled_dir,
              :trusted_keys,
              :target_profile
            ])
          )
          |> Keyword.put_new(:name, __MODULE__)

        with {:ok, runtime_opts} <- __zigris_build_runtime_opts__(safe_opts) do
          Zigris.Pool.start_supervised(runtime_opts)
        end
      end

      @spec start_link(keyword()) :: GenServer.on_start()
      def start_link(start_opts \\ []) do
        safe_opts =
          Keyword.take(start_opts, [
            :name,
            :timeout,
            :limits,
            :callbacks,
            :structs,
            :precompiled_dir,
            :trusted_keys,
            :target_profile
          ])

        with {:ok, runtime_opts} <- __zigris_build_runtime_opts__(safe_opts) do
          Zigris.Session.start_link(runtime_opts)
        end
      end

      @spec start_pool(keyword()) :: {:ok, Zigris.Pool.pool_ref()} | {:error, term()}
      def start_pool(pool_opts \\ []) do
        safe_opts =
          @zigris_default_pool_base_opts
          |> Keyword.merge(
            Keyword.take(pool_opts, [
              :name,
              :size,
              :pool_size,
              :timeout,
              :limits,
              :callbacks,
              :structs,
              :precompiled_dir,
              :trusted_keys,
              :target_profile
            ])
          )

        with {:ok, runtime_opts} <- __zigris_build_runtime_opts__(safe_opts) do
          Zigris.Pool.start_link(runtime_opts)
        end
      end

      defp __zigris_default_pool_opts__ do
        __zigris_build_runtime_opts__(@zigris_default_pool_base_opts)
      end

      defp __zigris_build_runtime_opts__(safe_opts) do
        with {:ok, bin_path, bin_sha, manifest} <-
               Zigris.Worker.resolve_runtime_artifact(
                 @zigris_build,
                 @zigris_host_policy,
                 @zigris_otp_app,
                 @zigris_bundle_subdir,
                 @zigris_require_bundled,
                 @zigris_trusted_keys,
                 safe_opts
               ) do
          merged_structs =
            Map.merge(
              @zigris_structs,
              Zigris.Wire.normalize_struct_map(Keyword.get(safe_opts, :structs))
            )

          base = [
            binary_path: bin_path,
            expected_sha256: bin_sha,
            manifest: manifest,
            policy: @zigris_host_policy,
            limits: Keyword.merge(@zigris_limits, Keyword.get(safe_opts, :limits, [])),
            callbacks: Keyword.get(safe_opts, :callbacks, %{}),
            structs: merged_structs
          ]

          size_opt =
            case Keyword.fetch(safe_opts, :size) do
              {:ok, _} = ok -> ok
              :error -> Keyword.fetch(safe_opts, :pool_size)
            end

          opts =
            base
            |> then(fn acc ->
              case Keyword.fetch(safe_opts, :timeout) do
                {:ok, t} -> Keyword.put(acc, :timeout, t)
                :error -> acc
              end
            end)
            |> then(fn acc ->
              case Keyword.fetch(safe_opts, :name) do
                {:ok, n} -> Keyword.put(acc, :name, n)
                :error -> acc
              end
            end)
            |> then(fn acc ->
              case size_opt do
                {:ok, s} -> Keyword.put(acc, :size, s)
                :error -> acc
              end
            end)

          {:ok, opts}
        end
      end

      @spec stop() :: :ok
      def stop, do: Zigris.Pool.stop(__MODULE__)

      @spec stop(GenServer.server() | Zigris.Pool.pool_ref()) :: :ok
      def stop({:zigris_pool, _, _, _, _} = pool), do: Zigris.Pool.stop(pool)

      def stop(name) when is_atom(name) do
        case Zigris.Pool.whereis(name) do
          {:ok, _} -> Zigris.Pool.stop(name)
          :error -> Zigris.Session.stop(name)
        end
      end

      def stop(worker), do: Zigris.Session.stop(worker)

      @spec stats() :: {:ok, map()} | {:error, term()}
      def stats, do: Zigris.Pool.stats_default(__MODULE__, &__zigris_default_pool_opts__/0)

      @spec stats(GenServer.server() | Zigris.Pool.pool_ref()) :: {:ok, map()} | {:error, term()}
      def stats({:zigris_pool, _, _, _, _} = pool), do: Zigris.Pool.stats(pool)

      def stats(name) when is_atom(name) do
        case Zigris.Pool.whereis(name) do
          {:ok, pool} -> Zigris.Pool.stats(pool)
          :error -> Zigris.Session.stats(name)
        end
      end

      def stats(worker), do: Zigris.Session.stats(worker)

      @spec describe() :: {:ok, Zigris.Manifest.t()}
      def describe, do: {:ok, @zigris_build.manifest}

      @spec describe(GenServer.server() | Zigris.Pool.pool_ref()) ::
              {:ok, Zigris.Manifest.t()} | {:error, term()}
      def describe({:zigris_pool, _, _, _, _} = pool), do: Zigris.Pool.describe(pool)

      def describe(name) when is_atom(name) do
        case Zigris.Pool.whereis(name) do
          {:ok, pool} -> Zigris.Pool.describe(pool)
          :error -> Zigris.Session.describe(name)
        end
      end

      def describe(worker), do: Zigris.Session.describe(worker)

      @spec drop_handle(Handle.t()) :: :ok | {:error, term()}
      def drop_handle(%Handle{} = handle), do: Zigris.Session.drop_handle(handle)

      @spec drop_handle(GenServer.server(), Handle.t()) :: :ok | {:error, term()}
      def drop_handle(worker, handle), do: Zigris.Session.drop_handle(worker, handle)

      unquote_splicing(fn_defs)
    end
  end

  defp generate_fn_ast(mod, func, struct_map) do
    fn_str = func["name"]
    fn_name = String.to_atom(fn_str)
    bang_name = String.to_atom(fn_str <> "!")
    arg_count = length(func["args"])
    arg_vars = Macro.generate_arguments(arg_count, mod)
    arg_specs = Enum.map(func["args"], &Zigris.Worker.type_to_spec_ast(&1["type"], struct_map))
    ret_spec = Zigris.Worker.type_to_spec_ast(func["return"], struct_map)
    fallible? = Map.get(func, "fallible", false)
    is_void? = func["return"] == "void"

    {normal_ret_spec, unwrap_fn} =
      cond do
        not fallible? -> {ret_spec, :unwrap_direct!}
        is_void? -> {quote(do: :ok | {:error, atom()}), :unwrap_fallible_void!}
        true -> {quote(do: {:ok, unquote(ret_spec)} | {:error, atom()}), :unwrap_fallible!}
      end

    if arg_count == 0 do
      base_ast =
        quote do
          @spec unquote(fn_name)() :: unquote(normal_ret_spec)
          def unquote(fn_name)() do
            Zigris.Pool.call_default_typed(
              __MODULE__,
              &__zigris_default_pool_opts__/0,
              unquote(fn_str),
              [],
              []
            )
            |> Zigris.Worker.unquote(unwrap_fn)(unquote(fn_str))
          end

          @spec unquote(fn_name)(GenServer.server() | Zigris.Pool.pool_ref() | keyword()) ::
                  unquote(normal_ret_spec)
          def unquote(fn_name)(target_or_opts) do
            Zigris.Worker.dispatch_zero_arg_typed(
              __MODULE__,
              &__zigris_default_pool_opts__/0,
              unquote(fn_str),
              target_or_opts
            )
            |> Zigris.Worker.unquote(unwrap_fn)(unquote(fn_str))
          end

          @spec unquote(fn_name)(GenServer.server() | Zigris.Pool.pool_ref(), keyword()) ::
                  unquote(normal_ret_spec)
          def unquote(fn_name)(target, call_opts) when is_list(call_opts) do
            Zigris.Worker.dispatch_call_typed(target, unquote(fn_str), [], call_opts)
            |> Zigris.Worker.unquote(unwrap_fn)(unquote(fn_str))
          end
        end

      if fallible? do
        bang_ast =
          quote do
            @spec unquote(bang_name)() :: unquote(ret_spec)
            def unquote(bang_name)() do
              Zigris.Pool.call_default_typed(
                __MODULE__,
                &__zigris_default_pool_opts__/0,
                unquote(fn_str),
                [],
                []
              )
              |> Zigris.Worker.unwrap_bang!(unquote(fn_str))
            end

            @spec unquote(bang_name)(GenServer.server() | Zigris.Pool.pool_ref() | keyword()) ::
                    unquote(ret_spec)
            def unquote(bang_name)(target_or_opts) do
              Zigris.Worker.dispatch_zero_arg_typed(
                __MODULE__,
                &__zigris_default_pool_opts__/0,
                unquote(fn_str),
                target_or_opts
              )
              |> Zigris.Worker.unwrap_bang!(unquote(fn_str))
            end

            @spec unquote(bang_name)(GenServer.server() | Zigris.Pool.pool_ref(), keyword()) ::
                    unquote(ret_spec)
            def unquote(bang_name)(target, call_opts) when is_list(call_opts) do
              Zigris.Worker.dispatch_call_typed(target, unquote(fn_str), [], call_opts)
              |> Zigris.Worker.unwrap_bang!(unquote(fn_str))
            end
          end

        quote do
          unquote(base_ast)
          unquote(bang_ast)
        end
      else
        base_ast
      end
    else
      ambig_vars = Macro.generate_arguments(arg_count + 1, mod)

      base_ast =
        quote do
          # Arity N: zero-PID call via supervised default pool (or handle-affinity worker)
          @spec unquote(fn_name)(unquote_splicing(arg_specs)) :: unquote(normal_ret_spec)
          def unquote(fn_name)(unquote_splicing(arg_vars)) do
            Zigris.Pool.call_default_typed(
              __MODULE__,
              &__zigris_default_pool_opts__/0,
              unquote(fn_str),
              [unquote_splicing(arg_vars)],
              []
            )
            |> Zigris.Worker.unquote(unwrap_fn)(unquote(fn_str))
          end

          # Arity N + 1: either `(target, args...)` or `(args..., call_opts)`
          def unquote(fn_name)(unquote_splicing(ambig_vars)) do
            Zigris.Worker.dispatch_ambiguous_typed(
              __MODULE__,
              &__zigris_default_pool_opts__/0,
              unquote(fn_str),
              [unquote_splicing(ambig_vars)]
            )
            |> Zigris.Worker.unquote(unwrap_fn)(unquote(fn_str))
          end

          # Arity N + 2: explicit `(target, args..., call_opts)`
          @spec unquote(fn_name)(
                  GenServer.server() | Zigris.Pool.pool_ref(),
                  unquote_splicing(arg_specs),
                  keyword()
                ) :: unquote(normal_ret_spec)
          def unquote(fn_name)(target, unquote_splicing(arg_vars), call_opts)
              when is_list(call_opts) do
            Zigris.Worker.dispatch_call_typed(
              target,
              unquote(fn_str),
              [unquote_splicing(arg_vars)],
              call_opts
            )
            |> Zigris.Worker.unquote(unwrap_fn)(unquote(fn_str))
          end
        end

      if fallible? do
        bang_ast =
          quote do
            @spec unquote(bang_name)(unquote_splicing(arg_specs)) :: unquote(ret_spec)
            def unquote(bang_name)(unquote_splicing(arg_vars)) do
              Zigris.Pool.call_default_typed(
                __MODULE__,
                &__zigris_default_pool_opts__/0,
                unquote(fn_str),
                [unquote_splicing(arg_vars)],
                []
              )
              |> Zigris.Worker.unwrap_bang!(unquote(fn_str))
            end

            def unquote(bang_name)(unquote_splicing(ambig_vars)) do
              Zigris.Worker.dispatch_ambiguous_typed(
                __MODULE__,
                &__zigris_default_pool_opts__/0,
                unquote(fn_str),
                [unquote_splicing(ambig_vars)]
              )
              |> Zigris.Worker.unwrap_bang!(unquote(fn_str))
            end

            @spec unquote(bang_name)(
                    GenServer.server() | Zigris.Pool.pool_ref(),
                    unquote_splicing(arg_specs),
                    keyword()
                  ) :: unquote(ret_spec)
            def unquote(bang_name)(target, unquote_splicing(arg_vars), call_opts)
                when is_list(call_opts) do
              Zigris.Worker.dispatch_call_typed(
                target,
                unquote(fn_str),
                [unquote_splicing(arg_vars)],
                call_opts
              )
              |> Zigris.Worker.unwrap_bang!(unquote(fn_str))
            end
          end

        quote do
          unquote(base_ast)
          unquote(bang_ast)
        end
      else
        base_ast
      end
    end
  end
end

defmodule Zigris.Worker do
  @moduledoc """
  Zero-parser macro generating strongly-typed Elixir functions and `@spec`s
  directly from a compiled Zig worker's SHA-256-verified Manifest.

  Generated functions seamlessly accept either a single `Zigris.Session` pid/name
  or a supervised `Zigris.Pool` handle returned by `start_pool/1`.
  """

  alias Zigris.{Compiler, Policy, Pool, Session}

  @reserved_names MapSet.new([
                    "start_link",
                    "start_pool",
                    "stop",
                    "stats",
                    "describe",
                    "drop_handle",
                    "__manifest__",
                    "__zigris_build__",
                    "__zigris_profiles__"
                  ])

  @valid_fn_ident ~r/^[a-z][a-z0-9_]*$/

  @doc false
  def dispatch_call({:zigris_pool, _, _, _, _} = pool, fn_name, args, opts) do
    Pool.call(pool, fn_name, args, opts)
  end

  def dispatch_call(worker, fn_name, args, opts) do
    Session.call(worker, fn_name, args, opts)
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
  def type_to_spec_ast("void"), do: :ok
  def type_to_spec_ast("bool"), do: quote(do: boolean())
  def type_to_spec_ast("u8"), do: quote(do: non_neg_integer())
  def type_to_spec_ast("u16"), do: quote(do: non_neg_integer())
  def type_to_spec_ast("u32"), do: quote(do: non_neg_integer())
  def type_to_spec_ast("u64"), do: quote(do: non_neg_integer())
  def type_to_spec_ast("i8"), do: quote(do: integer())
  def type_to_spec_ast("i16"), do: quote(do: integer())
  def type_to_spec_ast("i32"), do: quote(do: integer())
  def type_to_spec_ast("i64"), do: quote(do: integer())
  def type_to_spec_ast("f32"), do: quote(do: float() | :nan | :infinity | :neg_infinity)
  def type_to_spec_ast("f64"), do: quote(do: float() | :nan | :infinity | :neg_infinity)
  def type_to_spec_ast("bytes"), do: quote(do: binary())
  def type_to_spec_ast("shm_slice"), do: quote(do: Zigris.ShmBuf.t() | binary())
  def type_to_spec_ast("shm_out"), do: quote(do: binary())
  def type_to_spec_ast("dmabuf_fd"), do: quote(do: Zigris.DmaBuf.t())
  def type_to_spec_ast(%{"handle" => _}), do: quote(do: Zigris.Handle.t())

  def type_to_spec_ast(%{"optional" => inner}) do
    inner_ast = type_to_spec_ast(inner)
    quote(do: unquote(inner_ast) | nil)
  end

  def type_to_spec_ast(%{"list" => inner}) do
    inner_ast = type_to_spec_ast(inner)
    quote(do: [unquote(inner_ast)])
  end

  def type_to_spec_ast(%{"enum" => variants}) when is_list(variants) do
    variants
    |> Enum.map(&String.to_atom/1)
    |> Enum.reduce(fn a, acc -> quote(do: unquote(acc) | unquote(a)) end)
  end

  def type_to_spec_ast(%{"struct" => _}), do: quote(do: map())
  def type_to_spec_ast(_), do: quote(do: term())

  defmacro __using__(opts) do
    quote bind_quoted: [opts: opts] do
      zig_rel = Keyword.fetch!(opts, :zig)
      zig_abs = Path.expand(zig_rel, Path.dirname(__ENV__.file))

      zig_path =
        if File.regular?(zig_abs) do
          zig_abs
        else
          Path.expand(zig_rel)
        end

      @external_resource zig_path

      for wf <- Keyword.get(opts, :watch_files, []) do
        @external_resource Path.expand(wf, Path.dirname(zig_path))
      end

      host_policy =
        case Policy.normalize(Keyword.get(opts, :policy, :pure)) do
          {:ok, p} ->
            p

          {:error, reason} ->
            raise CompileError,
              file: __ENV__.file,
              line: __ENV__.line,
              description: "Invalid Zigris policy: #{inspect(reason)}"
        end

      build =
        case Compiler.compile(
               zig_path,
               Keyword.take(opts, [
                 :optimize,
                 :zig_version,
                 :cache_dir,
                 :target,
                 :cpu,
                 :profile,
                 :watch_files
               ])
             ) do
          {:ok, b} ->
            b

          {:error, {:zig_compile_failed, code, stderr}} ->
            raise CompileError,
              file: __ENV__.file,
              line: __ENV__.line,
              description: "Zig compilation failed (exit #{code}) for #{zig_path}:\n#{stderr}"

          {:error, reason} ->
            raise CompileError,
              file: __ENV__.file,
              line: __ENV__.line,
              description: "Zigris build failed for #{zig_path}: #{inspect(reason)}"
        end

      case Policy.check_allowed(host_policy, build.manifest.policy) do
        :ok ->
          :ok

        {:error, {:policy_denied, detail}} ->
          raise CompileError,
            file: __ENV__.file,
            line: __ENV__.line,
            description: Policy.format_denial(detail)

        {:error, reason} ->
          raise CompileError,
            file: __ENV__.file,
            line: __ENV__.line,
            description: "Zigris policy check failed: #{inspect(reason)}"
      end

      @zigris_build build
      @zigris_host_policy host_policy
      @zigris_limits Keyword.get(opts, :limits, [])
      @zigris_profiles Keyword.get(opts, :profiles, [])
      @zigris_zig_path zig_path

      @spec __manifest__() :: Zigris.Manifest.t()
      def __manifest__, do: @zigris_build.manifest

      @spec __zigris_build__() :: map()
      def __zigris_build__, do: @zigris_build

      @spec __zigris_profiles__() :: [atom()]
      def __zigris_profiles__, do: @zigris_profiles

      @spec start_link(keyword()) :: GenServer.on_start()
      def start_link(start_opts \\ []) do
        safe_opts = Keyword.take(start_opts, [:name, :limits, :callbacks])
        Zigris.Session.start_link(build_runtime_opts(safe_opts))
      end

      @spec start_pool(keyword()) :: {:ok, Zigris.Pool.pool_ref()} | {:error, term()}
      def start_pool(pool_opts \\ []) do
        safe_opts = Keyword.take(pool_opts, [:name, :size, :limits, :callbacks])
        Zigris.Pool.start_link(build_runtime_opts(safe_opts))
      end

      defp build_runtime_opts(safe_opts) do
        base = [
          binary_path: @zigris_build.binary_path,
          expected_sha256: @zigris_build.binary_sha256,
          manifest: @zigris_build.manifest,
          policy: @zigris_host_policy,
          limits: Keyword.merge(@zigris_limits, Keyword.get(safe_opts, :limits, [])),
          callbacks: Keyword.get(safe_opts, :callbacks, %{})
        ]

        base
        |> then(fn acc ->
          case Keyword.fetch(safe_opts, :name) do
            {:ok, n} -> Keyword.put(acc, :name, n)
            :error -> acc
          end
        end)
        |> then(fn acc ->
          case Keyword.fetch(safe_opts, :size) do
            {:ok, s} -> Keyword.put(acc, :size, s)
            :error -> acc
          end
        end)
      end

      @spec stop(GenServer.server() | Zigris.Pool.pool_ref()) :: :ok
      def stop({:zigris_pool, _, _, _, _} = pool), do: Zigris.Pool.stop(pool)
      def stop(worker), do: Zigris.Session.stop(worker)

      @spec stats(GenServer.server() | Zigris.Pool.pool_ref()) :: {:ok, map()} | {:error, term()}
      def stats({:zigris_pool, _, _, _, _} = pool), do: Zigris.Pool.stats(pool)
      def stats(worker), do: Zigris.Session.stats(worker)

      @spec describe(GenServer.server()) :: {:ok, Zigris.Manifest.t()} | {:error, term()}
      def describe(worker), do: Zigris.Session.describe(worker)

      @spec drop_handle(GenServer.server(), Zigris.Handle.t()) :: :ok | {:error, term()}
      def drop_handle(worker, handle), do: Zigris.Session.drop_handle(worker, handle)

      for func <- @zigris_build.manifest.functions do
        Zigris.Worker.validate_exported_fn_name!(func["name"], __ENV__.file, __ENV__.line)
        fn_name = String.to_atom(func["name"])
        bang_name = String.to_atom(func["name"] <> "!")
        arg_count = length(func["args"])
        arg_vars = Macro.generate_arguments(arg_count, __MODULE__)
        arg_specs = Enum.map(func["args"], &Zigris.Worker.type_to_spec_ast(&1["type"]))
        ret_spec = Zigris.Worker.type_to_spec_ast(func["return"])

        @spec unquote(fn_name)(
                GenServer.server() | Zigris.Pool.pool_ref(),
                unquote_splicing(arg_specs),
                keyword()
              ) :: {:ok, unquote(ret_spec)} | {:error, term()}
        def unquote(fn_name)(target, unquote_splicing(arg_vars), call_opts \\ []) do
          Zigris.Worker.dispatch_call(
            target,
            unquote(func["name"]),
            [unquote_splicing(arg_vars)],
            call_opts
          )
        end

        @spec unquote(bang_name)(
                GenServer.server() | Zigris.Pool.pool_ref(),
                unquote_splicing(arg_specs),
                keyword()
              ) :: unquote(ret_spec)
        def unquote(bang_name)(target, unquote_splicing(arg_vars), call_opts \\ []) do
          case Zigris.Worker.dispatch_call(
                 target,
                 unquote(func["name"]),
                 [unquote_splicing(arg_vars)],
                 call_opts
               ) do
            {:ok, value} ->
              value

            {:error, %Zigris.Crash{} = crash} ->
              raise Zigris.CrashError, crash

            {:error, reason} ->
              raise Zigris.CallError, reason: reason, function: unquote(func["name"])
          end
        end
      end
    end
  end
end

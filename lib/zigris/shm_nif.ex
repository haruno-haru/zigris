defmodule Zigris.ShmNif do
  @moduledoc """
  Shared-memory and authenticated `AF_UNIX` `SCM_RIGHTS` NIF loader and
  precompiler for zero-toolchain releases and Nerves firmware.
  """

  alias Zigris.{TargetProfile, Toolchain}

  @valid_target_regex ~r/\A[a-zA-Z0-9._-]+\z/

  @doc """
  Loads the OS shared-memory and `SCM_RIGHTS` NIF.

  Checks precompiled `priv/zigris_shm_nif.so` first (zero compiler required in
  production releases / Nerves). In development, compiles `c_src/zigris_shm_nif.c`
  via cached `zig cc` on demand without triggering unexpected network downloads.
  """
  @spec ensure_loaded(keyword()) :: :ok | {:error, term()}
  def ensure_loaded(opts \\ []) do
    cur_md5 = __MODULE__.module_info(:md5)

    if :persistent_term.get({__MODULE__, :loaded_md5}, nil) == cur_md5 do
      :ok
    else
      case :os.type() do
        {:unix, os} when os in [:linux, :darwin] ->
          with {:ok, so_path} <- ensure_compiled(opts),
               load_path = String.replace_suffix(so_path, ".so", ""),
               :ok <- do_load(load_path) do
            :persistent_term.put({__MODULE__, :loaded_md5}, cur_md5)
            :ok
          end

        other ->
          {:error, {:shm_nif_unsupported_os, other}}
      end
    end
  end

  @doc """
  Precompiles `c_src/zigris_shm_nif.c` into `opts[:output_path]` using `zig cc`
  for native releases or cross-compiled targets (e.g., Nerves ARM64).

  ## Options
  - `:output_path` - destination `.so` path (required)
  - `:target` - optional Zig `-target` triple (e.g. `"aarch64-linux-gnu.2.31"`, `"aarch64-macos"`). Omit for native host.
  - `:target_profile` - optional `%Zigris.TargetProfile{}` converted to a dynamic-loader-compatible NIF target
  - `:erts_include_dir` - optional path containing `erl_nif.h` (defaults to `ERTS_INCLUDE_DIR` env var or host ERTS include dir)
  - `:zig_version` / `:cache_dir` - toolchain options passed to `Zigris.Toolchain.ensure/1`
  """
  @spec precompile(keyword()) :: {:ok, String.t()} | {:skip, term()} | {:error, term()}
  def precompile(opts) when is_list(opts) do
    output_path = opts |> Keyword.fetch!(:output_path) |> Path.expand()

    with {:ok, target} <- resolve_and_validate_nif_target(opts) do
      if windows_target?(target) do
        {:skip, :shm_nif_not_used_on_windows}
      else
        c_src = find_c_src()

        with true <-
               (is_binary(c_src) and File.regular?(c_src)) || {:error, :shm_nif_source_missing},
             {:ok, erts_include} <- resolve_erts_include_dir(opts),
             {:ok, zig_bin} <- Toolchain.ensure(opts) do
          File.mkdir_p!(Path.dirname(output_path))
          compile_so_atomic(zig_bin, erts_include, c_src, output_path, target, opts)
        end
      end
    end
  end

  @doc false
  @spec resolve_erts_include_dir(keyword()) :: {:ok, String.t()} | {:error, term()}
  def resolve_erts_include_dir(opts \\ []) do
    candidates =
      [
        Keyword.get(opts, :erts_include_dir),
        System.get_env("ERTS_INCLUDE_DIR"),
        System.get_env("ERL_EI_INCLUDE_DIR"),
        host_erts_include_dir()
      ]
      |> Enum.filter(&(is_binary(&1) and &1 != ""))
      |> Enum.map(&Path.expand/1)
      |> Enum.uniq()

    case Enum.find(candidates, &File.regular?(Path.join(&1, "erl_nif.h"))) do
      nil -> {:error, {:erts_include_dir_not_found, candidates}}
      dir -> {:ok, dir}
    end
  end

  defp do_load(load_path) do
    case :erlang.load_nif(String.to_charlist(load_path), 0) do
      :ok -> :ok
      {:error, {:reload, _}} -> :ok
      {:error, reason} -> {:error, {:load_nif_failed, reason}}
    end
  end

  defp ensure_compiled(opts) do
    priv_so =
      case safe_priv_dir() do
        nil -> nil
        priv -> Path.join(priv, "zigris_shm_nif.so")
      end

    cond do
      is_binary(opts[:so_path]) and File.regular?(opts[:so_path]) ->
        {:ok, opts[:so_path]}

      is_binary(priv_so) and File.regular?(priv_so) ->
        {:ok, priv_so}

      true ->
        compile_with_zig_cc(opts)
    end
  end

  defp compile_with_zig_cc(opts) do
    c_src = find_c_src()
    # Never trigger an unexpected Zig download at runtime during worker spawn
    tc_opts = Keyword.put_new(opts, :allow_download, false)

    with true <- (is_binary(c_src) and File.regular?(c_src)) || {:error, :shm_nif_source_missing},
         {:ok, zig_bin} <- Toolchain.ensure(tc_opts),
         {:ok, platform} <- Toolchain.host_platform(),
         {:ok, erts_include} <- resolve_erts_include_dir(opts),
         {:ok, c_bytes} <- File.read(c_src) do
      key =
        :crypto.hash(:sha256, [c_bytes, "|", platform, "|", erts_include])
        |> Base.encode16(case: :lower)
        |> binary_part(0, 16)

      out_dir = Path.join([Zigris.cache_dir(opts), "shm_nif", key])
      File.mkdir_p!(out_dir)
      so_path = Path.join(out_dir, "zigris_shm_nif.so")

      if File.regular?(so_path) do
        {:ok, so_path}
      else
        :global.trans(
          {{:zigris_shm_nif_compile, key}, self()},
          fn ->
            if File.regular?(so_path) do
              {:ok, so_path}
            else
              compile_so_atomic(zig_bin, erts_include, c_src, so_path, nil, opts)
            end
          end,
          [node()]
        )
      end
    end
  end

  defp compile_so_atomic(zig_bin, erts_include, c_src, so_path, target, opts) do
    nonce = Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)
    tmp_so = "#{so_path}.tmp.#{nonce}"

    cache_root = Zigris.cache_dir(opts)
    zig_global_cache = Path.join(cache_root, "zig-global-cache")
    zig_local_cache = Path.join(cache_root, "zig-cache")
    File.mkdir_p!(zig_global_cache)
    File.mkdir_p!(zig_local_cache)

    is_darwin? =
      if is_binary(target) do
        String.contains?(target, "macos") or String.contains?(target, "darwin")
      else
        match?({:unix, :darwin}, :os.type())
      end

    os_flags =
      if is_darwin? do
        ["-dynamiclib", "-undefined", "dynamic_lookup"]
      else
        ["-shared", "-fPIC"]
      end

    target_flags =
      if is_binary(target) and target != "" do
        ["-target", target]
      else
        []
      end

    args =
      ["cc", "-O2", "-Wall", "-Wextra", "-I", erts_include] ++
        target_flags ++ os_flags ++ ["-o", tmp_so, c_src]

    env = [
      {"ZIG_GLOBAL_CACHE_DIR", zig_global_cache},
      {"ZIG_LOCAL_CACHE_DIR", zig_local_cache}
    ]

    try do
      case System.cmd(zig_bin, args, stderr_to_stdout: true, env: env) do
        {_, 0} ->
          File.rename!(tmp_so, so_path)
          {:ok, so_path}

        {out, code} ->
          {:error, {:shm_nif_compile_failed, code, String.trim(out)}}
      end
    after
      File.rm(tmp_so)
    end
  end

  defp resolve_and_validate_nif_target(opts) do
    case Keyword.get(opts, :target) do
      nil ->
        case Keyword.get(opts, :target_profile) do
          %TargetProfile{} = tp -> {:ok, target_from_profile(tp)}
          nil -> {:ok, nil}
          other -> {:error, {:invalid_target_profile, other}}
        end

      "" ->
        {:ok, nil}

      t when is_binary(t) ->
        if Regex.match?(@valid_target_regex, t) and not String.contains?(t, "..") do
          {:ok, t}
        else
          {:error, {:invalid_target, t}}
        end

      other ->
        {:error, {:invalid_target, other}}
    end
  end

  # NIF `.so` libraries loaded via dlopen() into glibc-linked `beam.smp` must match
  # the dynamic loader ABI (`gnu` on Debian/Ubuntu/Buildroot, `musl` on Alpine).
  defp target_from_profile(%TargetProfile{arch: arch, os: :linux, abi: :musl}),
    do: "#{arch}-linux-musl"

  defp target_from_profile(%TargetProfile{arch: arch, os: :linux, abi: {:gnu, _}}),
    do: "#{arch}-linux-gnu.2.31"

  defp target_from_profile(%TargetProfile{arch: arch, os: :macos}),
    do: "#{arch}-macos"

  defp target_from_profile(%TargetProfile{arch: arch, os: :windows}),
    do: "#{arch}-windows-gnu"

  defp target_from_profile(%TargetProfile{} = tp),
    do: TargetProfile.to_zig_target(tp)

  defp windows_target?(nil), do: match?({:win32, _}, :os.type())

  defp windows_target?(target) when is_binary(target) do
    String.contains?(target, "windows")
  end

  defp host_erts_include_dir do
    Path.join([
      :code.root_dir() |> List.to_string(),
      "erts-#{:erlang.system_info(:version)}",
      "include"
    ])
  end

  defp find_c_src do
    priv_c =
      case safe_priv_dir() do
        nil -> nil
        priv -> Path.join([priv, "c_src", "zigris_shm_nif.c"])
      end

    [Path.expand("../../c_src/zigris_shm_nif.c", __DIR__), priv_c]
    |> Enum.reject(&is_nil/1)
    |> Enum.find(&File.regular?/1)
  end

  defp safe_priv_dir do
    try do
      Application.app_dir(:zigris, "priv")
    rescue
      ArgumentError -> nil
    end
  end

  # NIF stubs
  @doc false
  def shm_create_ro(_bin), do: :erlang.nif_error(:nif_not_loaded)
  @doc false
  def dmabuf_wrap_fd(_fd), do: :erlang.nif_error(:nif_not_loaded)
  @doc false
  def sideband_listen, do: :erlang.nif_error(:nif_not_loaded)
  @doc false
  def sideband_accept(_sock, _expected_pid, _timeout_ms), do: :erlang.nif_error(:nif_not_loaded)
  @doc false
  def sideband_send_fd(_sock, _fd_res, _tag), do: :erlang.nif_error(:nif_not_loaded)

  @doc false
  def sideband_recv_sealed_binary(_sock, _tag, _len, _timeout_ms),
    do: :erlang.nif_error(:nif_not_loaded)

  @doc false
  def sideband_close(_sock), do: :erlang.nif_error(:nif_not_loaded)
  @doc false
  def shm_fd_close(_fd_res), do: :erlang.nif_error(:nif_not_loaded)
end

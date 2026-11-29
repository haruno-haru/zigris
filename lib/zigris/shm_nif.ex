defmodule Zigris.ShmNif do
  @moduledoc false

  alias Zigris.Toolchain

  @doc """
  Compiles (via `zig cc`, cached by content hash) and loads the tiny OS
  shared-memory and `SCM_RIGHTS` NIF on demand.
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

    with true <- (is_binary(c_src) and File.regular?(c_src)) || {:error, :shm_nif_source_missing},
         {:ok, zig_bin} <- Toolchain.ensure(opts),
         {:ok, platform} <- Toolchain.host_platform(),
         {:ok, c_bytes} <- File.read(c_src) do
      erts_include =
        Path.join([
          :code.root_dir() |> List.to_string(),
          "erts-#{:erlang.system_info(:version)}",
          "include"
        ])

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
          {:zigris_shm_nif_compile, key},
          fn ->
            if File.regular?(so_path) do
              {:ok, so_path}
            else
              compile_so_atomic(zig_bin, erts_include, c_src, so_path)
            end
          end,
          [node()]
        )
      end
    end
  end

  defp compile_so_atomic(zig_bin, erts_include, c_src, so_path) do
    nonce = Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)
    tmp_so = "#{so_path}.tmp.#{nonce}"

    os_flags =
      case :os.type() do
        {:unix, :darwin} -> ["-dynamiclib", "-undefined", "dynamic_lookup"]
        _ -> ["-shared", "-fPIC"]
      end

    args =
      ["cc", "-O2", "-Wall", "-Wextra", "-I", erts_include] ++
        os_flags ++ ["-o", tmp_so, c_src]

    try do
      case System.cmd(zig_bin, args, stderr_to_stdout: true) do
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
  def shm_create_ro(_bin), do: :erlang.nif_error(:nif_not_loaded)
  def dmabuf_wrap_fd(_fd), do: :erlang.nif_error(:nif_not_loaded)
  def sideband_listen, do: :erlang.nif_error(:nif_not_loaded)
  def sideband_accept(_sock, _expected_pid, _timeout_ms), do: :erlang.nif_error(:nif_not_loaded)
  def sideband_send_fd(_sock, _fd_res, _tag), do: :erlang.nif_error(:nif_not_loaded)

  def sideband_recv_sealed_binary(_sock, _tag, _len, _timeout_ms),
    do: :erlang.nif_error(:nif_not_loaded)

  def sideband_close(_sock), do: :erlang.nif_error(:nif_not_loaded)
  def shm_fd_close(_fd_res), do: :erlang.nif_error(:nif_not_loaded)
end

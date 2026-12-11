defmodule Zigris.Compiler do
  @moduledoc """
  Compiles Zig modules into isolated Zigris worker binaries with atomic output
  staging and extracts their SHA-256-verified manifests without executing them.
  """

  alias Zigris.{Manifest, Toolchain}

  @type optimize_mode :: :debug | :release_safe | :release_fast | :release_small

  @type build_result :: %{
          binary_path: String.t(),
          binary_sha256: String.t(),
          source_path: String.t(),
          manifest: Manifest.t(),
          target: String.t(),
          cpu: String.t() | nil,
          optimize: optimize_mode()
        }

  @valid_target_regex ~r/\A[a-zA-Z0-9._-]+\z/
  @valid_optimize [:debug, :release_safe, :release_fast, :release_small]

  @doc """
  Compiles a Zig source file into an isolated Zigris worker binary.
  """
  @spec compile(String.t(), keyword()) :: {:ok, build_result()} | {:error, term()}
  def compile(zig_source_path, opts \\ []) when is_binary(zig_source_path) do
    abs_source = Path.expand(zig_source_path)

    with true <- File.regular?(abs_source) || {:error, {:zig_source_not_found, abs_source}},
         {:ok, profile_opts} <- resolve_profile_opts(opts),
         {:ok, target} <- validate_target(profile_opts[:target]),
         {:ok, cpu} <- normalize_cpu(profile_opts[:cpu]),
         {:ok, optimize} <- validate_optimize(profile_opts[:optimize] || default_optimize()),
         version =
           opts[:zig_version] ||
             Application.get_env(:zigris, :zig_version) ||
             Zigris.default_zig_version(),
         {:ok, zig_bin} <- Toolchain.ensure(Keyword.put(opts, :version, version)),
         {:ok, sdk_dir} <- Toolchain.sdk_dir(version),
         {:ok, source_bytes} <- File.read(abs_source) do
      watch_files = resolve_watch_files(abs_source, opts[:watch_files])
      source_hash = hash_files([abs_source | watch_files], source_bytes)
      sdk_hash = hash_sdk_dir(sdk_dir)
      cache_root = Zigris.cache_dir(opts)
      target_label = target || host_target_label()
      display_source = relative_display_path(abs_source)

      build_key =
        sha256_hex(
          Enum.join(
            [
              version,
              zig_bin,
              display_source,
              source_hash,
              sdk_hash,
              target_label,
              cpu || "default",
              Atom.to_string(optimize)
            ],
            "|"
          )
        )
        |> binary_part(0, 16)

      base_name = Path.basename(abs_source, ".zig")
      exe_ext = if target_is_windows?(target_label), do: ".exe", else: ""
      cache_worker_dir = Path.join([cache_root, "workers", build_key])
      zig_cache_dir = Path.join([cache_root, "zig-cache"])
      zig_global_cache_dir = Path.join([cache_root, "zig-global-cache"])
      File.mkdir_p!(cache_worker_dir)
      File.mkdir_p!(zig_cache_dir)
      File.mkdir_p!(zig_global_cache_dir)

      variant_suffix =
        cond do
          is_atom(opts[:profile]) and not is_nil(opts[:profile]) -> Atom.to_string(opts[:profile])
          is_binary(cpu) -> "#{target_label}_#{binary_part(build_key, 0, 8)}"
          true -> target_label
        end

      filename = "#{base_name}_#{variant_suffix}_#{optimize}#{exe_ext}"
      cached_binary_path = Path.join(cache_worker_dir, filename)

      binary_path =
        case opts[:output_dir] do
          dir when is_binary(dir) ->
            File.mkdir_p!(dir)
            Path.join(dir, filename)

          _ ->
            cached_binary_path
        end

      required_features = parse_cpu_features(cpu)

      meta = %{
        source_file: display_source,
        source_hash: source_hash,
        zig_version: version,
        target: target_label,
        required_cpu_features: required_features
      }

      compile_res =
        :global.trans(
          {{:zigris_compile, build_key}, self()},
          fn ->
            maybe_run_zig(
              zig_bin,
              zig_cache_dir,
              zig_global_cache_dir,
              sdk_dir,
              abs_source,
              cache_worker_dir,
              meta,
              cached_binary_path,
              target,
              cpu,
              optimize,
              opts[:force] == true
            )
          end,
          [node()]
        )

      with :ok <- compile_res,
           :ok <- sync_output_binary(cached_binary_path, binary_path, target_label),
           {:ok, bin_bytes} <- File.read(binary_path),
           {:ok, manifest} <- Manifest.extract_from_binary(bin_bytes) do
        {:ok,
         %{
           binary_path: binary_path,
           binary_sha256: sha256_hex(bin_bytes),
           source_path: abs_source,
           manifest: manifest,
           target: target_label,
           cpu: cpu,
           optimize: optimize
         }}
      end
    end
  end

  defp sync_output_binary(src, dst, _target_label) when src == dst, do: :ok

  defp sync_output_binary(src, dst, target_label) do
    with {:ok, src_bytes} <- File.read(src) do
      if File.regular?(dst) and File.read(dst) == {:ok, src_bytes} do
        :ok
      else
        nonce = Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)
        tmp_dst = "#{dst}.tmp.#{nonce}"

        try do
          with :ok <- File.write(tmp_dst, src_bytes),
               :ok <-
                 if(target_is_windows?(target_label), do: :ok, else: File.chmod(tmp_dst, 0o755)),
               :ok <- File.rename(tmp_dst, dst) do
            :ok
          end
        after
          File.rm(tmp_dst)
        end
      end
    end
  end

  defp maybe_run_zig(
         zig_bin,
         zig_cache_dir,
         zig_global_cache_dir,
         sdk_dir,
         abs_source,
         out_dir,
         meta,
         binary_path,
         target,
         cpu,
         optimize,
         force?
       ) do
    if not force? and File.regular?(binary_path) do
      :ok
    else
      nonce = Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)
      meta_path = Path.join(out_dir, "build_meta_#{nonce}.zig")
      tmp_bin = "#{binary_path}.tmp.#{nonce}"

      try do
        write_build_meta!(meta_path, meta)

        args =
          [
            "build-exe",
            "--cache-dir",
            zig_cache_dir,
            "--global-cache-dir",
            zig_global_cache_dir
          ] ++
            target_args(target) ++
            cpu_args(cpu) ++
            [
              "-O#{zig_optimize_flag(optimize)}",
              "-lc",
              "--dep",
              "zigris",
              "--dep",
              "user_mod",
              "--dep",
              "build_meta",
              "-Mroot=#{Path.join(sdk_dir, "entry.zig")}",
              "--dep",
              "build_meta",
              "-Mzigris=#{Path.join(sdk_dir, "zigris.zig")}",
              "--dep",
              "zigris",
              "-Muser_mod=#{abs_source}",
              "-Mbuild_meta=#{meta_path}",
              "-femit-bin=#{tmp_bin}"
            ]

        case System.cmd(zig_bin, args, stderr_to_stdout: true) do
          {_out, 0} ->
            unless target_is_windows?(target || host_target_label()) do
              File.chmod(tmp_bin, 0o755)
            end

            case File.rename(tmp_bin, binary_path) do
              :ok -> :ok
              {:error, reason} -> {:error, {:rename_failed, reason}}
            end

          {out, code} ->
            {:error, {:zig_compile_failed, code, String.trim(out)}}
        end
      after
        File.rm(meta_path)
        File.rm(tmp_bin)
        Enum.each(Path.wildcard("#{tmp_bin}.*"), &File.rm/1)
      end
    end
  end

  defp resolve_profile_opts(opts) do
    case opts[:profile] do
      nil ->
        {:ok, opts}

      profile_name when is_atom(profile_name) ->
        case Keyword.fetch(Zigris.profiles(), profile_name) do
          {:ok, preset} -> {:ok, Keyword.merge(preset, opts)}
          :error -> {:error, {:unknown_profile, profile_name}}
        end

      other ->
        {:error, {:invalid_profile, other}}
    end
  end

  defp validate_target(nil), do: {:ok, nil}

  defp validate_target(t) when is_binary(t) do
    if Regex.match?(@valid_target_regex, t) and not String.contains?(t, "..") do
      {:ok, t}
    else
      {:error, {:invalid_target, t}}
    end
  end

  defp validate_target(other), do: {:error, {:invalid_target, other}}

  defp normalize_cpu(nil), do: {:ok, nil}
  defp normalize_cpu(""), do: {:ok, nil}
  defp normalize_cpu(:baseline), do: {:ok, "baseline"}

  defp normalize_cpu(c) when is_binary(c) do
    if Regex.match?(~r/\A[a-zA-Z0-9_+-]+\z/, c) do
      {:ok, c}
    else
      {:error, {:invalid_cpu, c}}
    end
  end

  defp normalize_cpu(other), do: {:error, {:invalid_cpu, other}}

  defp validate_optimize(mode) when mode in @valid_optimize, do: {:ok, mode}
  defp validate_optimize(other), do: {:error, {:invalid_optimize_mode, other}}

  defp target_args(nil), do: []
  defp target_args(t), do: ["-target", t]

  defp cpu_args(nil), do: []
  defp cpu_args(c), do: ["-mcpu", c]

  defp zig_optimize_flag(:debug), do: "Debug"
  defp zig_optimize_flag(:release_safe), do: "ReleaseSafe"
  defp zig_optimize_flag(:release_fast), do: "ReleaseFast"
  defp zig_optimize_flag(:release_small), do: "ReleaseSmall"

  defp default_optimize do
    if Code.ensure_loaded?(Mix) and function_exported?(Mix, :env, 0) do
      if Mix.env() == :prod, do: :release_safe, else: :debug
    else
      :release_safe
    end
  end

  defp parse_cpu_features(nil), do: []
  defp parse_cpu_features("baseline"), do: []

  defp parse_cpu_features(cpu_expr) when is_binary(cpu_expr) do
    # Parse `+feat` additions and `-feat` subtractions in left-to-right order
    # after the leading CPU model name.
    Regex.scan(~r/([+-])([a-zA-Z0-9_]+)/, cpu_expr)
    |> Enum.reduce([], fn
      ["+" <> _, "+", feat], acc ->
        if feat in acc, do: acc, else: acc ++ [feat]

      ["-" <> _, "-", feat], acc ->
        List.delete(acc, feat)
    end)
  end

  # Strict Zig string literal escaper (never uses Elixir `inspect/1`)
  defp zig_string_literal(bin) when is_binary(bin) do
    escaped =
      for <<b <- bin>>, into: "" do
        case b do
          ?\" -> "\\\""
          ?\\ -> "\\\\"
          ?\n -> "\\n"
          ?\r -> "\\r"
          ?\t -> "\\t"
          c when c >= 0x20 and c <= 0x7E -> <<c>>
          c -> "\\x" <> String.pad_leading(Integer.to_string(c, 16), 2, "0")
        end
      end

    "\"" <> escaped <> "\""
  end

  defp write_build_meta!(path, meta) do
    feats = Enum.map_join(meta.required_cpu_features, ", ", &zig_string_literal/1)

    content = """
    pub const source_file = #{zig_string_literal(meta.source_file)};
    pub const source_hash = #{zig_string_literal(meta.source_hash)};
    pub const zig_version = #{zig_string_literal(meta.zig_version)};
    pub const target = #{zig_string_literal(meta.target)};
    pub const required_cpu_features: []const []const u8 = &.{ #{feats} };
    """

    File.write!(path, content)
  end

  defp resolve_watch_files(_abs_source, nil), do: []

  defp resolve_watch_files(abs_source, list) when is_list(list) do
    base = Path.dirname(abs_source)
    Enum.map(list, &Path.expand(&1, base)) |> Enum.filter(&File.regular?/1)
  end

  defp hash_files([_main], main_bytes), do: sha256_hex(main_bytes)

  defp hash_files([_main | extras], main_bytes) do
    extras
    |> Enum.sort()
    |> Enum.reduce(:crypto.hash_update(:crypto.hash_init(:sha256), main_bytes), fn f, acc ->
      :crypto.hash_update(acc, File.read!(f))
    end)
    |> :crypto.hash_final()
    |> Base.encode16(case: :lower)
  end

  defp hash_sdk_dir(sdk_dir) do
    sdk_dir
    |> Path.join("*.zig")
    |> Path.wildcard()
    |> Enum.sort()
    |> Enum.reduce(:crypto.hash_init(:sha256), fn f, acc ->
      :crypto.hash_update(acc, File.read!(f))
    end)
    |> :crypto.hash_final()
    |> Base.encode16(case: :lower)
  end

  defp host_target_label do
    case Toolchain.host_platform() do
      {:ok, p} -> p
      _ -> "host"
    end
  end

  defp target_is_windows?(label), do: String.contains?(label, "windows")

  defp relative_display_path(abs_path) do
    cwd = File.cwd!()

    if String.starts_with?(abs_path, cwd <> "/") do
      Path.relative_to(abs_path, cwd)
    else
      abs_path
    end
  end

  defp sha256_hex(bytes) do
    :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
  end
end

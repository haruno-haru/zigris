defmodule Zigris.Toolchain do
  @moduledoc """
  Manages pinned Zig toolchains with strict SHA-256 verification and XDG-aware caching.
  """

  @releases %{
    "0.17.1" => %{
      "aarch64-macos" => %{
        url: "https://ziglang.org/download/0.17.1/zig-aarch64-macos-0.17.1.tar.xz",
        sha256: "75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d",
        archive: :tar_xz
      },
      "x86_64-macos" => %{
        url: "https://ziglang.org/download/0.17.1/zig-x86_64-macos-0.17.1.tar.xz",
        sha256: "9af07b20319fbd0c92ee46ad23e81d6a782b1aaea2cfb8dcbff35f1d2c7ddbb7",
        archive: :tar_xz
      },
      "x86_64-linux" => %{
        url: "https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz",
        sha256: "3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a",
        archive: :tar_xz
      },
      "aarch64-linux" => %{
        url: "https://ziglang.org/download/0.17.1/zig-aarch64-linux-0.17.1.tar.xz",
        sha256: "a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795",
        archive: :tar_xz
      },
      "arm-linux" => %{
        url: "https://ziglang.org/download/0.17.1/zig-arm-linux-0.17.1.tar.xz",
        sha256: "45b5262ef4d4d1e70d21683b2ef4c1b765b067f34a13e2aa57d5f92bb02382a9",
        archive: :tar_xz
      },
      "riscv64-linux" => %{
        url: "https://ziglang.org/download/0.17.1/zig-riscv64-linux-0.17.1.tar.xz",
        sha256: "b31a3fd8b42b614cb68f93f18aab11c1721336654a9c8dd389ff7bab3a6827dc",
        archive: :tar_xz
      },
      "x86_64-windows" => %{
        url: "https://ziglang.org/download/0.17.1/zig-x86_64-windows-0.17.1.zip",
        sha256: "b03f477a1943673e02aca0f570e030dffd536ce1f45cbc4d3326ec31159562e",
        archive: :zip
      },
      "aarch64-windows" => %{
        url: "https://ziglang.org/download/0.17.1/zig-aarch64-windows-0.17.1.zip",
        sha256: "4789895bdb1e312a2ea73b2a7c0a0cc8d2ab62ba6976e834a7c54cf443377c15",
        archive: :zip
      }
    }
  }

  @valid_version_regex ~r/\A\d+\.\d+\.\d+\z/
  @max_http_redirects 5

  @doc """
  Returns the table of pinned Zig release URLs and SHA-256 checksums.
  """
  @spec releases() :: map()
  def releases, do: @releases

  @doc """
  Extracts the `major.minor` series string (e.g. `"0.17"`) from a Zig semver version.
  """
  @spec minor_series(String.t()) :: String.t()
  def minor_series(version) when is_binary(version) do
    case String.split(version, ".") do
      [major, minor | _] -> "#{major}.#{minor}"
      _ -> version
    end
  end

  @doc """
  Detects the current host's Zig platform identifier (e.g. `"aarch64-macos"`, `"x86_64-linux"`).
  """
  @spec host_platform() :: {:ok, String.t()} | {:error, {:unsupported_host, term()}}
  def host_platform do
    arch_str = :erlang.system_info(:system_architecture) |> List.to_string()

    arch =
      cond do
        String.starts_with?(arch_str, "aarch64") or String.starts_with?(arch_str, "arm64") ->
          "aarch64"

        String.starts_with?(arch_str, "x86_64") or String.starts_with?(arch_str, "amd64") ->
          "x86_64"

        String.starts_with?(arch_str, "riscv64") ->
          "riscv64"

        String.starts_with?(arch_str, "arm") ->
          "arm"

        arch_str == "win32" or match?({:win32, _}, :os.type()) ->
          detect_windows_arch()

        true ->
          nil
      end

    os =
      case :os.type() do
        {:unix, :darwin} -> "macos"
        {:unix, :linux} -> "linux"
        {:win32, _} -> "windows"
        _ -> nil
      end

    if arch && os do
      {:ok, "#{arch}-#{os}"}
    else
      {:error, {:unsupported_host, {arch_str, :os.type()}}}
    end
  end

  defp detect_windows_arch do
    raw =
      (System.get_env("PROCESSOR_ARCHITEW6432") || System.get_env("PROCESSOR_ARCHITECTURE") || "")
      |> String.upcase()

    cond do
      raw in ["AMD64", "X86_64", "X64"] -> "x86_64"
      raw in ["ARM64", "AARCH64"] -> "aarch64"
      true -> nil
    end
  end

  @doc """
  Ensures the requested Zig compiler binary is available locally (downloading and
  SHA-256-verifying the pinned toolchain into the cache directory when needed).
  """
  @spec ensure(keyword()) :: {:ok, String.t()} | {:error, term()}
  def ensure(opts \\ []) do
    version =
      opts[:version] ||
        opts[:zig_version] ||
        Application.get_env(:zigris, :zig_version) ||
        Zigris.default_zig_version()

    zig_path = opts[:zig_path] || Application.get_env(:zigris, :zig_path)

    case zig_path do
      :system ->
        resolve_system_zig()

      path when is_binary(path) and path != "" ->
        if File.regular?(path) do
          {:ok, Path.expand(path)}
        else
          {:error, {:zig_not_found, path}}
        end

      _ ->
        with :ok <- validate_version(version) do
          ensure_cached(version, opts)
        end
    end
  end

  @doc """
  Returns the path to the bundled Zigris Zig SDK matching `version`'s `major.minor` series.
  """
  @spec sdk_dir(String.t()) :: {:ok, String.t()} | {:error, {:unsupported_zig_minor, String.t()}}
  def sdk_dir(version) when is_binary(version) do
    with :ok <- validate_version(version) do
      minor = minor_series(version)
      dir = Path.join([Application.app_dir(:zigris, "priv"), "zig_sdk", minor])

      if File.dir?(dir) do
        {:ok, dir}
      else
        {:error, {:unsupported_zig_minor, minor}}
      end
    end
  end

  defp validate_version(version) when is_binary(version) do
    if Regex.match?(@valid_version_regex, version) do
      :ok
    else
      {:error, {:invalid_zig_version, version}}
    end
  end

  defp validate_version(other), do: {:error, {:invalid_zig_version, other}}

  defp resolve_system_zig do
    case System.find_executable("zig") do
      nil -> {:error, :zig_not_in_path}
      path -> {:ok, path}
    end
  end

  defp ensure_cached(version, opts) do
    cache_root = Zigris.cache_dir(opts)
    install_dir = Path.join([cache_root, "zig", version])
    exe_name = if match?({:win32, _}, :os.type()), do: "zig.exe", else: "zig"
    zig_bin = Path.join(install_dir, exe_name)

    if File.regular?(zig_bin) do
      {:ok, zig_bin}
    else
      if Keyword.get(opts, :allow_download, true) do
        :global.trans(
          {{:zigris_toolchain_download, version, cache_root}, self()},
          fn ->
            if File.regular?(zig_bin) do
              {:ok, zig_bin}
            else
              with {:ok, platform} <- host_platform(),
                   {:ok, artifact} <- lookup_artifact(version, platform),
                   :ok <- download_and_extract(artifact, install_dir, exe_name, opts) do
                if File.regular?(zig_bin) do
                  {:ok, zig_bin}
                else
                  {:error, {:zig_binary_missing_after_extract, zig_bin}}
                end
              end
            end
          end,
          [node()]
        )
      else
        {:error, {:zig_toolchain_not_cached, version, zig_bin}}
      end
    end
  end

  defp lookup_artifact(version, platform) do
    case get_in(@releases, [version, platform]) do
      nil -> {:error, {:unknown_zig_artifact, version, platform}}
      artifact -> {:ok, artifact}
    end
  end

  defp download_and_extract(artifact, install_dir, exe_name, opts) do
    parent = Path.dirname(install_dir)
    File.mkdir_p!(parent)

    nonce = Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)
    archive_path = Path.join(parent, "zig-download-#{nonce}")
    stage_dir = Path.join(parent, "zig-stage-#{nonce}")

    url =
      rewrite_url(artifact.url, opts[:mirror_url] || Application.get_env(:zigris, :mirror_url))

    try do
      with :ok <- validate_https_url(url),
           :ok <- fetch_file(url, archive_path),
           :ok <- verify_sha256(archive_path, artifact.sha256),
           :ok <- extract_archive(archive_path, stage_dir, artifact.archive),
           :ok <- atomic_promote(stage_dir, install_dir, exe_name) do
        :ok
      end
    after
      File.rm(archive_path)
      File.rm_rf(stage_dir)
    end
  end

  defp rewrite_url(url, nil), do: url
  defp rewrite_url(url, ""), do: url

  defp rewrite_url(url, mirror) when is_binary(mirror) do
    mirror = String.trim_trailing(mirror, "/")
    String.replace_prefix(url, "https://ziglang.org/download", mirror)
  end

  defp validate_https_url(url) do
    if String.starts_with?(url, "https://") and not String.contains?(url, <<0>>) do
      :ok
    else
      {:error, {:insecure_or_invalid_url, url}}
    end
  end

  defp fetch_file(url, dest_path) do
    case System.find_executable("curl") do
      nil ->
        fetch_via_httpc(url, dest_path)

      curl ->
        args = [
          "-fSL",
          "--proto",
          "=https",
          "--connect-timeout",
          "30",
          "--max-time",
          "300",
          "--retry",
          "2",
          "-o",
          dest_path,
          "--",
          url
        ]

        case System.cmd(curl, args, stderr_to_stdout: true) do
          {_, 0} -> :ok
          {out, code} -> {:error, {:download_failed, code, String.trim(out)}}
        end
    end
  end

  defp fetch_via_httpc(url, dest_path) do
    {:ok, _} = Application.ensure_all_started(:inets)
    {:ok, _} = Application.ensure_all_started(:ssl)
    do_fetch_via_httpc(url, dest_path, @max_http_redirects)
  end

  defp do_fetch_via_httpc(_url, _dest_path, redirects_left) when redirects_left < 0 do
    {:error, {:download_failed, :too_many_redirects}}
  end

  defp do_fetch_via_httpc(url, dest_path, redirects_left) do
    with :ok <- validate_https_url(url) do
      http_opts = [
        autoredirect: false,
        ssl: [
          verify: :verify_peer,
          cacerts: apply(:public_key, :cacerts_get, []),
          customize_hostname_check: [
            match_fun: apply(:public_key, :pkix_verify_hostname_match_fun, [:https])
          ]
        ],
        timeout: 300_000,
        connect_timeout: 30_000
      ]

      case apply(:httpc, :request, [
             :get,
             {String.to_charlist(url), []},
             http_opts,
             [stream: String.to_charlist(dest_path)]
           ]) do
        {:ok, :saved_to_file} ->
          :ok

        {:ok, {{_, status, _}, headers, _}} when status in [301, 302, 303, 307, 308] ->
          File.rm(dest_path)

          case find_header(headers, "location") do
            nil ->
              {:error, {:http_redirect_missing_location, status}}

            next_url ->
              resolved = resolve_redirect_url(url, next_url)
              do_fetch_via_httpc(resolved, dest_path, redirects_left - 1)
          end

        {:ok, {{_, status, _}, _, _}} ->
          File.rm(dest_path)
          {:error, {:http_status, status}}

        {:error, reason} ->
          File.rm(dest_path)
          {:error, {:download_failed, reason}}
      end
    end
  end

  defp find_header(headers, target_name) do
    Enum.find_value(headers, fn {k, v} ->
      if String.downcase(to_string(k)) == target_name, do: to_string(v), else: nil
    end)
  end

  defp resolve_redirect_url(base_url, location) do
    if String.starts_with?(location, "http://") or String.starts_with?(location, "https://") do
      location
    else
      URI.merge(URI.parse(base_url), URI.parse(location)) |> URI.to_string()
    end
  end

  defp verify_sha256(path, expected_hex) do
    hash_state =
      File.stream!(path, 65_536)
      |> Enum.reduce(:crypto.hash_init(:sha256), fn chunk, acc ->
        :crypto.hash_update(acc, chunk)
      end)

    actual_hex =
      hash_state
      |> :crypto.hash_final()
      |> Base.encode16(case: :lower)

    if byte_size(actual_hex) == byte_size(expected_hex) and
         :crypto.hash_equals(actual_hex, String.downcase(expected_hex)) do
      :ok
    else
      {:error, {:sha256_mismatch, expected: expected_hex, actual: actual_hex}}
    end
  end

  defp extract_archive(archive_path, stage_dir, :tar_xz) do
    File.mkdir_p!(stage_dir)

    case System.find_executable("tar") do
      nil ->
        {:error, :tar_not_found}

      tar ->
        case System.cmd(tar, ["-xJf", archive_path, "--strip-components=1", "-C", stage_dir],
               stderr_to_stdout: true
             ) do
          {_, 0} -> :ok
          {out, code} -> {:error, {:extract_failed, code, String.trim(out)}}
        end
    end
  end

  defp extract_archive(archive_path, stage_dir, :zip) do
    File.mkdir_p!(stage_dir)

    case :zip.unzip(String.to_charlist(archive_path), cwd: String.to_charlist(stage_dir)) do
      {:ok, _files} ->
        case File.ls!(stage_dir) do
          [single_dir] ->
            nested = Path.join(stage_dir, single_dir)

            if File.dir?(nested) do
              for entry <- File.ls!(nested) do
                File.rename!(Path.join(nested, entry), Path.join(stage_dir, entry))
              end

              File.rmdir!(nested)
            end

            :ok

          _ ->
            :ok
        end

      {:error, reason} ->
        {:error, {:extract_failed, reason}}
    end
  end

  defp atomic_promote(stage_dir, install_dir, exe_name) do
    case File.rename(stage_dir, install_dir) do
      :ok ->
        :ok

      {:error, _} ->
        cond do
          File.regular?(Path.join(install_dir, exe_name)) ->
            :ok

          File.dir?(install_dir) ->
            # Recover from a stale empty directory left behind by an interrupted download
            case File.rmdir(install_dir) do
              :ok ->
                case File.rename(stage_dir, install_dir) do
                  :ok -> :ok
                  {:error, _} -> {:error, {:promote_failed, install_dir}}
                end

              {:error, _} ->
                {:error, {:promote_failed, install_dir}}
            end

          true ->
            {:error, {:promote_failed, install_dir}}
        end
    end
  end
end

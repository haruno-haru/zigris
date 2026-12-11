defmodule Zigris.Probe do
  @moduledoc """
  Zero-dependency pure-Elixir hardware and CPU feature prober for Linux (ARM64,
  x86_64, RISC-V), macOS (Apple Silicon / Intel), and Windows.

  On heterogeneous multi-core Linux SoCs (e.g. big.LITTLE Cortex-A55 + A76),
  `Zigris.Probe` computes the strict **intersection** of features across all
  online CPU cores so compiled SIMD/crypto binaries never trigger `SIGILL`
  when scheduled onto efficiency cores.
  """

  alias Zigris.TargetProfile

  # Linux /proc/self/auxv entry types
  @at_hwcap 16
  @at_hwcap2 26

  # Linux ARM64 HWCAP bit positions (arch/arm64/include/uapi/asm/hwcap.h) -> Zig feature names
  # Note: fullfp16 requires BOTH fphp (bit 9) AND asimdhp (bit 10), handled explicitly below.
  @arm64_hwcap_map [
    {1, "neon"},
    {3, "aes"},
    {5, "sha2"},
    {7, "crc"},
    {8, "lse"},
    {12, "rdm"},
    {15, "rcpc"},
    {16, "sha3"},
    {18, "sm4"},
    {20, "dotprod"},
    {22, "sve"}
  ]

  @arm64_hwcap_fphp_bit 9
  @arm64_hwcap_asimdhp_bit 10

  @arm64_hwcap2_map [
    {1, "sve2"},
    {13, "i8mm"},
    {14, "bf16"}
  ]

  # /proc/cpuinfo ARM64 Features token -> Zig feature name
  # fphp + asimdhp are checked jointly below before emitting "fullfp16".
  @arm64_cpuinfo_map %{
    "asimd" => "neon",
    "crc32" => "crc",
    "aes" => "aes",
    "sha2" => "sha2",
    "sha3" => "sha3",
    "atomics" => "lse",
    "asimddp" => "dotprod",
    "asimdrdm" => "rdm",
    "lrcpc" => "rcpc",
    "sve" => "sve",
    "sve2" => "sve2",
    "bf16" => "bf16",
    "i8mm" => "i8mm"
  }

  # /proc/cpuinfo x86_64 flags -> Zig feature name
  @x86_cpuinfo_map %{
    "sse4_2" => "sse4_2",
    "popcnt" => "popcnt",
    "aes" => "aes",
    "avx" => "avx",
    "avx2" => "avx2",
    "fma" => "fma",
    "bmi1" => "bmi",
    "bmi2" => "bmi2",
    "avx512f" => "avx512f"
  }

  @doc """
  Probes the local machine's architecture, OS/ABI, and safe CPU feature intersection.
  """
  @spec local() :: TargetProfile.t()
  def local do
    arch = detect_arch()
    os = detect_os()
    cores = System.schedulers_online()

    case os do
      :linux ->
        abi = detect_linux_abi()
        {model, features} = probe_linux_cpu(arch)

        %TargetProfile{
          arch: arch,
          os: :linux,
          abi: abi,
          cpu_model: model,
          features: features,
          core_count: cores
        }

      :macos ->
        {model, features} = probe_macos_cpu(arch)

        %TargetProfile{
          arch: arch,
          os: :macos,
          abi: :none,
          cpu_model: model,
          features: features,
          core_count: cores
        }

      :windows ->
        %TargetProfile{
          arch: arch,
          os: :windows,
          abi: :msvc,
          cpu_model: "baseline",
          features: [],
          core_count: cores
        }

      other ->
        %TargetProfile{
          arch: arch,
          os: other,
          abi: :unknown,
          cpu_model: "baseline",
          features: [],
          core_count: cores
        }
    end
  end

  @doc """
  Probes a remote Erlang/Nerves node over Erlang Distribution (`:erpc.call/4`).
  """
  @spec remote(node(), timeout()) :: {:ok, TargetProfile.t()} | {:error, term()}
  def remote(node, timeout \\ 5_000) when is_atom(node) do
    try do
      {:ok, :erpc.call(node, __MODULE__, :local, [], timeout)}
    catch
      kind, reason -> {:error, {kind, reason}}
    end
  end

  @doc """
  Formats a `TargetProfile` into a ready-to-paste `config/config.exs` profile block.
  """
  @spec format_config_snippet(atom(), TargetProfile.t()) :: String.t()
  def format_config_snippet(profile_name, %TargetProfile{} = p) when is_atom(profile_name) do
    """
    config :zigris,
      profiles: [
        #{profile_name}: [
          target: #{inspect(TargetProfile.to_zig_target(p))},
          cpu: #{inspect(TargetProfile.to_zig_cpu(p))}
        ]
      ]
    """
  end

  # -- Architecture & OS detection --

  defp detect_arch do
    s = :erlang.system_info(:system_architecture) |> List.to_string()

    cond do
      String.starts_with?(s, "aarch64") or String.starts_with?(s, "arm64") ->
        :aarch64

      String.starts_with?(s, "x86_64") or String.starts_with?(s, "amd64") ->
        :x86_64

      String.starts_with?(s, "riscv64") ->
        :riscv64

      String.starts_with?(s, "arm") ->
        :arm

      s == "win32" or match?({:win32, _}, :os.type()) ->
        detect_windows_arch()

      true ->
        :unknown
    end
  end

  defp detect_windows_arch do
    raw =
      (System.get_env("PROCESSOR_ARCHITEW6432") || System.get_env("PROCESSOR_ARCHITECTURE") || "")
      |> String.upcase()

    cond do
      raw in ["AMD64", "X86_64", "X64"] -> :x86_64
      raw in ["ARM64", "AARCH64"] -> :aarch64
      true -> :unknown
    end
  end

  defp detect_os do
    case :os.type() do
      {:unix, :linux} -> :linux
      {:unix, :darwin} -> :macos
      {:unix, :freebsd} -> :freebsd
      {:win32, _} -> :windows
      _ -> :unknown
    end
  end

  # -- Linux probing (/proc/self/auxv + /proc/cpuinfo multi-core intersection) --

  defp detect_linux_abi do
    case detect_abi_from_proc_maps() do
      :musl ->
        :musl

      :gnu ->
        detect_glibc_version_via_ldd()

      :unknown ->
        cond do
          Path.wildcard("/lib/ld-musl-*.so*") != [] or
              Path.wildcard("/usr/lib/ld-musl-*.so*") != [] ->
            :musl

          true ->
            detect_glibc_version_via_ldd()
        end
    end
  end

  defp detect_abi_from_proc_maps do
    case File.read("/proc/self/maps") do
      {:ok, maps} ->
        cond do
          String.contains?(maps, "ld-musl-") -> :musl
          String.contains?(maps, "libc.so.6") or String.contains?(maps, "ld-linux") -> :gnu
          true -> :unknown
        end

      _ ->
        :unknown
    end
  end

  defp detect_glibc_version_via_ldd do
    case System.find_executable("ldd") do
      nil ->
        # Default to static musl for maximum portability (e.g. minimal Nerves rootfs)
        :musl

      ldd ->
        try do
          {out, _} = System.cmd(ldd, ["--version"], stderr_to_stdout: true)
          first_line = out |> String.split("\n", parts: 2) |> hd() |> String.trim()

          cond do
            String.contains?(out, "musl") ->
              :musl

            match = Regex.run(~r/(\d+\.\d+)\s*$/, first_line) ->
              {:gnu, Enum.at(match, 1)}

            true ->
              {:gnu, nil}
          end
        rescue
          _ -> :musl
        end
    end
  end

  defp probe_linux_cpu(:aarch64) do
    auxv_res = parse_linux_auxv_arm64()
    cpuinfo_res = parse_linux_cpuinfo_arm64()

    # Never fall back to auxv if /proc/cpuinfo parsed cleanly and yielded an empty intersection!
    merged =
      case {auxv_res, cpuinfo_res} do
        {{:ok, af}, {:ok, cf}} ->
          MapSet.intersection(MapSet.new(af), MapSet.new(cf)) |> MapSet.to_list()

        {:error, {:ok, cf}} ->
          cf

        {{:ok, af}, :error} ->
          af

        {:error, :error} ->
          []
      end

    {"generic", Enum.sort(Enum.uniq(merged))}
  end

  defp probe_linux_cpu(:x86_64) do
    feats =
      case parse_linux_cpuinfo_intersection("flags", @x86_cpuinfo_map) do
        {:ok, list} -> Enum.sort(list)
        :error -> []
      end

    {"x86_64", feats}
  end

  defp probe_linux_cpu(:riscv64) do
    feats =
      case parse_linux_cpuinfo_riscv_isa() do
        {:ok, list} -> Enum.sort(list)
        :error -> []
      end

    {"generic_rv64", feats}
  end

  defp probe_linux_cpu(_), do: {"baseline", []}

  defp parse_linux_auxv_arm64 do
    case File.read("/proc/self/auxv") do
      {:ok, bytes} ->
        auxv = decode_auxv64(bytes, %{})
        hw1 = Map.get(auxv, @at_hwcap, 0)
        hw2 = Map.get(auxv, @at_hwcap2, 0)

        f1 =
          for {bit, name} <- @arm64_hwcap_map, Bitwise.band(hw1, Bitwise.bsl(1, bit)) != 0 do
            name
          end

        # Require BOTH scalar fphp (bit 9) and AdvSIMD asimdhp (bit 10) for fullfp16
        fp16 =
          if Bitwise.band(hw1, Bitwise.bsl(1, @arm64_hwcap_fphp_bit)) != 0 and
               Bitwise.band(hw1, Bitwise.bsl(1, @arm64_hwcap_asimdhp_bit)) != 0 do
            ["fullfp16"]
          else
            []
          end

        f2 =
          for {bit, name} <- @arm64_hwcap2_map, Bitwise.band(hw2, Bitwise.bsl(1, bit)) != 0 do
            name
          end

        {:ok, Enum.uniq(f1 ++ fp16 ++ f2)}

      _ ->
        :error
    end
  end

  defp decode_auxv64(<<0::64-little, 0::64-little, _::binary>>, acc), do: acc

  defp decode_auxv64(<<k::64-little, v::64-little, rest::binary>>, acc) do
    decode_auxv64(rest, Map.put(acc, k, v))
  end

  defp decode_auxv64(_, acc), do: acc

  defp parse_linux_cpuinfo_arm64 do
    case File.read("/proc/cpuinfo") do
      {:ok, text} ->
        case parse_arm64_cpuinfo_intersection_text(text) do
          {:ok, list} -> {:ok, list}
          :error -> :error
        end

      _ ->
        :error
    end
  end

  @doc false
  def parse_arm64_cpuinfo_intersection_text(text) do
    regex = ~r/^Features\s*:/

    per_core_sets =
      text
      |> String.split("\n")
      |> Enum.filter(&Regex.match?(regex, &1))
      |> Enum.map(fn line ->
        tokens =
          line
          |> String.split(":", parts: 2)
          |> List.last()
          |> String.split()

        tok_set = MapSet.new(tokens)

        mapped =
          Enum.flat_map(tokens, fn tok ->
            case Map.fetch(@arm64_cpuinfo_map, tok) do
              {:ok, zig_feat} -> [zig_feat]
              :error -> []
            end
          end)

        with_fp16 =
          if MapSet.member?(tok_set, "fphp") and MapSet.member?(tok_set, "asimdhp") do
            ["fullfp16" | mapped]
          else
            mapped
          end

        MapSet.new(with_fp16)
      end)

    case per_core_sets do
      [] ->
        :error

      [first | rest] ->
        {:ok, Enum.reduce(rest, first, &MapSet.intersection/2) |> MapSet.to_list()}
    end
  end

  @doc false
  def parse_cpuinfo_intersection_text(text, key_name, feature_map) do
    regex = ~r/^#{Regex.escape(key_name)}\s*:/

    per_core_sets =
      text
      |> String.split("\n")
      |> Enum.filter(&Regex.match?(regex, &1))
      |> Enum.map(fn line ->
        line
        |> String.split(":", parts: 2)
        |> List.last()
        |> String.split()
        |> Enum.flat_map(fn tok ->
          case Map.fetch(feature_map, tok) do
            {:ok, zig_feat} -> [zig_feat]
            :error -> []
          end
        end)
        |> MapSet.new()
      end)

    case per_core_sets do
      [] -> []
      [first | rest] -> Enum.reduce(rest, first, &MapSet.intersection/2) |> MapSet.to_list()
    end
  end

  defp parse_linux_cpuinfo_intersection(key_name, feature_map) do
    case File.read("/proc/cpuinfo") do
      {:ok, text} ->
        regex = ~r/^#{Regex.escape(key_name)}\s*:/m

        if Regex.match?(regex, text) do
          {:ok, parse_cpuinfo_intersection_text(text, key_name, feature_map)}
        else
          :error
        end

      _ ->
        :error
    end
  end

  @doc false
  def parse_riscv_isa_intersection_text(text) do
    per_core_sets =
      text
      |> String.split("\n")
      |> Enum.filter(&Regex.match?(~r/^isa\s*:/, &1))
      |> Enum.map(fn line ->
        isa = line |> String.split(":", parts: 2) |> List.last() |> String.trim()
        parse_single_riscv_isa(isa) |> MapSet.new()
      end)

    case per_core_sets do
      [] -> []
      [first | rest] -> Enum.reduce(rest, first, &MapSet.intersection/2) |> MapSet.to_list()
    end
  end

  defp parse_linux_cpuinfo_riscv_isa do
    case File.read("/proc/cpuinfo") do
      {:ok, text} ->
        if Regex.match?(~r/^isa\s*:/m, text) do
          {:ok, parse_riscv_isa_intersection_text(text)}
        else
          :error
        end

      _ ->
        :error
    end
  end

  @doc false
  def parse_single_riscv_isa(isa) when is_binary(isa) do
    isa = String.downcase(String.trim(isa))

    case String.split(isa, "_") do
      [base | multi_exts] ->
        {implied, tail} =
          case base do
            <<"rv64i", rest::binary>> -> {[], rest}
            <<"rv64g", rest::binary>> -> {["m", "a", "f", "d"], rest}
            <<"rv64e", rest::binary>> -> {[], rest}
            _ -> {[], ""}
          end

        single_letters =
          tail
          |> String.graphemes()
          |> Enum.filter(&(&1 in ["m", "a", "f", "d", "c", "v", "b"]))

        multi =
          Enum.filter(multi_exts, &(&1 in ["zba", "zbb", "zbc", "zbs", "zfh", "zicbom", "zkn"]))

        Enum.uniq(implied ++ single_letters ++ multi)

      _ ->
        []
    end
  end

  # -- macOS probing (sysctl) --

  defp probe_macos_cpu(:aarch64) do
    checks = [
      {"hw.optional.neon", "neon"},
      {"hw.optional.arm.FEAT_CRC32", "crc"},
      {"hw.optional.arm.FEAT_AES", "aes"},
      {"hw.optional.arm.FEAT_SHA256", "sha2"},
      {"hw.optional.arm.FEAT_SHA3", "sha3"},
      {"hw.optional.arm.FEAT_LSE", "lse"},
      {"hw.optional.arm.FEAT_DotProd", "dotprod"},
      {"hw.optional.arm.FEAT_FP16", "fullfp16"},
      {"hw.optional.arm.FEAT_RDM", "rdm"},
      {"hw.optional.arm.FEAT_I8MM", "i8mm"},
      {"hw.optional.arm.FEAT_BF16", "bf16"}
    ]

    feats =
      case System.find_executable("sysctl") do
        nil ->
          []

        sysctl ->
          keys = Enum.map(checks, &elem(&1, 0))

          try do
            {out, _} = System.cmd(sysctl, keys, stderr_to_stdout: true)

            enabled =
              out
              |> String.split("\n", trim: true)
              |> Enum.reduce(MapSet.new(), fn line, acc ->
                case String.split(line, ":", parts: 2) do
                  [k, v] ->
                    if String.trim(v) == "1", do: MapSet.put(acc, String.trim(k)), else: acc

                  _ ->
                    acc
                end
              end)

            for {sys_k, zig_feat} <- checks, MapSet.member?(enabled, sys_k), do: zig_feat
          rescue
            _ -> []
          end
      end

    {"generic", Enum.sort(Enum.uniq(feats))}
  end

  defp probe_macos_cpu(:x86_64) do
    {"x86_64", []}
  end

  defp probe_macos_cpu(_), do: {"baseline", []}
end

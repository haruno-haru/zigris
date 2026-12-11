defmodule Zigris.Variant do
  @moduledoc """
  Best-fit multi-variant binary selector matching compiled worker manifests against
  a host or remote node's `%Zigris.TargetProfile{}`.

  Refuses any binary whose OS/arch/ABI (including glibc minimum version) or
  `required_cpu_features` are incompatible with the target node's verified
  CPU feature intersection, preventing `SIGILL` and `ENOENT`/loader crashes
  before process spawn.
  """

  alias Zigris.{Manifest, TargetProfile}

  @type variant :: %{
          required(:binary_path) => String.t(),
          required(:manifest) => Manifest.t(),
          optional(:binary_sha256) => String.t(),
          optional(:profile) => atom()
        }

  @doc """
  Selects the highest-specificity compatible variant for `profile`.
  Returns `{:ok, variant}` or `{:error, {:no_compatible_variant, details}}`.
  """
  @spec select([variant()], TargetProfile.t()) :: {:ok, variant()} | {:error, term()}
  def select(variants, %TargetProfile{} = profile) when is_list(variants) do
    node_feats = MapSet.new(profile.features)

    compatible =
      variants
      |> Enum.filter(fn %{manifest: %Manifest{} = m} ->
        target_compatible?(m.target, profile) and
          features_subset?(m.required_cpu_features, node_feats)
      end)
      |> Enum.sort_by(
        fn %{manifest: %Manifest{} = m} ->
          {length(m.required_cpu_features), abi_preference_score(m.target, profile.abi)}
        end,
        :desc
      )

    case compatible do
      [best | _] ->
        {:ok, best}

      [] ->
        reasons =
          Enum.map(variants, fn %{manifest: m} ->
            missing = missing_features(m.required_cpu_features, node_feats)

            %{
              target: m.target,
              abi_compatible: target_compatible?(m.target, profile),
              missing_cpu_features: missing
            }
          end)

        {:error, {:no_compatible_variant, %{node: profile, candidates: reasons}}}
    end
  end

  @doc """
  Verifies that a single compiled manifest is safe to run on `profile` (no `SIGILL` / ABI crash).
  """
  @spec check_compatible(Manifest.t(), TargetProfile.t()) :: :ok | {:error, term()}
  def check_compatible(%Manifest{} = m, %TargetProfile{} = profile) do
    cond do
      not target_compatible?(m.target, profile) ->
        {:error,
         {:incompatible_target, expected: TargetProfile.to_zig_target(profile), got: m.target}}

      true ->
        node_feats = MapSet.new(profile.features)

        case missing_features(m.required_cpu_features, node_feats) do
          [] -> :ok
          missing -> {:error, {:unsupported_cpu_features, missing}}
        end
    end
  end

  defp target_compatible?(_target_str, %TargetProfile{arch: :unknown}), do: false
  defp target_compatible?(_target_str, %TargetProfile{os: :unknown}), do: false

  defp target_compatible?(target_str, %TargetProfile{arch: arch, os: os, abi: host_abi})
       when is_binary(target_str) do
    arch_str = Atom.to_string(arch)
    os_str = Atom.to_string(os)

    case String.split(target_str, "-") do
      [^arch_str, os_part] ->
        os != :linux and os_part_matches?(os, os_str, os_part)

      [^arch_str, os_part, target_abi] ->
        os_part_matches?(os, os_str, os_part) and abi_compatible?(os, host_abi, target_abi)

      _ ->
        false
    end
  end

  defp target_compatible?(_, _), do: false

  defp os_part_matches?(:macos, "macos", os_part) do
    os_part == "macos" or String.starts_with?(os_part, "macos.")
  end

  defp os_part_matches?(_os, os_str, os_part), do: os_part == os_str

  # Static musl binaries run on BOTH musl and glibc Linux systems.
  # Dynamic glibc binaries NEVER run on musl-only systems (e.g. Alpine/Nerves),
  # and require host glibc >= binary target glibc version.
  defp abi_compatible?(:linux, :musl, target_abi) do
    String.starts_with?(target_abi, "musl")
  end

  defp abi_compatible?(:linux, :unknown, target_abi) do
    String.starts_with?(target_abi, "musl")
  end

  defp abi_compatible?(:linux, {:gnu, host_ver}, target_abi) do
    cond do
      String.starts_with?(target_abi, "musl") ->
        true

      target_abi in ["gnu", "gnueabi", "gnueabihf"] ->
        true

      match = Regex.run(~r/\Agnu(?:eabihf|eabi)?\.(\d+\.\d+)\z/, target_abi) ->
        glibc_version_compatible?(host_ver, Enum.at(match, 1))

      true ->
        false
    end
  end

  defp abi_compatible?(:macos, _host_abi, target_abi), do: target_abi in ["none", ""]
  defp abi_compatible?(:windows, _host_abi, target_abi), do: target_abi in ["gnu", "msvc"]
  defp abi_compatible?(_os, _host_abi, _target_abi), do: true

  defp glibc_version_compatible?(nil, _req_ver), do: false

  defp glibc_version_compatible?(host_ver, req_ver) do
    case {parse_semver_pair(host_ver), parse_semver_pair(req_ver)} do
      {{hmaj, hmin}, {rmaj, rmin}} -> {hmaj, hmin} >= {rmaj, rmin}
      _ -> false
    end
  end

  defp parse_semver_pair(str) when is_binary(str) do
    case String.split(str, ".") do
      [maj, min | _] ->
        with {m1, ""} <- Integer.parse(maj),
             {m2, ""} <- Integer.parse(min) do
          {m1, m2}
        else
          _ -> :error
        end

      _ ->
        :error
    end
  end

  defp features_subset?(required, node_feat_set) do
    missing_features(required, node_feat_set) == []
  end

  defp missing_features(required, node_feat_set) do
    Enum.reject(required, fn feat ->
      if feat == "crypto" do
        MapSet.member?(node_feat_set, "crypto") or
          (MapSet.member?(node_feat_set, "aes") and MapSet.member?(node_feat_set, "sha2"))
      else
        MapSet.member?(node_feat_set, feat)
      end
    end)
  end

  defp abi_preference_score(target_str, :musl) do
    if String.contains?(target_str, "musl"), do: 2, else: 0
  end

  defp abi_preference_score(target_str, {:gnu, _}) do
    if String.contains?(target_str, "gnu"), do: 2, else: 1
  end

  defp abi_preference_score(_, _), do: 1
end

defmodule Zigris.TargetProfile do
  @moduledoc """
  Normalized hardware architecture, OS/ABI, and CPU instruction feature profile
  used for Zig cross-compilation (`-target` / `-mcpu`) and best-fit variant matching.
  """

  @type arch :: :aarch64 | :x86_64 | :riscv64 | :arm | :unknown
  @type os :: :linux | :macos | :windows | :freebsd | :unknown
  @type abi :: :musl | {:gnu, String.t() | nil} | :none | :msvc | :unknown

  @type t :: %__MODULE__{
          arch: arch(),
          os: os(),
          abi: abi(),
          cpu_model: String.t(),
          features: [String.t()],
          core_count: pos_integer()
        }

  defstruct arch: :unknown,
            os: :unknown,
            abi: :unknown,
            cpu_model: "baseline",
            features: [],
            core_count: 1

  @doc """
  Formats the profile into a Zig `-target` triple string (e.g. `"aarch64-linux-musl"`).
  """
  @spec to_zig_target(t()) :: String.t()
  def to_zig_target(%__MODULE__{arch: :arm, os: :linux, abi: :musl}),
    do: "arm-linux-musleabihf"

  def to_zig_target(%__MODULE__{arch: :arm, os: :linux, abi: {:gnu, nil}}),
    do: "arm-linux-gnueabihf"

  def to_zig_target(%__MODULE__{arch: :arm, os: :linux, abi: {:gnu, ver}}),
    do: "arm-linux-gnueabihf.#{ver}"

  def to_zig_target(%__MODULE__{arch: arch, os: :linux, abi: :musl}),
    do: "#{arch}-linux-musl"

  def to_zig_target(%__MODULE__{arch: arch, os: :linux, abi: {:gnu, nil}}),
    do: "#{arch}-linux-gnu"

  def to_zig_target(%__MODULE__{arch: arch, os: :linux, abi: {:gnu, ver}}),
    do: "#{arch}-linux-gnu.#{ver}"

  def to_zig_target(%__MODULE__{arch: arch, os: :macos}),
    do: "#{arch}-macos"

  def to_zig_target(%__MODULE__{arch: arch, os: :windows}),
    do: "#{arch}-windows-gnu"

  def to_zig_target(%__MODULE__{arch: arch, os: os}),
    do: "#{arch}-#{os}"

  @doc """
  Formats the profile into a safe Zig `-mcpu` expression using the verified
  multi-core feature intersection.
  """
  @spec to_zig_cpu(t()) :: String.t()
  def to_zig_cpu(%__MODULE__{features: [], cpu_model: model}), do: model

  def to_zig_cpu(%__MODULE__{cpu_model: model, features: feats}) do
    sorted = feats |> Enum.uniq() |> Enum.sort()
    Enum.join([model | sorted], "+")
  end
end

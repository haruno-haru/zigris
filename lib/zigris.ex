defmodule Zigris do
  @moduledoc """
  Process-isolated Zig worker runtime for Elixir and Nerves.

  Zigris compiles Zig modules into isolated OS worker processes using Zig's
  compile-time reflection (`@typeInfo`), extracting a verified manifest directly
  from compiled binaries without executing them and without parsing Zig source
  in Elixir.
  """

  @default_zig_version "0.17.1"
  @wire_proto_version 1

  @doc """
  Returns the default pinned Zig toolchain version managed by Zigris.
  """
  @spec default_zig_version() :: String.t()
  def default_zig_version, do: @default_zig_version

  @doc """
  Returns the wire protocol version spoken by this Zigris release.
  """
  @spec wire_proto_version() :: pos_integer()
  def wire_proto_version, do: @wire_proto_version

  @doc """
  Resolves the Zigris cache directory following strict precedence:

  1. Explicit `opts[:cache_dir]`
  2. Application config `config :zigris, cache_dir: ...`
  3. Environment variable `ZIGRIS_CACHE_DIR`
  4. `XDG_CACHE_HOME/zigris` when `XDG_CACHE_HOME` is set and non-empty
  5. OS standard user cache directory via `:filename.basedir(:user_cache, "zigris")`
  """
  @spec cache_dir(keyword()) :: String.t()
  def cache_dir(opts \\ []) do
    cond do
      is_binary(opts[:cache_dir]) and opts[:cache_dir] != "" ->
        Path.expand(opts[:cache_dir])

      is_binary(Application.get_env(:zigris, :cache_dir)) and
          Application.get_env(:zigris, :cache_dir) != "" ->
        Path.expand(Application.get_env(:zigris, :cache_dir))

      is_binary(System.get_env("ZIGRIS_CACHE_DIR")) and System.get_env("ZIGRIS_CACHE_DIR") != "" ->
        Path.expand(System.get_env("ZIGRIS_CACHE_DIR"))

      is_binary(System.get_env("XDG_CACHE_HOME")) and System.get_env("XDG_CACHE_HOME") != "" ->
        Path.join(Path.expand(System.get_env("XDG_CACHE_HOME")), "zigris")

      true ->
        :filename.basedir(:user_cache, "zigris")
    end
  end

  @doc """
  Returns configured target/CPU preset profiles from application config.
  """
  @spec profiles() :: keyword()
  def profiles do
    Application.get_env(:zigris, :profiles, [])
  end
end

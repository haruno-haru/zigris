defmodule Zigris.MixProject do
  use Mix.Project

  @app :zigris
  @version "0.1.0-dev"
  @github_url "https://github.com/haruno-haru/zigris"

  def project do
    [
      app: @app,
      version: @version,
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      source_url: @github_url,
      homepage_url: @github_url,
      description: description(),
      package: package(),
      docs: docs()
    ]
  end

  def cli do
    [
      preferred_envs: [
        docs: :docs,
        "hex.publish": :docs
      ]
    ]
  end

  def application do
    [
      mod: {Zigris.Application, []},
      extra_applications: [:logger, :crypto]
    ]
  end

  defp deps do
    [
      {:nx, ">= 0.9.0", optional: true},
      {:ex_doc, "~> 0.37", only: :docs, runtime: false}
    ]
  end

  defp description do
    "Process-isolated Zig worker runtime for Elixir and Nerves with comptime reflection and crash forensics."
  end

  defp package do
    [
      name: to_string(@app),
      files: ~w(
        lib
        c_src
        priv/zig_sdk
        .formatter.exs
        mix.exs
        README.md
        LICENSE
      ),
      licenses: ["MIT"],
      links: %{"GitHub" => @github_url}
    ]
  end

  defp docs do
    [
      main: "readme",
      extras: ["README.md", "LICENSE"]
    ]
  end
end

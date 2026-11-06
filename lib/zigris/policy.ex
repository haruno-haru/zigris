defmodule Zigris.Policy do
  @moduledoc """
  Capability-based security policy for Zigris workers.

  Every worker defaults to `base: :pure` (deny-by-default). Explicit grants use
  a small, permanently extensible set of orthogonal rules:

  - `{:fs, :ro | :rw, path_or_glob}`
  - `{:dev, :ro | :rw, path_or_glob}`
  - `{:net, :connect | :bind, scope}`
  - `{:ipc, :shm | :dmabuf | :callback | :emit}`
  - `{:custom, namespace, spec}`

  Enforcement modes:
  - `:manifest` (default): strictly enforces compile-time and handshake
    capability matching between the Elixir host allowlist and the worker manifest.
  - `:best_effort`: enforces manifest matching and applies OS kernel sandboxing
    when available on the host OS.
  - `:kernel`: requires active OS kernel sandboxing (Landlock/seccomp);
    fails closed when unavailable.
  """

  @type base :: :pure | :unrestricted
  @type enforcement :: :manifest | :best_effort | :kernel
  @type access :: :ro | :rw
  @type grant ::
          {:fs, access(), String.t()}
          | {:dev, access(), String.t()}
          | {:net, :connect | :bind, term()}
          | {:ipc, atom()}
          | {:custom, String.t(), String.t()}

  @type t :: %__MODULE__{
          base: base(),
          grants: [grant()],
          enforcement: enforcement(),
          limits: keyword()
        }

  defstruct base: :pure,
            grants: [],
            enforcement: :manifest,
            limits: []

  @doc """
  Returns the default deny-by-default `:pure` policy.
  """
  @spec pure(keyword()) :: t()
  def pure(limits \\ []) do
    %__MODULE__{base: :pure, grants: [], enforcement: :manifest, limits: limits}
  end

  @doc """
  Returns an opt-in `:unrestricted` policy (process isolation only).
  """
  @spec unrestricted(keyword()) :: t()
  def unrestricted(limits \\ []) do
    %__MODULE__{base: :unrestricted, grants: [], enforcement: :manifest, limits: limits}
  end

  @doc """
  Normalizes and strictly validates user policy configuration.
  """
  @spec normalize(t() | base() | keyword() | nil) :: {:ok, t()} | {:error, term()}
  def normalize(nil), do: {:ok, pure()}
  def normalize(:pure), do: {:ok, pure()}
  def normalize(:unrestricted), do: {:ok, unrestricted()}

  def normalize(%__MODULE__{} = policy) do
    with :ok <- validate_base(policy.base),
         :ok <- validate_enforcement(policy.enforcement),
         :ok <- validate_grants(policy.grants, true) do
      {:ok, policy}
    end
  end

  def normalize(opts) when is_list(opts) do
    base = Keyword.get(opts, :base, :pure)
    grants = Keyword.get(opts, :allow, Keyword.get(opts, :grants, []))
    enforcement = Keyword.get(opts, :enforcement, :manifest)
    limits = Keyword.get(opts, :limits, [])

    normalize(%__MODULE__{
      base: base,
      grants: grants,
      enforcement: enforcement,
      limits: limits
    })
  end

  def normalize(other), do: {:error, {:invalid_policy, other}}

  @doc """
  Parses and strictly validates a policy map decoded from a worker binary's JSON manifest.
  """
  @spec from_manifest(map()) :: {:ok, t()} | {:error, term()}
  def from_manifest(%{"base" => base_str} = map) do
    with {:ok, base} <- parse_base(base_str),
         {:ok, grants} <- parse_manifest_grants(Map.get(map, "grants", [])),
         :ok <- validate_grants(grants, false) do
      {:ok, %__MODULE__{base: base, grants: grants, enforcement: :manifest}}
    end
  end

  def from_manifest(other), do: {:error, {:invalid_manifest_policy, other}}

  @doc """
  Verifies that a worker's requested policy is fully permitted by the host policy
  and that the requested enforcement mode is supported on the current host.
  """
  @spec check_allowed(t(), t()) :: :ok | {:error, term()}
  def check_allowed(%__MODULE__{enforcement: :kernel}, _worker_policy) do
    {:error, {:enforcement_unavailable, :kernel_sandbox_unsupported}}
  end

  def check_allowed(%__MODULE__{base: :unrestricted}, _worker_policy), do: :ok

  def check_allowed(%__MODULE__{base: :pure}, %__MODULE__{base: :unrestricted}) do
    {:error, {:policy_denied, :unrestricted_not_allowed}}
  end

  def check_allowed(%__MODULE__{base: :pure, grants: allowed}, %__MODULE__{
        base: :pure,
        grants: requested
      }) do
    denied = Enum.reject(requested, fn req -> Enum.any?(allowed, &grant_covers?(&1, req)) end)

    case denied do
      [] -> :ok
      missing -> {:error, {:policy_denied, missing}}
    end
  end

  @doc """
  Formats a human-readable hint when a policy denies a grant.
  """
  @spec format_denial(term()) :: String.t()
  def format_denial(:unrestricted_not_allowed) do
    "Policy denied (host base: :pure): worker requested :unrestricted. " <>
      "Either narrow the worker's Zig policy to Policy.pure with explicit grants, " <>
      "or set policy: :unrestricted on the Elixir host."
  end

  def format_denial(missing_grants) when is_list(missing_grants) do
    formatted = Enum.map_join(missing_grants, ", ", &inspect/1)

    "Policy denied (host base: :pure): missing host allow grants [#{formatted}]. " <>
      "Add them to `policy: [base: :pure, allow: [...]]` if intended."
  end

  defp validate_base(b) when b in [:pure, :unrestricted], do: :ok
  defp validate_base(other), do: {:error, {:invalid_policy_base, other}}

  defp validate_enforcement(e) when e in [:manifest, :best_effort, :kernel], do: :ok
  defp validate_enforcement(other), do: {:error, {:invalid_policy_enforcement, other}}

  defp validate_grants(grants, allow_wildcards?) when is_list(grants) do
    Enum.reduce_while(grants, :ok, fn grant, :ok ->
      case validate_grant(grant, allow_wildcards?) do
        :ok -> {:cont, :ok}
        err -> {:halt, err}
      end
    end)
  end

  defp validate_grants(other, _), do: {:error, {:invalid_grants, other}}

  defp validate_grant({kind, mode, path}, allow_wildcards?)
       when kind in [:fs, :dev] and mode in [:ro, :rw] and is_binary(path) do
    validate_safe_path(path, allow_wildcards?)
  end

  defp validate_grant({:net, action, scope}, _allow_wildcards?)
       when action in [:connect, :bind] and not is_nil(scope) do
    if is_binary(scope) and String.contains?(scope, <<0>>) do
      {:error, {:invalid_grant_scope, scope}}
    else
      :ok
    end
  end

  defp validate_grant({:ipc, feat}, _) when feat in [:shm, :dmabuf, :callback, :emit], do: :ok

  defp validate_grant({:custom, ns, spec}, _)
       when is_binary(ns) and ns != "" and is_binary(spec) and spec != "" do
    if String.contains?(ns, <<0>>) or String.contains?(spec, <<0>>) do
      {:error, {:invalid_grant, {:custom, ns, spec}}}
    else
      :ok
    end
  end

  defp validate_grant(other, _), do: {:error, {:invalid_grant, other}}

  # Strictly rejects empty paths, NUL bytes, relative paths, "." / ".." traversal segments,
  # double slashes, and mid-path wildcards.
  defp validate_safe_path(path, allow_wildcards?) do
    cond do
      path == "" or not String.starts_with?(path, "/") ->
        {:error, {:invalid_policy_path, path}}

      String.contains?(path, <<0>>) ->
        {:error, {:invalid_policy_path, path}}

      path == "/" ->
        :ok

      true ->
        segments = path |> String.trim_leading("/") |> String.split("/")
        validate_segments(segments, allow_wildcards?, path)
    end
  end

  defp validate_segments([], _allow_wildcards?, path), do: {:error, {:invalid_policy_path, path}}

  defp validate_segments(segments, allow_wildcards?, path) do
    last_idx = length(segments) - 1

    segments
    |> Enum.with_index()
    |> Enum.reduce_while(:ok, fn {seg, idx}, :ok ->
      cond do
        seg in ["", ".", ".."] ->
          {:halt, {:error, {:unsafe_policy_path, path}}}

        seg in ["*", "**"] ->
          if allow_wildcards? and idx == last_idx do
            {:cont, :ok}
          else
            {:halt, {:error, {:unsafe_policy_wildcard, path}}}
          end

        String.contains?(seg, "*") ->
          {:halt, {:error, {:unsafe_policy_wildcard, path}}}

        true ->
          {:cont, :ok}
      end
    end)
  end

  defp parse_base("pure"), do: {:ok, :pure}
  defp parse_base("unrestricted"), do: {:ok, :unrestricted}
  defp parse_base(other), do: {:error, {:invalid_policy_base, other}}

  defp parse_manifest_grants(list) when is_list(list) do
    list
    |> Enum.reduce_while({:ok, []}, fn item, {:ok, acc} ->
      case parse_manifest_grant(item) do
        {:ok, g} -> {:cont, {:ok, [g | acc]}}
        err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      err -> err
    end
  end

  defp parse_manifest_grants(other), do: {:error, {:invalid_grants, other}}

  defp parse_manifest_grant(%{"kind" => "fs", "mode" => mode, "path" => path})
       when mode in ["ro", "rw"] and is_binary(path) do
    {:ok, {:fs, String.to_existing_atom(mode), path}}
  end

  defp parse_manifest_grant(%{"kind" => "dev", "mode" => mode, "path" => path})
       when mode in ["ro", "rw"] and is_binary(path) do
    {:ok, {:dev, String.to_existing_atom(mode), path}}
  end

  defp parse_manifest_grant(%{"kind" => "net", "action" => action, "scope" => scope})
       when action in ["connect", "bind"] do
    {:ok, {:net, String.to_existing_atom(action), scope}}
  end

  defp parse_manifest_grant(%{"kind" => "ipc", "feature" => feat})
       when feat in ["shm", "dmabuf", "callback", "emit"] do
    {:ok, {:ipc, String.to_existing_atom(feat)}}
  end

  defp parse_manifest_grant(%{"kind" => "custom", "namespace" => ns, "spec" => spec})
       when is_binary(ns) and is_binary(spec) do
    {:ok, {:custom, ns, spec}}
  end

  defp parse_manifest_grant(other), do: {:error, {:invalid_manifest_grant, other}}

  defp grant_covers?({kind, allow_mode, allow_path}, {kind, req_mode, req_path})
       when kind in [:fs, :dev] do
    mode_covers?(allow_mode, req_mode) and path_covers?(allow_path, req_path)
  end

  defp grant_covers?({:net, action, :any}, {:net, action, _}), do: true
  defp grant_covers?({:net, action, scope}, {:net, action, scope}), do: true
  defp grant_covers?({:ipc, feat}, {:ipc, feat}), do: true
  defp grant_covers?({:custom, ns, "*"}, {:custom, ns, _}), do: true
  defp grant_covers?({:custom, ns, spec}, {:custom, ns, spec}), do: true
  defp grant_covers?(_, _), do: false

  defp mode_covers?(:rw, _), do: true
  defp mode_covers?(:ro, :ro), do: true
  defp mode_covers?(_, _), do: false

  # Both allow_path and req_path have already passed validate_safe_path/2 (no "..", ".", NUL, or mid-path "*").
  # Additionally re-check req_path safety defensively for direct callers.
  defp path_covers?(allow_path, req_path) do
    with :ok <- validate_safe_path(req_path, false) do
      cond do
        allow_path == req_path ->
          true

        allow_path == "/**" ->
          true

        String.ends_with?(allow_path, "/**") ->
          prefix = String.replace_suffix(allow_path, "/**", "")
          req_path == prefix or String.starts_with?(req_path, prefix <> "/")

        String.ends_with?(allow_path, "/*") ->
          prefix = String.replace_suffix(allow_path, "/*", "")

          if String.starts_with?(req_path, prefix <> "/") do
            rest = String.replace_prefix(req_path, prefix <> "/", "")
            rest != "" and not String.contains?(rest, "/")
          else
            false
          end

        true ->
          false
      end
    else
      _ -> false
    end
  end
end

defmodule Zigris.Manifest do
  @moduledoc """
  Zero-execution manifest extractor and ABI contract verifier.

  Reads the SHA-256-verified JSON manifest directly from the read-only data
  section of any compiled Zigris worker binary (ELF, Mach-O, or PE) without
  executing the target binary. Rejects binaries containing multiple valid
  manifest blobs to prevent policy shadowing attacks.
  """

  @magic <<"ZIGRIS_MNFT_V1", 0, 0>>
  @max_manifest_bytes 4 * 1024 * 1024
  @max_magic_matches 64
  @max_schema_depth 32

  @type t :: %__MODULE__{
          wire_proto: pos_integer(),
          abi_hash: String.t(),
          source_hash: String.t(),
          zig_version: String.t(),
          target: String.t(),
          optimize: String.t(),
          required_cpu_features: [String.t()],
          policy: Zigris.Policy.t(),
          handles: [String.t()],
          structs: map(),
          enums: map(),
          functions: [map()],
          raw_json: String.t()
        }

  defstruct wire_proto: 1,
            abi_hash: "",
            source_hash: "",
            zig_version: "",
            target: "",
            optimize: "",
            required_cpu_features: [],
            policy: %Zigris.Policy{},
            handles: [],
            structs: %{},
            enums: %{},
            functions: [],
            raw_json: ""

  @doc """
  Extracts and verifies the embedded manifest from a compiled worker binary file.
  """
  @spec extract_from_file(String.t()) :: {:ok, t()} | {:error, term()}
  def extract_from_file(path) when is_binary(path) do
    case File.read(path) do
      {:ok, bytes} -> extract_from_binary(bytes)
      {:error, reason} -> {:error, {:read_binary_failed, path, reason}}
    end
  end

  @doc """
  Scans raw binary bytes for a unique SHA-256-verified embedded Zigris manifest blob.
  """
  @spec extract_from_binary(binary()) :: {:ok, t()} | {:error, term()}
  def extract_from_binary(bytes) when is_binary(bytes) do
    case :binary.matches(bytes, @magic) do
      [] ->
        {:error, :manifest_not_found}

      matches when length(matches) > @max_magic_matches ->
        {:error, :too_many_manifest_markers}

      matches ->
        valid_jsons =
          for {offset, 16} <- matches,
              {:ok, json} <- [try_decode_at(bytes, offset + 16)] do
            json
          end
          |> Enum.uniq()

        case valid_jsons do
          [] -> {:error, :manifest_checksum_invalid}
          [single_json] -> parse_json(single_json)
          [_ | _] -> {:error, :ambiguous_manifest}
        end
    end
  end

  @doc """
  Parses and strictly validates a JSON manifest string into a `%Zigris.Manifest{}` struct.
  """
  @spec parse_json(String.t()) :: {:ok, t()} | {:error, term()}
  def parse_json(json) when is_binary(json) and byte_size(json) > @max_manifest_bytes do
    {:error, :manifest_too_large}
  end

  def parse_json(json) when is_binary(json) do
    with {:ok, map} <- JSON.decode(json),
         true <- is_map(map) || {:error, :invalid_manifest_json},
         :ok <- validate_manifest_shape(map),
         {:ok, policy} <- Zigris.Policy.from_manifest(Map.get(map, "policy", %{"base" => "pure"})) do
      expected_abi = compute_abi_hash(map)
      declared_abi = Map.get(map, "abi_hash")

      if is_binary(declared_abi) and byte_size(declared_abi) == 64 and
           declared_abi == expected_abi do
        {:ok,
         %__MODULE__{
           wire_proto: Map.fetch!(map, "wire_proto"),
           abi_hash: declared_abi,
           source_hash: Map.get(map, "source_hash", ""),
           zig_version: Map.get(map, "zig_version", ""),
           target: Map.get(map, "target", ""),
           optimize: Map.get(map, "optimize", ""),
           required_cpu_features: Map.get(map, "required_cpu_features", []),
           policy: policy,
           handles: Map.get(map, "handles", []),
           structs: Map.get(map, "structs", %{}),
           enums: Map.get(map, "enums", %{}),
           functions: Map.get(map, "functions", []),
           raw_json: json
         }}
      else
        {:error, {:abi_hash_mismatch_internal, expected: expected_abi, declared: declared_abi}}
      end
    end
  end

  @doc """
  Computes the canonical cross-platform ABI hash covering ONLY wire-level types,
  handles, structs, enums, and function signatures.
  """
  @spec compute_abi_hash(map() | t()) :: String.t()
  def compute_abi_hash(%__MODULE__{} = m) do
    compute_abi_hash(%{
      "wire_proto" => m.wire_proto,
      "handles" => m.handles,
      "structs" => m.structs,
      "enums" => m.enums,
      "functions" => m.functions
    })
  end

  def compute_abi_hash(map) when is_map(map) do
    canonical_funcs =
      map
      |> Map.get("functions", [])
      |> Enum.map(fn f ->
        %{
          "id" => Map.get(f, "id"),
          "name" => Map.get(f, "name"),
          "args" => Map.get(f, "args", []),
          "return" => Map.get(f, "return"),
          "errors" => f |> Map.get("errors", []) |> Enum.sort(),
          "fallible" => Map.get(f, "fallible", false)
        }
      end)

    canonical = %{
      "wire_proto" => Map.get(map, "wire_proto", 1),
      "handles" => Map.get(map, "handles", []),
      "structs" => Map.get(map, "structs", %{}),
      "enums" => Map.get(map, "enums", %{}),
      "functions" => canonical_funcs
    }

    canonical
    |> canonical_json()
    |> then(&:crypto.hash(:sha256, &1))
    |> Base.encode16(case: :lower)
  end

  @doc """
  Produces a human-readable function-level diff between an expected host manifest
  and a worker's actual runtime manifest.
  """
  @spec diff_summary(t(), t()) :: String.t()
  def diff_summary(%__MODULE__{} = expected, %__MODULE__{} = actual) do
    exp_map = Map.new(expected.functions, &{&1["name"], &1})
    act_map = Map.new(actual.functions, &{&1["name"], &1})
    all_names = MapSet.union(MapSet.new(Map.keys(exp_map)), MapSet.new(Map.keys(act_map)))

    diffs =
      all_names
      |> Enum.sort()
      |> Enum.flat_map(fn name ->
        case {Map.get(exp_map, name), Map.get(act_map, name)} do
          {e, nil} ->
            ["missing in worker: #{format_sig(e)}"]

          {nil, a} ->
            ["extra in worker: #{format_sig(a)}"]

          {e, a} ->
            if strip_source(e) == strip_source(a) do
              []
            else
              ["changed #{name}: host expects #{format_sig(e)}, worker has #{format_sig(a)}"]
            end
        end
      end)

    case diffs do
      [] ->
        "struct/enum/handle schema changed (expected #{expected.abi_hash}, got #{actual.abi_hash})"

      lines ->
        Enum.join(lines, "; ")
    end
  end

  defp validate_manifest_shape(map) do
    handles = Map.get(map, "handles", [])
    features = Map.get(map, "required_cpu_features", [])
    structs = Map.get(map, "structs", %{})
    enums = Map.get(map, "enums", %{})
    functions = Map.get(map, "functions", [])

    cond do
      not is_integer(Map.get(map, "wire_proto")) ->
        {:error, :invalid_manifest_wire_proto}

      not is_list(functions) ->
        {:error, :invalid_manifest_functions}

      not Enum.all?(functions, &valid_fn_entry?/1) ->
        {:error, :invalid_manifest_function_entry}

      not is_list(handles) or not Enum.all?(handles, &is_binary/1) ->
        {:error, :invalid_manifest_handles}

      not is_map(structs) or not is_map(enums) ->
        {:error, :invalid_manifest_types}

      not is_list(features) or not Enum.all?(features, &is_binary/1) ->
        {:error, :invalid_manifest_cpu_features}

      not within_depth?(structs, @max_schema_depth) or
        not within_depth?(enums, @max_schema_depth) or
          not within_depth?(functions, @max_schema_depth) ->
        {:error, :manifest_schema_too_deep}

      true ->
        :ok
    end
  end

  defp within_depth?(_term, depth) when depth < 0, do: false

  defp within_depth?(map, depth) when is_map(map) do
    Enum.all?(map, fn {_k, v} -> within_depth?(v, depth - 1) end)
  end

  defp within_depth?(list, depth) when is_list(list) do
    Enum.all?(list, &within_depth?(&1, depth - 1))
  end

  defp within_depth?(_scalar, _depth), do: true

  defp valid_fn_entry?(%{"id" => id, "name" => name, "args" => args, "return" => _ret} = f)
       when is_integer(id) and id >= 0 and is_binary(name) and is_list(args) do
    errs = Map.get(f, "errors", [])
    is_list(errs) and Enum.all?(errs, &is_binary/1) and Enum.all?(args, &is_map/1)
  end

  defp valid_fn_entry?(_), do: false

  defp try_decode_at(bytes, header_offset) do
    total = byte_size(bytes)

    if header_offset + 36 <= total do
      <<_::binary-size(^header_offset), len::32-little, expected_sha::binary-size(32), _::binary>> =
        bytes

      if len > 0 and len <= @max_manifest_bytes and header_offset + 36 + len <= total do
        payload = binary_part(bytes, header_offset + 36, len)

        if :crypto.hash(:sha256, payload) == expected_sha do
          {:ok, payload}
        else
          :nomatch
        end
      else
        :nomatch
      end
    else
      :nomatch
    end
  end

  defp strip_source(f), do: Map.drop(f, ["source"])

  defp format_sig(f) do
    args =
      f
      |> Map.get("args", [])
      |> Enum.map_join(", ", fn a -> "#{a["name"]}: #{inspect(a["type"])}" end)

    "#{f["name"]}(#{args}) -> #{inspect(f["return"])}"
  end

  defp canonical_json(map) when is_map(map) do
    inner =
      map
      |> Map.keys()
      |> Enum.sort()
      |> Enum.map_join(",", fn k ->
        JSON.encode!(to_string(k)) <> ":" <> canonical_json(Map.fetch!(map, k))
      end)

    "{" <> inner <> "}"
  end

  defp canonical_json(list) when is_list(list) do
    "[" <> Enum.map_join(list, ",", &canonical_json/1) <> "]"
  end

  defp canonical_json(other), do: JSON.encode!(other)
end

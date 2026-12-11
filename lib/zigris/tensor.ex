defmodule Zigris.Tensor do
  @moduledoc """
  Contiguous N-dimensional tensor container and zero-copy `Nx.Tensor` bridge.

  When the optional `:nx` dependency is loaded, Zig functions accepting or returning
  `zigris.Tensor(T)` transparently accept and return `%Nx.Tensor{}` values without
  manual `Nx.to_binary/1`, `Nx.from_binary/2`, or `Nx.reshape/2` boilerplate. When
  `:nx` is not installed, `Zigris.Tensor` serves as a zero-dependency container with
  the same `{type, shape, data}` representation.
  """

  alias Zigris.ShmBuf

  @max_rank 8
  @max_u64 0xFFFF_FFFF_FFFF_FFFF
  @native_little_endian? <<1::16-native>> == <<1, 0>>

  @type nx_type ::
          {:u, 8}
          | {:u, 16}
          | {:u, 32}
          | {:u, 64}
          | {:s, 8}
          | {:s, 16}
          | {:s, 32}
          | {:s, 64}
          | {:f, 16}
          | {:f, 32}
          | {:f, 64}

  @type t :: %__MODULE__{
          type: nx_type(),
          shape: tuple(),
          data: binary() | ShmBuf.t()
        }

  @enforce_keys [:type, :shape, :data]
  defstruct [:type, :shape, :data]

  @doc """
  Maps a manifest dtype string (e.g. `"f32"`, `"f16"`, `"i32"`, `"u8"`) to `{nx_type, elem_bytes}`.
  """
  @spec dtype_from_wire(String.t()) :: {nx_type(), pos_integer()}
  def dtype_from_wire("u8"), do: {{:u, 8}, 1}
  def dtype_from_wire("u16"), do: {{:u, 16}, 2}
  def dtype_from_wire("u32"), do: {{:u, 32}, 4}
  def dtype_from_wire("u64"), do: {{:u, 64}, 8}
  def dtype_from_wire("i8"), do: {{:s, 8}, 1}
  def dtype_from_wire("i16"), do: {{:s, 16}, 2}
  def dtype_from_wire("i32"), do: {{:s, 32}, 4}
  def dtype_from_wire("i64"), do: {{:s, 64}, 8}
  def dtype_from_wire("f16"), do: {{:f, 16}, 2}
  def dtype_from_wire("f32"), do: {{:f, 32}, 4}
  def dtype_from_wire("f64"), do: {{:f, 64}, 8}

  @doc """
  Creates a `%Zigris.Tensor{}` from raw binary bytes (or a `%Zigris.ShmBuf{}`).
  """
  @spec new(nx_type(), tuple(), binary() | ShmBuf.t()) :: t()
  def new(type, shape, data)
      when is_tuple(shape) and (is_binary(data) or is_struct(data, ShmBuf)) do
    %__MODULE__{type: type, shape: shape, data: data}
  end

  @doc """
  Converts an `%Nx.Tensor{}` into a `%Zigris.Tensor{}` without copying when backed by
  `Nx.BinaryBackend`.
  """
  @spec from_nx(struct()) :: t()
  def from_nx(%{__struct__: Nx.Tensor, type: type, shape: shape, data: data} = tensor) do
    unless @native_little_endian? do
      raise RuntimeError, "Zigris.Tensor requires a little-endian host"
    end

    if Map.get(tensor, :vectorized_axes, []) != [] do
      raise ArgumentError,
            "Zigris.Tensor does not support vectorized Nx tensors; call Nx.devectorize/1 first"
    end

    case safe_extract_nx_binary(tensor, data) do
      {:ok, bin} -> %__MODULE__{type: type, shape: shape, data: bin}
      {:error, reason} -> raise ArgumentError, "Failed to extract Nx binary: #{inspect(reason)}"
    end
  end

  @doc """
  Converts a `%Zigris.Tensor{}` into an `%Nx.Tensor{}` (requires `:nx`).
  """
  @spec to_nx(t()) :: struct()
  def to_nx(%__MODULE__{type: type, shape: shape, data: bin}) when is_binary(bin) do
    unless @native_little_endian? do
      raise RuntimeError, "Zigris.Tensor requires a little-endian host"
    end

    if Code.ensure_loaded?(Nx) do
      bin
      |> then(&apply(Nx, :from_binary, [&1, type, [backend: Nx.BinaryBackend]]))
      |> then(&apply(Nx, :reshape, [&1, shape]))
    else
      raise RuntimeError, "Nx is not loaded; add `{:nx, \">= 0.9.0\"}` to your dependencies"
    end
  end

  @doc false
  @spec max_rank() :: pos_integer()
  def max_rank, do: @max_rank

  @doc false
  @spec extract_input(term(), nx_type(), pos_integer()) ::
          {:ok, [non_neg_integer()], binary() | ShmBuf.t()} | {:error, term()}
  def extract_input(
        %{__struct__: Nx.Tensor, type: type, shape: shape, data: data} = tensor,
        expected_type,
        elem_bytes
      ) do
    with :ok <- check_endianness(),
         :ok <- check_unvectorized(tensor),
         :ok <- check_dtype(type, expected_type),
         {:ok, dims, expected_bytes} <- validate_shape(shape, elem_bytes),
         {:ok, bin} <- safe_extract_nx_binary(tensor, data) do
      if byte_size(bin) == expected_bytes do
        {:ok, dims, bin}
      else
        {:error, {:tensor_byte_size_mismatch, expected: expected_bytes, got: byte_size(bin)}}
      end
    end
  end

  def extract_input(
        %__MODULE__{type: type, shape: shape, data: %ShmBuf{size: size} = shm},
        expected_type,
        elem_bytes
      ) do
    with :ok <- check_endianness(),
         :ok <- check_dtype(type, expected_type),
         {:ok, dims, expected_bytes} <- validate_shape(shape, elem_bytes) do
      if size == expected_bytes do
        {:ok, dims, shm}
      else
        {:error, {:tensor_byte_size_mismatch, expected: expected_bytes, got: size}}
      end
    end
  end

  def extract_input(%__MODULE__{type: type, shape: shape, data: bin}, expected_type, elem_bytes)
      when is_binary(bin) do
    with :ok <- check_endianness(),
         :ok <- check_dtype(type, expected_type),
         {:ok, dims, expected_bytes} <- validate_shape(shape, elem_bytes) do
      if byte_size(bin) == expected_bytes do
        {:ok, dims, bin}
      else
        {:error, {:tensor_byte_size_mismatch, expected: expected_bytes, got: byte_size(bin)}}
      end
    end
  end

  def extract_input(other, expected_type, _elem_bytes) do
    {:error, {:invalid_argument_type, expected: {:tensor, expected_type}, got: other}}
  end

  @doc false
  @spec hydrate_output(binary(), nx_type(), tuple()) :: struct()
  def hydrate_output(bin, nx_type, shape_tuple)
      when is_binary(bin) and is_tuple(shape_tuple) do
    if @native_little_endian? and Code.ensure_loaded?(Nx) do
      bin
      |> then(&apply(Nx, :from_binary, [&1, nx_type, [backend: Nx.BinaryBackend]]))
      |> then(&apply(Nx, :reshape, [&1, shape_tuple]))
    else
      %__MODULE__{type: nx_type, shape: shape_tuple, data: bin}
    end
  end

  defp check_endianness do
    if @native_little_endian?, do: :ok, else: {:error, :unsupported_big_endian_host}
  end

  defp check_unvectorized(tensor) do
    if Map.get(tensor, :vectorized_axes, []) == [] do
      :ok
    else
      {:error, :vectorized_tensor_not_supported}
    end
  end

  defp safe_extract_nx_binary(_tensor, %{__struct__: Nx.BinaryBackend, state: bin})
       when is_binary(bin) do
    {:ok, bin}
  end

  defp safe_extract_nx_binary(tensor, _other_backend) do
    try do
      {:ok, apply(Nx, :to_binary, [tensor])}
    rescue
      e -> {:error, {:nx_to_binary_failed, e}}
    catch
      kind, reason -> {:error, {:nx_to_binary_failed, {kind, reason}}}
    end
  end

  defp check_dtype(type, expected) when type == expected, do: :ok

  defp check_dtype(got, expected) do
    {:error, {:tensor_dtype_mismatch, expected: expected, got: got}}
  end

  defp validate_shape(shape, elem_bytes) when is_tuple(shape) do
    rank = tuple_size(shape)

    if rank > @max_rank do
      {:error, {:tensor_rank_too_high, rank, max: @max_rank}}
    else
      dims = Tuple.to_list(shape)

      if Enum.all?(dims, &(is_integer(&1) and &1 >= 0 and &1 <= @max_u64)) do
        elem_count = Enum.reduce(dims, 1, &(&1 * &2))
        {:ok, dims, elem_count * elem_bytes}
      else
        {:error, {:invalid_tensor_shape, shape}}
      end
    end
  end

  defp validate_shape(shape, _elem_bytes), do: {:error, {:invalid_tensor_shape, shape}}
end

defmodule Zigris.Wire do
  @moduledoc """
  Zigris wire protocol v1 framing and schema-driven little-endian binary codec.

  Performance and safety properties:
  - Zero-copy TX framing (returns iodata directly to `Port.command/2` / `writev`).
  - Pre-compiled type schemas eliminate runtime `String.to_atom/1` (preventing
    BEAM atom-table exhaustion) and provide O(1) enum & struct field lookup.
  - Pre-allocation `min_wire_bytes` bounds check prevents 4-byte list OOM amplification DoS.
  - Safe IEEE-754 `NaN` / `Infinity` / `-Infinity` handling without crashing BEAM decoders.
  """

  alias Zigris.Handle

  @magic "ZR"
  @header_size 12
  @max_frame_bytes 64 * 1024 * 1024
  @max_slice_elements 16 * 1024 * 1024
  @f32_max 3.4028234663852886e38

  @frame_hello 0x01
  @frame_hello_ack 0x02
  @frame_call 0x10
  @frame_reply_ok 0x11
  @frame_reply_err 0x12
  @frame_drop_handle 0x13
  @frame_sys_describe 0x20
  @frame_sys_stats 0x21
  @frame_crash 0x7F

  def frame_hello, do: @frame_hello
  def frame_hello_ack, do: @frame_hello_ack
  def frame_call, do: @frame_call
  def frame_reply_ok, do: @frame_reply_ok
  def frame_reply_err, do: @frame_reply_err
  def frame_drop_handle, do: @frame_drop_handle
  def frame_sys_describe, do: @frame_sys_describe
  def frame_sys_stats, do: @frame_sys_stats
  def frame_crash, do: @frame_crash
  def max_frame_bytes, do: @max_frame_bytes

  @doc """
  Encodes a wire v1 frame as iodata (zero payload copies; `Port.command/2` writes via `writev`).
  """
  @spec encode_frame(non_neg_integer(), non_neg_integer(), iodata(), non_neg_integer()) ::
          {:ok, iodata()} | {:error, :frame_too_large}
  def encode_frame(frame_type, req_id, payload, flags \\ 0) do
    len = :erlang.iolist_size(payload)

    if len > @max_frame_bytes do
      {:error, :frame_too_large}
    else
      {:ok, [<<@magic, frame_type::8, flags::8, req_id::32-little, len::32-little>>, payload]}
    end
  end

  @doc """
  Decodes at most one complete frame from a binary buffer.
  Returns `{:ok, frame, rest}`, `:more`, or `{:error, reason}`.
  """
  @spec decode_one_frame(binary()) ::
          {:ok, {non_neg_integer(), non_neg_integer(), non_neg_integer(), binary()}, binary()}
          | :more
          | {:error, term()}
  def decode_one_frame(
        <<@magic, ftype::8, flags::8, req_id::32-little, len::32-little, rest::binary>>
      ) do
    cond do
      len > @max_frame_bytes ->
        {:error, {:frame_too_large, len}}

      byte_size(rest) >= len ->
        <<payload::binary-size(^len), tail::binary>> = rest
        # Copy tiny remainder so we never retain a giant refc binary in memory
        tail_clean =
          if byte_size(tail) > 0 and byte_size(tail) < 1024 and len > 4096,
            do: :binary.copy(tail),
            else: tail

        {:ok, {ftype, flags, req_id, payload}, tail_clean}

      true ->
        :more
    end
  end

  def decode_one_frame(buf) when byte_size(buf) < @header_size, do: :more

  def decode_one_frame(<<m0, m1, _::binary>>) when <<m0, m1>> != @magic do
    {:error, {:invalid_frame_magic, <<m0, m1>>}}
  end

  @doc """
  Decodes as many complete frames as possible from an accumulated buffer.
  """
  @spec decode_frames(binary(), list()) ::
          {:ok, [{non_neg_integer(), non_neg_integer(), non_neg_integer(), binary()}], binary()}
          | {:error, term()}
  def decode_frames(buf, acc \\ []) do
    case decode_one_frame(buf) do
      {:ok, frame, rest} -> decode_frames(rest, [frame | acc])
      :more -> {:ok, Enum.reverse(acc), buf}
      {:error, _} = err -> err
    end
  end

  @doc """
  Compiles a manifest function specification once at init time, pre-interning
  struct field atoms, O(1) enum variant tuples, minimum wire sizes, and handle
  presence flags so hot-path calls never call `String.to_atom/1` or walk JSON maps.
  """
  @spec compile_fn_spec(map()) :: map()
  def compile_fn_spec(%{"id" => id, "name" => name, "args" => args, "return" => ret} = f) do
    compiled_args = Enum.map(args, fn %{"type" => t} -> compile_type(t) end)
    compiled_ret = compile_type(ret)

    declared_errors =
      f
      |> Map.get("errors", [])
      |> Enum.filter(&(is_binary(&1) and byte_size(&1) <= 255))
      |> MapSet.new(&String.to_atom/1)

    %{
      id: id,
      name: name,
      arity: length(compiled_args),
      arg_types: compiled_args,
      return_type: compiled_ret,
      return_has_handles?: type_has_handles?(compiled_ret),
      declared_errors: declared_errors
    }
  end

  @doc """
  Compiles a manifest JSON type descriptor into an optimized internal codec term.
  """
  @spec compile_type(term()) :: term()
  def compile_type("void"), do: :void
  def compile_type("bool"), do: :bool
  def compile_type("u8"), do: :u8
  def compile_type("u16"), do: :u16
  def compile_type("u32"), do: :u32
  def compile_type("u64"), do: :u64
  def compile_type("i8"), do: :i8
  def compile_type("i16"), do: :i16
  def compile_type("i32"), do: :i32
  def compile_type("i64"), do: :i64
  def compile_type("f32"), do: :f32
  def compile_type("f64"), do: :f64
  def compile_type("bytes"), do: :bytes
  def compile_type(%{"handle" => name}) when is_binary(name), do: {:handle, name}
  def compile_type(%{"optional" => inner}), do: {:optional, compile_type(inner)}

  def compile_type(%{"list" => inner}) do
    ct = compile_type(inner)
    {:list, ct, min_wire_bytes(ct)}
  end

  def compile_type(%{"enum" => variants}) when is_list(variants) do
    atoms = Enum.map(variants, &String.to_atom/1)

    by_name =
      variants
      |> Enum.with_index()
      |> Enum.reduce(%{}, fn {s, idx}, acc ->
        acc |> Map.put(String.to_atom(s), idx) |> Map.put(s, idx)
      end)

    {:enum, List.to_tuple(atoms), by_name, variants}
  end

  def compile_type(%{"struct" => %{"fields" => fields}}) when is_list(fields) do
    compiled_fields =
      Enum.map(fields, fn %{"name" => fname, "type" => ftype} ->
        {String.to_atom(fname), fname, compile_type(ftype)}
      end)

    {:struct, compiled_fields}
  end

  @doc """
  Returns minimum wire bytes required for a compiled type (>= 1 for all valid list elements).
  """
  @spec min_wire_bytes(term()) :: non_neg_integer()
  def min_wire_bytes(:void), do: 0
  def min_wire_bytes(:bool), do: 1
  def min_wire_bytes(:u8), do: 1
  def min_wire_bytes(:i8), do: 1
  def min_wire_bytes(:u16), do: 2
  def min_wire_bytes(:i16), do: 2
  def min_wire_bytes(:u32), do: 4
  def min_wire_bytes(:i32), do: 4
  def min_wire_bytes(:f32), do: 4
  def min_wire_bytes(:u64), do: 8
  def min_wire_bytes(:i64), do: 8
  def min_wire_bytes(:f64), do: 8
  def min_wire_bytes(:bytes), do: 4
  def min_wire_bytes({:handle, _}), do: 8
  def min_wire_bytes({:optional, _}), do: 1
  def min_wire_bytes({:list, _, _}), do: 4
  def min_wire_bytes({:enum, _, _, _}), do: 4

  def min_wire_bytes({:struct, fields}) do
    Enum.reduce(fields, 0, fn {_a, _s, ft}, acc -> acc + min_wire_bytes(ft) end)
  end

  defp type_has_handles?({:handle, _}), do: true
  defp type_has_handles?({:optional, inner}), do: type_has_handles?(inner)
  defp type_has_handles?({:list, inner, _}), do: type_has_handles?(inner)

  defp type_has_handles?({:struct, fields}) do
    Enum.any?(fields, fn {_a, _s, ft} -> type_has_handles?(ft) end)
  end

  defp type_has_handles?(_), do: false

  @doc """
  Encodes a list of arguments using pre-compiled arg types.
  """
  @spec encode_args([term()], [term()], map()) :: {:ok, iodata()} | {:error, term()}
  def encode_args(compiled_types, values, ctx) when length(compiled_types) == length(values) do
    do_encode_args(compiled_types, values, ctx, [])
  end

  def encode_args(compiled_types, values, _ctx) do
    {:error, {:arity_mismatch, expected: length(compiled_types), got: length(values)}}
  end

  defp do_encode_args([], [], _ctx, acc), do: {:ok, Enum.reverse(acc)}

  defp do_encode_args([t | ts], [v | vs], ctx, acc) do
    case encode_value(t, v, ctx) do
      {:ok, enc} -> do_encode_args(ts, vs, ctx, [enc | acc])
      {:error, _} = err -> err
    end
  end

  @doc """
  Encodes a single value using a compiled type descriptor.
  """
  @spec encode_value(term(), term(), map()) :: {:ok, iodata()} | {:error, term()}
  def encode_value(:void, _val, _ctx), do: {:ok, <<>>}
  def encode_value(:bool, true, _ctx), do: {:ok, <<1>>}
  def encode_value(:bool, false, _ctx), do: {:ok, <<0>>}

  def encode_value(:u8, v, _ctx) when is_integer(v) and v >= 0 and v <= 0xFF,
    do: {:ok, <<v::8-unsigned-little>>}

  def encode_value(:u16, v, _ctx) when is_integer(v) and v >= 0 and v <= 0xFFFF,
    do: {:ok, <<v::16-unsigned-little>>}

  def encode_value(:u32, v, _ctx) when is_integer(v) and v >= 0 and v <= 0xFFFF_FFFF,
    do: {:ok, <<v::32-unsigned-little>>}

  def encode_value(:u64, v, _ctx) when is_integer(v) and v >= 0 and v <= 0xFFFF_FFFF_FFFF_FFFF,
    do: {:ok, <<v::64-unsigned-little>>}

  def encode_value(:i8, v, _ctx) when is_integer(v) and v >= -128 and v <= 127,
    do: {:ok, <<v::8-signed-little>>}

  def encode_value(:i16, v, _ctx) when is_integer(v) and v >= -32768 and v <= 32767,
    do: {:ok, <<v::16-signed-little>>}

  def encode_value(:i32, v, _ctx)
      when is_integer(v) and v >= -2_147_483_648 and v <= 2_147_483_647,
      do: {:ok, <<v::32-signed-little>>}

  def encode_value(:i64, v, _ctx)
      when is_integer(v) and v >= -9_223_372_036_854_775_808 and v <= 9_223_372_036_854_775_807,
      do: {:ok, <<v::64-signed-little>>}

  def encode_value(:f32, :nan, _ctx), do: {:ok, <<0x00, 0x00, 0xC0, 0x7F>>}
  def encode_value(:f32, :infinity, _ctx), do: {:ok, <<0x00, 0x00, 0x80, 0x7F>>}
  def encode_value(:f32, :neg_infinity, _ctx), do: {:ok, <<0x00, 0x00, 0x80, 0xFF>>}

  def encode_value(:f32, v, _ctx) when is_number(v) do
    try do
      f = v / 1

      if abs(f) <= @f32_max do
        {:ok, <<f::32-float-little>>}
      else
        {:error, {:float_overflow, :f32, v}}
      end
    rescue
      ArithmeticError -> {:error, {:float_overflow, :f32, v}}
    end
  end

  def encode_value(:f64, :nan, _ctx),
    do: {:ok, <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x7F>>}

  def encode_value(:f64, :infinity, _ctx),
    do: {:ok, <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x7F>>}

  def encode_value(:f64, :neg_infinity, _ctx),
    do: {:ok, <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0xFF>>}

  def encode_value(:f64, v, _ctx) when is_number(v) do
    try do
      {:ok, <<v / 1::64-float-little>>}
    rescue
      ArithmeticError -> {:error, {:float_overflow, :f64, v}}
    end
  end

  def encode_value(:bytes, v, _ctx) when is_binary(v) do
    len = byte_size(v)

    if len <= @max_frame_bytes do
      {:ok, [<<len::32-little>>, v]}
    else
      {:error, :frame_too_large}
    end
  end

  def encode_value({:handle, expected_type}, %Handle{} = h, ctx) do
    cond do
      h.type != expected_type ->
        {:error, {:invalid_handle_type, expected: expected_type, got: h.type}}

      Map.has_key?(ctx, :worker) and h.worker != ctx.worker ->
        {:error, :wrong_worker_handle}

      Map.has_key?(ctx, :session_gen) and h.session_gen != ctx.session_gen ->
        {:error, :stale_handle}

      true ->
        {:ok, <<h.id::32-little, h.generation::32-little>>}
    end
  end

  def encode_value({:optional, _inner}, nil, _ctx), do: {:ok, <<0>>}

  def encode_value({:optional, inner}, val, ctx) do
    with {:ok, enc} <- encode_value(inner, val, ctx) do
      {:ok, [<<1>>, enc]}
    end
  end

  def encode_value({:list, inner, _min_bytes}, list, ctx) when is_list(list) do
    encode_list(list, inner, ctx, 0, [])
  end

  def encode_value({:enum, _tuple, by_name, variants}, val, _ctx)
      when is_atom(val) or is_binary(val) do
    case Map.fetch(by_name, val) do
      {:ok, idx} -> {:ok, <<idx::32-little>>}
      :error -> {:error, {:invalid_enum_value, val, expected: variants}}
    end
  end

  def encode_value({:struct, fields}, val, ctx) when is_map(val) do
    encode_struct_fields(fields, val, ctx, [])
  end

  def encode_value(type, val, _ctx) do
    {:error, {:invalid_argument_type, expected: type, got: val}}
  end

  defp encode_list([], _inner, _ctx, count, acc) do
    if count <= @max_slice_elements do
      {:ok, [<<count::32-little>> | Enum.reverse(acc)]}
    else
      {:error, :frame_too_large}
    end
  end

  defp encode_list([item | rest], inner, ctx, count, acc) do
    case encode_value(inner, item, ctx) do
      {:ok, enc} -> encode_list(rest, inner, ctx, count + 1, [enc | acc])
      {:error, _} = err -> err
    end
  end

  defp encode_struct_fields([], _map, _ctx, acc), do: {:ok, Enum.reverse(acc)}

  defp encode_struct_fields([{atom_key, str_key, ftype} | rest], map, ctx, acc) do
    fval_res =
      case Map.fetch(map, atom_key) do
        {:ok, _} = ok -> ok
        :error -> Map.fetch(map, str_key)
      end

    case fval_res do
      {:ok, fval} ->
        case encode_value(ftype, fval, ctx) do
          {:ok, enc} -> encode_struct_fields(rest, map, ctx, [enc | acc])
          {:error, _} = err -> err
        end

      :error ->
        {:error, {:missing_struct_field, str_key}}
    end
  end

  @doc """
  Decodes a return payload using a pre-compiled return type descriptor.
  """
  @spec decode_return(term(), binary(), map()) :: {:ok, term()} | {:error, term()}
  def decode_return(compiled_type, bin, ctx) when is_binary(bin) do
    case decode_value(compiled_type, bin, ctx) do
      {:ok, val, <<>>} -> {:ok, val}
      {:ok, _val, extra} -> {:error, {:trailing_reply_bytes, byte_size(extra)}}
      {:error, _} = err -> err
    end
  end

  @doc """
  Decodes a single value using a pre-compiled type descriptor (zero runtime atom creation).
  """
  @spec decode_value(term(), binary(), map()) :: {:ok, term(), binary()} | {:error, term()}
  def decode_value(:void, bin, _ctx), do: {:ok, :ok, bin}
  def decode_value(:bool, <<0, rest::binary>>, _ctx), do: {:ok, false, rest}
  def decode_value(:bool, <<1, rest::binary>>, _ctx), do: {:ok, true, rest}
  def decode_value(:u8, <<v::8-unsigned-little, rest::binary>>, _ctx), do: {:ok, v, rest}
  def decode_value(:u16, <<v::16-unsigned-little, rest::binary>>, _ctx), do: {:ok, v, rest}
  def decode_value(:u32, <<v::32-unsigned-little, rest::binary>>, _ctx), do: {:ok, v, rest}
  def decode_value(:u64, <<v::64-unsigned-little, rest::binary>>, _ctx), do: {:ok, v, rest}
  def decode_value(:i8, <<v::8-signed-little, rest::binary>>, _ctx), do: {:ok, v, rest}
  def decode_value(:i16, <<v::16-signed-little, rest::binary>>, _ctx), do: {:ok, v, rest}
  def decode_value(:i32, <<v::32-signed-little, rest::binary>>, _ctx), do: {:ok, v, rest}
  def decode_value(:i64, <<v::64-signed-little, rest::binary>>, _ctx), do: {:ok, v, rest}
  def decode_value(:f32, <<v::32-float-little, rest::binary>>, _ctx), do: {:ok, v, rest}

  def decode_value(:f32, <<raw::32-unsigned-little, rest::binary>>, _ctx) do
    {:ok, decode_non_finite_f32(raw), rest}
  end

  def decode_value(:f64, <<v::64-float-little, rest::binary>>, _ctx), do: {:ok, v, rest}

  def decode_value(:f64, <<raw::64-unsigned-little, rest::binary>>, _ctx) do
    {:ok, decode_non_finite_f64(raw), rest}
  end

  def decode_value(:bytes, <<len::32-little, rest::binary>>, _ctx) when byte_size(rest) >= len do
    <<data::binary-size(^len), tail::binary>> = rest
    {:ok, data, tail}
  end

  def decode_value({:handle, type_name}, <<id::32-little, gen::32-little, rest::binary>>, ctx) do
    handle = %Handle{
      id: id,
      generation: gen,
      type: type_name,
      worker: Map.fetch!(ctx, :worker),
      session_gen: Map.fetch!(ctx, :session_gen)
    }

    {:ok, handle, rest}
  end

  def decode_value({:optional, _inner}, <<0, rest::binary>>, _ctx), do: {:ok, nil, rest}

  def decode_value({:optional, inner}, <<1, rest::binary>>, ctx) do
    decode_value(inner, rest, ctx)
  end

  def decode_value({:list, inner, min_bytes}, <<count::32-little, rest::binary>>, ctx)
      when min_bytes >= 1 and count <= @max_slice_elements and
             count <= div(byte_size(rest), min_bytes) do
    decode_list(inner, count, rest, ctx, [])
  end

  def decode_value({:enum, tuple, _by_name, _variants}, <<idx::32-little, rest::binary>>, _ctx)
      when idx < tuple_size(tuple) do
    {:ok, elem(tuple, idx), rest}
  end

  def decode_value({:struct, fields}, bin, ctx) do
    decode_struct_fields(fields, bin, ctx, %{})
  end

  def decode_value(type, _bin, _ctx) do
    {:error, {:truncated_or_invalid_reply, type}}
  end

  @doc """
  Recursively collects all `%Zigris.Handle{}` references contained in a decoded term.
  """
  @spec collect_handles(term()) :: [Handle.t()]
  def collect_handles(%Handle{} = h), do: [h]
  def collect_handles(list) when is_list(list), do: Enum.flat_map(list, &collect_handles/1)

  def collect_handles(map) when is_map(map) do
    map |> Map.values() |> Enum.flat_map(&collect_handles/1)
  end

  def collect_handles(_), do: []

  defp decode_list(_inner, 0, bin, _ctx, acc), do: {:ok, Enum.reverse(acc), bin}

  defp decode_list(inner, n, bin, ctx, acc) when n > 0 do
    case decode_value(inner, bin, ctx) do
      {:ok, item, rest} -> decode_list(inner, n - 1, rest, ctx, [item | acc])
      {:error, _} = err -> err
    end
  end

  defp decode_struct_fields([], bin, _ctx, acc), do: {:ok, acc, bin}

  defp decode_struct_fields([{atom_key, _str_key, ftype} | rest], bin, ctx, acc) do
    case decode_value(ftype, bin, ctx) do
      {:ok, fval, next} -> decode_struct_fields(rest, next, ctx, Map.put(acc, atom_key, fval))
      {:error, _} = err -> err
    end
  end

  defp decode_non_finite_f32(raw) do
    mantissa = Bitwise.band(raw, 0x007F_FFFF)
    sign = Bitwise.bsr(raw, 31)

    cond do
      mantissa != 0 -> :nan
      sign == 0 -> :infinity
      true -> :neg_infinity
    end
  end

  defp decode_non_finite_f64(raw) do
    mantissa = Bitwise.band(raw, 0x000F_FFFF_FFFF_FFFF)
    sign = Bitwise.bsr(raw, 63)

    cond do
      mantissa != 0 -> :nan
      sign == 0 -> :infinity
      true -> :neg_infinity
    end
  end
end

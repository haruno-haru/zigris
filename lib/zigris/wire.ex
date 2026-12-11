defmodule Zigris.Wire do
  @moduledoc """
  Zigris wire protocol v1 framing and schema-driven little-endian binary codec.

  Supports fixed-width scalars, structs (with optional Elixir struct hydration),
  enums, optionals, slices (with specialized numeric fast paths), opaque handles,
  transparent auto-threshold zero-copy for `[]const u8`/`[]u8` (`>= 64 KiB`),
  explicit `Zigris.ShmBuf` / `Zigris.DmaBuf` descriptors, streaming events, and
  synchronous reverse callbacks.
  """

  alias Zigris.{DmaBuf, Handle, ShmBuf, ShmNif, Tensor}

  @magic "ZR"
  @header_size 12
  @max_frame_bytes 64 * 1024 * 1024
  @max_shm_bytes 512 * 1024 * 1024
  @max_shm_fds_per_call 16
  @max_slice_elements 16 * 1024 * 1024
  @auto_shm_threshold 65_536
  @f32_max 3.4028234663852886e38

  @frame_hello 0x01
  @frame_hello_ack 0x02
  @frame_call 0x10
  @frame_reply_ok 0x11
  @frame_reply_err 0x12
  @frame_drop_handle 0x13
  @frame_sys_describe 0x20
  @frame_sys_stats 0x21
  @frame_event 0x30
  @frame_callback_call 0x31
  @frame_callback_reply 0x32
  @frame_cancel 0x33
  @frame_crash 0x7F

  def frame_hello, do: @frame_hello
  def frame_hello_ack, do: @frame_hello_ack
  def frame_call, do: @frame_call
  def frame_reply_ok, do: @frame_reply_ok
  def frame_reply_err, do: @frame_reply_err
  def frame_drop_handle, do: @frame_drop_handle
  def frame_sys_describe, do: @frame_sys_describe
  def frame_sys_stats, do: @frame_sys_stats
  def frame_event, do: @frame_event
  def frame_callback_call, do: @frame_callback_call
  def frame_callback_reply, do: @frame_callback_reply
  def frame_cancel, do: @frame_cancel
  def frame_crash, do: @frame_crash
  def max_frame_bytes, do: @max_frame_bytes
  def auto_shm_threshold, do: @auto_shm_threshold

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
  Peeks a 12-byte frame header and validates magic + payload length without copying payload bytes.
  """
  @spec peek_frame_size(binary()) :: {:ok, pos_integer()} | :more | {:error, term()}
  def peek_frame_size(
        <<@magic, _ftype::8, _flags::8, _req_id::32-little, len::32-little, _::binary>>
      ) do
    if len > @max_frame_bytes do
      {:error, {:frame_too_large, len}}
    else
      {:ok, @header_size + len}
    end
  end

  def peek_frame_size(buf) when byte_size(buf) < @header_size, do: :more

  def peek_frame_size(<<m0, m1, _::binary>>) when <<m0, m1>> != @magic do
    {:error, {:invalid_frame_magic, <<m0, m1>>}}
  end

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
  Normalizes a `structs:` option (`[MyApp.FrameMeta]` or `[FrameMeta: MyApp.FrameMeta]`
  or `%{"FrameMeta" => MyApp.FrameMeta}`) into a `%{zig_struct_name => elixir_module}` map.
  """
  @spec normalize_struct_map(list() | map() | nil) :: map()
  def normalize_struct_map(nil), do: %{}

  def normalize_struct_map(map) when is_map(map) do
    Map.new(map, fn {k, v} -> {to_string(k), v} end)
  end

  def normalize_struct_map(list) when is_list(list) do
    Enum.reduce(list, %{}, fn
      {zig_name, mod}, acc when is_atom(mod) ->
        Map.put(acc, to_string(zig_name), mod)

      mod, acc when is_atom(mod) ->
        short = mod |> Module.split() |> List.last()
        Map.put(acc, short, mod)

      _, acc ->
        acc
    end)
  end

  @spec compile_fn_spec(map(), map()) :: map()
  def compile_fn_spec(
        %{"id" => id, "name" => name, "args" => args, "return" => ret} = f,
        struct_map \\ %{}
      ) do
    compiled_args = Enum.map(args, fn %{"type" => t} -> compile_type(t, struct_map) end)
    compiled_ret = compile_type(ret, struct_map)

    declared_errors =
      f
      |> Map.get("errors", [])
      |> Enum.filter(&(is_binary(&1) and byte_size(&1) <= 255))
      |> MapSet.new(&String.to_atom/1)

    uses_shm? =
      Enum.any?(compiled_args, &type_uses_shm?/1) or type_uses_shm?(compiled_ret)

    %{
      id: id,
      name: name,
      arity: length(compiled_args),
      arg_types: compiled_args,
      return_type: compiled_ret,
      fallible?: Map.get(f, "fallible", false),
      return_has_handles?: type_has_handles?(compiled_ret),
      uses_shm?: uses_shm?,
      declared_errors: declared_errors
    }
  end

  @spec compile_type(term(), map()) :: term()
  def compile_type(type, struct_map \\ %{})
  def compile_type("void", _), do: :void
  def compile_type("bool", _), do: :bool
  def compile_type("u8", _), do: :u8
  def compile_type("u16", _), do: :u16
  def compile_type("u32", _), do: :u32
  def compile_type("u64", _), do: :u64
  def compile_type("i8", _), do: :i8
  def compile_type("i16", _), do: :i16
  def compile_type("i32", _), do: :i32
  def compile_type("i64", _), do: :i64
  def compile_type("f32", _), do: :f32
  def compile_type("f64", _), do: :f64
  def compile_type("bytes", _), do: :bytes
  def compile_type("shm_slice", _), do: :shm_slice
  def compile_type("shm_out", _), do: :shm_out
  def compile_type("dmabuf_fd", _), do: :dmabuf_fd
  def compile_type(%{"handle" => name}, _) when is_binary(name), do: {:handle, name}

  def compile_type(%{"tensor" => dtype}, _) when is_binary(dtype) do
    {nx_type, elem_bytes} = Tensor.dtype_from_wire(dtype)
    {:tensor, nx_type, elem_bytes}
  end

  def compile_type(%{"optional" => inner}, sm), do: {:optional, compile_type(inner, sm)}

  def compile_type(%{"list" => inner}, sm) do
    ct = compile_type(inner, sm)
    {:list, ct, min_wire_bytes(ct)}
  end

  def compile_type(%{"enum" => variants}, _) when is_list(variants) do
    atoms = Enum.map(variants, &String.to_atom/1)

    by_name =
      variants
      |> Enum.with_index()
      |> Enum.reduce(%{}, fn {s, idx}, acc ->
        acc |> Map.put(String.to_atom(s), idx) |> Map.put(s, idx)
      end)

    {:enum, List.to_tuple(atoms), by_name, variants}
  end

  def compile_type(%{"struct" => %{"fields" => fields} = smap}, sm) when is_list(fields) do
    compiled_fields =
      Enum.map(fields, fn %{"name" => fname, "type" => ftype} ->
        {String.to_atom(fname), fname, compile_type(ftype, sm)}
      end)

    struct_mod = Map.get(sm, Map.get(smap, "name"))
    {:struct, compiled_fields, struct_mod}
  end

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
  def min_wire_bytes(:bytes), do: 5
  def min_wire_bytes(:shm_slice), do: 16
  def min_wire_bytes(:shm_out), do: 5
  def min_wire_bytes(:dmabuf_fd), do: 8
  def min_wire_bytes({:handle, _}), do: 8
  def min_wire_bytes({:tensor, _, _}), do: 6
  def min_wire_bytes({:optional, _}), do: 1
  def min_wire_bytes({:list, _, _}), do: 4
  def min_wire_bytes({:enum, _, _, _}), do: 4

  def min_wire_bytes({:struct, fields, _mod}) do
    Enum.reduce(fields, 0, fn {_a, _s, ft}, acc -> acc + min_wire_bytes(ft) end)
  end

  defp type_has_handles?({:handle, _}), do: true
  defp type_has_handles?({:optional, inner}), do: type_has_handles?(inner)
  defp type_has_handles?({:list, inner, _}), do: type_has_handles?(inner)

  defp type_has_handles?({:struct, fields, _mod}) do
    Enum.any?(fields, fn {_a, _s, ft} -> type_has_handles?(ft) end)
  end

  defp type_has_handles?(_), do: false

  defp type_uses_shm?(t) when t in [:bytes, :shm_slice, :shm_out, :dmabuf_fd], do: true
  defp type_uses_shm?({:tensor, _, _}), do: true
  defp type_uses_shm?({:optional, inner}), do: type_uses_shm?(inner)
  defp type_uses_shm?({:list, inner, _}), do: type_uses_shm?(inner)

  defp type_uses_shm?({:struct, fields, _mod}) do
    Enum.any?(fields, fn {_a, _s, ft} -> type_uses_shm?(ft) end)
  end

  defp type_uses_shm?(_), do: false

  # -- Two-phase pure argument encoding (never transmits SCM_RIGHTS FDs until entire frame validates) --

  @type pending_fd :: {pos_integer(), reference(), ShmBuf.t() | nil}

  @spec encode_args_deferred([term()], [term()], map()) ::
          {:ok, iodata(), [pending_fd()]} | {:error, term()}
  def encode_args_deferred(compiled_types, values, ctx)
      when length(compiled_types) == length(values) do
    case do_encode_args(compiled_types, values, ctx, [], []) do
      {:ok, enc, fds_rev} ->
        {:ok, enc, Enum.reverse(fds_rev)}

      {:error, reason, fds_rev} ->
        release_pending_fds(fds_rev)
        {:error, reason}
    end
  end

  def encode_args_deferred(compiled_types, values, _ctx) do
    {:error, {:arity_mismatch, expected: length(compiled_types), got: length(values)}}
  end

  @spec release_pending_fds([pending_fd()]) :: :ok
  def release_pending_fds(pending_fds) when is_list(pending_fds) do
    Enum.each(pending_fds, fn
      {_tag, _res, %ShmBuf{} = tmp} -> ShmBuf.close(tmp)
      _ -> :ok
    end)
  end

  @spec commit_pending_fds(reference() | nil, [pending_fd()]) ::
          :ok | {:error, term(), boolean()}
  def commit_pending_fds(_sb, []), do: :ok
  def commit_pending_fds(nil, [_ | _]), do: {:error, :shm_sideband_unavailable, false}

  def commit_pending_fds(sb, pending_fds) do
    do_commit_fds(sb, pending_fds, false)
  end

  defp do_commit_fds(_sb, [], _sent_any?), do: :ok

  defp do_commit_fds(sb, [{tag, res, _tmp} | rest], sent_any?) do
    case ShmNif.sideband_send_fd(sb, res, tag) do
      :ok -> do_commit_fds(sb, rest, true)
      {:error, reason} -> {:error, {:shm_send_failed, reason}, sent_any?}
    end
  end

  @spec encode_args([term()], [term()], map()) :: {:ok, iodata()} | {:error, term()}
  def encode_args(compiled_types, values, ctx) do
    case encode_args_deferred(compiled_types, values, ctx) do
      {:ok, enc, []} ->
        {:ok, enc}

      {:ok, enc, fds} ->
        try do
          case commit_pending_fds(Map.get(ctx, :sideband), fds) do
            :ok -> {:ok, enc}
            {:error, reason, _} -> {:error, reason}
          end
        after
          release_pending_fds(fds)
        end

      {:error, _} = err ->
        err
    end
  end

  defp do_encode_args([], [], _ctx, acc, fds), do: {:ok, Enum.reverse(acc), fds}

  defp do_encode_args([t | ts], [v | vs], ctx, acc, fds) do
    case encode_value_acc(t, v, ctx, fds) do
      {:ok, enc, fds2} -> do_encode_args(ts, vs, ctx, [enc | acc], fds2)
      {:error, reason, fds2} -> {:error, reason, fds2}
    end
  end

  @spec encode_value(term(), term(), map()) :: {:ok, iodata()} | {:error, term()}
  def encode_value(type, val, ctx) do
    case encode_value_acc(type, val, ctx, []) do
      {:ok, enc, []} ->
        {:ok, enc}

      {:ok, enc, fds_rev} ->
        fds = Enum.reverse(fds_rev)

        try do
          case commit_pending_fds(Map.get(ctx, :sideband), fds) do
            :ok -> {:ok, enc}
            {:error, reason, _} -> {:error, reason}
          end
        after
          release_pending_fds(fds)
        end

      {:error, reason, fds_rev} ->
        release_pending_fds(fds_rev)
        {:error, reason}
    end
  end

  defp encode_value_acc(:void, _val, _ctx, fds), do: {:ok, <<>>, fds}
  defp encode_value_acc(:bool, true, _ctx, fds), do: {:ok, <<1>>, fds}
  defp encode_value_acc(:bool, false, _ctx, fds), do: {:ok, <<0>>, fds}

  defp encode_value_acc(:u8, v, _ctx, fds) when is_integer(v) and v >= 0 and v <= 0xFF,
    do: {:ok, <<v::8-unsigned-little>>, fds}

  defp encode_value_acc(:u16, v, _ctx, fds) when is_integer(v) and v >= 0 and v <= 0xFFFF,
    do: {:ok, <<v::16-unsigned-little>>, fds}

  defp encode_value_acc(:u32, v, _ctx, fds) when is_integer(v) and v >= 0 and v <= 0xFFFF_FFFF,
    do: {:ok, <<v::32-unsigned-little>>, fds}

  defp encode_value_acc(:u64, v, _ctx, fds)
       when is_integer(v) and v >= 0 and v <= 0xFFFF_FFFF_FFFF_FFFF,
       do: {:ok, <<v::64-unsigned-little>>, fds}

  defp encode_value_acc(:i8, v, _ctx, fds) when is_integer(v) and v >= -128 and v <= 127,
    do: {:ok, <<v::8-signed-little>>, fds}

  defp encode_value_acc(:i16, v, _ctx, fds) when is_integer(v) and v >= -32768 and v <= 32767,
    do: {:ok, <<v::16-signed-little>>, fds}

  defp encode_value_acc(:i32, v, _ctx, fds)
       when is_integer(v) and v >= -2_147_483_648 and v <= 2_147_483_647,
       do: {:ok, <<v::32-signed-little>>, fds}

  defp encode_value_acc(:i64, v, _ctx, fds)
       when is_integer(v) and v >= -9_223_372_036_854_775_808 and v <= 9_223_372_036_854_775_807,
       do: {:ok, <<v::64-signed-little>>, fds}

  defp encode_value_acc(:f32, :nan, _ctx, fds), do: {:ok, <<0x00, 0x00, 0xC0, 0x7F>>, fds}
  defp encode_value_acc(:f32, :infinity, _ctx, fds), do: {:ok, <<0x00, 0x00, 0x80, 0x7F>>, fds}

  defp encode_value_acc(:f32, :neg_infinity, _ctx, fds),
    do: {:ok, <<0x00, 0x00, 0x80, 0xFF>>, fds}

  defp encode_value_acc(:f32, v, _ctx, fds) when is_number(v) do
    try do
      f = v / 1

      if abs(f) <= @f32_max do
        {:ok, <<f::32-float-little>>, fds}
      else
        {:error, {:float_overflow, :f32, v}, fds}
      end
    rescue
      ArithmeticError -> {:error, {:float_overflow, :f32, v}, fds}
    end
  end

  defp encode_value_acc(:f64, :nan, _ctx, fds),
    do: {:ok, <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x7F>>, fds}

  defp encode_value_acc(:f64, :infinity, _ctx, fds),
    do: {:ok, <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x7F>>, fds}

  defp encode_value_acc(:f64, :neg_infinity, _ctx, fds),
    do: {:ok, <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0xFF>>, fds}

  defp encode_value_acc(:f64, v, _ctx, fds) when is_number(v) do
    try do
      {:ok, <<v / 1::64-float-little>>, fds}
    rescue
      ArithmeticError -> {:error, {:float_overflow, :f64, v}, fds}
    end
  end

  # Reusable ShmBuf passed directly to a standard Zig `[]const u8` parameter (zero-copy!)
  defp encode_value_acc(:bytes, %ShmBuf{resource: res, size: size}, %{sideband: sb}, fds)
       when not is_nil(sb) do
    if length(fds) >= @max_shm_fds_per_call do
      {:error, :too_many_shm_buffers, fds}
    else
      tag = :erlang.unique_integer([:positive, :monotonic])
      {:ok, <<1, tag::64-little, size::64-little>>, [{tag, res, nil} | fds]}
    end
  end

  defp encode_value_acc(:bytes, %ShmBuf{}, _ctx, fds) do
    {:error, :shm_sideband_unavailable, fds}
  end

  # Plain Elixir binary passed to `[]const u8`:
  # < 64 KiB -> inline fast path (mode 0); >= 64 KiB with sideband (up to 16 FDs/call) -> automatic zero-copy SHM (mode 1)
  defp encode_value_acc(:bytes, v, ctx, fds) when is_binary(v) do
    len = byte_size(v)
    sb = Map.get(ctx, :sideband)

    cond do
      len >= @auto_shm_threshold and len <= @max_shm_bytes and not is_nil(sb) and
          length(fds) < @max_shm_fds_per_call ->
        case ShmBuf.from_binary(v) do
          {:ok, %ShmBuf{resource: res, size: size} = tmp} ->
            tag = :erlang.unique_integer([:positive, :monotonic])
            {:ok, <<1, tag::64-little, size::64-little>>, [{tag, res, tmp} | fds]}

          {:error, _} when len <= @max_frame_bytes ->
            {:ok, [<<0, len::32-little>>, v], fds}

          {:error, reason} ->
            {:error, reason, fds}
        end

      len <= @max_frame_bytes ->
        {:ok, [<<0, len::32-little>>, v], fds}

      true ->
        {:error, :frame_too_large, fds}
    end
  end

  defp encode_value_acc(:shm_slice, %ShmBuf{resource: res, size: size}, %{sideband: sb}, fds)
       when not is_nil(sb) do
    if length(fds) >= @max_shm_fds_per_call do
      {:error, :too_many_shm_buffers, fds}
    else
      tag = :erlang.unique_integer([:positive, :monotonic])
      {:ok, <<tag::64-little, size::64-little>>, [{tag, res, nil} | fds]}
    end
  end

  defp encode_value_acc(:shm_slice, bin, %{sideband: sb}, fds)
       when is_binary(bin) and not is_nil(sb) do
    if length(fds) >= @max_shm_fds_per_call do
      {:error, :too_many_shm_buffers, fds}
    else
      case ShmBuf.from_binary(bin) do
        {:ok, %ShmBuf{resource: res, size: size} = tmp} ->
          tag = :erlang.unique_integer([:positive, :monotonic])
          {:ok, <<tag::64-little, size::64-little>>, [{tag, res, tmp} | fds]}

        {:error, reason} ->
          {:error, reason, fds}
      end
    end
  end

  defp encode_value_acc(:shm_slice, _, _ctx, fds), do: {:error, :shm_sideband_unavailable, fds}

  defp encode_value_acc(:dmabuf_fd, %DmaBuf{resource: res}, %{sideband: sb}, fds)
       when not is_nil(sb) do
    if length(fds) >= @max_shm_fds_per_call do
      {:error, :too_many_shm_buffers, fds}
    else
      tag = :erlang.unique_integer([:positive, :monotonic])
      {:ok, <<tag::64-little>>, [{tag, res, nil} | fds]}
    end
  end

  defp encode_value_acc(:dmabuf_fd, _, _ctx, fds), do: {:error, :shm_sideband_unavailable, fds}

  defp encode_value_acc({:handle, expected_type}, %Handle{} = h, ctx, fds) do
    cond do
      h.type != expected_type ->
        {:error, {:invalid_handle_type, expected: expected_type, got: h.type}, fds}

      Map.has_key?(ctx, :worker) and h.worker != ctx.worker ->
        {:error, :wrong_worker_handle, fds}

      Map.has_key?(ctx, :session_gen) and h.session_gen != ctx.session_gen ->
        {:error, :stale_handle, fds}

      true ->
        {:ok, <<h.id::32-little, h.generation::32-little>>, fds}
    end
  end

  defp encode_value_acc({:tensor, nx_type, elem_bytes}, val, ctx, fds) do
    case Tensor.extract_input(val, nx_type, elem_bytes) do
      {:ok, dims, data} ->
        rank = length(dims)
        dims_bin = for d <- dims, into: <<>>, do: <<d::64-unsigned-little>>

        case encode_value_acc(:bytes, data, ctx, fds) do
          {:ok, payload_enc, fds2} ->
            {:ok, [<<rank::8>>, dims_bin, payload_enc], fds2}

          {:error, reason, fds2} ->
            {:error, reason, fds2}
        end

      {:error, reason} ->
        {:error, reason, fds}
    end
  end

  defp encode_value_acc({:optional, _inner}, nil, _ctx, fds), do: {:ok, <<0>>, fds}

  defp encode_value_acc({:optional, inner}, val, ctx, fds) do
    case encode_value_acc(inner, val, ctx, fds) do
      {:ok, enc, fds2} -> {:ok, [<<1>>, enc], fds2}
      {:error, reason, fds2} -> {:error, reason, fds2}
    end
  end

  defp encode_value_acc({:list, :u8, _}, list, _ctx, fds) when is_list(list),
    do: encode_int_list(list, 0, 0xFF, :u8, 0, <<>>, fds)

  defp encode_value_acc({:list, :u16, _}, list, _ctx, fds) when is_list(list),
    do: encode_int_list(list, 0, 0xFFFF, :u16, 0, <<>>, fds)

  defp encode_value_acc({:list, :u32, _}, list, _ctx, fds) when is_list(list),
    do: encode_int_list(list, 0, 0xFFFF_FFFF, :u32, 0, <<>>, fds)

  defp encode_value_acc({:list, :u64, _}, list, _ctx, fds) when is_list(list),
    do: encode_int_list(list, 0, 0xFFFF_FFFF_FFFF_FFFF, :u64, 0, <<>>, fds)

  defp encode_value_acc({:list, :i8, _}, list, _ctx, fds) when is_list(list),
    do: encode_int_list(list, -128, 127, :i8, 0, <<>>, fds)

  defp encode_value_acc({:list, :i16, _}, list, _ctx, fds) when is_list(list),
    do: encode_int_list(list, -32768, 32767, :i16, 0, <<>>, fds)

  defp encode_value_acc({:list, :i32, _}, list, _ctx, fds) when is_list(list),
    do: encode_int_list(list, -2_147_483_648, 2_147_483_647, :i32, 0, <<>>, fds)

  defp encode_value_acc({:list, :i64, _}, list, _ctx, fds) when is_list(list),
    do:
      encode_int_list(
        list,
        -9_223_372_036_854_775_808,
        9_223_372_036_854_775_807,
        :i64,
        0,
        <<>>,
        fds
      )

  defp encode_value_acc({:list, inner, _min_bytes}, list, ctx, fds) when is_list(list) do
    encode_list(list, inner, ctx, 0, [], fds)
  end

  defp encode_value_acc({:enum, _tuple, by_name, variants}, val, _ctx, fds)
       when is_atom(val) or is_binary(val) do
    case Map.fetch(by_name, val) do
      {:ok, idx} -> {:ok, <<idx::32-little>>, fds}
      :error -> {:error, {:invalid_enum_value, val, expected: variants}, fds}
    end
  end

  defp encode_value_acc({:struct, fields, _mod}, val, ctx, fds) when is_map(val) do
    encode_struct_fields(fields, val, ctx, [], fds)
  end

  defp encode_value_acc(type, val, _ctx, fds) do
    {:error, {:invalid_argument_type, expected: type, got: val}, fds}
  end

  defp encode_int_list([], _min, _max, _tag, count, acc, fds) do
    if count <= @max_slice_elements do
      {:ok, [<<count::32-little>>, acc], fds}
    else
      {:error, :frame_too_large, fds}
    end
  end

  defp encode_int_list([v | rest], min, max, tag, count, acc, fds)
       when is_integer(v) and v >= min and v <= max do
    next =
      case tag do
        :u8 -> <<acc::binary, v::8-unsigned-little>>
        :u16 -> <<acc::binary, v::16-unsigned-little>>
        :u32 -> <<acc::binary, v::32-unsigned-little>>
        :u64 -> <<acc::binary, v::64-unsigned-little>>
        :i8 -> <<acc::binary, v::8-signed-little>>
        :i16 -> <<acc::binary, v::16-signed-little>>
        :i32 -> <<acc::binary, v::32-signed-little>>
        :i64 -> <<acc::binary, v::64-signed-little>>
      end

    encode_int_list(rest, min, max, tag, count + 1, next, fds)
  end

  defp encode_int_list([bad | _], _min, _max, tag, _count, _acc, fds) do
    {:error, {:invalid_argument_type, expected: tag, got: bad}, fds}
  end

  defp encode_list([], _inner, _ctx, count, acc, fds) do
    if count <= @max_slice_elements do
      {:ok, [<<count::32-little>> | Enum.reverse(acc)], fds}
    else
      {:error, :frame_too_large, fds}
    end
  end

  defp encode_list([item | rest], inner, ctx, count, acc, fds) do
    case encode_value_acc(inner, item, ctx, fds) do
      {:ok, enc, fds2} -> encode_list(rest, inner, ctx, count + 1, [enc | acc], fds2)
      {:error, reason, fds2} -> {:error, reason, fds2}
    end
  end

  defp encode_struct_fields([], _map, _ctx, acc, fds), do: {:ok, Enum.reverse(acc), fds}

  defp encode_struct_fields([{atom_key, str_key, ftype} | rest], map, ctx, acc, fds) do
    fval_res =
      case Map.fetch(map, atom_key) do
        {:ok, _} = ok -> ok
        :error -> Map.fetch(map, str_key)
      end

    case fval_res do
      {:ok, fval} ->
        case encode_value_acc(ftype, fval, ctx, fds) do
          {:ok, enc, fds2} -> encode_struct_fields(rest, map, ctx, [enc | acc], fds2)
          {:error, reason, fds2} -> {:error, reason, fds2}
        end

      :error ->
        {:error, {:missing_struct_field, str_key}, fds}
    end
  end

  @spec decode_return(term(), binary(), map()) :: {:ok, term()} | {:error, term()}
  def decode_return(compiled_type, bin, ctx) when is_binary(bin) do
    case decode_value(compiled_type, bin, ctx) do
      {:ok, val, <<>>} -> {:ok, val}
      {:ok, _val, extra} -> {:error, {:trailing_reply_bytes, byte_size(extra)}}
      {:error, _} = err -> err
    end
  end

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

  # Bytes mode 0: inline payload
  def decode_value(:bytes, <<0, len::32-little, rest::binary>>, _ctx)
      when byte_size(rest) >= len do
    <<data::binary-size(^len), tail::binary>> = rest
    {:ok, data, tail}
  end

  # Bytes mode 1: Linux auto-SHM kernel-sealed zero-copy memfd passed via SCM_RIGHTS
  def decode_value(:bytes, <<1, tag::64-little, len::64-little, rest::binary>>, %{sideband: sb})
      when not is_nil(sb) do
    case ShmNif.sideband_recv_sealed_binary(sb, tag, len, 2_000) do
      {:ok, zero_copy_bin} -> {:ok, zero_copy_bin, rest}
      {:error, reason} -> {:error, {:shm_recv_failed, reason}}
    end
  end

  # ShmOut mode 0: inline bytes (macOS / Windows / stdio-only)
  def decode_value(:shm_out, <<0, len::32-little, rest::binary>>, _ctx)
      when byte_size(rest) >= len do
    <<data::binary-size(^len), tail::binary>> = rest
    {:ok, data, tail}
  end

  # ShmOut mode 1: Linux kernel-sealed zero-copy memfd passed via SCM_RIGHTS
  def decode_value(:shm_out, <<1, tag::64-little, len::64-little, rest::binary>>, %{sideband: sb})
      when not is_nil(sb) do
    case ShmNif.sideband_recv_sealed_binary(sb, tag, len, 2_000) do
      {:ok, zero_copy_bin} -> {:ok, zero_copy_bin, rest}
      {:error, reason} -> {:error, {:shm_recv_failed, reason}}
    end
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

  def decode_value({:tensor, nx_type, elem_bytes}, <<rank::8, rest::binary>>, ctx)
      when rank <= 8 and byte_size(rest) >= rank * 8 do
    dims_bytes = rank * 8
    <<dims_bin::binary-size(^dims_bytes), payload_bin::binary>> = rest
    dims = for <<d::64-unsigned-little <- dims_bin>>, do: d
    expected_bytes = Enum.reduce(dims, 1, &(&1 * &2)) * elem_bytes

    if expected_bytes > @max_shm_bytes do
      {:error, {:tensor_too_large, expected_bytes, max: @max_shm_bytes}}
    else
      case decode_value(:bytes, payload_bin, ctx) do
        {:ok, raw_bin, tail} when byte_size(raw_bin) == expected_bytes ->
          {:ok, Tensor.hydrate_output(raw_bin, nx_type, List.to_tuple(dims)), tail}

        {:ok, raw_bin, _tail} ->
          {:error,
           {:tensor_byte_size_mismatch, expected: expected_bytes, got: byte_size(raw_bin)}}

        {:error, _} = err ->
          err
      end
    end
  end

  def decode_value({:optional, _inner}, <<0, rest::binary>>, _ctx), do: {:ok, nil, rest}

  def decode_value({:optional, inner}, <<1, rest::binary>>, ctx) do
    decode_value(inner, rest, ctx)
  end

  def decode_value({:list, num_type, elem_bytes}, <<count::32-little, rest::binary>>, _ctx)
      when num_type in [:u8, :u16, :u32, :u64, :i8, :i16, :i32, :i64] and
             count <= @max_slice_elements and
             count <= div(byte_size(rest), elem_bytes) do
    byte_len = count * elem_bytes
    <<chunk::binary-size(^byte_len), tail::binary>> = rest

    vals =
      case num_type do
        :u8 -> :binary.bin_to_list(chunk)
        :u16 -> for <<v::16-unsigned-little <- chunk>>, do: v
        :u32 -> for <<v::32-unsigned-little <- chunk>>, do: v
        :u64 -> for <<v::64-unsigned-little <- chunk>>, do: v
        :i8 -> for <<v::8-signed-little <- chunk>>, do: v
        :i16 -> for <<v::16-signed-little <- chunk>>, do: v
        :i32 -> for <<v::32-signed-little <- chunk>>, do: v
        :i64 -> for <<v::64-signed-little <- chunk>>, do: v
      end

    {:ok, vals, tail}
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

  def decode_value({:struct, fields, struct_mod}, bin, ctx) do
    case decode_struct_fields(fields, bin, ctx, %{}) do
      {:ok, map, rest} ->
        val =
          if is_atom(struct_mod) and not is_nil(struct_mod),
            do: struct(struct_mod, map),
            else: map

        {:ok, val, rest}

      {:error, _} = err ->
        err
    end
  end

  def decode_value(type, _bin, _ctx) do
    {:error, {:truncated_or_invalid_reply, type}}
  end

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

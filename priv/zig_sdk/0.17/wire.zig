const std = @import("std");
const builtin = @import("builtin");

pub const wire_proto_version: u16 = 1;
pub const header_size: usize = 12;
pub const max_frame_bytes: u32 = 64 * 1024 * 1024;
pub const max_slice_elements: u32 = 16 * 1024 * 1024;
pub const max_nesting_depth: usize = 32;

pub const FrameType = enum(u8) {
    hello = 0x01,
    hello_ack = 0x02,
    call = 0x10,
    reply_ok = 0x11,
    reply_err = 0x12,
    drop_handle = 0x13,
    sys_describe = 0x20,
    sys_stats = 0x21,
    // Reserved for bidirectional RPC events, callbacks, and cancellation
    event = 0x30,
    callback_call = 0x31,
    callback_reply = 0x32,
    cancel = 0x33,
    // Forensic black-box crash frame emitted from panic/signal handlers
    crash = 0x7F,

    pub fn fromU8(v: u8) ?FrameType {
        return switch (v) {
            0x01 => .hello,
            0x02 => .hello_ack,
            0x10 => .call,
            0x11 => .reply_ok,
            0x12 => .reply_err,
            0x13 => .drop_handle,
            0x20 => .sys_describe,
            0x21 => .sys_stats,
            0x30 => .event,
            0x31 => .callback_call,
            0x32 => .callback_reply,
            0x33 => .cancel,
            0x7F => .crash,
            else => null,
        };
    }
};

pub const FrameHeader = struct {
    frame_type: u8,
    flags: u8,
    req_id: u32,
    payload_len: u32,

    pub fn encode(self: FrameHeader) [header_size]u8 {
        var out: [header_size]u8 = undefined;
        out[0] = 'Z';
        out[1] = 'R';
        out[2] = self.frame_type;
        out[3] = self.flags;
        std.mem.writeInt(u32, out[4..8], self.req_id, .little);
        std.mem.writeInt(u32, out[8..12], self.payload_len, .little);
        return out;
    }

    pub fn decode(buf: *const [header_size]u8) !FrameHeader {
        if (buf[0] != 'Z' or buf[1] != 'R') return error.InvalidFrameMagic;
        const payload_len = std.mem.readInt(u32, buf[8..12], .little);
        if (payload_len > max_frame_bytes) return error.FrameTooLarge;
        return .{
            .frame_type = buf[2],
            .flags = buf[3],
            .req_id = std.mem.readInt(u32, buf[4..8], .little),
            .payload_len = payload_len,
        };
    }
};

/// Buffered POSIX fd reader so frame header + small/medium payload arrive in 1 read() syscall.
pub const BufferedFdReader = struct {
    fd: std.posix.fd_t,
    buf: [65536]u8 = undefined,
    start: usize = 0,
    end: usize = 0,

    pub fn init(fd: std.posix.fd_t) BufferedFdReader {
        return .{ .fd = fd };
    }

    /// Reads exact `dest.len` bytes. Returns `false` on clean EOF before the first byte.
    pub fn readExact(self: *BufferedFdReader, dest: []u8) !bool {
        var offset: usize = 0;

        while (offset < dest.len) {
            const avail = self.end - self.start;
            if (avail > 0) {
                const take = @min(avail, dest.len - offset);
                @memcpy(dest[offset .. offset + take], self.buf[self.start .. self.start + take]);
                self.start += take;
                offset += take;
                continue;
            }

            // Buffer empty: if remaining read is large, read directly into dest to avoid double copy
            const need = dest.len - offset;
            if (need >= self.buf.len / 2) {
                const rc = std.c.read(self.fd, dest.ptr + offset, need);
                if (rc > 0) {
                    offset += @intCast(rc);
                } else if (rc == 0) {
                    if (offset == 0) return false;
                    return error.UnexpectedEof;
                } else {
                    if (std.posix.errno(rc) == .INTR) continue;
                    return error.ReadFailed;
                }
            } else {
                self.start = 0;
                self.end = 0;
                const rc = std.c.read(self.fd, &self.buf, self.buf.len);
                if (rc > 0) {
                    self.end = @intCast(rc);
                } else if (rc == 0) {
                    if (offset == 0) return false;
                    return error.UnexpectedEof;
                } else {
                    if (std.posix.errno(rc) == .INTR) continue;
                    return error.ReadFailed;
                }
            }
        }
        return true;
    }
};

pub const Reader = struct {
    data: []const u8,
    pos: usize = 0,

    pub fn init(data: []const u8) Reader {
        return .{ .data = data, .pos = 0 };
    }

    pub fn remaining(self: *const Reader) usize {
        return self.data.len - self.pos;
    }

    pub fn readBytes(self: *Reader, len: usize) ![]const u8 {
        if (len > self.remaining()) return error.TruncatedWireData;
        const start = self.pos;
        self.pos += len;
        return self.data[start .. start + len];
    }

    pub fn readInt(self: *Reader, comptime T: type) !T {
        const size = @sizeOf(T);
        const bytes = try self.readBytes(size);
        return std.mem.readInt(T, bytes[0..size], .little);
    }

    pub fn readBool(self: *Reader) !bool {
        const b = try self.readInt(u8);
        return switch (b) {
            0 => false,
            1 => true,
            else => error.InvalidWireData,
        };
    }

    pub fn readFloat(self: *Reader, comptime T: type) !T {
        const IntT = if (T == f32) u32 else u64;
        const bits = try self.readInt(IntT);
        return @bitCast(bits);
    }
};

/// Single-syscall framed writer: reserves the 12-byte header at offset 0 so the
/// entire frame (header + payload) is written in ONE `write()` syscall.
pub const BufferWriter = struct {
    allocator: std.mem.Allocator,
    buf: std.ArrayList(u8),

    pub fn init(allocator: std.mem.Allocator) BufferWriter {
        return .{
            .allocator = allocator,
            .buf = .empty,
        };
    }

    pub fn deinit(self: *BufferWriter) void {
        self.buf.deinit(self.allocator);
    }

    pub fn beginFrame(self: *BufferWriter) !void {
        self.buf.clearRetainingCapacity();
        try self.buf.resize(self.allocator, header_size);
    }

    pub fn shrinkIfOversized(self: *BufferWriter, limit: usize) void {
        if (self.buf.capacity > limit) {
            self.buf.clearAndFree(self.allocator);
        }
    }

    pub fn payloadLen(self: *const BufferWriter) usize {
        return if (self.buf.items.len >= header_size) self.buf.items.len - header_size else 0;
    }

    pub fn writeSlice(self: *BufferWriter, bytes: []const u8) !void {
        const next_payload = self.payloadLen() + bytes.len;
        if (next_payload > max_frame_bytes) return error.FrameTooLarge;
        try self.buf.appendSlice(self.allocator, bytes);
    }

    pub fn writeInt(self: *BufferWriter, comptime T: type, val: T) !void {
        var tmp: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &tmp, val, .little);
        try self.writeSlice(&tmp);
    }

    pub fn writeBool(self: *BufferWriter, val: bool) !void {
        try self.writeInt(u8, if (val) 1 else 0);
    }

    pub fn writeFloat(self: *BufferWriter, comptime T: type, val: T) !void {
        const IntT = if (T == f32) u32 else u64;
        const bits: IntT = @bitCast(val);
        try self.writeInt(IntT, bits);
    }

    /// Stamps the 12-byte header in place and emits the complete frame in ONE `write()`.
    pub fn flushFrame(self: *BufferWriter, fd: std.posix.fd_t, frame_type: FrameType, req_id: u32) bool {
        const plen = self.payloadLen();
        if (plen > max_frame_bytes) return false;
        const hdr = (FrameHeader{
            .frame_type = @intFromEnum(frame_type),
            .flags = 0,
            .req_id = req_id,
            .payload_len = @intCast(plen),
        }).encode();
        @memcpy(self.buf.items[0..header_size], &hdr);
        return writeAllFd(fd, self.buf.items);
    }
};

fn typeInList(comptime T: type, comptime list: []const type) bool {
    inline for (list) |item| {
        if (item == T) return true;
    }
    return false;
}

/// Returns the minimum wire byte size for a valid Zigris wire type.
/// All non-void slice element types are guaranteed to return >= 1 to prevent
/// zero-byte-per-element OOM amplification DoS.
pub fn minWireBytes(comptime T: type, comptime isHandleFn: fn (type) bool) usize {
    comptime {
        if (isHandleFn(T)) return 8;
        return switch (@typeInfo(T)) {
            .void => 0,
            .bool => 1,
            .int => |info| info.bits / 8,
            .float => |info| info.bits / 8,
            .pointer => 4, // 4-byte length prefix
            .optional => 1, // 1-byte presence tag
            .@"enum" => 4, // 4-byte tag index
            .@"struct" => |st| blk: {
                var sum: usize = 0;
                for (st.field_types) |FT| {
                    sum += minWireBytes(FT, isHandleFn);
                }
                break :blk sum;
            },
            else => unreachable,
        };
    }
}

fn isBulkLittleEndianNumeric(comptime T: type) bool {
    if (builtin.cpu.arch.endian() != .little) return false;
    return switch (T) {
        u8, u16, u32, u64, i8, i16, i32, i64, f32, f64 => true,
        else => false,
    };
}

/// Validates that a Zig type is strictly cross-platform, acyclic, non-zero-sized
/// where required, and supported by the Zigris wire ABI.
pub fn validateWireType(comptime T: type, comptime isHandleFn: fn (type) bool, comptime allow_void: bool) void {
    validateWireTypeInner(T, isHandleFn, allow_void, &.{}, 0);
}

fn validateWireTypeInner(
    comptime T: type,
    comptime isHandleFn: fn (type) bool,
    comptime allow_void: bool,
    comptime visited: []const type,
    comptime depth: usize,
) void {
    if (depth > max_nesting_depth) {
        @compileError("Zigris wire type nesting exceeds maximum depth for '" ++ @typeName(T) ++ "'");
    }

    if (T == usize or T == isize or
        T == c_short or T == c_ushort or
        T == c_int or T == c_uint or
        T == c_long or T == c_ulong or
        T == c_longlong or T == c_ulonglong)
    {
        @compileError("Zigris wire ABI forbids platform-ambiguous integer type '" ++ @typeName(T) ++
            "'. Use an explicit fixed-width type (u8/u16/u32/u64/i8/i16/i32/i64) instead.");
    }

    if (isHandleFn(T)) return;

    switch (@typeInfo(T)) {
        .void => {
            if (!allow_void) {
                @compileError("Zigris wire ABI only allows `void` as a top-level return type, not inside fields or slices.");
            }
        },
        .bool => {},
        .int => |info| {
            if (info.bits != 8 and info.bits != 16 and info.bits != 32 and info.bits != 64) {
                @compileError("Zigris wire ABI only supports 8/16/32/64-bit integers, got '" ++ @typeName(T) ++ "'");
            }
        },
        .float => |info| {
            if (info.bits != 32 and info.bits != 64) {
                @compileError("Zigris wire ABI only supports f32 and f64, got '" ++ @typeName(T) ++ "'");
            }
        },
        .pointer => |ptr| {
            if (ptr.size != .slice) {
                @compileError("Zigris wire ABI forbids raw pointers ('" ++ @typeName(T) ++ "'). Use slices or Zigris Handle(T).");
            }
            if (ptr.sentinel() != null) {
                @compileError("Zigris wire ABI does not allow sentinel-terminated slices ('" ++ @typeName(T) ++ "'). Use []const u8 or []T.");
            }
            if (ptr.attrs.@"volatile" or ptr.attrs.@"allowzero") {
                @compileError("Zigris wire ABI forbids volatile/allowzero slices ('" ++ @typeName(T) ++ "').");
            }
            if (ptr.attrs.@"align") |a| {
                if (a != @alignOf(ptr.child)) {
                    @compileError("Zigris wire ABI forbids non-natural slice alignment in '" ++ @typeName(T) ++ "'.");
                }
            }
            validateWireTypeInner(ptr.child, isHandleFn, false, visited, depth + 1);
            if (minWireBytes(ptr.child, isHandleFn) == 0) {
                @compileError("Zigris wire ABI forbids zero-sized slice elements in '" ++ @typeName(T) ++ "'.");
            }
        },
        .optional => |opt| validateWireTypeInner(opt.child, isHandleFn, false, visited, depth + 1),
        .@"struct" => |st| {
            if (st.is_tuple) {
                @compileError("Zigris wire ABI forbids tuple structs ('" ++ @typeName(T) ++ "'). Use named structs.");
            }
            if (st.field_names.len == 0) {
                @compileError("Zigris wire ABI forbids empty zero-sized structs ('" ++ @typeName(T) ++ "').");
            }
            if (typeInList(T, visited)) {
                @compileError("Zigris wire ABI forbids recursive struct type '" ++ @typeName(T) ++ "'.");
            }
            const next_visited = visited ++ &[_]type{T};
            inline for (st.field_types, st.field_attrs) |FT, attrs| {
                if (attrs.@"comptime") {
                    @compileError("Zigris wire structs cannot contain comptime fields in '" ++ @typeName(T) ++ "'");
                }
                validateWireTypeInner(FT, isHandleFn, false, next_visited, depth + 1);
            }
        },
        .@"enum" => |en| {
            if (en.mode != .exhaustive) {
                @compileError("Zigris wire ABI requires exhaustive enums, got '" ++ @typeName(T) ++ "'");
            }
            if (en.field_names.len == 0) {
                @compileError("Zigris wire ABI forbids empty enums ('" ++ @typeName(T) ++ "').");
            }
        },
        else => {
            @compileError("Unsupported Zigris wire type: '" ++ @typeName(T) ++ "'");
        },
    }
}

pub fn decodeValue(
    comptime T: type,
    reader: *Reader,
    arena: std.mem.Allocator,
    comptime isHandleFn: fn (type) bool,
) !T {
    if (comptime isHandleFn(T)) {
        const id = try reader.readInt(u32);
        const gen = try reader.readInt(u32);
        return .{ .id = id, .generation = gen };
    }

    return switch (@typeInfo(T)) {
        .void => {},
        .bool => try reader.readBool(),
        .int => try reader.readInt(T),
        .float => try reader.readFloat(T),
        .pointer => |ptr| blk: {
            const count = try reader.readInt(u32);
            if (ptr.child == u8) {
                const raw = try reader.readBytes(count);
                if (ptr.attrs.@"const") {
                    // Zero-copy slice directly into the incoming request frame buffer
                    break :blk raw;
                } else {
                    const copy = try arena.alloc(u8, raw.len);
                    @memcpy(copy, raw);
                    break :blk copy;
                }
            } else {
                const min_elem = comptime minWireBytes(ptr.child, isHandleFn);
                if (count > max_slice_elements) return error.InvalidWireData;
                if (count > reader.remaining() / min_elem) return error.TruncatedWireData;
                const alloc_bytes = std.math.mul(usize, count, @sizeOf(ptr.child)) catch return error.FrameTooLarge;
                if (alloc_bytes > max_frame_bytes) return error.FrameTooLarge;

                const slice = try arena.alloc(ptr.child, count);
                if (comptime isBulkLittleEndianNumeric(ptr.child)) {
                    const raw = try reader.readBytes(alloc_bytes);
                    @memcpy(std.mem.sliceAsBytes(slice), raw);
                } else {
                    for (slice) |*elem| {
                        elem.* = try decodeValue(ptr.child, reader, arena, isHandleFn);
                    }
                }
                break :blk slice;
            }
        },
        .optional => |opt| blk: {
            const tag = try reader.readInt(u8);
            break :blk switch (tag) {
                0 => null,
                1 => try decodeValue(opt.child, reader, arena, isHandleFn),
                else => return error.InvalidWireData,
            };
        },
        .@"struct" => |st| blk: {
            var out: T = undefined;
            inline for (st.field_names, st.field_types) |fname, FT| {
                @field(out, fname) = try decodeValue(FT, reader, arena, isHandleFn);
            }
            break :blk out;
        },
        .@"enum" => |en| blk: {
            const idx = try reader.readInt(u32);
            inline for (en.field_names, 0..) |fname, i| {
                if (idx == i) break :blk @field(T, fname);
            }
            return error.InvalidWireData;
        },
        else => comptime unreachable,
    };
}

pub fn encodeValue(
    comptime T: type,
    val: T,
    writer: *BufferWriter,
    comptime isHandleFn: fn (type) bool,
) !void {
    if (comptime isHandleFn(T)) {
        try writer.writeInt(u32, val.id);
        try writer.writeInt(u32, val.generation);
        return;
    }

    switch (@typeInfo(T)) {
        .void => {},
        .bool => try writer.writeBool(val),
        .int => try writer.writeInt(T, val),
        .float => try writer.writeFloat(T, val),
        .pointer => |ptr| {
            if (val.len > std.math.maxInt(u32)) return error.FrameTooLarge;
            try writer.writeInt(u32, @intCast(val.len));
            if (ptr.child == u8) {
                try writer.writeSlice(val);
            } else if (comptime isBulkLittleEndianNumeric(ptr.child)) {
                try writer.writeSlice(std.mem.sliceAsBytes(val));
            } else {
                for (val) |elem| {
                    try encodeValue(ptr.child, elem, writer, isHandleFn);
                }
            }
        },
        .optional => |opt| {
            if (val) |inner| {
                try writer.writeInt(u8, 1);
                try encodeValue(opt.child, inner, writer, isHandleFn);
            } else {
                try writer.writeInt(u8, 0);
            }
        },
        .@"struct" => |st| {
            inline for (st.field_names, st.field_types) |fname, FT| {
                try encodeValue(FT, @field(val, fname), writer, isHandleFn);
            }
        },
        .@"enum" => |en| {
            inline for (en.field_names, 0..) |fname, i| {
                if (val == @field(T, fname)) {
                    try writer.writeInt(u32, @intCast(i));
                    return;
                }
            }
            unreachable;
        },
        else => comptime unreachable,
    }
}

pub fn pascalToSnakeComptime(comptime name: []const u8) []const u8 {
    comptime {
        var out: []const u8 = "";
        for (name, 0..) |c, i| {
            if (c >= 'A' and c <= 'Z') {
                if (i > 0) {
                    const prev = name[i - 1];
                    const next_lower = (i + 1 < name.len) and (name[i + 1] >= 'a' and name[i + 1] <= 'z');
                    if ((prev >= 'a' and prev <= 'z') or (prev >= '0' and prev <= '9') or next_lower) {
                        out = out ++ "_";
                    }
                }
                out = out ++ &[_]u8{c + 32};
            } else {
                out = out ++ &[_]u8{c};
            }
        }
        return out;
    }
}

pub fn pascalToSnakeBuf(name: []const u8, buf: []u8) []const u8 {
    var pos: usize = 0;
    for (name, 0..) |c, i| {
        if (pos + 2 >= buf.len) break;
        if (c >= 'A' and c <= 'Z') {
            if (i > 0) {
                const prev = name[i - 1];
                const next_lower = (i + 1 < name.len) and (name[i + 1] >= 'a' and name[i + 1] <= 'z');
                if ((prev >= 'a' and prev <= 'z') or (prev >= '0' and prev <= '9') or next_lower) {
                    buf[pos] = '_';
                    pos += 1;
                }
            }
            buf[pos] = c + 32;
            pos += 1;
        } else {
            buf[pos] = c;
            pos += 1;
        }
    }
    return buf[0..pos];
}

/// Strips module path prefix before any generic parameter list while preserving
/// distinct names for nested/generic types.
pub fn shortTypeName(comptime T: type) []const u8 {
    comptime {
        const full = @typeName(T);
        var last_dot: ?usize = null;
        var paren_depth: usize = 0;
        for (full, 0..) |c, i| {
            if (c == '(') {
                paren_depth += 1;
            } else if (c == ')' and paren_depth > 0) {
                paren_depth -= 1;
            } else if (c == '.' and paren_depth == 0) {
                last_dot = i;
            }
        }
        return if (last_dot) |idx| full[idx + 1 ..] else full;
    }
}

pub fn jsonEscapeComptime(comptime s: []const u8) []const u8 {
    comptime {
        var out: []const u8 = "\"";
        for (s) |c| {
            out = out ++ switch (c) {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                else => if (c < 0x20 or c == 0x7F)
                    std.fmt.comptimePrint("\\u{x:0>4}", .{c})
                else
                    &[_]u8{c},
            };
        }
        return out ++ "\"";
    }
}

pub fn comptimeTypeJson(comptime T: type, comptime isHandleFn: fn (type) bool, comptime handleInnerFn: fn (type) type) []const u8 {
    comptime {
        if (isHandleFn(T)) {
            return "{\"handle\":" ++ jsonEscapeComptime(shortTypeName(handleInnerFn(T))) ++ "}";
        }
        return switch (@typeInfo(T)) {
            .void => "\"void\"",
            .bool => "\"bool\"",
            .int => |info| blk: {
                const prefix = if (info.signedness == .signed) "i" else "u";
                break :blk "\"" ++ prefix ++ std.fmt.comptimePrint("{d}", .{info.bits}) ++ "\"";
            },
            .float => |info| "\"f" ++ std.fmt.comptimePrint("{d}", .{info.bits}) ++ "\"",
            .pointer => |ptr| if (ptr.child == u8)
                "\"bytes\""
            else
                "{\"list\":" ++ comptimeTypeJson(ptr.child, isHandleFn, handleInnerFn) ++ "}",
            .optional => |opt| "{\"optional\":" ++ comptimeTypeJson(opt.child, isHandleFn, handleInnerFn) ++ "}",
            .@"struct" => |st| blk: {
                var s: []const u8 = "{\"struct\":{\"fields\":[";
                for (st.field_names, st.field_types, 0..) |fname, FT, i| {
                    if (i > 0) s = s ++ ",";
                    s = s ++ "{\"name\":" ++ jsonEscapeComptime(fname) ++
                        ",\"type\":" ++ comptimeTypeJson(FT, isHandleFn, handleInnerFn) ++ "}";
                }
                break :blk s ++ "]}}";
            },
            .@"enum" => |en| blk: {
                var s: []const u8 = "{\"enum\":[";
                for (en.field_names, 0..) |fname, i| {
                    if (i > 0) s = s ++ ",";
                    s = s ++ jsonEscapeComptime(fname);
                }
                break :blk s ++ "]}";
            },
            else => unreachable,
        };
    }
}

pub fn writeAllFd(fd: std.posix.fd_t, data: []const u8) bool {
    var written: usize = 0;
    while (written < data.len) {
        const rc = std.c.write(fd, data.ptr + written, data.len - written);
        if (rc > 0) {
            written += @intCast(rc);
        } else if (rc == 0) {
            return false;
        } else {
            const e = std.posix.errno(rc);
            if (e == .INTR) continue;
            return false;
        }
    }
    return true;
}

/// Single-syscall scatter-gather write for static frames (header + payload).
pub fn writeFrameFd(fd: std.posix.fd_t, frame_type: FrameType, req_id: u32, payload: []const u8) bool {
    if (payload.len > max_frame_bytes) return false;
    var hdr = (FrameHeader{
        .frame_type = @intFromEnum(frame_type),
        .flags = 0,
        .req_id = req_id,
        .payload_len = @intCast(payload.len),
    }).encode();
    if (payload.len == 0) return writeAllFd(fd, &hdr);

    // Try a single writev first; handle any partial writes cleanly
    var iovs = [2]std.posix.iovec_const{
        .{ .base = &hdr, .len = hdr.len },
        .{ .base = payload.ptr, .len = payload.len },
    };
    const total = hdr.len + payload.len;
    var written: usize = 0;
    while (written < total) {
        const rc = if (written < hdr.len) blk: {
            iovs[0].base = @as([*]const u8, &hdr) + written;
            iovs[0].len = hdr.len - written;
            break :blk std.c.writev(fd, &iovs, 2);
        } else blk: {
            const poff = written - hdr.len;
            break :blk std.c.write(fd, payload.ptr + poff, payload.len - poff);
        };
        if (rc > 0) {
            written += @intCast(rc);
        } else if (rc == 0) {
            return false;
        } else {
            if (std.posix.errno(rc) == .INTR) continue;
            return false;
        }
    }
    return true;
}

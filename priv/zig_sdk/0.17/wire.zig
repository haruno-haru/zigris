const std = @import("std");
const builtin = @import("builtin");
const os = @import("os.zig");
const shm = @import("shm.zig");

pub const wire_proto_version: u16 = 1;
pub const header_size: usize = 12;
pub const max_frame_bytes: u32 = 64 * 1024 * 1024;
pub const max_slice_elements: u32 = 16 * 1024 * 1024;
pub const max_nesting_depth: usize = 32;
pub const auto_shm_threshold: usize = 64 * 1024;
pub const max_tensor_rank: usize = 8;

pub const Direction = enum {
    input,
    output,
};

pub const FrameType = enum(u8) {
    hello = 0x01,
    hello_ack = 0x02,
    call = 0x10,
    reply_ok = 0x11,
    reply_err = 0x12,
    drop_handle = 0x13,
    sys_describe = 0x20,
    sys_stats = 0x21,
    event = 0x30,
    callback_call = 0x31,
    callback_reply = 0x32,
    cancel = 0x33,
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

/// Cross-platform 64 KiB buffered handle reader (header + payload in 1 syscall).
pub const BufferedReader = struct {
    handle: os.IoHandle,
    buf: [65536]u8 = undefined,
    start: usize = 0,
    end: usize = 0,

    pub fn init(handle: os.IoHandle) BufferedReader {
        return .{ .handle = handle };
    }

    pub fn readExact(self: *BufferedReader, dest: []u8) !bool {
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

            const need = dest.len - offset;
            if (need >= self.buf.len / 2) {
                const rc = os.readSome(self.handle, dest[offset .. offset + need]);
                if (rc > 0) {
                    offset += @intCast(rc);
                } else if (rc == 0) {
                    if (offset == 0) return false;
                    return error.UnexpectedEof;
                } else {
                    return error.ReadFailed;
                }
            } else {
                self.start = 0;
                self.end = 0;
                const rc = os.readSome(self.handle, &self.buf);
                if (rc > 0) {
                    self.end = @intCast(rc);
                } else if (rc == 0) {
                    if (offset == 0) return false;
                    return error.UnexpectedEof;
                } else {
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

/// Single-syscall framed writer reserving the 12-byte header at offset 0.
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
        const cur = self.payloadLen();
        if (bytes.len > max_frame_bytes - cur) return error.FrameTooLarge;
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

    pub fn flushFrame(self: *BufferWriter, handle: os.IoHandle, frame_type: FrameType, req_id: u32) bool {
        const plen = self.payloadLen();
        if (plen > max_frame_bytes) return false;
        const hdr = (FrameHeader{
            .frame_type = @intFromEnum(frame_type),
            .flags = 0,
            .req_id = req_id,
            .payload_len = @intCast(plen),
        }).encode();
        @memcpy(self.buf.items[0..header_size], &hdr);
        return os.writeAll(handle, self.buf.items);
    }
};

pub fn isShmSlice(comptime T: type) bool {
    return T == shm.ShmSlice;
}

pub fn isShmOut(comptime T: type) bool {
    return T == shm.ShmOut;
}

pub fn isDmaBufFd(comptime T: type) bool {
    return T == shm.DmaBufFd;
}

pub fn isTensorElemType(comptime T: type) bool {
    return switch (T) {
        u8, u16, u32, u64, i8, i16, i32, i64, f16, f32, f64 => true,
        else => false,
    };
}

pub fn tensorDtypeName(comptime T: type) []const u8 {
    return switch (T) {
        u8 => "u8",
        u16 => "u16",
        u32 => "u32",
        u64 => "u64",
        i8 => "i8",
        i16 => "i16",
        i32 => "i32",
        i64 => "i64",
        f16 => "f16",
        f32 => "f32",
        f64 => "f64",
        else => unreachable,
    };
}

pub fn isTensorType(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct" => @hasDecl(T, "__zigris_tensor_marker") and T.__zigris_tensor_marker,
        else => false,
    };
}

/// Request-scoped tracker for mapped ShmSlice / transparent auto-SHM inputs,
/// incoming DMA-BUF fds, and allocated ShmOut memfds so every mapping and FD
/// is deterministically released even when a user function returns an error.
pub const ShmCleanupList = struct {
    slices: [16]shm.ShmSlice = undefined,
    slice_count: usize = 0,
    fds: [16]i32 = undefined,
    fd_count: usize = 0,
    outs: [16]shm.ShmOut = undefined,
    out_count: usize = 0,
    created_ids: [16]u32 = undefined,
    created_gens: [16]u32 = undefined,
    created_count: usize = 0,

    pub fn trackCreatedHandle(self: *ShmCleanupList, id: u32, gen: u32) void {
        if (self.created_count < self.created_ids.len) {
            self.created_ids[self.created_count] = id;
            self.created_gens[self.created_count] = gen;
            self.created_count += 1;
        }
    }

    pub fn rollbackHandles(self: *ShmCleanupList, handles: anytype) void {
        var i: usize = 0;
        while (i < self.created_count) : (i += 1) {
            handles.dropRaw(self.created_ids[i], self.created_gens[i]) catch {};
        }
        self.created_count = 0;
    }

    pub fn trackSlice(self: *ShmCleanupList, s: shm.ShmSlice) !void {
        if (self.slice_count >= self.slices.len) return error.TooManyShmBuffers;
        self.slices[self.slice_count] = s;
        self.slice_count += 1;
    }

    pub fn trackFd(self: *ShmCleanupList, fd: i32) !void {
        if (self.fd_count >= self.fds.len) return error.TooManyShmBuffers;
        self.fds[self.fd_count] = fd;
        self.fd_count += 1;
    }

    pub fn trackOut(self: *ShmCleanupList, out: shm.ShmOut) !void {
        if (out.fd < 0) return;
        if (self.out_count >= self.outs.len) return error.TooManyShmBuffers;
        self.outs[self.out_count] = out;
        self.out_count += 1;
    }

    pub fn consumeOut(self: *ShmCleanupList, fd: i32) bool {
        if (fd < 0) return true;
        var i: usize = 0;
        while (i < self.out_count) : (i += 1) {
            if (self.outs[i].fd == fd) {
                self.outs[i].fd = -1;
                self.outs[i].bytes = &.{};
                self.outs[i].len = 0;
                return true;
            }
        }
        return false;
    }

    pub fn releaseAll(self: *ShmCleanupList) void {
        var i: usize = 0;
        while (i < self.slice_count) : (i += 1) {
            shm.Sideband.releaseReadOnly(&self.slices[i]);
        }
        self.slice_count = 0;

        var j: usize = 0;
        while (j < self.fd_count) : (j += 1) {
            shm.Sideband.closeFd(self.fds[j]);
        }
        self.fd_count = 0;

        var k: usize = 0;
        while (k < self.out_count) : (k += 1) {
            shm.Sideband.releaseOutput(&self.outs[k]);
        }
        self.out_count = 0;
    }
};

pub fn typeInList(comptime T: type, comptime list: []const type) bool {
    inline for (list) |item| {
        if (item == T) return true;
    }
    return false;
}

pub fn isManagedResourcePtr(comptime T: type, comptime resource_types: []const type) bool {
    return switch (@typeInfo(T)) {
        .pointer => |ptr| ptr.size == .one and
            ptr.sentinel() == null and
            !ptr.attrs.@"volatile" and
            !ptr.attrs.@"allowzero" and
            typeInList(ptr.child, resource_types),
        else => false,
    };
}

pub fn isManagedMutableResourcePtr(comptime T: type, comptime resource_types: []const type) bool {
    return switch (@typeInfo(T)) {
        .pointer => |ptr| ptr.size == .one and
            !ptr.attrs.@"const" and
            ptr.sentinel() == null and
            !ptr.attrs.@"volatile" and
            !ptr.attrs.@"allowzero" and
            typeInList(ptr.child, resource_types),
        else => false,
    };
}

pub fn typeContainsShmInput(
    comptime T: type,
    comptime isHandleFn: fn (type) bool,
    comptime isResourceFn: fn (type) bool,
    comptime resource_types: []const type,
) bool {
    comptime {
        if (isHandleFn(T) or isResourceFn(T) or isManagedResourcePtr(T, resource_types)) return false;
        if (isShmSlice(T) or isDmaBufFd(T) or isTensorType(T)) return true;
        if (isShmOut(T)) return false;
        return switch (@typeInfo(T)) {
            .pointer => |ptr| ptr.child == u8 or
                typeContainsShmInput(ptr.child, isHandleFn, isResourceFn, resource_types),
            .optional => |opt| typeContainsShmInput(opt.child, isHandleFn, isResourceFn, resource_types),
            .@"struct" => |st| blk: {
                for (st.field_types) |FT| {
                    if (typeContainsShmInput(FT, isHandleFn, isResourceFn, resource_types)) break :blk true;
                }
                break :blk false;
            },
            else => false,
        };
    }
}

pub fn minWireBytes(
    comptime T: type,
    comptime isHandleFn: fn (type) bool,
    comptime isResourceFn: fn (type) bool,
    comptime resource_types: []const type,
) usize {
    comptime {
        if (isHandleFn(T) or isResourceFn(T) or isManagedResourcePtr(T, resource_types)) return 8;
        if (isShmSlice(T)) return 16; // tag: u64 + len: u64
        if (isShmOut(T)) return 5; // mode: u8 + len: u32
        if (isDmaBufFd(T)) return 8; // tag: u64
        if (isTensorType(T)) return 6; // rank: u8 + mode: u8 + byte_len: u32
        return switch (@typeInfo(T)) {
            .void => 0,
            .bool => 1,
            .int => |info| info.bits / 8,
            .float => |info| info.bits / 8,
            .pointer => |ptr| if (ptr.child == u8) 5 else 4,
            .optional => 1,
            .@"enum" => 4,
            .@"struct" => |st| blk: {
                var sum: usize = 0;
                for (st.field_types) |FT| {
                    sum += minWireBytes(FT, isHandleFn, isResourceFn, resource_types);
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

pub fn validateWireType(
    comptime T: type,
    comptime isHandleFn: fn (type) bool,
    comptime isResourceFn: fn (type) bool,
    comptime resource_types: []const type,
    comptime dir: Direction,
    comptime allow_void: bool,
    comptime allow_shm: bool,
) void {
    validateWireTypeInner(T, isHandleFn, isResourceFn, resource_types, dir, allow_void, allow_shm, &.{}, 0);
}

fn validateWireTypeInner(
    comptime T: type,
    comptime isHandleFn: fn (type) bool,
    comptime isResourceFn: fn (type) bool,
    comptime resource_types: []const type,
    comptime dir: Direction,
    comptime allow_void: bool,
    comptime allow_shm: bool,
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

    if (isResourceFn(T)) {
        if (dir != .output) {
            @compileError("Zigris `Resource(T)` is an output ownership wrapper; accept `*T` or `*const T` (or `Handle(T)`) in input parameters.");
        }
        return;
    }

    if (isManagedResourcePtr(T, resource_types)) {
        if (dir != .input) {
            @compileError("Zigris cannot return raw pointer '" ++ @typeName(T) ++ "'. Return `zigris.Resource(T)` (via `zigris.own(...)`) or `zigris.Handle(T)`.");
        }
        return;
    }

    if (isShmSlice(T)) {
        if (!allow_shm or dir != .input) {
            @compileError("Zigris `ShmSlice` is only valid as an RPC input parameter (use `ShmOut` or `[]u8` for zero-copy returns).");
        }
        return;
    }

    if (isShmOut(T)) {
        if (!allow_shm or dir != .output) {
            @compileError("Zigris `ShmOut` is only valid as an RPC return type (use `ShmSlice` or `[]const u8` for zero-copy inputs).");
        }
        return;
    }

    if (isDmaBufFd(T)) {
        if (!allow_shm or dir != .input) {
            @compileError("Zigris `DmaBufFd` is only valid as an RPC input parameter.");
        }
        return;
    }

    if (isTensorType(T)) {
        if (comptime builtin.cpu.arch.endian() != .little) {
            @compileError("Zigris `Tensor(T)` currently requires a little-endian target architecture.");
        }
        if (!isTensorElemType(T.ElemType)) {
            @compileError("Unsupported Zigris Tensor element type: '" ++ @typeName(T.ElemType) ++ "'");
        }
        return;
    }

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
                @compileError("Zigris wire ABI forbids raw pointers ('" ++ @typeName(T) ++ "'). Use slices, `zigris.Resource(T)`, or `zigris.Handle(T)`.");
            }
            if (ptr.sentinel() != null) {
                @compileError("Zigris wire ABI does not allow sentinel-terminated slices ('" ++ @typeName(T) ++ "').");
            }
            if (ptr.attrs.@"volatile" or ptr.attrs.@"allowzero") {
                @compileError("Zigris wire ABI forbids volatile/allowzero slices ('" ++ @typeName(T) ++ "').");
            }
            if (ptr.attrs.@"align") |a| {
                if (a != @alignOf(ptr.child)) {
                    @compileError("Zigris wire ABI forbids non-natural slice alignment in '" ++ @typeName(T) ++ "'.");
                }
            }
            validateWireTypeInner(ptr.child, isHandleFn, isResourceFn, resource_types, dir, false, allow_shm, visited, depth + 1);
            if (minWireBytes(ptr.child, isHandleFn, isResourceFn, resource_types) == 0) {
                @compileError("Zigris wire ABI forbids zero-sized slice elements in '" ++ @typeName(T) ++ "'.");
            }
        },
        .optional => |opt| validateWireTypeInner(opt.child, isHandleFn, isResourceFn, resource_types, dir, false, allow_shm, visited, depth + 1),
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
                validateWireTypeInner(FT, isHandleFn, isResourceFn, resource_types, dir, false, allow_shm, next_visited, depth + 1);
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
    shm_cleanup: ?*ShmCleanupList,
    handles: anytype,
    comptime isHandleFn: fn (type) bool,
    comptime isResourceFn: fn (type) bool,
    comptime resource_types: []const type,
) !T {
    if (comptime isHandleFn(T)) {
        const id = try reader.readInt(u32);
        const gen = try reader.readInt(u32);
        return .{ .id = id, .generation = gen };
    }
    if (comptime isManagedResourcePtr(T, resource_types)) {
        const Child = @typeInfo(T).pointer.child;
        const id = try reader.readInt(u32);
        const gen = try reader.readInt(u32);
        const ptr = try handles.getRaw(Child, id, gen);
        return ptr;
    }
    if (comptime isShmSlice(T)) {
        const expected_tag = try reader.readInt(u64);
        const byte_len = try reader.readInt(u64);
        if (byte_len > shm.max_shm_bytes) return error.FrameTooLarge;
        const got = try shm.Sideband.recvFd();
        if (got.tag != expected_tag) {
            shm.Sideband.closeFd(got.fd);
            return error.FdRecvFailed;
        }
        var mapped = shm.Sideband.mapReadOnly(got.fd, @intCast(byte_len)) catch |err| {
            shm.Sideband.closeFd(got.fd);
            return err;
        };
        if (shm_cleanup) |cl| {
            cl.trackSlice(mapped) catch |err| {
                shm.Sideband.releaseReadOnly(&mapped);
                return err;
            };
        }
        return mapped;
    }
    if (comptime isDmaBufFd(T)) {
        const expected_tag = try reader.readInt(u64);
        const got = try shm.Sideband.recvFd();
        if (got.tag != expected_tag) {
            shm.Sideband.closeFd(got.fd);
            return error.FdRecvFailed;
        }
        if (shm_cleanup) |cl| {
            cl.trackFd(got.fd) catch |err| {
                shm.Sideband.closeFd(got.fd);
                return err;
            };
        }
        return .{ .fd = got.fd };
    }
    if (comptime isTensorType(T)) {
        const Elem = T.ElemType;
        const rank = try reader.readInt(u8);
        if (rank > max_tensor_rank) return error.InvalidWireData;

        var dims: [max_tensor_rank]u64 = @splat(0);
        var elem_count: usize = 1;
        var i: usize = 0;
        while (i < rank) : (i += 1) {
            const d = try reader.readInt(u64);
            dims[i] = d;
            const d_usize = std.math.cast(usize, d) orelse return error.InvalidWireData;
            elem_count = std.math.mul(usize, elem_count, d_usize) catch return error.InvalidWireData;
        }
        const expected_bytes = std.math.mul(usize, elem_count, @sizeOf(Elem)) catch return error.FrameTooLarge;

        const mode = try reader.readInt(u8);
        if (mode == 0) {
            const byte_len = try reader.readInt(u32);
            if (byte_len != expected_bytes) return error.InvalidWireData;
            const raw = try reader.readBytes(byte_len);
            if (elem_count == 0) {
                return .{ .data = &.{}, .dims = dims, .rank = rank };
            }
            if (comptime @alignOf(Elem) == 1) {
                return .{
                    .data = @as([*]const Elem, @ptrCast(raw.ptr))[0..elem_count],
                    .dims = dims,
                    .rank = rank,
                };
            } else {
                const aligned = try arena.alloc(Elem, elem_count);
                @memcpy(std.mem.sliceAsBytes(aligned), raw);
                return .{ .data = aligned, .dims = dims, .rank = rank };
            }
        } else if (mode == 1) {
            const expected_tag = try reader.readInt(u64);
            const byte_len = try reader.readInt(u64);
            if (byte_len > shm.max_shm_bytes or byte_len != expected_bytes) return error.FdRecvFailed;
            const got = try shm.Sideband.recvFd();
            if (got.tag != expected_tag) {
                shm.Sideband.closeFd(got.fd);
                return error.FdRecvFailed;
            }
            var mapped = shm.Sideband.mapReadOnly(got.fd, @intCast(byte_len)) catch |err| {
                shm.Sideband.closeFd(got.fd);
                return err;
            };
            if (shm_cleanup) |cl| {
                cl.trackSlice(mapped) catch |err| {
                    shm.Sideband.releaseReadOnly(&mapped);
                    return err;
                };
            }
            if (elem_count == 0) {
                return .{ .data = &.{}, .dims = dims, .rank = rank };
            }
            if (@intFromPtr(mapped.bytes.ptr) % @alignOf(Elem) != 0) {
                return error.InvalidWireData;
            }
            return .{
                .data = @as([*]const Elem, @ptrCast(@alignCast(mapped.bytes.ptr)))[0..elem_count],
                .dims = dims,
                .rank = rank,
            };
        } else {
            return error.InvalidWireData;
        }
    }

    return switch (@typeInfo(T)) {
        .void => {},
        .bool => try reader.readBool(),
        .int => try reader.readInt(T),
        .float => try reader.readFloat(T),
        .pointer => |ptr| blk: {
            if (ptr.child == u8) {
                const mode = try reader.readInt(u8);
                if (mode == 0) {
                    // Inline bytes (fast path for < 64 KiB or stdio-only sessions)
                    const count = try reader.readInt(u32);
                    const raw = try reader.readBytes(count);
                    if (ptr.attrs.@"const") {
                        break :blk raw;
                    } else {
                        const copy = try arena.alloc(u8, raw.len);
                        @memcpy(copy, raw);
                        break :blk copy;
                    }
                } else if (mode == 1) {
                    // Transparent auto-SHM zero-copy (for >= 64 KiB binaries or ShmBuf passed to []const u8)
                    const expected_tag = try reader.readInt(u64);
                    const byte_len = try reader.readInt(u64);
                    if (byte_len > shm.max_shm_bytes) return error.FrameTooLarge;
                    const got = try shm.Sideband.recvFd();
                    if (got.tag != expected_tag) {
                        shm.Sideband.closeFd(got.fd);
                        return error.FdRecvFailed;
                    }
                    var mapped = shm.Sideband.mapReadOnly(got.fd, @intCast(byte_len)) catch |err| {
                        shm.Sideband.closeFd(got.fd);
                        return err;
                    };
                    if (shm_cleanup) |cl| {
                        cl.trackSlice(mapped) catch |err| {
                            shm.Sideband.releaseReadOnly(&mapped);
                            return err;
                        };
                    }
                    if (ptr.attrs.@"const") {
                        break :blk mapped.bytes;
                    } else {
                        const copy = try arena.alloc(u8, mapped.bytes.len);
                        @memcpy(copy, mapped.bytes);
                        break :blk copy;
                    }
                } else {
                    return error.InvalidWireData;
                }
            } else {
                const count = try reader.readInt(u32);
                const min_elem = comptime minWireBytes(ptr.child, isHandleFn, isResourceFn, resource_types);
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
                        elem.* = try decodeValue(
                            ptr.child,
                            reader,
                            arena,
                            shm_cleanup,
                            handles,
                            isHandleFn,
                            isResourceFn,
                            resource_types,
                        );
                    }
                }
                break :blk slice;
            }
        },
        .optional => |opt| blk: {
            const tag = try reader.readInt(u8);
            break :blk switch (tag) {
                0 => null,
                1 => try decodeValue(
                    opt.child,
                    reader,
                    arena,
                    shm_cleanup,
                    handles,
                    isHandleFn,
                    isResourceFn,
                    resource_types,
                ),
                else => return error.InvalidWireData,
            };
        },
        .@"struct" => |st| blk: {
            var out: T = undefined;
            inline for (st.field_names, st.field_types) |fname, FT| {
                @field(out, fname) = try decodeValue(
                    FT,
                    reader,
                    arena,
                    shm_cleanup,
                    handles,
                    isHandleFn,
                    isResourceFn,
                    resource_types,
                );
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
    req_id: u32,
    shm_out_seq: *u64,
    shm_cleanup: ?*ShmCleanupList,
    handles: anytype,
    arena: std.mem.Allocator,
    sent_sideband: *bool,
    comptime isHandleFn: fn (type) bool,
    comptime isResourceFn: fn (type) bool,
) !void {
    if (comptime isHandleFn(T)) {
        try writer.writeInt(u32, val.id);
        try writer.writeInt(u32, val.generation);
        return;
    }
    if (comptime isResourceFn(T)) {
        const Inner = T.InnerType;
        const handle = try handles.create(Inner, val.value);
        if (shm_cleanup) |cl| cl.trackCreatedHandle(handle.id, handle.generation);
        try writer.writeInt(u32, handle.id);
        try writer.writeInt(u32, handle.generation);
        return;
    }
    if (comptime isShmOut(T)) {
        var mutable = val;
        if (shm_cleanup) |cl| {
            if (mutable.fd >= 0 and !cl.consumeOut(mutable.fd)) {
                return error.InvalidShmOut;
            }
        }
        shm_out_seq.* +%= 1;
        if (shm_out_seq.* == 0) shm_out_seq.* = 1;
        const tag: u64 = (@as(u64, req_id) << 32) | @as(u64, @truncate(shm_out_seq.*));
        if (try shm.Sideband.sealAndSendOutput(&mutable, tag)) {
            sent_sideband.* = true;
            try writer.writeInt(u8, 1);
            try writer.writeInt(u64, tag);
            try writer.writeInt(u64, @intCast(mutable.len));
        } else {
            try writer.writeInt(u8, 0);
            if (mutable.bytes.len > std.math.maxInt(u32)) return error.FrameTooLarge;
            try writer.writeInt(u32, @intCast(mutable.bytes.len));
            try writer.writeSlice(mutable.bytes);
        }
        return;
    }
    if (comptime isTensorType(T)) {
        if (val.rank > max_tensor_rank) return error.InvalidTensorShape;
        var elem_count: usize = 1;
        var i: usize = 0;
        while (i < val.rank) : (i += 1) {
            const d_usize = std.math.cast(usize, val.dims[i]) orelse return error.InvalidTensorShape;
            elem_count = std.math.mul(usize, elem_count, d_usize) catch return error.InvalidTensorShape;
        }
        if (elem_count != val.data.len) return error.InvalidTensorShape;

        try writer.writeInt(u8, val.rank);
        i = 0;
        while (i < val.rank) : (i += 1) {
            try writer.writeInt(u64, val.dims[i]);
        }

        const raw_bytes = std.mem.sliceAsBytes(val.data);
        if (builtin.os.tag == .linux and raw_bytes.len >= auto_shm_threshold and shm.Sideband.isConnected()) {
            if (shm.Sideband.allocOutput(raw_bytes.len, arena)) |allocated| {
                var mutable = allocated;
                if (mutable.fd >= 0) {
                    @memcpy(mutable.bytes, raw_bytes);
                    shm_out_seq.* +%= 1;
                    if (shm_out_seq.* == 0) shm_out_seq.* = 1;
                    const tag: u64 = (@as(u64, req_id) << 32) | @as(u64, @truncate(shm_out_seq.*));
                    if (try shm.Sideband.sealAndSendOutput(&mutable, tag)) {
                        sent_sideband.* = true;
                        try writer.writeInt(u8, 1);
                        try writer.writeInt(u64, tag);
                        try writer.writeInt(u64, @intCast(raw_bytes.len));
                        return;
                    }
                }
            } else |_| {}
        }

        if (raw_bytes.len > std.math.maxInt(u32)) return error.FrameTooLarge;
        try writer.writeInt(u8, 0);
        try writer.writeInt(u32, @intCast(raw_bytes.len));
        try writer.writeSlice(raw_bytes);
        return;
    }

    switch (@typeInfo(T)) {
        .void => {},
        .bool => try writer.writeBool(val),
        .int => try writer.writeInt(T, val),
        .float => try writer.writeFloat(T, val),
        .pointer => |ptr| {
            if (ptr.child == u8) {
                // Transparent auto-SHM zero-copy return on Linux for >= 64 KiB byte slices
                if (builtin.os.tag == .linux and val.len >= auto_shm_threshold and shm.Sideband.isConnected()) {
                    if (shm.Sideband.allocOutput(val.len, arena)) |allocated| {
                        var mutable = allocated;
                        if (mutable.fd >= 0) {
                            @memcpy(mutable.bytes, val);
                            shm_out_seq.* +%= 1;
                            if (shm_out_seq.* == 0) shm_out_seq.* = 1;
                            const tag: u64 = (@as(u64, req_id) << 32) | @as(u64, @truncate(shm_out_seq.*));
                            if (try shm.Sideband.sealAndSendOutput(&mutable, tag)) {
                                sent_sideband.* = true;
                                try writer.writeInt(u8, 1);
                                try writer.writeInt(u64, tag);
                                try writer.writeInt(u64, @intCast(val.len));
                                return;
                            }
                        }
                    } else |_| {}
                }
                // Inline bytes (mode 0)
                if (val.len > std.math.maxInt(u32)) return error.FrameTooLarge;
                try writer.writeInt(u8, 0);
                try writer.writeInt(u32, @intCast(val.len));
                try writer.writeSlice(val);
            } else {
                if (val.len > std.math.maxInt(u32)) return error.FrameTooLarge;
                try writer.writeInt(u32, @intCast(val.len));
                if (comptime isBulkLittleEndianNumeric(ptr.child)) {
                    try writer.writeSlice(std.mem.sliceAsBytes(val));
                } else {
                    for (val) |elem| {
                        try encodeValue(
                            ptr.child,
                            elem,
                            writer,
                            req_id,
                            shm_out_seq,
                            shm_cleanup,
                            handles,
                            arena,
                            sent_sideband,
                            isHandleFn,
                            isResourceFn,
                        );
                    }
                }
            }
        },
        .optional => |opt| {
            if (val) |inner| {
                try writer.writeInt(u8, 1);
                try encodeValue(
                    opt.child,
                    inner,
                    writer,
                    req_id,
                    shm_out_seq,
                    shm_cleanup,
                    handles,
                    arena,
                    sent_sideband,
                    isHandleFn,
                    isResourceFn,
                );
            } else {
                try writer.writeInt(u8, 0);
            }
        },
        .@"struct" => |st| {
            inline for (st.field_names, st.field_types) |fname, FT| {
                try encodeValue(
                    FT,
                    @field(val, fname),
                    writer,
                    req_id,
                    shm_out_seq,
                    shm_cleanup,
                    handles,
                    arena,
                    sent_sideband,
                    isHandleFn,
                    isResourceFn,
                );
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

pub fn comptimeTypeJson(
    comptime T: type,
    comptime isHandleFn: fn (type) bool,
    comptime isResourceFn: fn (type) bool,
    comptime handleInnerFn: fn (type) type,
    comptime resource_types: []const type,
) []const u8 {
    comptime {
        if (isHandleFn(T) or isResourceFn(T)) {
            return "{\"handle\":" ++ jsonEscapeComptime(shortTypeName(handleInnerFn(T))) ++ "}";
        }
        if (isManagedResourcePtr(T, resource_types)) {
            return "{\"handle\":" ++ jsonEscapeComptime(shortTypeName(@typeInfo(T).pointer.child)) ++ "}";
        }
        if (isShmSlice(T)) return "\"shm_slice\"";
        if (isShmOut(T)) return "\"shm_out\"";
        if (isDmaBufFd(T)) return "\"dmabuf_fd\"";
        if (isTensorType(T)) return "{\"tensor\":" ++ jsonEscapeComptime(tensorDtypeName(T.ElemType)) ++ "}";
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
                "{\"list\":" ++ comptimeTypeJson(ptr.child, isHandleFn, isResourceFn, handleInnerFn, resource_types) ++ "}",
            .optional => |opt| "{\"optional\":" ++ comptimeTypeJson(opt.child, isHandleFn, isResourceFn, handleInnerFn, resource_types) ++ "}",
            .@"struct" => |st| blk: {
                var s: []const u8 = "{\"struct\":{\"fields\":[";
                for (st.field_names, st.field_types, 0..) |fname, FT, i| {
                    if (i > 0) s = s ++ ",";
                    s = s ++ "{\"name\":" ++ jsonEscapeComptime(fname) ++
                        ",\"type\":" ++ comptimeTypeJson(FT, isHandleFn, isResourceFn, handleInnerFn, resource_types) ++ "}";
                }
                break :blk s ++ "],\"name\":" ++ jsonEscapeComptime(shortTypeName(T)) ++ "}}";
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

pub fn writeFrameHandleFlags(handle: os.IoHandle, frame_type: FrameType, flags: u8, req_id: u32, payload: []const u8) bool {
    if (payload.len > max_frame_bytes) return false;
    const hdr = (FrameHeader{
        .frame_type = @intFromEnum(frame_type),
        .flags = flags,
        .req_id = req_id,
        .payload_len = @intCast(payload.len),
    }).encode();
    return os.writeScatter(handle, &hdr, payload);
}

pub fn writeFrameHandle(handle: os.IoHandle, frame_type: FrameType, req_id: u32, payload: []const u8) bool {
    return writeFrameHandleFlags(handle, frame_type, 0, req_id, payload);
}

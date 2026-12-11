const std = @import("std");
const builtin = @import("builtin");
const build_meta = @import("build_meta");
pub const os = @import("os.zig");
pub const wire = @import("wire.zig");
pub const crash = @import("crash.zig");
pub const sandbox = @import("sandbox.zig");
pub const shm = @import("shm.zig");

pub const ShmSlice = shm.ShmSlice;
pub const ShmOut = shm.ShmOut;
pub const DmaBufFd = shm.DmaBufFd;

/// Security policy declared by a Zigris worker module.
/// Defaults to `Policy.pure` (deny-by-default) when omitted by user code.
pub const Policy = struct {
    pub const Base = enum { pure, unrestricted };
    pub const Access = enum { ro, rw };
    pub const NetAction = enum { connect, bind };
    pub const IpcFeature = enum { shm, dmabuf, callback, emit };

    pub const Grant = union(enum) {
        fs: struct { Access, []const u8 },
        dev: struct { Access, []const u8 },
        net: struct { NetAction, []const u8 },
        ipc: IpcFeature,
        custom: struct { []const u8, []const u8 },
    };

    base: Base = .pure,
    grants: []const Grant = &.{},

    pub const pure: Policy = .{ .base = .pure, .grants = &.{} };
    pub const unrestricted: Policy = .{ .base = .unrestricted, .grants = &.{} };
};

pub fn Handle(comptime T: type) type {
    return struct {
        pub const __zigris_handle_marker = true;
        pub const InnerType = T;

        id: u32,
        generation: u32,
    };
}

/// Ownership wrapper for returning a managed stateful resource from a Zig function
/// without requiring `*zigris.Ctx`. Return via `zigris.own(MyState{ ... })` and accept
/// `*MyState` or `*const MyState` directly in subsequent functions.
pub fn Resource(comptime T: type) type {
    return struct {
        pub const __zigris_resource_marker = true;
        pub const InnerType = T;

        value: T,
    };
}

/// Wraps a value into a managed `Resource(T)` automatically tracked in `HandleTable`.
pub fn own(value: anytype) Resource(@TypeOf(value)) {
    return .{ .value = value };
}

fn SliceElem(comptime S: type) type {
    return switch (@typeInfo(S)) {
        .pointer => |p| if (p.size == .slice)
            p.child
        else
            @compileError("zigris.tensor expects a slice, got " ++ @typeName(S)),
        else => @compileError("zigris.tensor expects a slice, got " ++ @typeName(S)),
    };
}

/// Contiguous, naturally aligned N-dimensional tensor view for zero-copy Nx interop.
/// Inputs received from Elixir/Nx expose read-only `data: []const T` (page-aligned when
/// transferred via >= 64 KiB auto-SHM, safe for `@Vector` SIMD loads).
pub fn Tensor(comptime T: type) type {
    comptime {
        if (!wire.isTensorElemType(T)) {
            @compileError("zigris.Tensor(T) only supports u8/u16/u32/u64/i8/i16/i32/i64/f16/f32/f64, got " ++ @typeName(T));
        }
    }

    return struct {
        const Self = @This();
        pub const __zigris_tensor_marker = true;
        pub const ElemType = T;

        data: []const T,
        dims: [wire.max_tensor_rank]u64 = @splat(0),
        rank: u8 = 0,

        pub fn shape(self: *const Self) []const u64 {
            return self.dims[0..self.rank];
        }

        pub fn len(self: *const Self) usize {
            return self.data.len;
        }

        pub fn dim(self: *const Self, axis: usize) u64 {
            return self.dims[axis];
        }

        pub fn fromSlice(buf: []const T, new_shape: []const u64) !Self {
            if (new_shape.len > wire.max_tensor_rank) return error.InvalidTensorShape;
            var total: usize = 1;
            var dims_arr: [wire.max_tensor_rank]u64 = @splat(0);
            for (new_shape, 0..) |d, i| {
                dims_arr[i] = d;
                const d_usize = std.math.cast(usize, d) orelse return error.InvalidTensorShape;
                total = std.math.mul(usize, total, d_usize) catch return error.InvalidTensorShape;
            }
            if (total != buf.len) return error.InvalidTensorShape;
            return .{
                .data = buf,
                .dims = dims_arr,
                .rank = @intCast(new_shape.len),
            };
        }

        /// Returns a new `Tensor` wrapping `buf` with the exact same shape as `self`.
        pub fn like(self: *const Self, buf: anytype) !Tensor(SliceElem(@TypeOf(buf))) {
            return Tensor(SliceElem(@TypeOf(buf))).fromSlice(buf, self.shape());
        }
    };
}

/// Wraps a contiguous numeric slice and shape dimensions into a `zigris.Tensor(T)`.
pub fn tensor(data: anytype, new_shape: []const u64) !Tensor(SliceElem(@TypeOf(data))) {
    return Tensor(SliceElem(@TypeOf(data))).fromSlice(data, new_shape);
}

/// Wraps a contiguous numeric slice into a `zigris.Tensor(T)` matching another tensor's shape.
pub fn tensorLike(data: anytype, other: anytype) !Tensor(SliceElem(@TypeOf(data))) {
    return Tensor(SliceElem(@TypeOf(data))).fromSlice(data, other.shape());
}

pub fn isHandleType(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct" => @hasDecl(T, "__zigris_handle_marker") and T.__zigris_handle_marker,
        else => false,
    };
}

pub fn isResourceType(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct" => @hasDecl(T, "__zigris_resource_marker") and T.__zigris_resource_marker,
        else => false,
    };
}

pub fn handleInnerType(comptime T: type) type {
    return T.InnerType;
}

/// O(1) free-list generational handle table managing stateful user objects with
/// type checking and deterministic `deinit()` cleanup on drop or shutdown.
pub const HandleTable = struct {
    const Entry = struct {
        active: bool = false,
        generation: u32 = 1,
        next_free: ?u32 = null,
        type_id: usize = 0,
        ptr: ?*anyopaque = null,
        deinit_fn: ?*const fn (std.mem.Allocator, *anyopaque) void = null,
    };

    allocator: std.mem.Allocator,
    entries: std.ArrayList(Entry),
    free_head: ?u32 = null,
    active_count: u32 = 0,

    pub fn init(allocator: std.mem.Allocator) HandleTable {
        return .{
            .allocator = allocator,
            .entries = .empty,
        };
    }

    pub fn deinit(self: *HandleTable) void {
        for (self.entries.items) |*e| {
            if (e.active) {
                const dfn = e.deinit_fn;
                const p = e.ptr;
                e.active = false;
                e.ptr = null;
                e.deinit_fn = null;
                if (dfn) |fn_ptr| {
                    if (p) |raw| fn_ptr(self.allocator, raw);
                }
            }
        }
        self.entries.deinit(self.allocator);
        self.free_head = null;
        self.active_count = 0;
    }

    fn typeId(comptime T: type) usize {
        const Holder = struct {
            const Tag = T;
            var token: u8 = 0;
        };
        _ = Holder.Tag;
        return @intFromPtr(&Holder.token);
    }

    fn hasDeinit(comptime T: type) bool {
        return switch (@typeInfo(T)) {
            .@"struct", .@"union", .@"enum", .@"opaque" => @hasDecl(T, "deinit"),
            else => false,
        };
    }

    fn destroyTyped(comptime T: type) *const fn (std.mem.Allocator, *anyopaque) void {
        return struct {
            fn call(alloc: std.mem.Allocator, raw: *anyopaque) void {
                const typed: *T = @ptrCast(@alignCast(raw));
                if (comptime hasDeinit(T)) {
                    const FnInfo = @typeInfo(@TypeOf(T.deinit)).@"fn";
                    if (comptime FnInfo.param_types.len == 2 and FnInfo.param_types[1] == std.mem.Allocator) {
                        typed.deinit(alloc);
                    } else if (comptime FnInfo.param_types.len == 1) {
                        typed.deinit();
                    } else {
                        @compileError("Zigris Handle `deinit` must accept `(self: *T)` or `(self: *T, allocator: std.mem.Allocator)`");
                    }
                }
                alloc.destroy(typed);
            }
        }.call;
    }

    pub fn create(self: *HandleTable, comptime T: type, value: T) !Handle(T) {
        const boxed = try self.allocator.create(T);
        errdefer self.allocator.destroy(boxed);
        boxed.* = value;

        const tid = typeId(T);
        const dfn = destroyTyped(T);

        if (self.free_head) |idx| {
            const e = &self.entries.items[idx];
            self.free_head = e.next_free;
            e.next_free = null;
            e.active = true;
            e.type_id = tid;
            e.ptr = boxed;
            e.deinit_fn = dfn;
            self.active_count += 1;
            return .{ .id = idx, .generation = e.generation };
        }

        const new_id: u32 = @intCast(self.entries.items.len);
        try self.entries.append(self.allocator, .{
            .active = true,
            .generation = 1,
            .next_free = null,
            .type_id = tid,
            .ptr = boxed,
            .deinit_fn = dfn,
        });
        self.active_count += 1;
        return .{ .id = new_id, .generation = 1 };
    }

    pub fn get(self: *HandleTable, comptime T: type, handle: Handle(T)) !*T {
        return self.getRaw(T, handle.id, handle.generation);
    }

    pub fn getRaw(self: *HandleTable, comptime T: type, id: u32, generation: u32) !*T {
        if (id >= self.entries.items.len) return error.StaleHandle;
        const e = &self.entries.items[id];
        if (!e.active or e.generation != generation) return error.StaleHandle;
        if (e.type_id != typeId(T)) return error.InvalidHandleType;
        return @ptrCast(@alignCast(e.ptr.?));
    }

    pub fn dropTyped(self: *HandleTable, comptime T: type, handle: Handle(T)) !void {
        if (handle.id >= self.entries.items.len) return error.StaleHandle;
        const e = &self.entries.items[handle.id];
        if (!e.active or e.generation != handle.generation) return error.StaleHandle;
        if (e.type_id != typeId(T)) return error.InvalidHandleType;
        try self.dropRaw(handle.id, handle.generation);
    }

    pub fn dropRaw(self: *HandleTable, id: u32, generation: u32) !void {
        if (id >= self.entries.items.len) return error.StaleHandle;
        const e = &self.entries.items[id];
        if (!e.active or e.generation != generation) return error.StaleHandle;
        const dfn = e.deinit_fn;
        const p = e.ptr;

        // Clear entry state BEFORE invoking user deinit to prevent double-free on re-entry
        e.active = false;
        e.ptr = null;
        e.deinit_fn = null;
        e.generation +%= 1;
        if (e.generation == 0) e.generation = 1;
        e.next_free = self.free_head;
        self.free_head = id;
        self.active_count -= 1;

        if (dfn) |fn_ptr| {
            if (p) |raw| fn_ptr(self.allocator, raw);
        }
    }
};

/// Bounded FIFO buffer storing frames arriving while suspended inside `ctx.callElixir`
/// so pipelined `DROP_HANDLE`, `SYS_*`, or `CALL` frames are never silently dropped.
const DeferredFrame = struct {
    hdr: wire.FrameHeader,
    body: []u8,
};

const DeferredQueue = struct {
    const max_queued: usize = 64;

    allocator: std.mem.Allocator,
    items: std.ArrayList(DeferredFrame),

    fn init(allocator: std.mem.Allocator) DeferredQueue {
        return .{ .allocator = allocator, .items = .empty };
    }

    fn deinit(self: *DeferredQueue) void {
        for (self.items.items) |f| {
            if (f.body.len > 0) self.allocator.free(f.body);
        }
        self.items.deinit(self.allocator);
    }

    fn push(self: *DeferredQueue, hdr: wire.FrameHeader, body: []const u8) !void {
        if (self.items.items.len >= max_queued) return error.FrameQueueOverflow;
        const owned: []u8 = if (body.len > 0) try self.allocator.dupe(u8, body) else @constCast(&[_]u8{});
        errdefer if (owned.len > 0) self.allocator.free(owned);
        try self.items.append(self.allocator, .{ .hdr = hdr, .body = owned });
    }

    fn popFront(self: *DeferredQueue) ?DeferredFrame {
        if (self.items.items.len == 0) return null;
        return self.items.orderedRemove(0);
    }
};

/// Per-request context optionally accepted as parameter 0 by exported Zigris functions
/// that need streaming events (`emit`), reverse callbacks (`callElixir`), or explicit `ShmOut`.
pub const Ctx = struct {
    arena: std.mem.Allocator,
    allocator: std.mem.Allocator,
    handles: *HandleTable,
    req_id: u32,
    fd_reader: *wire.BufferedReader,
    cb_seq: *u32,
    deferred_frames: *DeferredQueue,
    shm_cleanup: *wire.ShmCleanupList,
    cancelled: bool = false,

    pub fn newHandle(self: *Ctx, value: anytype) !Handle(@TypeOf(value)) {
        return self.handles.create(@TypeOf(value), value);
    }

    pub fn getHandle(self: *Ctx, comptime T: type, handle: Handle(T)) !*T {
        return self.handles.get(T, handle);
    }

    pub fn dropHandle(self: *Ctx, comptime T: type, handle: Handle(T)) !void {
        return self.handles.dropTyped(T, handle);
    }

    pub fn isCancelled(self: *const Ctx) bool {
        return self.cancelled;
    }

    /// Allocates a zero-copy sealed shared-memory output buffer (`memfd` on Linux,
    /// automatic inline fallback on macOS/Windows or stdio-only sessions).
    pub fn allocShm(self: *Ctx, len: usize) !ShmOut {
        var out = try shm.Sideband.allocOutput(len, self.arena);
        self.shm_cleanup.trackOut(out) catch |err| {
            shm.Sideband.releaseOutput(&out);
            return err;
        };
        return out;
    }

    /// Streams an asynchronous event frame (`0x30 EVENT`) back to the Elixir caller mid-request.
    pub fn emit(self: *Ctx, topic: []const u8, payload: []const u8) !void {
        if (topic.len > std.math.maxInt(u16)) return error.FrameTooLarge;
        var w = wire.BufferWriter.init(self.arena);
        try w.beginFrame();
        try w.writeInt(u16, @intCast(topic.len));
        try w.writeSlice(topic);
        try w.writeSlice(payload);
        if (!w.flushFrame(crash.rpc_out, .event, self.req_id)) {
            return error.WriteFailed;
        }
    }

    /// Synchronously invokes a registered Elixir callback function (`0x31 CALLBACK_CALL`)
    /// and waits for its `0x32 CALLBACK_REPLY` decoded into `RetT`.
    pub fn callElixir(self: *Ctx, comptime RetT: type, name: []const u8, payload: []const u8) !RetT {
        comptime wire.validateWireType(RetT, isHandleType, isResourceType, &.{}, .input, true, false);
        if (name.len > std.math.maxInt(u16)) return error.FrameTooLarge;

        const cb_id = self.cb_seq.*;
        self.cb_seq.* = if (cb_id == 0xFFFF_FFFF) 1 else cb_id + 1;

        var w = wire.BufferWriter.init(self.arena);
        try w.beginFrame();
        try w.writeInt(u32, self.req_id);
        try w.writeInt(u16, @intCast(name.len));
        try w.writeSlice(name);
        try w.writeSlice(payload);
        if (!w.flushFrame(crash.rpc_out, .callback_call, cb_id)) {
            return error.WriteFailed;
        }

        var hdr_buf: [wire.header_size]u8 = undefined;
        while (true) {
            const got = try self.fd_reader.readExact(&hdr_buf);
            if (!got) return error.UnexpectedEof;
            const hdr = try wire.FrameHeader.decode(&hdr_buf);

            const body = try self.arena.alloc(u8, hdr.payload_len);
            if (hdr.payload_len > 0) {
                const ok = try self.fd_reader.readExact(body);
                if (!ok) return error.UnexpectedEof;
            }

            const ftype = wire.FrameType.fromU8(hdr.frame_type) orelse continue;
            switch (ftype) {
                .cancel => {
                    if (hdr.req_id == self.req_id) {
                        self.cancelled = true;
                        return error.Cancelled;
                    }
                },
                .callback_reply => {
                    if (hdr.req_id != cb_id) continue;
                    var r = wire.Reader.init(body);
                    const status = try r.readInt(u8);
                    if (status == 0) {
                        const val = try wire.decodeValue(
                            RetT,
                            &r,
                            self.arena,
                            self.shm_cleanup,
                            self.handles,
                            isHandleType,
                            isResourceType,
                            &.{},
                        );
                        if (r.remaining() != 0) return error.TrailingWireBytes;
                        return val;
                    } else {
                        return error.CallbackFailed;
                    }
                },
                else => {
                    try self.deferred_frames.push(hdr, body);
                },
            }
        }
    }
};

const Param0Kind = enum {
    none,
    ctx,
    allocator,
};

fn detectParam0(comptime F: type) Param0Kind {
    const finfo = @typeInfo(F).@"fn";
    if (finfo.param_types.len == 0) return .none;
    const p0 = finfo.param_types[0] orelse return .none;
    if (p0 == *Ctx) return .ctx;
    if (p0 == std.mem.Allocator) return .allocator;
    return .none;
}

fn wireParamStart(comptime F: type) usize {
    return switch (detectParam0(F)) {
        .none => 0,
        .ctx, .allocator => 1,
    };
}

fn isExportedRpcFn(comptime Mod: type, comptime decl_name: []const u8) bool {
    if (std.mem.eql(u8, decl_name, "main") or
        std.mem.eql(u8, decl_name, "policy") or
        std.mem.startsWith(u8, decl_name, "_"))
    {
        return false;
    }
    const decl = @field(Mod, decl_name);
    return switch (@typeInfo(@TypeOf(decl))) {
        .@"fn" => true,
        else => false,
    };
}

/// Collects all inner resource types T declared via `Handle(T)` or `Resource(T)`
/// across exported functions so subsequent functions may accept `*T` / `*const T` directly.
fn collectRegisteredResourceTypes(comptime Mod: type) []const type {
    comptime {
        var types: []const type = &.{};
        const decls = @typeInfo(Mod).@"struct".decl_names;
        for (decls) |dname| {
            if (!isExportedRpcFn(Mod, dname)) continue;
            const F = @TypeOf(@field(Mod, dname));
            const finfo = @typeInfo(F).@"fn";
            if (finfo.is_generic) continue;
            const start = wireParamStart(F);
            for (finfo.param_types[start..]) |opt_pt| {
                if (opt_pt) |PT| {
                    types = addResourceTypesFromType(types, PT);
                }
            }
            if (finfo.return_type) |RT| {
                const PayloadT = switch (@typeInfo(RT)) {
                    .error_union => |eu| eu.payload,
                    else => RT,
                };
                types = addResourceTypesFromType(types, PayloadT);
            }
        }
        return types;
    }
}

fn addResourceTypesFromType(comptime existing: []const type, comptime T: type) []const type {
    comptime {
        var acc = existing;
        if (isHandleType(T) or isResourceType(T)) {
            const inner = handleInnerType(T);
            if (!wire.typeInList(inner, acc)) {
                acc = acc ++ &[_]type{inner};
            }
            return acc;
        }
        switch (@typeInfo(T)) {
            .optional => |opt| acc = addResourceTypesFromType(acc, opt.child),
            .pointer => |ptr| {
                if (ptr.size == .slice) {
                    acc = addResourceTypesFromType(acc, ptr.child);
                }
            },
            .@"struct" => |st| {
                for (st.field_types) |FT| {
                    acc = addResourceTypesFromType(acc, FT);
                }
            },
            else => {},
        }
        return acc;
    }
}

fn typeContainsResourceOrHandle(comptime T: type) bool {
    comptime {
        if (isHandleType(T) or isResourceType(T)) return true;
        return switch (@typeInfo(T)) {
            .optional => |opt| typeContainsResourceOrHandle(opt.child),
            .pointer => |ptr| ptr.size == .slice and typeContainsResourceOrHandle(ptr.child),
            .@"struct" => |st| blk: {
                for (st.field_types) |FT| {
                    if (typeContainsResourceOrHandle(FT)) break :blk true;
                }
                break :blk false;
            },
            else => false,
        };
    }
}

fn validateExportedFn(comptime Mod: type, comptime decl_name: []const u8, comptime resource_types: []const type) void {
    const F = @TypeOf(@field(Mod, decl_name));
    const finfo = @typeInfo(F).@"fn";
    if (finfo.is_generic) {
        @compileError("Zigris cannot export generic function '" ++ decl_name ++ "'");
    }
    const start = wireParamStart(F);
    inline for (finfo.param_types[start..]) |opt_pt| {
        const PT = opt_pt orelse @compileError("Zigris forbids anytype parameters in '" ++ decl_name ++ "'");
        wire.validateWireType(PT, isHandleType, isResourceType, resource_types, .input, false, true);
    }
    const RT = finfo.return_type orelse @compileError("Zigris requires concrete return type in '" ++ decl_name ++ "'");
    switch (@typeInfo(RT)) {
        .error_union => |eu| wire.validateWireType(eu.payload, isHandleType, isResourceType, resource_types, .output, true, true),
        else => wire.validateWireType(RT, isHandleType, isResourceType, resource_types, .output, true, true),
    }
}

pub fn modulePolicy(comptime Mod: type) Policy {
    if (@hasDecl(Mod, "policy")) {
        return Mod.policy;
    }
    return Policy.pure;
}

fn policyToJsonComptime(comptime p: Policy) []const u8 {
    comptime {
        const base_str = switch (p.base) {
            .pure => "pure",
            .unrestricted => "unrestricted",
        };
        var out: []const u8 = "{\"base\":" ++ wire.jsonEscapeComptime(base_str) ++ ",\"grants\":[";
        for (p.grants, 0..) |g, i| {
            if (i > 0) out = out ++ ",";
            out = out ++ switch (g) {
                .fs => |v| "{\"kind\":\"fs\",\"mode\":" ++ wire.jsonEscapeComptime(@tagName(v[0])) ++ ",\"path\":" ++ wire.jsonEscapeComptime(v[1]) ++ "}",
                .dev => |v| "{\"kind\":\"dev\",\"mode\":" ++ wire.jsonEscapeComptime(@tagName(v[0])) ++ ",\"path\":" ++ wire.jsonEscapeComptime(v[1]) ++ "}",
                .net => |v| "{\"kind\":\"net\",\"action\":" ++ wire.jsonEscapeComptime(@tagName(v[0])) ++ ",\"scope\":" ++ wire.jsonEscapeComptime(v[1]) ++ "}",
                .ipc => |feat| "{\"kind\":\"ipc\",\"feature\":" ++ wire.jsonEscapeComptime(@tagName(feat)) ++ "}",
                .custom => |v| "{\"kind\":\"custom\",\"namespace\":" ++ wire.jsonEscapeComptime(v[0]) ++ ",\"spec\":" ++ wire.jsonEscapeComptime(v[1]) ++ "}",
            };
        }
        return out ++ "]}";
    }
}

fn collectHandleNames(comptime resource_types: []const type) []const []const u8 {
    comptime {
        var names: []const []const u8 = &.{};
        for (resource_types) |RT| {
            const hname = wire.shortTypeName(RT);
            var dup = false;
            for (names) |item| {
                if (std.mem.eql(u8, item, hname)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                names = names ++ &[_][]const u8{hname};
            }
        }
        return names;
    }
}

fn errorSetJsonComptime(comptime RT: type) []const u8 {
    comptime {
        switch (@typeInfo(RT)) {
            .error_union => |eu| {
                const es = @typeInfo(eu.error_set).error_set;
                if (es.error_names) |enames| {
                    var sorted: [enames.len][]const u8 = undefined;
                    for (enames, 0..) |ename, i| {
                        sorted[i] = wire.pascalToSnakeComptime(ename);
                    }
                    var a: usize = 0;
                    while (a < sorted.len) : (a += 1) {
                        var b: usize = a + 1;
                        while (b < sorted.len) : (b += 1) {
                            if (std.mem.order(u8, sorted[b], sorted[a]) == .lt) {
                                const tmp = sorted[a];
                                sorted[a] = sorted[b];
                                sorted[b] = tmp;
                            }
                        }
                    }
                    var out: []const u8 = "[";
                    for (sorted, 0..) |sname, i| {
                        if (i > 0) out = out ++ ",";
                        out = out ++ wire.jsonEscapeComptime(sname);
                    }
                    return out ++ "]";
                } else {
                    return "[]";
                }
            },
            else => return "[]",
        }
    }
}

pub fn buildManifestJson(comptime Mod: type) struct { json: []const u8, abi_hash: [64]u8 } {
    comptime {
        @setEvalBranchQuota(5_000_000);
        const decls = @typeInfo(Mod).@"struct".decl_names;
        const resource_types = collectRegisteredResourceTypes(Mod);

        for (decls) |dname| {
            if (isExportedRpcFn(Mod, dname)) {
                validateExportedFn(Mod, dname, resource_types);
            }
        }

        const handle_names = collectHandleNames(resource_types);
        var handles_json: []const u8 = "[";
        for (handle_names, 0..) |hname, i| {
            if (i > 0) handles_json = handles_json ++ ",";
            handles_json = handles_json ++ wire.jsonEscapeComptime(hname);
        }
        handles_json = handles_json ++ "]";

        var funcs_abi_json: []const u8 = "[";
        var funcs_full_json: []const u8 = "[";
        var fn_id: u16 = 0;
        for (decls) |dname| {
            if (!isExportedRpcFn(Mod, dname)) continue;
            const F = @TypeOf(@field(Mod, dname));
            const finfo = @typeInfo(F).@"fn";
            const start = wireParamStart(F);

            var args_json: []const u8 = "[";
            for (finfo.param_types[start..], 0..) |opt_pt, arg_idx| {
                if (arg_idx > 0) args_json = args_json ++ ",";
                const PT = opt_pt.?;
                const arg_name = std.fmt.comptimePrint("arg{d}", .{arg_idx});
                args_json = args_json ++ "{\"name\":" ++ wire.jsonEscapeComptime(arg_name) ++
                    ",\"type\":" ++ wire.comptimeTypeJson(PT, isHandleType, isResourceType, handleInnerType, resource_types) ++ "}";
            }
            args_json = args_json ++ "]";

            const RT = finfo.return_type.?;
            const is_fallible = @typeInfo(RT) == .error_union;
            const PayloadT = switch (@typeInfo(RT)) {
                .error_union => |eu| eu.payload,
                else => RT,
            };
            const ret_json = wire.comptimeTypeJson(PayloadT, isHandleType, isResourceType, handleInnerType, resource_types);
            const errs_json = errorSetJsonComptime(RT);
            const fallible_json = if (is_fallible) "true" else "false";

            if (fn_id > 0) {
                funcs_abi_json = funcs_abi_json ++ ",";
                funcs_full_json = funcs_full_json ++ ",";
            }

            const abi_entry = "{\"args\":" ++ args_json ++
                ",\"errors\":" ++ errs_json ++
                ",\"fallible\":" ++ fallible_json ++
                ",\"id\":" ++ std.fmt.comptimePrint("{d}", .{fn_id}) ++
                ",\"name\":" ++ wire.jsonEscapeComptime(dname) ++
                ",\"return\":" ++ ret_json ++ "}";

            const full_entry = "{\"args\":" ++ args_json ++
                ",\"errors\":" ++ errs_json ++
                ",\"fallible\":" ++ fallible_json ++
                ",\"id\":" ++ std.fmt.comptimePrint("{d}", .{fn_id}) ++
                ",\"name\":" ++ wire.jsonEscapeComptime(dname) ++
                ",\"return\":" ++ ret_json ++
                ",\"source\":" ++ wire.jsonEscapeComptime(build_meta.source_file) ++ "}";

            funcs_abi_json = funcs_abi_json ++ abi_entry;
            funcs_full_json = funcs_full_json ++ full_entry;
            fn_id += 1;
        }
        funcs_abi_json = funcs_abi_json ++ "]";
        funcs_full_json = funcs_full_json ++ "]";

        const canonical_abi = "{\"enums\":{},\"functions\":" ++ funcs_abi_json ++
            ",\"handles\":" ++ handles_json ++
            ",\"structs\":{},\"wire_proto\":" ++ std.fmt.comptimePrint("{d}", .{wire.wire_proto_version}) ++ "}";

        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(canonical_abi, &digest, .{});
        const hex_chars = "0123456789abcdef";
        var abi_hex: [64]u8 = undefined;
        for (digest, 0..) |b, i| {
            abi_hex[i * 2] = hex_chars[b >> 4];
            abi_hex[i * 2 + 1] = hex_chars[b & 0x0F];
        }

        const opt_name = switch (builtin.mode) {
            .debug => "Debug",
            .safe => "ReleaseSafe",
            .fast => "ReleaseFast",
            .small => "ReleaseSmall",
        };

        var cpu_feats_json: []const u8 = "[";
        for (build_meta.required_cpu_features, 0..) |feat, i| {
            if (i > 0) cpu_feats_json = cpu_feats_json ++ ",";
            cpu_feats_json = cpu_feats_json ++ wire.jsonEscapeComptime(feat);
        }
        cpu_feats_json = cpu_feats_json ++ "]";

        const full_json = "{\"abi_hash\":" ++ wire.jsonEscapeComptime(&abi_hex) ++
            ",\"enums\":{}" ++
            ",\"functions\":" ++ funcs_full_json ++
            ",\"handles\":" ++ handles_json ++
            ",\"optimize\":" ++ wire.jsonEscapeComptime(opt_name) ++
            ",\"policy\":" ++ policyToJsonComptime(modulePolicy(Mod)) ++
            ",\"required_cpu_features\":" ++ cpu_feats_json ++
            ",\"source_hash\":" ++ wire.jsonEscapeComptime(build_meta.source_hash) ++
            ",\"structs\":{}" ++
            ",\"target\":" ++ wire.jsonEscapeComptime(build_meta.target) ++
            ",\"wire_proto\":" ++ std.fmt.comptimePrint("{d}", .{wire.wire_proto_version}) ++
            ",\"zig_version\":" ++ wire.jsonEscapeComptime(build_meta.zig_version) ++ "}";

        return .{ .json = full_json, .abi_hash = abi_hex };
    }
}

pub fn buildEmbeddedManifestBlob(comptime Mod: type) [52 + buildManifestJson(Mod).json.len]u8 {
    comptime {
        @setEvalBranchQuota(5_000_000);
        const m = buildManifestJson(Mod);
        const json = m.json;
        var out: [52 + json.len]u8 = undefined;

        const magic = "ZIGRIS_MNFT_V1\x00\x00";
        @memcpy(out[0..16], magic);
        std.mem.writeInt(u32, out[16..20], @intCast(json.len), .little);

        var sha: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(json, &sha, .{});
        @memcpy(out[20..52], &sha);
        @memcpy(out[52 .. 52 + json.len], json);
        return out;
    }
}

fn dispatchCall(
    comptime Mod: type,
    fn_id: u16,
    req_id: u32,
    args_bytes: []const u8,
    ctx: *Ctx,
    reply_writer: *wire.BufferWriter,
    shm_out_seq: *u64,
    sideband_tainted: *bool,
    is_user_error: *bool,
) !void {
    const decls = @typeInfo(Mod).@"struct".decl_names;
    const resource_types = comptime collectRegisteredResourceTypes(Mod);
    comptime var idx: u16 = 0;
    inline for (decls) |dname| {
        if (comptime isExportedRpcFn(Mod, dname)) {
            if (fn_id == idx) {
                const func = @field(Mod, dname);
                const F = @TypeOf(func);
                const finfo = @typeInfo(F).@"fn";
                const p0_kind = comptime detectParam0(F);
                const start = comptime wireParamStart(F);
                const RT = finfo.return_type.?;
                const PayloadT = comptime switch (@typeInfo(RT)) {
                    .error_union => |eu| eu.payload,
                    else => RT,
                };
                const returns_persistent = comptime typeContainsResourceOrHandle(PayloadT);
                const mutates_resource = comptime blk: {
                    for (finfo.param_types[start..]) |opt_pt| {
                        if (wire.isManagedMutableResourcePtr(opt_pt.?, resource_types)) break :blk true;
                    }
                    break :blk false;
                };
                const needs_persistent_alloc = comptime (returns_persistent or mutates_resource);

                const has_shm_input = comptime blk: {
                    for (finfo.param_types[start..]) |opt_pt| {
                        if (wire.typeContainsShmInput(opt_pt.?, isHandleType, isResourceType, resource_types)) break :blk true;
                    }
                    break :blk false;
                };

                var reader = wire.Reader.init(args_bytes);
                var call_args: std.meta.ArgsTuple(F) = undefined;
                switch (p0_kind) {
                    .ctx => call_args[0] = ctx,
                    // Resource constructors and mutable `*T` mutators receive persistent
                    // `ctx.allocator` so owned resource memory survives per-request arena reset.
                    .allocator => call_args[0] = if (needs_persistent_alloc) ctx.allocator else ctx.arena,
                    .none => {},
                }

                inline for (finfo.param_types[start..], start..) |opt_pt, p_i| {
                    const PT = opt_pt.?;
                    call_args[p_i] = wire.decodeValue(
                        PT,
                        &reader,
                        ctx.arena,
                        ctx.shm_cleanup,
                        ctx.handles,
                        isHandleType,
                        isResourceType,
                        resource_types,
                    ) catch |err| {
                        // Any decode failure on a call with SHM inputs may leave unread FDs
                        // in the kernel sideband socket; mark sideband tainted to respawn cleanly.
                        if (comptime has_shm_input) {
                            sideband_tainted.* = true;
                        }
                        return err;
                    };
                }

                if (reader.remaining() != 0) {
                    if (comptime has_shm_input) sideband_tainted.* = true;
                    return error.TrailingWireBytes;
                }

                crash.setCurrentRequest(req_id, fn_id);
                defer crash.clearCurrentRequest();

                var sent_sideband_out = false;
                switch (@typeInfo(RT)) {
                    .error_union => |eu| {
                        const res = @call(.auto, func, call_args) catch |err| {
                            is_user_error.* = true;
                            return err;
                        };
                        wire.encodeValue(
                            eu.payload,
                            res,
                            reply_writer,
                            req_id,
                            shm_out_seq,
                            ctx.shm_cleanup,
                            ctx.handles,
                            ctx.arena,
                            &sent_sideband_out,
                            isHandleType,
                            isResourceType,
                        ) catch |err| {
                            ctx.shm_cleanup.rollbackHandles(ctx.handles);
                            if (sent_sideband_out) sideband_tainted.* = true;
                            return err;
                        };
                    },
                    else => {
                        const res = @call(.auto, func, call_args);
                        wire.encodeValue(
                            RT,
                            res,
                            reply_writer,
                            req_id,
                            shm_out_seq,
                            ctx.shm_cleanup,
                            ctx.handles,
                            ctx.arena,
                            &sent_sideband_out,
                            isHandleType,
                            isResourceType,
                        ) catch |err| {
                            ctx.shm_cleanup.rollbackHandles(ctx.handles);
                            if (sent_sideband_out) sideband_tainted.* = true;
                            return err;
                        };
                    },
                }
                return;
            }
            idx += 1;
        }
    }
    return error.UnknownFunction;
}

/// Main worker event loop serving framed RPC requests over the isolated channel.
pub fn serve(comptime Mod: type) !void {
    const manifest_info = comptime buildManifestJson(Mod);
    const manifest_json = manifest_info.json;
    const abi_hash = manifest_info.abi_hash;

    // 1. Connect optional SCM_RIGHTS sideband BEFORE locking filesystem/scopes with Landlock
    shm.Sideband.connectFromEnv();

    // 1b. Pre-load DWARF symbol tables in Debug mode before Landlock denies /proc/self/exe
    crash.prewarmDebugInfo();

    // 2. Apply irreversible Linux Landlock kernel sandbox while STILL single-threaded so
    //    every thread spawned afterwards inherits the exact same kernel restriction
    const sb_status = sandbox.apply(Policy, comptime modulePolicy(Mod));

    // 3. Start background stderr-capture & parent-exit watchdog thread (inherits sandbox)
    try crash.startWatchdog();

    var debug_alloc: if (builtin.mode == .debug) std.heap.DebugAllocator(.{}) else void =
        if (builtin.mode == .debug) .init else {};
    defer if (builtin.mode == .debug) {
        _ = debug_alloc.deinit();
    };

    const base_alloc: std.mem.Allocator = if (builtin.mode == .debug)
        debug_alloc.allocator()
    else
        std.heap.c_allocator;

    var handles = HandleTable.init(base_alloc);
    defer handles.deinit();

    var req_arena = std.heap.ArenaAllocator.init(base_alloc);
    defer req_arena.deinit();

    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(base_alloc);

    var deferred_frames = DeferredQueue.init(base_alloc);
    defer deferred_frames.deinit();

    var reply_writer = wire.BufferWriter.init(base_alloc);
    defer reply_writer.deinit();

    var fd_reader = wire.BufferedReader.init(crash.rpc_in);

    var total_calls: u64 = 0;
    var arena_peak_bytes: u64 = 0;
    var cb_seq: u32 = 1;
    var shm_out_seq: u64 = 1;

    var hdr_buf: [wire.header_size]u8 = undefined;
    while (true) {
        var hdr: wire.FrameHeader = undefined;
        var payload_slice: []const u8 = &.{};
        var owned_deferred: ?[]u8 = null;
        defer if (owned_deferred) |b| {
            if (b.len > 0) base_alloc.free(b);
        };

        if (deferred_frames.popFront()) |df| {
            hdr = df.hdr;
            owned_deferred = df.body;
            payload_slice = df.body;
        } else {
            const got = fd_reader.readExact(&hdr_buf) catch |err| switch (err) {
                error.UnexpectedEof => return,
                else => return err,
            };
            if (!got) return;

            hdr = wire.FrameHeader.decode(&hdr_buf) catch {
                _ = wire.writeFrameHandle(crash.rpc_out, .reply_err, 0, "invalid_frame_header");
                return;
            };

            req_buf.clearRetainingCapacity();
            if (hdr.payload_len > 0) {
                req_buf.resize(base_alloc, hdr.payload_len) catch {
                    _ = wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "out_of_memory");
                    return;
                };
                const ok = fd_reader.readExact(req_buf.items) catch return;
                if (!ok) return;
            }
            payload_slice = req_buf.items;
        }

        const ftype: wire.FrameType = wire.FrameType.fromU8(hdr.frame_type) orelse {
            _ = wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "unknown_frame_type");
            continue;
        };

        switch (ftype) {
            .hello => {
                var r = wire.Reader.init(payload_slice);
                const host_proto = r.readInt(u16) catch {
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                const host_hash_len = r.readInt(u16) catch {
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                const host_hash = r.readBytes(host_hash_len) catch {
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                if (r.remaining() != 0) {
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                }

                const status: u8 = if (host_proto != wire.wire_proto_version)
                    1
                else if (host_hash.len != abi_hash.len or !std.mem.eql(u8, host_hash, &abi_hash))
                    2
                else
                    0;

                try reply_writer.beginFrame();
                try reply_writer.writeInt(u8, status);
                try reply_writer.writeInt(u16, wire.wire_proto_version);
                try reply_writer.writeInt(u8, @intFromEnum(sb_status));
                try reply_writer.writeInt(u16, @intCast(abi_hash.len));
                try reply_writer.writeSlice(&abi_hash);
                if (!reply_writer.flushFrame(crash.rpc_out, .hello_ack, hdr.req_id)) return;
            },
            .sys_describe => {
                if (!wire.writeFrameHandle(crash.rpc_out, .reply_ok, hdr.req_id, manifest_json)) return;
            },
            .sys_stats => {
                try reply_writer.beginFrame();
                try reply_writer.writeInt(u32, handles.active_count);
                try reply_writer.writeInt(u64, total_calls);
                try reply_writer.writeInt(u64, arena_peak_bytes);
                try reply_writer.writeInt(u64, @intFromEnum(sb_status));
                if (!reply_writer.flushFrame(crash.rpc_out, .reply_ok, hdr.req_id)) return;
            },
            .drop_handle => {
                var r = wire.Reader.init(payload_slice);
                const id = r.readInt(u32) catch {
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                const gen = r.readInt(u32) catch {
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                if (r.remaining() != 0) {
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                }
                if (handles.dropRaw(id, gen)) |_| {
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_ok, hdr.req_id, &.{})) return;
                } else |err| {
                    var ebuf: [255]u8 = undefined;
                    const ename = wire.pascalToSnakeBuf(@errorName(err), &ebuf);
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, ename)) return;
                }
            },
            .call => {
                var r = wire.Reader.init(payload_slice);
                const fn_id = r.readInt(u16) catch {
                    if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                const args_slice = payload_slice[r.pos..];

                var shm_cleanup: wire.ShmCleanupList = .{};
                defer shm_cleanup.releaseAll();

                var ctx: Ctx = .{
                    .arena = req_arena.allocator(),
                    .allocator = base_alloc,
                    .handles = &handles,
                    .req_id = hdr.req_id,
                    .fd_reader = &fd_reader,
                    .cb_seq = &cb_seq,
                    .deferred_frames = &deferred_frames,
                    .shm_cleanup = &shm_cleanup,
                };

                var sideband_tainted = false;
                var is_user_error = false;
                total_calls += 1;
                try reply_writer.beginFrame();
                if (dispatchCall(Mod, fn_id, hdr.req_id, args_slice, &ctx, &reply_writer, &shm_out_seq, &sideband_tainted, &is_user_error)) |_| {
                    if (!reply_writer.flushFrame(crash.rpc_out, .reply_ok, hdr.req_id)) return;
                } else |err| {
                    var ebuf: [255]u8 = undefined;
                    const ename = wire.pascalToSnakeBuf(@errorName(err), &ebuf);
                    const err_flags: u8 = if (is_user_error) 1 else 0;
                    if (!wire.writeFrameHandleFlags(crash.rpc_out, .reply_err, err_flags, hdr.req_id, ename)) return;
                    if (sideband_tainted or err == error.FdRecvFailed or err == error.FdSendFailed) {
                        return;
                    }
                }

                const cap = req_arena.queryCapacity();
                if (cap > arena_peak_bytes) arena_peak_bytes = cap;
                _ = req_arena.reset(.{ .retain_with_limit = 64 * 1024 });
                if (req_buf.capacity > 256 * 1024) {
                    req_buf.clearAndFree(base_alloc);
                }
                reply_writer.shrinkIfOversized(256 * 1024);
            },
            .cancel, .callback_reply => {},
            else => {
                if (!wire.writeFrameHandle(crash.rpc_out, .reply_err, hdr.req_id, "unsupported_frame_type")) return;
            },
        }
    }
}

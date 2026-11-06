const std = @import("std");
const builtin = @import("builtin");
const build_meta = @import("build_meta");
pub const wire = @import("wire.zig");
pub const crash = @import("crash.zig");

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

/// Opaque generational handle returned to Elixir and passed back into Zig calls.
pub fn Handle(comptime T: type) type {
    return struct {
        pub const __zigris_handle_marker = true;
        pub const InnerType = T;

        id: u32,
        generation: u32,
    };
}

pub fn isHandleType(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct" => @hasDecl(T, "__zigris_handle_marker") and T.__zigris_handle_marker,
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
                if (e.deinit_fn) |dfn| {
                    if (e.ptr) |p| dfn(self.allocator, p);
                }
                e.active = false;
                e.ptr = null;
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

        // O(1) free-list pop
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
        if (handle.id >= self.entries.items.len) return error.StaleHandle;
        const e = &self.entries.items[handle.id];
        if (!e.active or e.generation != handle.generation) return error.StaleHandle;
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
        if (e.deinit_fn) |dfn| {
            if (e.ptr) |p| dfn(self.allocator, p);
        }
        e.active = false;
        e.ptr = null;
        e.deinit_fn = null;
        e.generation +%= 1;
        if (e.generation == 0) e.generation = 1;
        e.next_free = self.free_head;
        self.free_head = id;
        self.active_count -= 1;
    }
};

/// Per-request context passed to exported Zigris worker functions.
/// - `arena`: request-scoped scratch allocator reset in O(1) after the reply is sent.
/// - `allocator`: persistent worker allocator matching the allocator passed into Handle `deinit(alloc)`.
pub const Ctx = struct {
    arena: std.mem.Allocator,
    allocator: std.mem.Allocator,
    handles: *HandleTable,
    req_id: u32,

    pub fn newHandle(self: *Ctx, value: anytype) !Handle(@TypeOf(value)) {
        return self.handles.create(@TypeOf(value), value);
    }

    pub fn getHandle(self: *Ctx, comptime T: type, handle: Handle(T)) !*T {
        return self.handles.get(T, handle);
    }

    pub fn dropHandle(self: *Ctx, comptime T: type, handle: Handle(T)) !void {
        return self.handles.dropTyped(T, handle);
    }
};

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

fn validateExportedFn(comptime Mod: type, comptime decl_name: []const u8) void {
    const F = @TypeOf(@field(Mod, decl_name));
    const finfo = @typeInfo(F).@"fn";
    if (finfo.is_generic) {
        @compileError("Zigris cannot export generic function '" ++ decl_name ++ "'");
    }
    if (finfo.param_types.len == 0 or finfo.param_types[0] != *Ctx) {
        @compileError("Zigris exported function '" ++ decl_name ++ "' must take `*zigris.Ctx` as its first parameter.");
    }
    inline for (finfo.param_types[1..]) |opt_pt| {
        const PT = opt_pt orelse @compileError("Zigris forbids anytype parameters in '" ++ decl_name ++ "'");
        wire.validateWireType(PT, isHandleType, false);
    }
    const RT = finfo.return_type orelse @compileError("Zigris requires concrete return type in '" ++ decl_name ++ "'");
    switch (@typeInfo(RT)) {
        .error_union => |eu| wire.validateWireType(eu.payload, isHandleType, true),
        else => wire.validateWireType(RT, isHandleType, true),
    }
}

fn modulePolicy(comptime Mod: type) Policy {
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

fn collectHandleNames(comptime Mod: type) []const []const u8 {
    comptime {
        var names: []const []const u8 = &.{};
        const decls = @typeInfo(Mod).@"struct".decl_names;
        for (decls) |dname| {
            if (!isExportedRpcFn(Mod, dname)) continue;
            const finfo = @typeInfo(@TypeOf(@field(Mod, dname))).@"fn";
            for (finfo.param_types[1..]) |opt_pt| {
                const PT = opt_pt.?;
                names = addHandleNamesFromType(names, PT);
            }
            const RT = finfo.return_type.?;
            const PayloadT = switch (@typeInfo(RT)) {
                .error_union => |eu| eu.payload,
                else => RT,
            };
            names = addHandleNamesFromType(names, PayloadT);
        }
        return names;
    }
}

fn addHandleNamesFromType(comptime existing: []const []const u8, comptime T: type) []const []const u8 {
    comptime {
        var acc = existing;
        if (isHandleType(T)) {
            const hname = wire.shortTypeName(handleInnerType(T));
            for (acc) |item| {
                if (std.mem.eql(u8, item, hname)) return acc;
            }
            acc = acc ++ &[_][]const u8{hname};
            return acc;
        }
        switch (@typeInfo(T)) {
            .optional => |opt| acc = addHandleNamesFromType(acc, opt.child),
            .pointer => |ptr| acc = addHandleNamesFromType(acc, ptr.child),
            .@"struct" => |st| {
                for (st.field_types) |FT| {
                    acc = addHandleNamesFromType(acc, FT);
                }
            },
            else => {},
        }
        return acc;
    }
}

fn errorSetJsonComptime(comptime RT: type) []const u8 {
    comptime {
        switch (@typeInfo(RT)) {
            .error_union => |eu| {
                const es = @typeInfo(eu.error_set).error_set;
                if (es.error_names) |enames| {
                    var out: []const u8 = "[";
                    for (enames, 0..) |ename, i| {
                        if (i > 0) out = out ++ ",";
                        out = out ++ wire.jsonEscapeComptime(wire.pascalToSnakeComptime(ename));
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

        for (decls) |dname| {
            if (isExportedRpcFn(Mod, dname)) {
                validateExportedFn(Mod, dname);
            }
        }

        const handle_names = collectHandleNames(Mod);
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
            const finfo = @typeInfo(@TypeOf(@field(Mod, dname))).@"fn";

            var args_json: []const u8 = "[";
            for (finfo.param_types[1..], 0..) |opt_pt, arg_idx| {
                if (arg_idx > 0) args_json = args_json ++ ",";
                const PT = opt_pt.?;
                const arg_name = std.fmt.comptimePrint("arg{d}", .{arg_idx});
                args_json = args_json ++ "{\"name\":" ++ wire.jsonEscapeComptime(arg_name) ++
                    ",\"type\":" ++ wire.comptimeTypeJson(PT, isHandleType, handleInnerType) ++ "}";
            }
            args_json = args_json ++ "]";

            const RT = finfo.return_type.?;
            const PayloadT = switch (@typeInfo(RT)) {
                .error_union => |eu| eu.payload,
                else => RT,
            };
            const ret_json = wire.comptimeTypeJson(PayloadT, isHandleType, handleInnerType);
            const errs_json = errorSetJsonComptime(RT);

            if (fn_id > 0) {
                funcs_abi_json = funcs_abi_json ++ ",";
                funcs_full_json = funcs_full_json ++ ",";
            }

            const abi_entry = "{\"args\":" ++ args_json ++
                ",\"errors\":" ++ errs_json ++
                ",\"id\":" ++ std.fmt.comptimePrint("{d}", .{fn_id}) ++
                ",\"name\":" ++ wire.jsonEscapeComptime(dname) ++
                ",\"return\":" ++ ret_json ++ "}";

            const full_entry = "{\"args\":" ++ args_json ++
                ",\"errors\":" ++ errs_json ++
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
) !void {
    const decls = @typeInfo(Mod).@"struct".decl_names;
    comptime var idx: u16 = 0;
    inline for (decls) |dname| {
        if (comptime isExportedRpcFn(Mod, dname)) {
            if (fn_id == idx) {
                const func = @field(Mod, dname);
                const finfo = @typeInfo(@TypeOf(func)).@"fn";

                var reader = wire.Reader.init(args_bytes);
                var call_args: std.meta.ArgsTuple(@TypeOf(func)) = undefined;
                call_args[0] = ctx;

                inline for (finfo.param_types[1..], 1..) |opt_pt, p_i| {
                    const PT = opt_pt.?;
                    call_args[p_i] = try wire.decodeValue(PT, &reader, ctx.arena, isHandleType);
                }

                if (reader.remaining() != 0) {
                    return error.TrailingWireBytes;
                }

                crash.setCurrentRequest(req_id, fn_id);
                defer crash.clearCurrentRequest();

                const RT = finfo.return_type.?;
                switch (@typeInfo(RT)) {
                    .error_union => |eu| {
                        const res = try @call(.auto, func, call_args);
                        try wire.encodeValue(eu.payload, res, reply_writer, isHandleType);
                    },
                    else => {
                        const res = @call(.auto, func, call_args);
                        try wire.encodeValue(RT, res, reply_writer, isHandleType);
                    },
                }
                return;
            }
            idx += 1;
        }
    }
    return error.UnknownFunction;
}

/// Main worker event loop serving framed RPC requests over the isolated stdio channel.
pub fn serve(comptime Mod: type) !void {
    const manifest_info = comptime buildManifestJson(Mod);
    const manifest_json = manifest_info.json;
    const abi_hash = manifest_info.abi_hash;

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

    var reply_writer = wire.BufferWriter.init(base_alloc);
    defer reply_writer.deinit();

    var fd_reader = wire.BufferedFdReader.init(crash.rpc_in_fd);

    var total_calls: u64 = 0;
    var arena_peak_bytes: u64 = 0;

    var hdr_buf: [wire.header_size]u8 = undefined;
    while (true) {
        const got = fd_reader.readExact(&hdr_buf) catch |err| switch (err) {
            error.UnexpectedEof => return,
            else => return err,
        };
        if (!got) return;

        const hdr = wire.FrameHeader.decode(&hdr_buf) catch {
            _ = wire.writeFrameFd(crash.rpc_out_fd, .reply_err, 0, "invalid_frame_header");
            return;
        };

        req_buf.clearRetainingCapacity();
        if (hdr.payload_len > 0) {
            req_buf.resize(base_alloc, hdr.payload_len) catch {
                _ = wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "out_of_memory");
                return;
            };
            const ok = fd_reader.readExact(req_buf.items) catch return;
            if (!ok) return;
        }

        const ftype: wire.FrameType = wire.FrameType.fromU8(hdr.frame_type) orelse {
            _ = wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "unknown_frame_type");
            continue;
        };

        switch (ftype) {
            .hello => {
                var r = wire.Reader.init(req_buf.items);
                const host_proto = r.readInt(u16) catch {
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                const host_hash_len = r.readInt(u16) catch {
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                const host_hash = r.readBytes(host_hash_len) catch {
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                if (r.remaining() != 0) {
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "invalid_wire_data")) return;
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
                try reply_writer.writeInt(u16, @intCast(abi_hash.len));
                try reply_writer.writeSlice(&abi_hash);
                if (!reply_writer.flushFrame(crash.rpc_out_fd, .hello_ack, hdr.req_id)) return;
            },
            .sys_describe => {
                if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_ok, hdr.req_id, manifest_json)) return;
            },
            .sys_stats => {
                try reply_writer.beginFrame();
                try reply_writer.writeInt(u32, handles.active_count);
                try reply_writer.writeInt(u64, total_calls);
                try reply_writer.writeInt(u64, arena_peak_bytes);
                try reply_writer.writeInt(u64, 0);
                if (!reply_writer.flushFrame(crash.rpc_out_fd, .reply_ok, hdr.req_id)) return;
            },
            .drop_handle => {
                var r = wire.Reader.init(req_buf.items);
                const id = r.readInt(u32) catch {
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                const gen = r.readInt(u32) catch {
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                if (r.remaining() != 0) {
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                }
                if (handles.dropRaw(id, gen)) |_| {
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_ok, hdr.req_id, &.{})) return;
                } else |err| {
                    var ebuf: [255]u8 = undefined;
                    const ename = wire.pascalToSnakeBuf(@errorName(err), &ebuf);
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, ename)) return;
                }
            },
            .call => {
                var r = wire.Reader.init(req_buf.items);
                const fn_id = r.readInt(u16) catch {
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "invalid_wire_data")) return;
                    continue;
                };
                const args_slice = req_buf.items[r.pos..];

                var ctx: Ctx = .{
                    .arena = req_arena.allocator(),
                    .allocator = base_alloc,
                    .handles = &handles,
                    .req_id = hdr.req_id,
                };

                total_calls += 1;
                try reply_writer.beginFrame();
                if (dispatchCall(Mod, fn_id, hdr.req_id, args_slice, &ctx, &reply_writer)) |_| {
                    if (!reply_writer.flushFrame(crash.rpc_out_fd, .reply_ok, hdr.req_id)) return;
                } else |err| {
                    var ebuf: [255]u8 = undefined;
                    const ename = wire.pascalToSnakeBuf(@errorName(err), &ebuf);
                    if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, ename)) return;
                }

                // Track peak arena and reclaim oversized transient buffers to prevent RSS bloat
                const cap = req_arena.queryCapacity();
                if (cap > arena_peak_bytes) arena_peak_bytes = cap;
                _ = req_arena.reset(.{ .retain_with_limit = 64 * 1024 });
                if (req_buf.capacity > 256 * 1024) {
                    req_buf.clearAndFree(base_alloc);
                }
                reply_writer.shrinkIfOversized(256 * 1024);
            },
            else => {
                if (!wire.writeFrameFd(crash.rpc_out_fd, .reply_err, hdr.req_id, "unsupported_frame_type")) return;
            },
        }
    }
}

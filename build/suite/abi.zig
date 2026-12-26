const std = @import("std");

pub const foreign_adapter = @import("libstd").assembly.foreign.adapter;
pub const record = @import("libstd").assembly.formats.types;

pub const Id = extern struct {
    low: u64,
    high: u64,
};

pub const Status = struct {
    pub const ok: u32 = 0;
    pub const invalid_call: u32 = 1;
    pub const unsupported: u32 = 2;
    pub const insufficient_capacity: u32 = 3;
    pub const invalid_data: u32 = 4;
    pub const integrity_failure: u32 = 5;
    pub const io_failure: u32 = 6;
    pub const resource_limit: u32 = 7;
    pub const internal_failure: u32 = 8;
    pub const cancelled: u32 = 9;
};

pub fn isIdEqual(left: Id, right: Id) bool {
    return left.low == right.low and left.high == right.high;
}

comptime {
    if (@sizeOf(Id) != 16) @compileError("id layout drifted: the harness fixes 16 bytes.");
}

pub const surface = struct {
    const Self = @This();

    pub const abi_version: u32 = 1;
    pub const catalog_version: u32 = 1;
    pub const op_reserved: u32 = 12;
    pub const max_name: usize = 32;

    pub const Definition = struct { name: []const u8, value: u32 };
    pub const Group = struct { prefix: []const u8, definitions: []const Definition };

    pub const Status = u32;
    pub const Cause = u32;
    pub const State = u32;
    pub const Op = u32;
    pub const Family = u32;
    pub const Verb = u32;
    pub const Format = u32;

    pub const status = struct {
        pub const ok: Self.Status = 0;
        pub const fail: Self.Status = 1;
        pub const definitions = [_]Definition{
            .{ .name = "OK", .value = ok },
            .{ .name = "FAIL", .value = fail },
        };
    };

    pub const cause = struct {
        pub const none: Cause = 0;
        pub const call: Cause = 1;
        pub const data: Cause = 2;
        pub const unsupported: Cause = 3;
        pub const capacity: Cause = 4;
        pub const memory: Cause = 5;
        pub const integrity: Cause = 6;
        pub const io: Cause = 7;
        pub const resource: Cause = 8;
        pub const internal: Cause = 9;
        pub const cancelled: Cause = 10;
        pub const definitions = [_]Definition{
            .{ .name = "NONE", .value = none },
            .{ .name = "CALL", .value = call },
            .{ .name = "DATA", .value = data },
            .{ .name = "UNSUPPORTED", .value = unsupported },
            .{ .name = "CAPACITY", .value = capacity },
            .{ .name = "MEMORY", .value = memory },
            .{ .name = "INTEGRITY", .value = integrity },
            .{ .name = "IO", .value = io },
            .{ .name = "RESOURCE", .value = resource },
            .{ .name = "INTERNAL", .value = internal },
            .{ .name = "CANCELLED", .value = cancelled },
        };
    };

    pub const state = struct {
        pub const more: State = 0;
        pub const end: State = 1;
        pub const pending: State = 2;
        pub const definitions = [_]Definition{
            .{ .name = "MORE", .value = more },
            .{ .name = "END", .value = end },
            .{ .name = "PENDING", .value = pending },
        };
    };

    pub const op = struct {
        pub const step: Op = 1;
        pub const run: Op = 2;
        pub const cancel: Op = 3;
        pub const close: Op = 4;
        pub const count: Op = 5;
        pub const info: Op = 6;
        pub const begin: Op = 7;
        pub const part: Op = 8;
        pub const version: Op = 9;
        pub const query: Op = 10;
        pub const call: Op = 11;
        pub const definitions = [_]Definition{
            .{ .name = "STEP", .value = step },
            .{ .name = "RUN", .value = run },
            .{ .name = "CANCEL", .value = cancel },
            .{ .name = "CLOSE", .value = close },
            .{ .name = "COUNT", .value = count },
            .{ .name = "INFO", .value = info },
            .{ .name = "BEGIN", .value = begin },
            .{ .name = "PART", .value = part },
            .{ .name = "VERSION", .value = version },
            .{ .name = "QUERY", .value = query },
            .{ .name = "CALL", .value = call },
        };
    };

    pub const family = struct {
        pub const transform: Family = 0;
        pub const archive: Family = 1;
        pub const volume: Family = 2;
        pub const primitive: Family = 3;
        pub const protocol: Family = 4;
        pub const definitions = [_]Definition{
            .{ .name = "TRANSFORM", .value = transform },
            .{ .name = "ARCHIVE", .value = archive },
            .{ .name = "VOLUME", .value = volume },
            .{ .name = "PRIMITIVE", .value = primitive },
            .{ .name = "PROTOCOL", .value = protocol },
        };
    };

    pub const verb = struct {
        pub const none: Verb = 0;
        pub const encode: Verb = 1;
        pub const decode: Verb = 2;
        pub const read: Verb = 4;
        pub const write: Verb = 8;
        pub const definitions = [_]Definition{
            .{ .name = "NONE", .value = none },
            .{ .name = "ENCODE", .value = encode },
            .{ .name = "DECODE", .value = decode },
            .{ .name = "READ", .value = read },
            .{ .name = "WRITE", .value = write },
        };
    };

    pub const provider = struct {
        pub const onprem: u32 = 0;
        pub const offprem: u32 = 1;
        pub const vendor: u32 = 2;
        pub const system: u32 = 3;
        pub const definitions = [_]Definition{
            .{ .name = "ONPREM", .value = onprem },
            .{ .name = "OFFPREM", .value = offprem },
            .{ .name = "VENDOR", .value = vendor },
            .{ .name = "SYSTEM", .value = system },
        };
    };

    pub const plan_flags = struct {
        pub const bounded: u32 = 1;
        pub const replay: u32 = 2;
        pub const definitions = [_]Definition{
            .{ .name = "BOUNDED", .value = bounded },
            .{ .name = "REPLAY", .value = replay },
        };
    };

    pub const stream_flags = struct {
        pub const read: u32 = 1;
        pub const write: u32 = 2;
        pub const seek: u32 = 4;
        pub const size: u32 = 8;
        pub const rewind: u32 = 16;
        pub const commit: u32 = 32;
        pub const definitions = [_]Definition{
            .{ .name = "READ", .value = read },
            .{ .name = "WRITE", .value = write },
            .{ .name = "SEEK", .value = seek },
            .{ .name = "SIZE", .value = size },
            .{ .name = "REWIND", .value = rewind },
            .{ .name = "COMMIT", .value = commit },
        };
    };

    pub const kind = struct {
        pub const stream: u32 = 1;
        pub const allocator: u32 = 2;
        pub const plan: u32 = 3;
        pub const resolution: u32 = 4;
        pub const progress: u32 = 5;
        pub const fault: u32 = 6;
        pub const metadata: u32 = 7;
        pub const frame: u32 = 8;
        pub const index: u32 = 9;
        pub const descriptor: u32 = 10;
        pub const abi: u32 = 11;
        pub const limits: u32 = 12;
        pub const definitions = [_]Definition{
            .{ .name = "STREAM", .value = stream },
            .{ .name = "ALLOCATOR", .value = allocator },
            .{ .name = "PLAN", .value = plan },
            .{ .name = "RESOLUTION", .value = resolution },
            .{ .name = "PROGRESS", .value = progress },
            .{ .name = "FAULT", .value = fault },
            .{ .name = "METADATA", .value = metadata },
            .{ .name = "FRAME", .value = frame },
            .{ .name = "INDEX", .value = index },
            .{ .name = "DESCRIPTOR", .value = descriptor },
            .{ .name = "ABI", .value = abi },
            .{ .name = "LIMITS", .value = limits },
        };
    };

    pub const metadata_flags = struct {
        pub const name: u32 = 1;
        pub const link: u32 = 2;
        pub const size: u32 = 4;
        pub const mtime: u32 = 8;
        pub const mode: u32 = 16;
        pub const uid: u32 = 32;
        pub const gid: u32 = 64;
        pub const @"type": u32 = 128;
        pub const method: u32 = 256;
        pub const encrypted: u32 = 512;
        pub const encoding: u32 = 1024;
        pub const definitions = [_]Definition{
            .{ .name = "NAME", .value = name },
            .{ .name = "LINK", .value = link },
            .{ .name = "SIZE", .value = size },
            .{ .name = "MTIME", .value = mtime },
            .{ .name = "MODE", .value = mode },
            .{ .name = "UID", .value = uid },
            .{ .name = "GID", .value = gid },
            .{ .name = "TYPE", .value = @"type" },
            .{ .name = "METHOD", .value = method },
            .{ .name = "ENCRYPTED", .value = encrypted },
            .{ .name = "ENCODING", .value = encoding },
        };
    };

    pub const compression_method = struct {
        pub const store: u32 = 0;
        pub const shrink: u32 = 1;
        pub const implode: u32 = 6;
        pub const deflate: u32 = 8;
        pub const deflate64: u32 = 9;
        pub const bzip2: u32 = 12;
        pub const lzma: u32 = 14;
        pub const zstd: u32 = 93;
        pub const xz: u32 = 95;
        pub const jpeg: u32 = 96;
        pub const wavpack: u32 = 97;
        pub const ppmd: u32 = 98;
        pub const lzma2: u32 = 256;
        pub const lz4: u32 = 257;
        pub const lzo: u32 = 258;
        pub const rar: u32 = 259;
        pub const xpress: u32 = 260;
        pub const lzx: u32 = 261;
        pub const lzms: u32 = 262;
        pub const definitions = [_]Definition{
            .{ .name = "STORE", .value = store },
            .{ .name = "SHRINK", .value = shrink },
            .{ .name = "IMPLODE", .value = implode },
            .{ .name = "DEFLATE", .value = deflate },
            .{ .name = "DEFLATE64", .value = deflate64 },
            .{ .name = "BZIP2", .value = bzip2 },
            .{ .name = "LZMA", .value = lzma },
            .{ .name = "ZSTD", .value = zstd },
            .{ .name = "XZ", .value = xz },
            .{ .name = "JPEG", .value = jpeg },
            .{ .name = "WAVPACK", .value = wavpack },
            .{ .name = "PPMD", .value = ppmd },
            .{ .name = "LZMA2", .value = lzma2 },
            .{ .name = "LZ4", .value = lz4 },
            .{ .name = "LZO", .value = lzo },
            .{ .name = "RAR", .value = rar },
            .{ .name = "XPRESS", .value = xpress },
            .{ .name = "LZX", .value = lzx },
            .{ .name = "LZMS", .value = lzms },
        };
    };

    pub const name_encoding = struct {
        pub const utf8: u32 = 0;
        pub const cp437: u32 = 1;
        pub const bytes: u32 = 2;
        pub const definitions = [_]Definition{
            .{ .name = "UTF8", .value = utf8 },
            .{ .name = "CP437", .value = cp437 },
            .{ .name = "BYTES", .value = bytes },
        };
    };

    pub const typedefs = [_][]const u8{
        "stdk_status", "stdk_cause", "stdk_state",  "stdk_op",
        "stdk_family", "stdk_verb",  "stdk_format",
    };

    pub const groups = [_]Group{
        .{ .prefix = "STDK_", .definitions = &status.definitions },
        .{ .prefix = "STDK_CAUSE_", .definitions = &cause.definitions },
        .{ .prefix = "STDK_", .definitions = &state.definitions },
        .{ .prefix = "STDK_OP_", .definitions = &op.definitions },
        .{ .prefix = "STDK_", .definitions = &family.definitions },
        .{ .prefix = "STDK_VERB_", .definitions = &verb.definitions },
        .{ .prefix = "STDK_", .definitions = &provider.definitions },
        .{ .prefix = "STDK_PLAN_", .definitions = &plan_flags.definitions },
        .{ .prefix = "STDK_STREAM_", .definitions = &stream_flags.definitions },
        .{ .prefix = "STDK_", .definitions = &kind.definitions },
        .{ .prefix = "STDK_METADATA_", .definitions = &metadata_flags.definitions },
        .{ .prefix = "STDK_METHOD_", .definitions = &compression_method.definitions },
        .{ .prefix = "STDK_ENCODING_", .definitions = &name_encoding.definitions },
    };

    pub const Header = extern struct {
        structure_size: u32,
        kind: u32,
    };

    pub const Stream = extern struct {
        header: Header,
        flags: u32,
        userdata: ?*anyopaque,
        read: ?*const fn (?*anyopaque, ?*anyopaque, u64, *u64, *State, *Fault) callconv(.c) Self.Status,
        write: ?*const fn (?*anyopaque, ?*const anyopaque, u64, *u64, *Fault) callconv(.c) Self.Status,
        seek: ?*const fn (?*anyopaque, i64, u32, *u64, *Fault) callconv(.c) Self.Status,
        size: ?*const fn (?*anyopaque, *u64, *Fault) callconv(.c) Self.Status,
        commit: ?*const fn (?*anyopaque, *Fault) callconv(.c) Self.Status,
    };

    pub const Allocator = extern struct {
        header: Header,
        userdata: ?*anyopaque,
        alloc: ?*const fn (?*anyopaque, u64, u64) callconv(.c) ?*anyopaque,
        free: ?*const fn (?*anyopaque, ?*anyopaque, u64, u64) callconv(.c) void,
    };

    pub const Limits = extern struct {
        header: Header,
        encoded: u64,
        decoded: u64,
        work: u64,
        entries: u64,
        step: u64,
    };

    pub const Plan = extern struct {
        header: Header,
        family: Family,
        verb: Verb,
        format: Format,
        provider: u32,
        flags: u32,
        options: ?*const anyopaque,
        options_size: u64,
        source: ?*const Stream,
        sink: ?*const Stream,
        manifest: ?*const Metadata,
        manifest_count: u64,
        prefix: ?[*]const u8,
        prefix_len: u64,
        limits: Limits,
        reserved: ?*const anyopaque,
        reserved_size: u64,
    };

    pub const Resolution = extern struct {
        header: Header,
        family: Family,
        verb: Verb,
        format: Format,
        storage_size: u64,
        storage_align: u64,
        prefix_needed: u64,
    };

    pub const Progress = extern struct {
        header: Header,
        state: State,
        cause: Cause,
        consumed: u64,
        produced: u64,
        entries: u64,
    };

    pub const Fault = extern struct {
        header: Header,
        cause: Cause,
        format: Format,
        ordinal: u64,
        required: u64,
        available: u64,
        detail: ?[*]const u8,
    };

    pub const Metadata = extern struct {
        header: Header,
        ordinal: u64,
        count: u64,
        name: ?[*]u8,
        name_capacity: u64,
        name_length: u64,
        link: ?[*]u8,
        link_capacity: u64,
        link_length: u64,
        size: u64,
        mtime: u64,
        mode: u32,
        uid: u64,
        gid: u64,
        type: u32,
        flags: u32,
        sink: ?*Stream,
        part_index: u64,
        part_count: u64,
        part_offset: u64,
        part_size: u64,
        method: u32,
        encrypted: u32,
        encoding: u32,
    };

    pub const Frame = extern struct {
        header: Header,
        library: u32,
        function: u32,
        arguments: ?[*]const u8,
        arguments_size: u64,
        output: ?[*]u8,
        output_size: u64,
        diagnostic: ?[*]u8,
        diagnostic_size: u64,
        workspace: ?[*]u8,
        workspace_size: u64,
        callback: ?*const fn (?*anyopaque, u64, ?[*]const u8, u64, ?[*]u8, u64, ?*u64, ?[*]u8, u64, ?*u64, *Fault) callconv(.c) Self.Status,
        callback_context: ?*anyopaque,
    };

    pub const Descriptor = extern struct {
        header: Header,
        name: [max_name]u8,
        family: Family,
        verbs: u32,
        option_tags: ?[*]const u32,
        option_count: u64,
        capabilities: u32,
        provider_mask: u32,
    };

    pub const Index = extern struct {
        header: Header,
        version: u32,
        count: u64,
        descriptors: ?[*]const Descriptor,
    };

    pub const Abi = extern struct {
        header: Header,
        abi: u32,
        catalog: u32,
    };

    pub const Handle = opaque {};

    comptime {
        if (@sizeOf(usize) == 8) {
            if (@sizeOf(Header) != 8) @compileError("stdk_header layout drifted.");
            if (@sizeOf(Stream) != 64) @compileError("stdk_stream layout drifted.");
            if (@sizeOf(Allocator) != 32) @compileError("stdk_allocator layout drifted.");
            if (@sizeOf(Limits) != 48) @compileError("stdk_limits layout drifted.");
            if (@sizeOf(Plan) != 160) @compileError("stdk_plan layout drifted.");
            if (@sizeOf(Resolution) != 48) @compileError("stdk_resolution layout drifted.");
            if (@sizeOf(Progress) != 40) @compileError("stdk_progress layout drifted.");
            if (@sizeOf(Fault) != 48) @compileError("stdk_fault layout drifted.");
            if (@sizeOf(Metadata) != 176) @compileError("stdk_metadata layout drifted.");
            if (@sizeOf(Frame) != 96) @compileError("stdk_frame layout drifted.");
            if (@sizeOf(Descriptor) != 72) @compileError("stdk_descriptor layout drifted.");
            if (@sizeOf(Index) != 32) @compileError("stdk_index layout drifted.");
            if (@sizeOf(Abi) != 16) @compileError("stdk_abi layout drifted.");
            if (@offsetOf(Plan, "options") != 32) @compileError("stdk_plan options offset drifted.");
            if (@offsetOf(Plan, "limits") != 96) @compileError("stdk_plan limits offset drifted.");
            if (@offsetOf(Plan, "reserved") != 144) @compileError("stdk_plan reserved offset drifted.");
            if (@offsetOf(Index, "count") != 16) @compileError("stdk_index count offset drifted.");
            if (@offsetOf(Metadata, "uid") != 96) @compileError("stdk_metadata uid offset drifted.");
            if (@offsetOf(Metadata, "method") != 160) @compileError("stdk_metadata method offset drifted.");
            if (@offsetOf(Metadata, "encrypted") != 164) @compileError("stdk_metadata encrypted offset drifted.");
            if (@offsetOf(Metadata, "encoding") != 168) @compileError("stdk_metadata encoding offset drifted.");
        }
    }
};

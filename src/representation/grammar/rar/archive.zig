const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception = @import("../../../common/primitive/exception.zig");
const sink = @import("../../../common/sink.zig");
const blake2sp = @import("blake2sp.zig");
const crypto_mod = @import("crypto.zig");
const filter = @import("filter.zig");
const header = @import("header.zig");
const unpack20 = @import("unpack20.zig");
const unpack29 = @import("unpack29.zig");
const unpack50 = @import("unpack50.zig");

const Exception = exception.Exception;
const Sink = sink.Sink;
pub const DecodeOptions = crypto_mod.DecodeOptions;
const Rar5Keys = crypto_mod.Rar5Keys;
const passwordToUtf16Le = crypto_mod.passwordToUtf16Le;
const rar4Kdf = crypto_mod.rar4Kdf;
const rar5Kdf = crypto_mod.rar5Kdf;
const rar5PswCheck = crypto_mod.rar5PswCheck;
pub const PendingFilter = filter.Pending;
pub const filter_scratch_extra = filter.scratch_max;
const Entry = header.Entry;
pub const Family = header.Family;
pub const SplitPart = header.SplitPart;
pub const rar4_name_stage_max = header.rar4_name_stage_max;
pub const rar4_signature = header.rar4_signature;
pub const rar5_signature = header.rar5_signature;

pub const RarInfo = struct {
    name: []const u8,
    size: u64,
    data_offset: u64,
    packed_size: u64,
    crc: u32,
    has_crc: bool = true,
    ordinal: usize,
    family: Family = .rar5,
    method: u8 = 0,
    unpack_version: u8 = 0,
    window_bytes: u64 = 0,
    mtime: u64 = 0,
    solid: bool = false,
    group_window_bytes: u64 = 0,
    encrypted: bool = false,
};

pub const unpack29_min_window = filter.vm_max_block * 2;

pub const max_pending = @max(unpack29.max_pending_filters, unpack50.max_pending_filters);

pub const DecodeBuffers = struct {
    packed_stage: []u8 = &.{},
    state: []align(8) u8,
    window: []u8,
    table_pool: []u16,
    pending: []filter.Pending,
    filter_scratch: []u8,
    ppm_heap: []u8,
    split_parts: []SplitPart = &.{},

    pub fn state50(self: *DecodeBuffers) Exception!*unpack50.Unpacker {
        if (self.state.len < @sizeOf(unpack50.Unpacker)) return error.InternalException;
        return @ptrCast(@alignCast(self.state.ptr));
    }

    pub fn state29(self: *DecodeBuffers) Exception!*unpack29.Unpacker {
        if (self.state.len < @sizeOf(unpack29.Unpacker)) return error.InternalException;
        return @ptrCast(@alignCast(self.state.ptr));
    }

    pub fn state20(self: *DecodeBuffers) Exception!*unpack20.Decoder {
        if (self.state.len < @sizeOf(unpack20.Decoder)) return error.InternalException;
        return @ptrCast(@alignCast(self.state.ptr));
    }
};

pub const table_pool_words = unpack50.table_pool_words * 4;

pub const max_unpacker_bytes = @max(@sizeOf(unpack50.Unpacker), @max(@sizeOf(unpack29.Unpacker), @sizeOf(unpack20.Decoder)));

fn walkComplete(ctx: anytype) bool {
    const Ctx = @typeInfo(@TypeOf(ctx)).pointer.child;
    if (comptime !std.meta.hasFn(Ctx, "complete")) return false;
    return ctx.complete();
}

const CountCtx = struct { count: usize = 0, max_entries: u64 };

fn countVisit(ctx: *CountCtx, entry: Entry) Exception!void {
    if (entry.is_directory) return;
    if (ctx.count >= ctx.max_entries) return error.ResourceException;
    ctx.count = try bounds.addUsize(ctx.count, 1);
}

pub fn walkArchive(archive: []const u8, opts: DecodeOptions, ctx: anytype, comptime visit: fn (@TypeOf(ctx), Entry) Exception!void) Exception!void {
    const located = try header.detect(archive, opts.provider);
    switch (located.family) {
        .rar4 => try walkRar4(archive, located.offset, opts, ctx, visit),
        .rar5 => try walkRar5(archive, located.offset, opts, ctx, visit),
    }
}

fn walkRar5(archive: []const u8, offset: usize, opts: DecodeOptions, ctx: anytype, comptime visit: fn (@TypeOf(ctx), Entry) Exception!void) Exception!void {
    var reader = header.Rar5Reader.init(archive, offset);
    var seen_main = false;
    var ordinal: usize = 0;
    while (try reader.next(opts)) |h| {
        switch (h.kind) {
            .main => {
                if (h.main.volume or h.main.volnum != null) return error.UnsupportedException;
                if (h.flags & (header.rar5_flag_data | header.rar5_flag_split_before | header.rar5_flag_split_after | header.rar5_flag_child | header.rar5_flag_inherited) != 0)
                    return error.UnsupportedException;
                seen_main = true;
            },
            .end => {
                if (!seen_main) return error.DataException;
                if (h.end_volume) return error.UnsupportedException;
                return;
            },
            .service => {
                if (!seen_main) return error.DataException;
                if (h.flags & (header.rar5_flag_split_before | header.rar5_flag_split_after) != 0)
                    return error.UnsupportedException;
                continue;
            },
            .file => {
                if (!seen_main) return error.DataException;
                if (h.flags & (header.rar5_flag_split_before | header.rar5_flag_split_after) != 0)
                    return error.UnsupportedException;
                const file = h.file.?;
                if (file.is_directory) continue;
                const entry = try header.entry(h, ordinal, h.data_size, h.data_offset, opts);
                ordinal = try bounds.addUsize(ordinal, 1);
                try visit(ctx, entry);
                if (walkComplete(ctx)) return;
            },
            else => {},
        }
    }
    if (!seen_main) return error.DataException;
}

fn walkRar4(archive: []const u8, offset: usize, opts: DecodeOptions, ctx: anytype, comptime visit: fn (@TypeOf(ctx), Entry) Exception!void) Exception!void {
    var reader = header.Rar4Reader.init(archive, offset);
    var seen_main = false;
    var ordinal: usize = 0;
    while (try reader.next(opts)) |h| {
        switch (h.kind) {
            .main => {
                if (h.main.volume) return error.UnsupportedException;
                seen_main = true;
            },
            .end => return,
            .file => {
                if (!seen_main) return error.DataException;
                if (h.flags & (header.rar4_lhd_split_before | header.rar4_lhd_split_after) != 0)
                    return error.UnsupportedException;
                const file = h.file.?;
                if (file.is_directory) continue;
                const entry = try header.entry(h, ordinal, h.data_size, h.data_offset, opts);
                ordinal = try bounds.addUsize(ordinal, 1);
                try visit(ctx, entry);
                if (walkComplete(ctx)) return;
            },
            else => {},
        }
    }
    if (!seen_main) return error.DataException;
}

const Chain = struct {
    name_hash: u64,
    name_len: usize,
    compression: u64 = 0,
    method: u8 = 0,
    unpack_version: u8 = 0,
    identity_flags: u16 = 0,
    last_volume: usize,
    first_unpacked: u64 = 0,
    first_crypt: ?crypto_mod.Crypt = null,
    part_count: usize = 0,
    total_packed: usize = 0,

    fn init(file: header.File, volume: usize) Chain {
        return .{
            .name_hash = std.hash.Wyhash.hash(0, file.name),
            .name_len = file.name.len,
            .compression = file.compression,
            .method = file.method,
            .unpack_version = file.unpack_version,
            .identity_flags = file.identity_flags,
            .last_volume = volume,
            .first_unpacked = file.size,
            .first_crypt = file.crypt,
        };
    }

    fn matchesRar5(self: *const Chain, file: header.File) bool {
        return file.name.len == self.name_len and
            std.hash.Wyhash.hash(0, file.name) == self.name_hash and
            file.compression == self.compression and
            file.size == self.first_unpacked;
    }

    fn matchesRar4(self: *const Chain, file: header.File) bool {
        return file.name.len == self.name_len and
            std.hash.Wyhash.hash(0, file.name) == self.name_hash and
            file.size == self.first_unpacked and
            file.method == self.method and
            file.unpack_version == self.unpack_version and
            file.identity_flags == self.identity_flags;
    }
};

fn walkRar5Volumes(volumes: []const []const u8, parts_scratch: []SplitPart, opts: DecodeOptions, ctx: anytype, comptime visit: fn (@TypeOf(ctx), Entry) Exception!void) Exception!void {
    if (volumes.len == 0) return error.DataException;
    var ordinal: usize = 0;
    var chain: ?Chain = null;
    for (volumes, 0..) |archive, volume_index| {
        if (archive.len < header.rar5_signature.len or
            !std.mem.eql(u8, archive[0..header.rar5_signature.len], &header.rar5_signature))
        {
            if (archive.len >= header.rar4_signature.len and
                std.mem.eql(u8, archive[0..header.rar4_signature.len], &header.rar4_signature))
                return error.UnsupportedException;
            return error.DataException;
        }
        var reader = header.Rar5Reader.init(archive, 0);
        var seen_main = false;
        var ended = false;
        while (try reader.next(opts)) |h| {
            switch (h.kind) {
                .main => {
                    if (h.flags & (header.rar5_flag_data | header.rar5_flag_split_before | header.rar5_flag_split_after | header.rar5_flag_child | header.rar5_flag_inherited) != 0)
                        return error.UnsupportedException;
                    if (volume_index == 0) {
                        if (h.main.volnum != null) return error.DataException;
                        if (volumes.len > 1 and !h.main.volume) return error.DataException;
                    } else {
                        if (!h.main.volume) return error.DataException;
                        if (h.main.volnum != @as(u64, @intCast(volume_index))) return error.DataException;
                    }
                    seen_main = true;
                },
                .end => {
                    if (!seen_main) return error.DataException;
                    if (h.end_next_volume) {
                        if (volume_index + 1 >= volumes.len) return error.DataException;
                        ended = true;
                        break;
                    }
                    if (volume_index + 1 != volumes.len) return error.DataException;
                    if (chain != null) return error.DataException;
                    return;
                },
                .service => {
                    if (!seen_main) return error.DataException;
                    continue;
                },
                .file => {
                    if (!seen_main) return error.DataException;
                    const file = h.file.?;
                    if (file.is_directory and (file.split_before or file.split_after))
                        return error.DataException;
                    if (file.is_directory) continue;
                    if (chain == null) {
                        if (file.split_before) return error.DataException;
                        chain = Chain.init(file, volume_index);
                    } else {
                        if (!file.split_before) return error.DataException;
                        if (!chain.?.matchesRar5(file)) return error.DataException;
                        if (volume_index <= chain.?.last_volume) return error.DataException;
                        chain.?.last_volume = volume_index;
                        if (chain.?.first_crypt == null) chain.?.first_crypt = file.crypt;
                    }
                    const part_packed = std.math.cast(usize, h.data_size) orelse return error.ResourceException;
                    const part_offset = std.math.cast(usize, h.data_offset) orelse return error.ResourceException;
                    chain.?.total_packed = try bounds.addUsize(chain.?.total_packed, part_packed);
                    if (parts_scratch.len > 0) {
                        if (chain.?.part_count >= parts_scratch.len) return error.InternalException;
                        parts_scratch[chain.?.part_count] = .{
                            .volume = volume_index,
                            .offset = part_offset,
                            .packed_size = part_packed,
                        };
                    }
                    chain.?.part_count = try bounds.addUsize(chain.?.part_count, 1);
                    if (!file.split_after) {
                        const head = chain.?;
                        var final_header = h;
                        var final_file = file;
                        final_file.crypt = head.first_crypt;
                        final_header.file = final_file;
                        var entry = try header.entry(final_header, ordinal, head.total_packed, h.data_offset, opts);
                        entry.size = head.first_unpacked;
                        if (parts_scratch.len > 0) {
                            entry.parts = parts_scratch[0..head.part_count];
                            entry.data_offset = parts_scratch[0].offset;
                        }
                        chain = null;
                        ordinal = try bounds.addUsize(ordinal, 1);
                        try visit(ctx, entry);
                        if (walkComplete(ctx)) return;
                    }
                },
                else => {},
            }
        }
        if (ended) continue;
        if (!seen_main) return error.DataException;
        if (volume_index + 1 != volumes.len) return error.DataException;
        if (chain != null) return error.DataException;
        return;
    }
    return error.DataException;
}

fn walkRar4Volumes(volumes: []const []const u8, parts_scratch: []SplitPart, opts: DecodeOptions, ctx: anytype, comptime visit: fn (@TypeOf(ctx), Entry) Exception!void) Exception!void {
    if (volumes.len == 0) return error.DataException;
    var ordinal: usize = 0;
    var chain: ?Chain = null;
    var crypt: ?header.Rar4HeaderCrypt = null;
    for (volumes, 0..) |archive, volume_index| {
        if (archive.len < header.rar4_signature.len or
            !std.mem.eql(u8, archive[0..header.rar4_signature.len], &header.rar4_signature))
        {
            if (archive.len >= header.rar5_signature.len and
                std.mem.eql(u8, archive[0..header.rar5_signature.len], &header.rar5_signature))
                return error.UnsupportedException;
            return error.DataException;
        }
        var reader = header.Rar4Reader{ .archive = archive, .cursor = header.rar4_signature.len, .crypt = crypt };
        var seen_main = false;
        while (try reader.next(opts)) |h| {
            switch (h.kind) {
                .main => {
                    if (h.flags & header.rar4_mhd_password != 0) {
                        const password = opts.password orelse return error.UnsupportedException;
                        if (reader.crypt == null) {
                            var utf16_buffer: [2 * 512]u8 = undefined;
                            const utf16 = try crypto_mod.passwordToUtf16Le(password, &utf16_buffer);
                            reader.crypt = .{ .utf16 = utf16_buffer, .utf16_len = utf16.len };
                        }
                    } else if (reader.crypt != null) {
                        return error.DataException;
                    }
                    if (volumes.len > 1 and !h.main.volume) return error.DataException;
                    seen_main = true;
                },
                .end => {
                    if (!seen_main) return error.DataException;
                    if (volume_index + 1 != volumes.len) return error.DataException;
                    if (chain != null) return error.DataException;
                    return;
                },
                .file => {
                    if (!seen_main) return error.DataException;
                    const file = h.file.?;
                    if (file.is_directory and (file.split_before or file.split_after))
                        return error.DataException;
                    if (!file.is_directory) {
                        if (chain == null) {
                            if (file.split_before) return error.DataException;
                            chain = Chain.init(file, volume_index);
                        } else {
                            if (!file.split_before) return error.DataException;
                            if (!chain.?.matchesRar4(file)) return error.DataException;
                            if (volume_index <= chain.?.last_volume) return error.DataException;
                            chain.?.last_volume = volume_index;
                        }
                        const part_packed = std.math.cast(usize, h.data_size) orelse return error.ResourceException;
                        const part_offset = std.math.cast(usize, h.data_offset) orelse return error.ResourceException;
                        chain.?.total_packed = try bounds.addUsize(chain.?.total_packed, part_packed);
                        if (parts_scratch.len > 0) {
                            if (chain.?.part_count >= parts_scratch.len) return error.InternalException;
                            parts_scratch[chain.?.part_count] = .{
                                .volume = volume_index,
                                .offset = part_offset,
                                .packed_size = part_packed,
                            };
                        }
                        chain.?.part_count = try bounds.addUsize(chain.?.part_count, 1);
                        if (!file.split_after) {
                            const head = chain.?;
                            var entry = try header.entry(h, ordinal, head.total_packed, h.data_offset, opts);
                            entry.size = head.first_unpacked;
                            if (parts_scratch.len > 0) {
                                entry.parts = parts_scratch[0..head.part_count];
                                entry.data_offset = parts_scratch[0].offset;
                            }
                            chain = null;
                            ordinal = try bounds.addUsize(ordinal, 1);
                            try visit(ctx, entry);
                            if (walkComplete(ctx)) return;
                        }
                    }
                },
                else => {},
            }
        }
        crypt = reader.crypt;
        if (!seen_main) return error.DataException;
        if (volume_index + 1 == volumes.len and chain != null) return error.DataException;
    }
}

fn replayWindowBytes(entry: Entry) u64 {
    if (entry.family == .rar4 and (entry.unpack_version == 29 or entry.unpack_version == 36))
        return @max(entry.window_bytes, unpack29_min_window);
    return entry.window_bytes;
}

const GroupTracker = struct {
    start: usize = 0,
    max_window: u64 = 0,

    fn update(self: *GroupTracker, entry: Entry) void {
        if (!entry.solid) {
            self.start = entry.ordinal;
            self.max_window = 0;
        }
        if (entry.ordinal >= self.start) {
            const window = replayWindowBytes(entry);
            if (window > self.max_window) self.max_window = window;
        }
    }
};

fn toInfo(entry: Entry, group_window: u64) RarInfo {
    return .{
        .name = entry.name,
        .size = entry.size,
        .data_offset = entry.data_offset,
        .packed_size = entry.packed_size,
        .crc = entry.crc,
        .has_crc = entry.has_crc,
        .ordinal = entry.ordinal,
        .family = entry.family,
        .method = entry.method,
        .unpack_version = entry.unpack_version,
        .window_bytes = entry.window_bytes,
        .mtime = entry.mtime,
        .solid = entry.solid,
        .group_window_bytes = group_window,
        .encrypted = entry.crypt != null,
    };
}

const FindCtx = struct {
    target: usize,
    ordinal: usize = 0,
    found: ?RarInfo = null,
    max_entries: u64,
    group: GroupTracker = .{},

    pub fn complete(self: *const FindCtx) bool {
        return self.found != null;
    }
};

fn findVisit(ctx: *FindCtx, entry: Entry) Exception!void {
    if (entry.is_directory) return;
    if (ctx.ordinal >= ctx.max_entries) return error.ResourceException;
    if (ctx.ordinal <= ctx.target) ctx.group.update(entry);
    if (ctx.found == null and ctx.ordinal == ctx.target) {
        ctx.found = toInfo(entry, ctx.group.max_window);
    }
    ctx.ordinal = try bounds.addUsize(ctx.ordinal, 1);
}

const LocateCtx = struct {
    target: usize,
    ordinal: usize = 0,
    target_entry: ?Entry = null,
    group: GroupTracker = .{},

    pub fn complete(self: *const LocateCtx) bool {
        if (self.target_entry) |entry| return entry.method != 0;
        return false;
    }
};

fn locateVisit(ctx: *LocateCtx, entry: Entry) Exception!void {
    if (entry.is_directory) return;
    if (ctx.ordinal > ctx.target) return;
    ctx.group.update(entry);
    if (ctx.ordinal == ctx.target) ctx.target_entry = entry;
    ctx.ordinal = try bounds.addUsize(ctx.ordinal, 1);
}

const Source = union(enum) {
    single: []const u8,
    volumes: []const []const u8,
};

fn walkSource(source: Source, opts: DecodeOptions, ctx: anytype, comptime visit: fn (@TypeOf(ctx), Entry) Exception!void) Exception!void {
    switch (source) {
        .single => |archive| try walkArchive(archive, opts, ctx, visit),
        .volumes => |volumes| try walkVolumes(volumes, opts, ctx, visit),
    }
}

fn walkVolumes(volumes: []const []const u8, opts: DecodeOptions, ctx: anytype, comptime visit: fn (@TypeOf(ctx), Entry) Exception!void) Exception!void {
    if (volumes.len == 0) return error.DataException;
    switch ((try header.detect(volumes[0], opts.provider)).family) {
        .rar4 => try walkRar4Volumes(volumes, &.{}, opts, ctx, visit),
        .rar5 => try walkRar5Volumes(volumes, &.{}, opts, ctx, visit),
    }
}

fn walkVolumesWithParts(volumes: []const []const u8, parts: []SplitPart, opts: DecodeOptions, ctx: anytype, comptime visit: fn (@TypeOf(ctx), Entry) Exception!void) Exception!void {
    if (volumes.len == 0) return error.DataException;
    switch ((try header.detect(volumes[0], opts.provider)).family) {
        .rar4 => try walkRar4Volumes(volumes, parts, opts, ctx, visit),
        .rar5 => try walkRar5Volumes(volumes, parts, opts, ctx, visit),
    }
}

fn payload(source: Source, entry: Entry, opts: DecodeOptions, bufs: *DecodeBuffers) Exception![]const u8 {
    return switch (source) {
        .single => |archive| singlePayload(archive, entry, opts, bufs),
        .volumes => |volumes| gatherParts(entry, volumes, opts, bufs),
    };
}

fn singlePayload(archive: []const u8, entry: Entry, opts: DecodeOptions, bufs: *DecodeBuffers) Exception![]const u8 {
    const packed_data = try bounds.slice(archive, entry.data_offset, entry.packed_size);
    const crypt = entry.crypt orelse return packed_data;
    const password = opts.password orelse return error.UnsupportedException;
    if (bufs.packed_stage.len < packed_data.len) return error.InternalException;
    var decryptor = try crypto_mod.Decryptor.init(crypt, password, opts, packed_data.len);
    try decryptor.decryptPart(bufs.packed_stage[0..packed_data.len], packed_data);
    return bufs.packed_stage[0..packed_data.len];
}

fn gatherParts(entry: Entry, volumes: []const []const u8, opts: DecodeOptions, bufs: *DecodeBuffers) Exception![]const u8 {
    if (entry.parts.len == 0) return error.InternalException;
    var total: usize = 0;
    for (entry.parts) |part| total = try bounds.addUsize(total, part.packed_size);

    const crypt = entry.crypt orelse {
        if (entry.parts.len == 1) {
            const part = entry.parts[0];
            return bounds.slice(volumes[part.volume], part.offset, part.packed_size);
        }
        if (bufs.packed_stage.len < total) return error.InternalException;
        var staged: usize = 0;
        for (entry.parts) |part| {
            const src = try bounds.slice(volumes[part.volume], part.offset, part.packed_size);
            @memcpy(bufs.packed_stage[staged..][0..src.len], src);
            staged += src.len;
        }
        if (staged != total) return error.InternalException;
        return bufs.packed_stage[0..total];
    };

    const password = opts.password orelse return error.UnsupportedException;
    if (bufs.packed_stage.len < total) return error.InternalException;
    var decryptor = try crypto_mod.Decryptor.init(crypt, password, opts, total);
    var staged: usize = 0;
    for (entry.parts) |part| {
        const src = try bounds.slice(volumes[part.volume], part.offset, part.packed_size);
        if (total != 0 and src.len < crypto.block_length) return error.DataException;
        const dst = bufs.packed_stage[staged..][0..src.len];
        try decryptor.decryptPart(dst, src);
        staged += src.len;
    }
    if (staged != total) return error.InternalException;
    return bufs.packed_stage[0..total];
}

const Decoder = struct {
    context: *anyopaque,
    decode_fn: *const fn (*anyopaque, []const u8, u64, bool, Sink) Exception!usize,

    fn bind(comptime T: type, state: *T) Decoder {
        const adapter = struct {
            fn decode(context: *anyopaque, packed_data: []const u8, size: u64, solid: bool, out: Sink) Exception!usize {
                const typed: *T = @ptrCast(@alignCast(context));
                return typed.decodeFile(packed_data, size, solid, out);
            }
        };
        return .{ .context = @ptrCast(state), .decode_fn = adapter.decode };
    }

    inline fn decodeFile(self: Decoder, packed_data: []const u8, size: u64, solid: bool, out: Sink) Exception!usize {
        return self.decode_fn(self.context, packed_data, size, solid, out);
    }
};

fn versionClass(version: u8) u8 {
    return switch (version) {
        20, 26 => 20,
        29, 36 => 29,
        else => version,
    };
}

fn makeDecoder(target: Entry, bufs: *DecodeBuffers, window_len: usize, opts: DecodeOptions) Exception!Decoder {
    if (bufs.window.len < window_len) return error.InternalException;
    if (bufs.filter_scratch.len < window_len + filter_scratch_extra) return error.InternalException;
    switch (target.family) {
        .rar5 => {
            if (bufs.table_pool.len < unpack50.table_pool_words * 4) return error.InternalException;
            if (bufs.pending.len < unpack50.max_pending_filters) return error.InternalException;
            const state = try bufs.state50();
            try state.init(
                bufs.window[0..window_len],
                bufs.table_pool[0 .. unpack50.table_pool_words * 4],
                bufs.filter_scratch,
                bufs.pending,
                target.unpack_version == 70,
            );
            return Decoder.bind(unpack50.Unpacker, state);
        },
        .rar4 => switch (target.unpack_version) {
            29, 36 => {
                if (bufs.table_pool.len < unpack29.table_pool_words * 4) return error.InternalException;
                if (bufs.pending.len < unpack29.max_pending_filters) return error.InternalException;
                const state = try bufs.state29();
                try state.init(
                    bufs.window[0..window_len],
                    bufs.table_pool[0 .. unpack29.table_pool_words * 4],
                    bufs.filter_scratch,
                    bufs.pending,
                    bufs.ppm_heap,
                    opts.provider,
                );
                return Decoder.bind(unpack29.Unpacker, state);
            },
            20, 26 => {
                if (bufs.table_pool.len < unpack20.table_pool_words) return error.InternalException;
                const state = try bufs.state20();
                try state.init(
                    bufs.window[0..window_len],
                    bufs.table_pool[0..unpack20.table_pool_words],
                    bufs.filter_scratch,
                    bufs.pending,
                );
                return Decoder.bind(unpack20.Decoder, state);
            },
            else => return error.UnsupportedException,
        },
    }
}

const ReplayCtx = struct {
    decoder: *Decoder,
    source: Source,
    locate: *const LocateCtx,
    output: []u8,
    opts: DecodeOptions,
    bufs: *DecodeBuffers,
    target_version: u8,

    fn visit(ctx: *@This(), entry: Entry) Exception!void {
        if (entry.is_directory) return;
        if (entry.ordinal > ctx.locate.target) return;
        if (entry.ordinal < ctx.locate.group.start) return;
        if (entry.method == 0) return;
        if (versionClass(entry.unpack_version) != versionClass(ctx.target_version)) return error.UnsupportedException;
        const packed_data = try payload(ctx.source, entry, ctx.opts, ctx.bufs);
        if (entry.ordinal == ctx.locate.target) {
            const size = std.math.cast(usize, entry.size) orelse return error.ResourceException;
            var buffer = sink.BufferSink.init(ctx.output[0..size]);
            const produced = try ctx.decoder.decodeFile(packed_data, entry.size, entry.solid, buffer.sink());
            if (buffer.overflowed or produced != size) return error.DataException;
        } else {
            var discard = sink.DiscardSink{};
            const produced = try ctx.decoder.decodeFile(packed_data, entry.size, entry.solid, discard.sink());
            if (@as(u64, produced) != entry.size) return error.DataException;
        }
    }
};

const StoreCtx = struct {
    source: Source,
    target: usize,
    output: []u8,
    opts: DecodeOptions,
    bufs: *DecodeBuffers,
    done: bool = false,

    fn visit(ctx: *StoreCtx, entry: Entry) Exception!void {
        if (ctx.done or entry.ordinal != ctx.target) return;
        const size = std.math.cast(usize, entry.size) orelse return error.ResourceException;
        const packed_data = try payload(ctx.source, entry, ctx.opts, ctx.bufs);
        if (packed_data.len < size) return error.DataException;
        @memcpy(ctx.output[0..size], packed_data[0..size]);
        ctx.done = true;
    }
};

fn replay(source: Source, opts: DecodeOptions, locate: *const LocateCtx, target: Entry, output: []u8, bufs: *DecodeBuffers, window_len: usize) Exception!void {
    if (target.method == 0) {
        switch (source) {
            .single => {
                const payload_data = try payload(source, target, opts, bufs);
                if (payload_data.len < output.len) return error.DataException;
                @memcpy(output, payload_data[0..output.len]);
            },
            .volumes => {
                var store: StoreCtx = .{
                    .source = source,
                    .target = locate.target,
                    .output = output,
                    .opts = opts,
                    .bufs = bufs,
                };
                try walkVolumesWithParts(source.volumes, bufs.split_parts, opts, &store, StoreCtx.visit);
                if (!store.done) return error.DataException;
            },
        }
        return;
    }

    var decoder = try makeDecoder(target, bufs, window_len, opts);
    var ctx: ReplayCtx = .{
        .decoder = &decoder,
        .source = source,
        .locate = locate,
        .output = output,
        .opts = opts,
        .bufs = bufs,
        .target_version = target.unpack_version,
    };
    switch (source) {
        .single => |archive| try walkArchive(archive, opts, &ctx, ReplayCtx.visit),
        .volumes => |volumes| try walkVolumesWithParts(volumes, bufs.split_parts, opts, &ctx, ReplayCtx.visit),
    }
}

fn verify(entry: Entry, data: []const u8, opts: DecodeOptions) Exception!void {
    var hash_key: ?[32]u8 = null;
    if (entry.crypt) |c| {
        switch (c) {
            .rar5 => |r5| if (r5.hashmac) {
                const password = opts.password orelse return error.UnsupportedException;
                const keys = try crypto_mod.rar5Kdf(password, &r5.salt, r5.lg2count, opts);
                hash_key = keys.hash_key;
            },
            .rar4 => {},
        }
    }
    if (entry.has_crc) {
        const crc = checksum.crc32With(opts.provider, data);
        if (hash_key) |key| {
            const mac = crypto_mod.rar5CrcMac(opts.provider, crc, &key);
            if (!crypto.constantTimeEql(std.mem.asBytes(&mac), std.mem.asBytes(&entry.crc))) return error.IntegrityException;
        } else if (crc != entry.crc) return error.IntegrityException;
    }
    if (entry.blake2) |expected| {
        var got: [32]u8 = undefined;
        blake2sp.blake2sp(data, &got);
        if (hash_key) |key| {
            const mac = crypto_mod.rar5BlakeMac(opts.provider, &got, &key);
            if (!crypto.constantTimeEql(&expected, &mac)) return error.IntegrityException;
        } else if (!crypto.constantTimeEql(&expected, &got)) return error.IntegrityException;
    }
}

fn decodeSource(source: Source, ordinal: usize, output: []u8, bufs: *DecodeBuffers, opts: DecodeOptions) Exception!usize {
    var kdf_memo: crypto_mod.Rar5KdfMemo = .{};
    var memo_opts = opts;
    memo_opts.kdf_memo = &kdf_memo;
    var locate: LocateCtx = .{ .target = ordinal };
    try walkSource(source, memo_opts, &locate, locateVisit);
    const target = locate.target_entry orelse return error.DataException;
    if (target.is_directory) return error.DataException;

    const size = std.math.cast(usize, target.size) orelse return error.ResourceException;
    if (output.len < size) return error.CapacityException;
    const window_len = std.math.cast(usize, locate.group.max_window) orelse return error.ResourceException;
    try replay(source, memo_opts, &locate, target, output[0..size], bufs, window_len);
    try verify(target, output[0..size], memo_opts);
    return size;
}

fn inspectSource(source: Source, ordinal: usize, max_entries: u64, opts: DecodeOptions) Exception!RarInfo {
    var ctx: FindCtx = .{ .target = ordinal, .max_entries = max_entries };
    try walkSource(source, opts, &ctx, findVisit);
    return ctx.found orelse error.DataException;
}

fn countSource(source: Source, max_entries: u64, opts: DecodeOptions) Exception!usize {
    var ctx: CountCtx = .{ .max_entries = max_entries };
    try walkSource(source, opts, &ctx, countVisit);
    return ctx.count;
}

pub fn rarInspectCount(archive: []const u8, max_entries: u64) Exception!usize {
    return countSource(.{ .single = archive }, max_entries, .{});
}

pub fn rarInspectCountOpts(archive: []const u8, max_entries: u64, opts: DecodeOptions) Exception!usize {
    return countSource(.{ .single = archive }, max_entries, opts);
}

pub fn rarInspectOrdinalOpts(archive: []const u8, ordinal: usize, max_entries: u64, opts: DecodeOptions) Exception!RarInfo {
    return inspectSource(.{ .single = archive }, ordinal, max_entries, opts);
}

pub fn rarDecodeOrdinal(archive: []const u8, ordinal: usize, output: []u8, bufs: *DecodeBuffers, opts: DecodeOptions) Exception!usize {
    return decodeSource(.{ .single = archive }, ordinal, output, bufs, opts);
}

pub fn rarVolumeCount(volumes: []const []const u8, max_entries: u64, opts: DecodeOptions) Exception!usize {
    return countSource(.{ .volumes = volumes }, max_entries, opts);
}

pub fn rarVolumeInspectOrdinal(volumes: []const []const u8, ordinal: usize, max_entries: u64, opts: DecodeOptions) Exception!RarInfo {
    return inspectSource(.{ .volumes = volumes }, ordinal, max_entries, opts);
}

pub fn rarVolumeDecodeOrdinal(volumes: []const []const u8, ordinal: usize, output: []u8, bufs: *DecodeBuffers, opts: DecodeOptions) Exception!usize {
    return decodeSource(.{ .volumes = volumes }, ordinal, output, bufs, opts);
}

const TestEntries = struct {
    count: usize = 0,
    names: [4][64]u8 = .{ @splat(0), @splat(0), @splat(0), @splat(0) },
    name_lens: [4]usize = @splat(0),
    sizes: [4]u64 = @splat(0),
    data_offsets: [4]u64 = @splat(0),
    packed_sizes: [4]u64 = @splat(0),
    unpack_versions: [4]u8 = @splat(0),
    window_bytes: [4]u64 = @splat(0),
    pswchecks: [4]?[8]u8 = @splat(null),
    encrypted: [4]bool = @splat(false),

    fn name(self: *const TestEntries, index: usize) []const u8 {
        return self.names[index][0..self.name_lens[index]];
    }
};

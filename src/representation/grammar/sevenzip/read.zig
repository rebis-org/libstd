const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const bcj2 = @import("../../leaf/bcj2/onprem.zig");
const codec = @import("codec.zig");
const header = @import("header.zig");
const method = @import("method.zig");
const model = @import("model.zig");
const seal = @import("seal.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
const Info = model.Info;
const Options = model.Options;

pub const Archive = struct {
    data: []const u8,
    states: []const header.State,

    pub fn count(self: *const Archive) u64 {
        return self.states.len;
    }

    pub fn info(self: *const Archive, ordinal: u64) Exception!Info {
        return (try self.state(ordinal)).info;
    }

    fn state(self: *const Archive, ordinal: u64) Exception!*const header.State {
        const index = std.math.cast(usize, ordinal) orelse return error.DataException;
        if (index >= self.states.len) return error.DataException;
        return &self.states[index];
    }

    pub fn decode(self: *const Archive, ordinal: u64, output: []u8, workspace: *Workspace, limits: Limits, options: *const Options) Exception!usize {
        const entry = try self.state(ordinal);
        const record = entry.info;
        const size = std.math.cast(usize, record.size) orelse return error.ResourceException;
        if (output.len < size) return error.CapacityException;
        if (size == 0) return 0;
        const folder = entry.folder orelse return error.DataException;
        const multi = folder.num_substreams > 1;
        const target_size = if (multi) std.math.cast(usize, folder.unpack_size) orelse return error.ResourceException else size;
        if (multi and target_size > limits.decoded_bytes) return error.ResourceException;
        const target = if (multi) try workspace.take(u8, target_size) else output;
        const pack_size = std.math.cast(usize, folder.pack_size) orelse return error.ResourceException;
        const pack_start = std.math.cast(usize, folder.pack_offset) orelse return error.DataException;
        const pack_end = try bounds.addUsize(pack_start, pack_size);
        if (pack_end > self.data.len) return error.DataException;
        const decrypted = try seal.decrypt(folder.encrypted, folder.cipher, self.data[pack_start..pack_end], workspace, options);
        if (folder.bcj2) {
            const written = try decodeBcj2Folder(folder, decrypted, target, workspace, limits, options.provider);
            if (written != target.len) return error.DataException;
        } else {
            if (folder.coder == .copy and !folder.encrypted and decrypted.len != target.len) return error.DataException;
            const decoded = try codec.decode(folder.coder, folder.attributes, decrypted, target, workspace, limits, options.provider);
            if (decoded != target.len) return error.DataException;
            try applyFolderFilters(folder, target);
        }
        if (multi) {
            const offset = std.math.cast(usize, entry.substream_offset) orelse return error.ResourceException;
            if (offset + size > target.len) return error.DataException;
            @memcpy(output[0..size], target[offset..][0..size]);
        }
        if (record.crc) |expected| {
            if (checksum.crc32With(options.provider, output[0..size]) != expected) return error.IntegrityException;
        }
        return size;
    }
};

pub fn load(data: []const u8, workspace: *Workspace, limits: Limits, options: *const Options) Exception!Archive {
    if (data.len > limits.encoded_bytes) return error.ResourceException;
    var start_buffer: [model.start_header_size]u8 = undefined;
    try readAt(data, 0, &start_buffer);
    if (!std.mem.eql(u8, start_buffer[0..6], &model.signature)) return error.DataException;
    if (!std.mem.eql(u8, start_buffer[6..8], &model.version)) return error.UnsupportedException;
    const recorded_start_crc = std.mem.readInt(u32, start_buffer[8..12], .little);
    const start_header_crc = checksum.crc32With(options.provider, start_buffer[12..32]);
    if (recorded_start_crc != start_header_crc) return error.IntegrityException;
    const next_header_offset = std.mem.readInt(u64, start_buffer[12..20], .little);
    const next_header_size = std.mem.readInt(u64, start_buffer[20..28], .little);
    const recorded_header_crc = std.mem.readInt(u32, start_buffer[28..32], .little);
    if (next_header_size > limits.metadata_records) return error.ResourceException;
    const header_start = try bounds.addU64(model.start_header_size, next_header_offset);
    const header_len = std.math.cast(usize, next_header_size) orelse return error.ResourceException;
    if (next_header_size == 0) {
        if (next_header_offset != 0 or data.len != model.start_header_size) return error.DataException;
        return .{ .data = data, .states = &.{} };
    }
    const header_end = try bounds.addU64(header_start, next_header_size);
    if (header_end != @as(u64, @intCast(data.len))) return error.DataException;
    const header_buffer = try workspace.take(u8, header_len);
    try readAt(data, header_start, header_buffer);
    if (checksum.crc32With(options.provider, header_buffer) != recorded_header_crc) return error.IntegrityException;
    var header_bytes: []const u8 = header_buffer;
    var cursor = binary.ReadCursor.init(header_bytes);
    const header_id = try cursor.readU8();
    if (header_id == header.k_encoded_header) {
        header_bytes = try decodeEncodedHeader(data, &cursor, workspace, limits, options);
        cursor = binary.ReadCursor.init(header_bytes);
        if (try cursor.readU8() != header.k_header) return error.DataException;
    } else if (header_id != header.k_header) {
        return error.UnsupportedException;
    }
    var streams: ?header.StreamsInfo = null;
    var files: ?header.FilesInfo = null;
    while (cursor.remaining() > 0) {
        const id = try cursor.readU8();
        if (id == 0x00) break;
        switch (id) {
            0x04 => streams = try header.parseStreamsInfo(&cursor, workspace, false),
            0x05 => files = try header.parseFilesInfo(&cursor, workspace, limits),
            0x02 => try header.skipArchiveProperties(&cursor),
            else => return error.UnsupportedException,
        }
    }
    const files_info = files orelse return error.DataException;
    const streams_info = streams orelse blk: {
        if (!header.allEmpty(files_info)) return error.DataException;
        break :blk header.StreamsInfo{ .pack_sizes = &.{}, .pack_crcs = &.{}, .folders = &.{} };
    };
    const states = try header.buildEntries(&streams_info, &files_info, workspace, limits);
    return .{ .data = data, .states = states };
}

fn readAt(data: []const u8, offset: u64, buffer: []u8) Exception!void {
    const start = std.math.cast(usize, offset) orelse return error.DataException;
    const end = try bounds.addUsize(start, buffer.len);
    if (end > data.len) return error.DataException;
    @memcpy(buffer, data[start..end]);
}

fn decodeEncodedHeader(archive_data: []const u8, cursor: *binary.ReadCursor, workspace: *Workspace, limits: Limits, options: *const Options) Exception![]const u8 {
    const streams = try header.parseStreamsInfo(cursor, workspace, true);
    if (cursor.remaining() != 0) return error.DataException;
    if (streams.folders.len != 1) return error.UnsupportedException;
    const folder = &streams.folders[0];
    if (folder.bcj2) return error.UnsupportedException;
    if (folder.num_pack_streams != 1 or streams.pack_sizes.len != 1) return error.UnsupportedException;
    for (folder.coders) |coder| {
        if (method.isFilter(coder.coder)) return error.UnsupportedException;
    }
    const unpack_size = std.math.cast(usize, folder.unpack_size) orelse return error.ResourceException;
    if (unpack_size == 0) return error.DataException;
    if (unpack_size > limits.metadata_records) return error.ResourceException;
    const pack_size = std.math.cast(usize, folder.pack_size) orelse return error.ResourceException;
    if (pack_size > limits.encoded_bytes) return error.ResourceException;
    const pack_start = std.math.cast(usize, folder.pack_offset) orelse return error.DataException;
    const pack_end = try bounds.addUsize(pack_start, pack_size);
    if (pack_end > archive_data.len) return error.DataException;
    const packed_data = archive_data[pack_start..pack_end];
    if (streams.pack_crcs.len == 1) {
        if (streams.pack_crcs[0]) |expected| {
            if (checksum.crc32With(options.provider, packed_data) != expected) return error.IntegrityException;
        }
    }
    const output = try workspace.take(u8, unpack_size);
    decodeFolderStream(folder, packed_data, output, workspace, limits, options) catch |err| {
        if (folder.encrypted and options.failure_cause.* == .none) options.failure_cause.* = .wrong_password;
        return err;
    };
    const folder_crc_expected = folder.folder_crc;
    const substream_crc_expected: ?u32 = if (folder.substream_crcs.len == 1) folder.substream_crcs[0] else null;
    if (folder_crc_expected != null or substream_crc_expected != null) {
        const actual_crc = checksum.crc32With(options.provider, output);
        if (folder_crc_expected) |expected| {
            if (actual_crc != expected) {
                if (folder.encrypted) options.failure_cause.* = .wrong_password;
                return error.IntegrityException;
            }
        }
        if (substream_crc_expected) |expected| {
            if (actual_crc != expected) {
                if (folder.encrypted) options.failure_cause.* = .wrong_password;
                return error.IntegrityException;
            }
        }
    }
    return output;
}

fn decodeFolderStream(folder: *const header.Folder, packed_data: []const u8, output: []u8, workspace: *Workspace, limits: Limits, options: *const Options) Exception!void {
    const decrypted = try seal.decrypt(folder.encrypted, folder.cipher, packed_data, workspace, options);
    if (folder.bcj2) return error.UnsupportedException;
    _ = try codec.decode(folder.coder, folder.attributes, decrypted, output, workspace, limits, options.provider);
}

fn decodeBcj2Folder(folder: *const header.Folder, packed_data: []const u8, output: []u8, workspace: *Workspace, limits: Limits, provider: crypto.Provider) Exception!usize {
    if (!folder.bcj2 or folder.pack_sizes.len != 4) return error.DataException;
    var packed_offset: usize = 0;
    var packed_slices: [4][]const u8 = undefined;
    for (0..4) |index| {
        const size = std.math.cast(usize, folder.pack_sizes[index]) orelse return error.ResourceException;
        packed_offset = try bounds.addUsize(packed_offset, size);
        if (packed_offset > packed_data.len) return error.DataException;
        packed_slices[index] = packed_data[packed_offset - size .. packed_offset];
    }
    var substreams: [4][]const u8 = undefined;
    for (0..4) |index| {
        const source = folder.bcj2_sources[index];
        const ordinal = std.math.cast(usize, source.pack_ordinal) orelse return error.ResourceException;
        if (ordinal >= 4) return error.DataException;
        const slice = packed_slices[ordinal];
        if (source.producer) |coder_index| {
            if (coder_index >= folder.coders.len) return error.DataException;
            const coder = folder.coders[coder_index];
            substreams[index] = try codec.decodeAllocated(coder.coder, coder.attributes, slice, workspace, limits, provider);
        } else {
            substreams[index] = slice;
        }
    }
    return bcj2.decode(.{
        .main = substreams[0],
        .call = substreams[1],
        .jump = substreams[2],
        .rc = substreams[3],
    }, output);
}

fn applyFolderFilters(folder: *const header.Folder, data: []u8) Exception!void {
    var filters: [8]header.CoderInfo = undefined;
    var filter_count: usize = 0;
    for (folder.coders) |coder| {
        if (!method.isFilter(coder.coder)) continue;
        if (filter_count >= filters.len) return error.UnsupportedException;
        filters[filter_count] = coder;
        filter_count += 1;
    }
    for (filters[0..filter_count]) |filter| try codec.applyDecodeFilter(filter.coder, filter.attributes, data);
}

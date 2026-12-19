const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const method = @import("method.zig");
const model = @import("model.zig");
const seal = @import("seal.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
const Coder = model.Coder;
const Info = model.Info;

pub const k_header: u8 = 0x01;
pub const k_encoded_header: u8 = 0x17;
const aes_method_id = [4]u8{ 0x06, 0xF1, 0x07, 0x01 };

pub const CoderInfo = struct {
    method_id: []const u8,
    coder: Coder,
    attributes: []const u8,
    num_in_streams: u64,
    num_out_streams: u64,
};

const Bond = struct {
    in_index: u64,
    coder_index: u64,
};

const Bcj2Source = struct {
    pack_ordinal: u64,
    producer: ?usize = null,
};

const empty_bcj2_sources = [4]Bcj2Source{
    .{ .pack_ordinal = 0 },
    .{ .pack_ordinal = 0 },
    .{ .pack_ordinal = 0 },
    .{ .pack_ordinal = 0 },
};

pub const Folder = struct {
    num_substreams: u64,
    substream_sizes: []u64,
    folder_crc: ?u32 = null,
    substream_crcs: []?u32,
    pack_sizes: []const u64 = &.{},
    pack_offset: u64 = 0,
    pack_size: u64 = 0,
    num_pack_streams: u64 = 1,
    coder: Coder,
    attributes: []const u8,
    total_out_streams: u64 = 1,
    encrypted: bool = false,
    cipher: seal.Cipher = .{},
    coders: []const CoderInfo = &.{},
    bonds: []const Bond = &.{},
    bcj2: bool = false,
    bcj2_sources: [4]Bcj2Source = empty_bcj2_sources,
    unpack_size: u64 = 0,
};

pub const StreamsInfo = struct {
    pack_sizes: []const u64,
    pack_crcs: []?u32,
    folders: []const Folder,
};

pub const FilesInfo = struct {
    empty_streams: []const bool,
    empty_files: []const bool,
    names: []const []const u8,
    modification_times: []const u64,
};

pub const State = struct {
    info: Info,
    folder: ?*const Folder,
    substream_offset: u64,
};

pub fn parseStreamsInfo(cursor: *binary.ReadCursor, workspace: *Workspace, comptime aes_only_folders: bool) Exception!StreamsInfo {
    var pack_pos: u64 = 0;
    var pack_sizes: []const u64 = &.{};
    var pack_crcs: []?u32 = &.{};
    var folders: []Folder = &.{};
    var has_pack = false;
    var has_unpack = false;
    const Section = enum { start, pack, unpack, substreams };
    var section: Section = .start;
    while (cursor.remaining() > 0) {
        const id = try cursor.readU8();
        if (id == 0x00) break;
        switch (id) {
            0x06 => {
                if (section != .start) return error.DataException;
                section = .pack;
                has_pack = true;
                pack_pos = try wire.readNumber(cursor);
                const num_pack_streams = try wire.readNumber(cursor);
                if (num_pack_streams == 0) return error.DataException;
                const count = std.math.cast(usize, num_pack_streams) orelse return error.ResourceException;
                const sizes = try workspace.take(u64, count);
                var has_sizes = false;
                while (true) {
                    const property_id = try cursor.readU8();
                    if (property_id == 0x00) break;
                    if (property_id == 0x09) {
                        has_sizes = true;
                        for (sizes) |*size| size.* = try wire.readNumber(cursor);
                    } else if (property_id == 0x0A) {
                        pack_crcs = try wire.readDigests(cursor, count, workspace);
                    } else {
                        return error.UnsupportedException;
                    }
                }
                if (!has_sizes) @memset(sizes, 0);
                pack_sizes = sizes;
            },
            0x07 => {
                if (section != .pack) return error.DataException;
                section = .unpack;
                has_unpack = true;
                folders = try parseFolders(cursor, workspace, aes_only_folders);
            },
            0x08 => {
                if (section != .unpack) return error.DataException;
                section = .substreams;
                try parseSubStreamsInfo(cursor, workspace, folders);
            },
            else => return error.UnsupportedException,
        }
    }
    if (!has_pack or !has_unpack) return error.DataException;
    var next_pack_index: usize = 0;
    var pack_offset = pack_pos;
    for (folders) |*folder| {
        const run = std.math.cast(usize, folder.num_pack_streams) orelse return error.ResourceException;
        const end = try bounds.addUsize(next_pack_index, run);
        if (end > pack_sizes.len) return error.DataException;
        folder.pack_sizes = pack_sizes[next_pack_index..end];
        var folder_pack_size: u64 = 0;
        for (folder.pack_sizes) |size| folder_pack_size = try bounds.addU64(folder_pack_size, size);
        folder.pack_size = folder_pack_size;
        folder.pack_offset = try bounds.addU64(model.start_header_size, pack_offset);
        pack_offset = try bounds.addU64(pack_offset, folder_pack_size);
        next_pack_index = end;
    }
    if (next_pack_index != pack_sizes.len) return error.DataException;
    return .{
        .pack_sizes = pack_sizes,
        .pack_crcs = pack_crcs,
        .folders = folders,
    };
}

fn parseFolders(cursor: *binary.ReadCursor, workspace: *Workspace, comptime aes_only_folders: bool) Exception![]Folder {
    const folder_id = try cursor.readU8();
    if (folder_id != 0x0B) return error.DataException;
    const num_folders = try wire.readNumber(cursor);
    const folder_count = std.math.cast(usize, num_folders) orelse return error.ResourceException;
    const external = try cursor.readU8();
    if (external != 0) return error.UnsupportedException;
    const folders = try workspace.take(Folder, folder_count);
    for (folders) |*folder| {
        const num_coders = try wire.readNumber(cursor);
        if (num_coders < 1 or num_coders > 8) return error.UnsupportedException;
        const coder_count = std.math.cast(usize, num_coders) orelse return error.ResourceException;
        const coders = try workspace.take(CoderInfo, coder_count);
        for (coders) |*coder| coder.* = try parseCoder(cursor, workspace);
        var encrypted = false;
        var cipher: seal.Cipher = .{};
        var data_coder_count: usize = 0;
        var last_data: ?CoderInfo = null;
        var bcj2_index: ?usize = null;
        var filter_present = false;
        var folder_in_streams: usize = 0;
        var folder_out_streams: usize = 0;
        const coder_in_base = try workspace.take(u64, coder_count);
        const coder_out_base = try workspace.take(u64, coder_count);
        for (coders, 0..) |coder, index| {
            coder_in_base[index] = folder_in_streams;
            coder_out_base[index] = folder_out_streams;
            folder_in_streams = try bounds.addUsize(folder_in_streams, std.math.cast(usize, coder.num_in_streams) orelse return error.DataException);
            folder_out_streams = try bounds.addUsize(folder_out_streams, std.math.cast(usize, coder.num_out_streams) orelse return error.DataException);
            if (std.mem.eql(u8, coder.method_id, &aes_method_id)) {
                if (encrypted) return error.UnsupportedException;
                encrypted = true;
                cipher = try seal.parseCipher(coder.attributes);
            } else if (coder.coder == .bcj2) {
                if (bcj2_index != null) return error.UnsupportedException;
                bcj2_index = index;
            } else if (method.isFilter(coder.coder)) {
                filter_present = true;
            } else {
                data_coder_count += 1;
                last_data = coder;
            }
        }
        if (data_coder_count == 0) {
            if (!(aes_only_folders and encrypted)) return error.UnsupportedException;
        } else if (encrypted and data_coder_count != 1) return error.UnsupportedException;
        if (bcj2_index != null and (encrypted or filter_present)) return error.UnsupportedException;
        var coder_value: Coder = .copy;
        var attributes: []const u8 = &.{};
        if (last_data) |data_coder| {
            coder_value = data_coder.coder;
            attributes = data_coder.attributes;
        }
        var bonds: []const Bond = &.{};
        var packed_inputs: []const u64 = &.{};
        var bcj2_sources: [4]Bcj2Source = empty_bcj2_sources;
        const bcj2_in_base = if (bcj2_index) |index| coder_in_base[index] else 0;
        if (num_coders > 1) {
            const num_bonds = num_coders - 1;
            const bond_count = std.math.cast(usize, num_bonds) orelse return error.ResourceException;
            const bond_list = try workspace.take(Bond, bond_count);
            var bond: u64 = 0;
            while (bond < num_bonds) : (bond += 1) {
                const in_index = try wire.readNumber(cursor);
                const coder_index = try wire.readNumber(cursor);
                if (in_index >= folder_in_streams or coder_index >= num_coders) return error.DataException;
                for (bond_list[0..@intCast(bond)]) |existing| {
                    if (existing.in_index == in_index) return error.DataException;
                }
                bond_list[@intCast(bond)] = .{ .in_index = in_index, .coder_index = coder_index };
            }
            bonds = bond_list;
            const num_packed_streams = folder_in_streams - num_bonds;
            if (num_packed_streams == 0) return error.DataException;
            if (num_packed_streams != 1) {
                const packed_count = std.math.cast(usize, num_packed_streams) orelse return error.ResourceException;
                const packed_list = try workspace.take(u64, packed_count);
                var packed_index: u64 = 0;
                while (packed_index < num_packed_streams) : (packed_index += 1) {
                    const index = try wire.readNumber(cursor);
                    if (index >= folder_in_streams) return error.DataException;
                    packed_list[@intCast(packed_index)] = index;
                }
                packed_inputs = packed_list;
            }
        }
        if (bcj2_index) |index| {
            coder_value = .bcj2;
            attributes = coders[index].attributes;
            for (0..4) |k| {
                const global_in = bcj2_in_base + k;
                var producer: ?usize = null;
                for (bonds) |existing| {
                    if (existing.in_index == global_in) producer = @intCast(existing.coder_index);
                }
                if (producer) |coder_index| {
                    if (coders[coder_index].num_in_streams != 1 or coders[coder_index].coder == .bcj2) return error.UnsupportedException;
                    bcj2_sources[k] = .{
                        .pack_ordinal = try packedOrdinal(packed_inputs, folder_in_streams - bonds.len, coder_in_base[coder_index]),
                        .producer = coder_index,
                    };
                } else {
                    bcj2_sources[k] = .{
                        .pack_ordinal = try packedOrdinal(packed_inputs, folder_in_streams - bonds.len, global_in),
                        .producer = null,
                    };
                }
            }
        }
        folder.* = .{
            .num_substreams = 1,
            .substream_sizes = &.{},
            .substream_crcs = &.{},
            .num_pack_streams = if (bcj2_index != null) folder_in_streams - bonds.len else 1,
            .coder = coder_value,
            .attributes = attributes,
            .total_out_streams = folder_out_streams,
            .encrypted = encrypted,
            .cipher = cipher,
            .coders = coders,
            .bonds = bonds,
            .bcj2 = bcj2_index != null,
            .bcj2_sources = bcj2_sources,
        };
    }
    const unpack_id = try cursor.readU8();
    if (unpack_id != 0x0C) return error.DataException;
    for (folders) |*folder| {
        const stream_count = std.math.cast(usize, folder.total_out_streams) orelse return error.ResourceException;
        const sizes = try workspace.take(u64, stream_count);
        for (0..stream_count) |index| sizes[index] = try wire.readNumber(cursor);
        const sink = (try folderSinkOutput(folder, workspace)) orelse (stream_count - 1);
        folder.unpack_size = sizes[sink];
        folder.substream_sizes = sizes[sink .. sink + 1];
    }
    while (cursor.remaining() > 0) {
        const id = try cursor.readU8();
        if (id == 0x00) break;
        if (id == 0x0A) {
            const digests = try wire.readDigests(cursor, std.math.cast(usize, num_folders) orelse return error.ResourceException, workspace);
            for (folders, 0..) |*folder, index| {
                if (index < digests.len) folder.folder_crc = digests[index];
            }
        } else return error.UnsupportedException;
    }
    return folders;
}

fn packedOrdinal(packed_inputs: []const u64, num_packed_streams: u64, global_in: u64) Exception!u64 {
    if (packed_inputs.len != 0) {
        for (packed_inputs, 0..) |input, ordinal| {
            if (input == global_in) return ordinal;
        }
        return error.UnsupportedException;
    }
    if (num_packed_streams == 1 and global_in == 0) return 0;
    return error.UnsupportedException;
}

fn folderSinkOutput(folder: *const Folder, workspace: *Workspace) Exception!?usize {
    const total = std.math.cast(usize, folder.total_out_streams) orelse return error.ResourceException;
    if (total == 0) return null;
    const consumed = try workspace.take(bool, total);
    @memset(consumed, false);
    for (folder.bonds) |bond| {
        const coder_index: usize = @intCast(bond.coder_index);
        if (folder.coders[coder_index].num_out_streams != 1) continue;
        var base: usize = 0;
        for (folder.coders[0..coder_index]) |coder| {
            base = try bounds.addUsize(base, std.math.cast(usize, coder.num_out_streams) orelse return error.ResourceException);
        }
        if (base < total) consumed[base] = true;
    }
    var sink: ?usize = null;
    for (consumed, 0..) |value, index| {
        if (value) continue;
        if (sink != null) return null;
        sink = index;
    }
    return sink;
}

fn parseCoder(cursor: *binary.ReadCursor, workspace: *Workspace) Exception!CoderInfo {
    const flags = try cursor.readU8();
    const id_size = flags & 0x0F;
    const is_complex = (flags & 0x10) != 0;
    const has_attributes = (flags & 0x20) != 0;
    if ((flags & 0x40) != 0 or (flags & 0x80) != 0) return error.UnsupportedException;
    if (id_size == 0 or id_size > 8) return error.UnsupportedException;
    const method_id = try cursor.readSlice(id_size);
    const coder: Coder = if (std.mem.eql(u8, method_id, &aes_method_id)) .copy else try method.fromId(method_id);
    var num_in_streams: u64 = 1;
    var num_out_streams: u64 = 1;
    if (is_complex) {
        num_in_streams = try wire.readNumber(cursor);
        num_out_streams = try wire.readNumber(cursor);
    }
    if (coder == .bcj2) {
        if (num_in_streams != 4 or num_out_streams != 1) return error.UnsupportedException;
    } else if (num_in_streams != 1 or num_out_streams != 1) return error.UnsupportedException;
    const attributes = blk: {
        if (has_attributes) {
            const property_size = try wire.readNumber(cursor);
            const property_count = std.math.cast(usize, property_size) orelse return error.ResourceException;
            if (property_size > cursor.remaining()) return error.DataException;
            const bytes = try workspace.take(u8, property_count);
            const start = cursor.pos;
            try cursor.advance(property_size);
            @memcpy(bytes, cursor.buffer[start..cursor.pos]);
            break :blk bytes;
        }
        if (coder == .lzma or coder == .lzma2) return error.DataException;
        break :blk &[_]u8{};
    };
    return .{
        .method_id = method_id,
        .coder = coder,
        .attributes = attributes,
        .num_in_streams = num_in_streams,
        .num_out_streams = num_out_streams,
    };
}

fn parseSubStreamsInfo(cursor: *binary.ReadCursor, workspace: *Workspace, folders: []Folder) Exception!void {
    var saw_counts = false;
    var saw_sizes = false;
    var saw_crcs = false;
    while (cursor.remaining() > 0) {
        const id = try cursor.readU8();
        if (id == 0x00) break;
        switch (id) {
            0x0D => {
                if (saw_counts or saw_sizes or saw_crcs) return error.DataException;
                saw_counts = true;
                for (folders) |*folder| {
                    const count = try wire.readNumber(cursor);
                    folder.num_substreams = count;
                    if (count != 1) {
                        folder.substream_sizes = &.{};
                    }
                }
            },
            0x09 => {
                if (saw_sizes or saw_crcs) return error.DataException;
                saw_sizes = true;
                for (folders) |*folder| {
                    const count = std.math.cast(usize, folder.num_substreams) orelse return error.ResourceException;
                    if (count == 0) continue;
                    const sizes = try workspace.take(u64, count);
                    var known: u64 = 0;
                    for (sizes[0 .. count - 1]) |*size| {
                        size.* = try wire.readNumber(cursor);
                        known = try bounds.addU64(known, size.*);
                    }
                    if (known > folder.unpack_size) return error.DataException;
                    sizes[count - 1] = folder.unpack_size - known;
                    folder.substream_sizes = sizes;
                }
            },
            0x0A => {
                if (saw_crcs) return error.DataException;
                saw_crcs = true;
                const digests = try wire.readDigests(cursor, try foldDigestCount(folders), workspace);
                try assignSubstreamDigests(folders, digests, workspace);
            },
            else => return error.UnsupportedException,
        }
    }
    if (!saw_crcs) {
        const undefined_digests = try workspace.take(?u32, try foldDigestCount(folders));
        @memset(undefined_digests, null);
        try assignSubstreamDigests(folders, undefined_digests, workspace);
    }
    try finalizeSubstreamSizes(folders);
}

fn totalSubstreams(folders: []const Folder) Exception!usize {
    var total: usize = 0;
    for (folders) |folder| {
        const count = std.math.cast(usize, folder.num_substreams) orelse return error.ResourceException;
        total = try bounds.addUsize(total, count);
    }
    return total;
}

fn foldDigestCount(folders: []const Folder) Exception!usize {
    var total: usize = 0;
    for (folders) |folder| {
        const count = std.math.cast(usize, folder.num_substreams) orelse return error.ResourceException;
        if (count != 1 or folder.folder_crc == null) total = try bounds.addUsize(total, count);
    }
    return total;
}

fn assignSubstreamDigests(folders: []Folder, digests: []?u32, workspace: *Workspace) Exception!void {
    const total = try totalSubstreams(folders);
    const result = try workspace.take(?u32, total);
    var digest_index: usize = 0;
    var index: usize = 0;
    for (folders) |*folder| {
        const count = std.math.cast(usize, folder.num_substreams) orelse return error.ResourceException;
        if (count == 1 and folder.folder_crc != null) {
            result[index] = folder.folder_crc;
        } else {
            for (0..count) |offset| {
                result[index + offset] = digests[digest_index];
                digest_index += 1;
            }
        }
        folder.substream_crcs = result[index .. index + count];
        index += count;
    }
}

fn finalizeSubstreamSizes(folders: []Folder) Exception!void {
    for (folders) |*folder| {
        const count = std.math.cast(usize, folder.num_substreams) orelse return error.ResourceException;
        if (folder.substream_sizes.len != count) return error.DataException;
        if (count == 0) continue;
        if (count == 1) {
            if (folder.substream_sizes[0] != folder.unpack_size) return error.DataException;
            continue;
        }
        var sum: u64 = 0;
        for (folder.substream_sizes[0 .. count - 1]) |size| sum = try bounds.addU64(sum, size);
        if (sum > folder.unpack_size) return error.DataException;
        folder.substream_sizes[count - 1] = folder.unpack_size - sum;
    }
}

pub fn parseFilesInfo(cursor: *binary.ReadCursor, workspace: *Workspace, limits: Limits) Exception!FilesInfo {
    const num_files = try wire.readNumber(cursor);
    if (num_files > limits.entries) return error.ResourceException;
    const count = std.math.cast(usize, num_files) orelse return error.ResourceException;
    const empty_streams = try workspace.take(bool, count);
    const empty_files = try workspace.take(bool, count);
    const names = try workspace.take([]const u8, count);
    const modification_times = try workspace.take(u64, count);
    @memset(empty_streams, false);
    @memset(empty_files, false);
    @memset(names, &.{});
    @memset(modification_times, 0);
    while (cursor.remaining() > 0) {
        const id = try cursor.readU8();
        if (id == 0x00) break;
        const property_size = try wire.readNumber(cursor);
        if (property_size > cursor.remaining()) return error.DataException;
        const property_start = cursor.pos;
        try cursor.advance(property_size);
        var property = binary.ReadCursor.init(cursor.buffer[property_start..cursor.pos]);
        switch (id) {
            0x0E => {
                const bits = try wire.readBitVector(&property, count, workspace);
                for (0..count) |index| empty_streams[index] = bits[index];
            },
            0x0F => {
                const empty_count = countEmpty(empty_streams);
                const bits = try wire.readBitVector(&property, empty_count, workspace);
                for (0..empty_count) |index| empty_files[try emptyIndex(empty_streams, index)] = bits[index];
            },
            0x10 => {
                const empty_count = countEmpty(empty_streams);
                const bits = try wire.readBitVector(&property, empty_count, workspace);
                for (bits) |bit| {
                    if (bit) return error.UnsupportedException;
                }
            },
            0x11 => {
                const external = try property.readU8();
                if (external != 0) return error.UnsupportedException;
                for (0..count) |index| names[index] = try wire.readName(&property, workspace);
            },
            0x14 => try parseTimeVector(&property, count, workspace, modification_times),
            0x15 => try parseAttributeVector(&property, count, workspace),
            0x12, 0x13, 0x16, 0x17, 0x19 => {},
            0x18 => return error.UnsupportedException,
            else => return error.UnsupportedException,
        }
        if (id >= 0x0E and id <= 0x11 and property.remaining() != 0) return error.DataException;
    }
    return .{
        .empty_streams = empty_streams,
        .empty_files = empty_files,
        .names = names,
        .modification_times = modification_times,
    };
}

fn readDefinedBits(property: *binary.ReadCursor, count: usize, workspace: *Workspace) Exception![]const bool {
    const all_defined = try property.readU8();
    if (all_defined == 0) return wire.readBitVector(property, count, workspace);
    const bits = try workspace.take(bool, count);
    @memset(bits, true);
    return bits;
}

fn filetimeToUnix(filetime: u64) u64 {
    const epoch_delta: u64 = 116_444_736_000_000_000;
    if (filetime < epoch_delta) return 0;
    return (filetime - epoch_delta) / 10_000_000;
}

fn parseTimeVector(property: *binary.ReadCursor, count: usize, workspace: *Workspace, times: []u64) Exception!void {
    const defined = try readDefinedBits(property, count, workspace);
    if (try property.readU8() != 0) return error.UnsupportedException;
    for (times, defined) |*slot, bit| {
        slot.* = if (bit) blk: {
            const raw = try property.readBytes(8);
            break :blk filetimeToUnix(std.mem.readInt(u64, &raw, .little));
        } else 0;
    }
    if (property.remaining() != 0) return error.DataException;
}

fn parseAttributeVector(property: *binary.ReadCursor, count: usize, workspace: *Workspace) Exception!void {
    const defined = try readDefinedBits(property, count, workspace);
    if (try property.readU8() != 0) return error.UnsupportedException;
    for (defined) |bit| {
        if (bit) _ = try property.readBytes(4);
    }
    if (property.remaining() != 0) return error.DataException;
}

pub fn allEmpty(files: FilesInfo) bool {
    for (files.empty_streams) |empty| {
        if (!empty) return false;
    }
    return true;
}

pub fn skipArchiveProperties(cursor: *binary.ReadCursor) Exception!void {
    while (cursor.remaining() > 0) {
        const id = try cursor.readU8();
        if (id == 0x00) break;
        const size = try wire.readNumber(cursor);
        if (size > cursor.remaining()) return error.DataException;
        try cursor.advance(size);
    }
}

pub fn buildEntries(streams: *const StreamsInfo, files: *const FilesInfo, workspace: *Workspace, limits: Limits) Exception![]const State {
    const count = files.names.len;
    if (@as(u64, count) > limits.entries) return error.ResourceException;
    const states = try workspace.take(State, count);
    var folder_index: usize = 0;
    var substream_index: usize = 0;
    var substream_offset: u64 = 0;
    for (0..count) |index| {
        const is_empty = files.empty_streams[index];
        const is_dir = is_empty and !files.empty_files[index];
        var state = State{
            .info = .{
                .name = &.{},
                .size = 0,
                .is_directory = is_dir,
                .crc = null,
                .coder = .copy,
                .encrypted = false,
                .typeflag = if (is_dir) '5' else '0',
                .modification_time = files.modification_times[index],
            },
            .folder = null,
            .substream_offset = 0,
        };
        if (!is_empty) {
            while (folder_index < streams.folders.len) {
                const folder_substream_count = std.math.cast(usize, streams.folders[folder_index].num_substreams) orelse return error.ResourceException;
                if (substream_index < folder_substream_count) break;
                folder_index += 1;
                substream_index = 0;
                substream_offset = 0;
            }
            if (folder_index >= streams.folders.len) return error.DataException;
            const folder = &streams.folders[folder_index];
            if (substream_index >= folder.substream_sizes.len) return error.DataException;
            const size = folder.substream_sizes[substream_index];
            if (size > limits.decoded_bytes) return error.ResourceException;
            if (folder.pack_size > limits.encoded_bytes) return error.ResourceException;
            state.folder = folder;
            state.substream_offset = substream_offset;
            state.info.size = size;
            state.info.coder = folder.coder;
            state.info.encrypted = folder.encrypted;
            if (folder.substream_crcs.len > substream_index) {
                state.info.crc = folder.substream_crcs[substream_index];
            } else if (folder.num_substreams == 1) {
                state.info.crc = folder.folder_crc;
            }
            substream_index += 1;
            substream_offset = try bounds.addU64(substream_offset, size);
            const folder_substream_count = std.math.cast(usize, folder.num_substreams) orelse return error.ResourceException;
            if (substream_index >= folder_substream_count) {
                folder_index += 1;
                substream_index = 0;
                substream_offset = 0;
            }
        }
        const name = try wire.decodeName(files.names[index], workspace);
        try entry_prim.validateImageName(name);
        state.info.name = name;
        states[index] = state;
    }
    while (folder_index < streams.folders.len and streams.folders[folder_index].num_substreams == 0) folder_index += 1;
    if (folder_index != streams.folders.len) return error.DataException;
    return states;
}

fn countEmpty(bits: []const bool) usize {
    var count: usize = 0;
    for (bits) |bit| {
        if (bit) count += 1;
    }
    return count;
}

fn emptyIndex(bits: []const bool, target: usize) Exception!usize {
    var seen: usize = 0;
    for (bits, 0..) |bit, index| {
        if (!bit) continue;
        if (seen == target) return index;
        seen += 1;
    }
    return error.DataException;
}

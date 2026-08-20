const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const lzma = @import("../../leaf/lzma/onprem.zig");
const lzma2 = @import("../../leaf/lzma2/onprem.zig");
const codec = @import("codec.zig");
const folder = @import("folder.zig");
const method = @import("method.zig");
const model = @import("model.zig");
const seal = @import("seal.zig");
const volume = @import("volume.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
const Coder = model.Coder;
const Entry = model.Entry;
const HeaderOptions = model.HeaderOptions;
const PackedEntry = model.PackedEntry;

const aes_method_id = [4]u8{ 0x06, 0xF1, 0x07, 0x01 };

fn canGroup(entries: []const Entry, start: usize) bool {
    const first = entries[start];
    if (first.coder != .lzma2 and first.coder != .ppmd) return false;
    if (first.seal != null or first.filters.len != 0) return false;
    var index = start + 1;
    while (index < entries.len) : (index += 1) {
        const next = entries[index];
        if (model.isEmpty(next)) break;
        if (next.coder != first.coder or next.seal != null or next.filters.len != 0) break;
    }
    return index - start >= 2;
}

fn packEntry(entry: Entry, provider: crypto.Provider, workspace: *Workspace, limits: Limits, failure_cause: *crypto.FailureCause) Exception!PackedEntry {
    const result = try codec.pack(entry.data, entry.coder, entry.filters, workspace, limits);
    const unpacked_crc = checksum.crc32With(provider, entry.data);
    var packed_entries = PackedEntry{
        .coder = result.coder,
        .filters = result.filters,
        .data = result.data,
        .coded_size = result.data.len,
        .crc = unpacked_crc,
        .unpack_size = result.unpack_size,
    };
    if (entry.seal) |seal_options| {
        const encrypted = try seal.encrypt(seal_options, result.data, workspace, provider, failure_cause);
        packed_entries.data = encrypted.data;
        packed_entries.sealed = .{
            .iv = encrypted.iv,
            .salt = encrypted.salt,
            .salt_length = encrypted.salt_length,
            .num_cycles_power = encrypted.num_cycles_power,
        };
    }
    return packed_entries;
}

fn packGroup(entries: []const Entry, start: usize, end: usize, provider: crypto.Provider, workspace: *Workspace, limits: Limits, packed_entries: []PackedEntry, packed_index: *usize) Exception!void {
    var total: usize = 0;
    for (entries[start..end]) |entry| total = try bounds.addUsize(total, entry.data.len);
    if (total > limits.codec_work) return error.ResourceException;
    const concatenated = try workspace.take(u8, total);
    var cursor: usize = 0;
    for (entries[start..end]) |entry| {
        @memcpy(concatenated[cursor..][0..entry.data.len], entry.data);
        cursor += entry.data.len;
    }
    const result = try codec.pack(concatenated, entries[start].coder, &.{}, workspace, limits);
    for (entries[start..end], 0..) |entry, run_index| {
        packed_entries[packed_index.*] = .{
            .coder = result.coder,
            .data = if (run_index == 0) result.data else &.{},
            .coded_size = if (run_index == 0) result.data.len else 0,
            .crc = checksum.crc32With(provider, entry.data),
            .unpack_size = entry.data.len,
            .solid_continuation = run_index != 0,
        };
        packed_index.* += 1;
    }
}

pub fn pack(entries: []const Entry, provider: crypto.Provider, workspace: *Workspace, limits: Limits, failure_cause: *crypto.FailureCause) Exception![]const PackedEntry {
    failure_cause.* = .none;
    try model.validateWriteEntries(entries);
    const packed_entries = try workspace.take(PackedEntry, folder.nonEmptyCount(entries));
    var packed_index: usize = 0;
    var index: usize = 0;
    while (index < entries.len) {
        if (model.isEmpty(entries[index])) {
            index += 1;
            continue;
        }
        if (canGroup(entries, index)) {
            var end = index + 1;
            while (end < entries.len) : (end += 1) {
                const next = entries[end];
                if (model.isEmpty(next) or next.coder != entries[index].coder or next.seal != null or next.filters.len != 0) break;
            }
            try packGroup(entries, index, end, provider, workspace, limits, packed_entries, &packed_index);
            index = end;
            continue;
        }
        packed_entries[packed_index] = try packEntry(entries[index], provider, workspace, limits, failure_cause);
        packed_index += 1;
        index += 1;
    }
    return packed_entries[0..packed_index];
}

const FilesPlan = struct {
    empty_streams: []const bool,
    empty_files: []const bool,
};

fn countEmpty(entries: []const Entry) usize {
    var count: usize = 0;
    for (entries) |entry| {
        if (model.isEmpty(entry)) count += 1;
    }
    return count;
}

fn planFiles(entries: []const Entry, workspace: *Workspace) Exception!FilesPlan {
    const empty_count = countEmpty(entries);
    const empty_streams = try workspace.take(bool, entries.len);
    const empty_files = try workspace.take(bool, empty_count);
    var empty_index: usize = 0;
    for (entries, 0..) |entry, index| {
        empty_streams[index] = model.isEmpty(entry);
        if (empty_streams[index]) {
            empty_files[empty_index] = !model.isDirectory(entry);
            empty_index += 1;
        }
    }
    return .{ .empty_streams = empty_streams, .empty_files = empty_files };
}

const Header = struct {
    stored: []const u8 = &.{},
    pack: []const u8 = &.{},
    pack_size: usize = 0,
    coded_size: usize = 0,
    unpack_size: usize = 0,
    sealed: bool = false,
    compressed: bool = false,
    cycles: u8 = 0,
    iv: [16]u8 = @splat(0),
    unpack_crc: u32 = 0,
    encoded: bool = false,
};

fn writeAesCoder(writer: *std.Io.Writer, cycles: u8, salt: []const u8, iv: [16]u8) Exception!void {
    const flags: u8 = @as(u8, @intCast(aes_method_id.len)) | 0x20;
    try io.writeBytes(writer, &.{flags});
    try io.writeBytes(writer, &aes_method_id);
    const iv_size: usize = 16;
    const salt_high: u8 = @intCast(salt.len >> 4);
    const iv_high: u8 = @intCast(iv_size >> 4);
    var properties: [2 + 16 + 16]u8 = undefined;
    properties[0] = cycles | (salt_high << 7) | (iv_high << 6);
    properties[1] = @as(u8, @intCast((salt.len - salt_high) << 4)) | @as(u8, @intCast(iv_size - iv_high));
    @memcpy(properties[2 .. 2 + salt.len], salt);
    @memcpy(properties[2 + salt.len ..][0..iv_size], &iv);
    try wire.writeNumber(writer, 2 + salt.len + iv_size);
    try io.writeBytes(writer, properties[0 .. 2 + salt.len + iv_size]);
}

fn writeCoderAttributes(writer: *std.Io.Writer, coder: Coder) Exception!void {
    switch (coder) {
        .lzma => {
            const properties = lzma2.defaultProperties(codec.default_dictionary);
            try io.writeBytes(writer, &.{properties.encode()});
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, codec.default_dictionary, .little);
            try io.writeBytes(writer, &bytes);
        },
        .lzma2 => try io.writeBytes(writer, &.{lzma2.propertiesFromDictionarySize(codec.default_dictionary)}),
        .ppmd => {
            try io.writeBytes(writer, &.{@intCast(codec.default_ppmd_order)});
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, codec.default_ppmd_mem, .little);
            try io.writeBytes(writer, &bytes);
        },
        .delta => try io.writeBytes(writer, &.{0}),
        else => {},
    }
}

fn writeCoder(writer: *std.Io.Writer, coder: Coder) Exception!void {
    const id = method.id(coder);
    const attribute_size = method.attributeSize(coder);
    const flags: u8 = @as(u8, @intCast(id.len)) | (if (attribute_size != 0) @as(u8, 0x20) else @as(u8, 0));
    try io.writeBytes(writer, &.{flags});
    try io.writeBytes(writer, id);
    if (attribute_size != 0) {
        try wire.writeNumber(writer, attribute_size);
        try writeCoderAttributes(writer, coder);
    }
}

fn writeStreamsInfo(writer: *std.Io.Writer, packed_entries: []const PackedEntry, plans: []const folder.Plan) Exception!void {
    try io.writeBytes(writer, &.{0x06});
    try wire.writeNumber(writer, 0);
    try wire.writeNumber(writer, plans.len);
    if (plans.len > 0) {
        try io.writeBytes(writer, &.{0x09});
        for (plans) |plan| try wire.writeNumber(writer, packed_entries[plan.first].data.len);
        try io.writeBytes(writer, &.{0x00});
    }
    try io.writeBytes(writer, &.{0x07});
    try io.writeBytes(writer, &.{0x0B});
    try wire.writeNumber(writer, plans.len);
    try io.writeBytes(writer, &.{0x00});
    for (plans) |plan| {
        const entry = packed_entries[plan.first];
        const num_coders = @as(usize, if (entry.sealed != null) 1 else 0) + entry.filters.len + 1;
        try wire.writeNumber(writer, num_coders);
        if (entry.sealed) |sealed| try writeAesCoder(writer, sealed.num_cycles_power, sealed.salt[0..sealed.salt_length], sealed.iv);
        try writeCoder(writer, entry.coder);
        var filter_index = entry.filters.len;
        while (filter_index > 0) {
            filter_index -= 1;
            try writeCoder(writer, entry.filters[filter_index]);
        }
        var bond_index: usize = 0;
        while (bond_index + 1 < num_coders) : (bond_index += 1) {
            try wire.writeNumber(writer, bond_index + 1);
            try wire.writeNumber(writer, bond_index);
        }
    }
    try io.writeBytes(writer, &.{0x0C});
    for (plans) |plan| {
        const entry = packed_entries[plan.first];
        if (entry.sealed != null) try wire.writeNumber(writer, entry.coded_size);
        var size_count: usize = entry.filters.len + 1;
        while (size_count > 0) : (size_count -= 1) try wire.writeNumber(writer, plan.unpack_size);
    }
    try io.writeBytes(writer, &.{0x00});
    if (plans.len > 0) {
        try io.writeBytes(writer, &.{0x08});
        var has_solid = false;
        for (plans) |plan| {
            if (plan.count > 1) has_solid = true;
        }
        if (has_solid) {
            try io.writeBytes(writer, &.{0x0D});
            for (plans) |plan| try wire.writeNumber(writer, plan.count);
            try io.writeBytes(writer, &.{0x09});
            for (plans) |plan| {
                var index: usize = 0;
                while (index + 1 < plan.count) : (index += 1) try wire.writeNumber(writer, packed_entries[plan.first + index].unpack_size);
            }
        }
        try io.writeBytes(writer, &.{0x0A});
        try io.writeBytes(writer, &.{0x01});
        for (packed_entries) |entry| {
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, entry.crc, .little);
            try io.writeBytes(writer, &bytes);
        }
        try io.writeBytes(writer, &.{0x00});
    }
    try io.writeBytes(writer, &.{0x00});
}

fn writeFilesInfo(writer: *std.Io.Writer, entries: []const Entry, files: FilesPlan) Exception!void {
    for (entries) |entry| {
        if (bounds.isAbsoluteOrTraversal(entry.name) or std.mem.findScalar(u8, entry.name, 0) != null) return error.CallException;
    }
    try io.writeBytes(writer, &.{0x05});
    try wire.writeNumber(writer, entries.len);
    const empty_count = files.empty_files.len;
    if (empty_count > 0) {
        try io.writeBytes(writer, &.{0x0E});
        try wire.writeNumber(writer, wire.bitVectorSize(entries.len));
        try wire.writeBitVector(writer, files.empty_streams);
        try io.writeBytes(writer, &.{0x0F});
        try wire.writeNumber(writer, wire.bitVectorSize(empty_count));
        try wire.writeBitVector(writer, files.empty_files);
    }
    var names_size: usize = 1;
    for (entries) |entry| names_size = try bounds.addUsize(names_size, try wire.nameUtf16Size(entry.name));
    try io.writeBytes(writer, &.{0x11});
    try wire.writeNumber(writer, names_size);
    try io.writeBytes(writer, &.{0x00});
    for (entries) |entry| try wire.writeName(writer, entry.name);
    try writeFixedProperties(writer, entries);
    try io.writeBytes(writer, &.{0x00});
}

fn writeFixedProperties(writer: *std.Io.Writer, entries: []const Entry) Exception!void {
    try io.writeBytes(writer, &.{0x14});
    try wire.writeNumber(writer, try bounds.addUsize(2, try mulUsize(entries.len, 8)));
    try io.writeBytes(writer, &.{ 0x01, 0x00 });
    const zero_time: [8]u8 = @splat(0);
    for (entries) |_| try io.writeBytes(writer, &zero_time);
    try io.writeBytes(writer, &.{0x15});
    try wire.writeNumber(writer, try bounds.addUsize(2, try mulUsize(entries.len, 4)));
    try io.writeBytes(writer, &.{ 0x01, 0x00 });
    for (entries) |entry| {
        const attributes: u32 = if (model.isDirectory(entry)) 0x10 else 0x20;
        var bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &bytes, attributes, .little);
        try io.writeBytes(writer, &bytes);
    }
}

fn mulUsize(left: usize, right: usize) Exception!usize {
    return std.math.mul(usize, left, right) catch error.ResourceException;
}

fn writeHeader(writer: *std.Io.Writer, entries: []const Entry, packed_entries: []const PackedEntry, plans: []const folder.Plan, files: FilesPlan) Exception!void {
    try io.writeBytes(writer, &.{0x01});
    if (plans.len != 0) {
        try io.writeBytes(writer, &.{0x04});
        try writeStreamsInfo(writer, packed_entries, plans);
    }
    try writeFilesInfo(writer, entries, files);
    try io.writeBytes(writer, &.{0x00});
}

fn encodeHeaderBytes(entries: []const Entry, packed_entries: []const PackedEntry, plans: []const folder.Plan, files: FilesPlan, workspace: *Workspace, provider: crypto.Provider, limits: Limits, header_options: HeaderOptions) Exception!Header {
    var counter = measurement.Counter.init(null);
    try writeHeader(&counter.writer, entries, packed_entries, plans, files);
    const header_size = try measurement.measuredLength(&counter);
    const header_bytes = try workspace.take(u8, header_size);
    var fixed = std.Io.Writer.fixed(header_bytes);
    try writeHeader(&fixed, entries, packed_entries, plans, files);
    const unpack_crc = checksum.crc32With(provider, header_bytes);
    if (!header_options.compress and !header_options.encrypt) {
        return .{ .stored = header_bytes, .unpack_size = header_size, .unpack_crc = unpack_crc };
    }
    if (header_options.encrypt and !header_options.compress) {
        const encrypted = try seal.encryptHeader(header_bytes, workspace, provider, header_options);
        return .{
            .pack = encrypted.data,
            .pack_size = encrypted.data.len,
            .unpack_size = header_size,
            .sealed = true,
            .cycles = encrypted.num_cycles_power,
            .iv = encrypted.iv,
            .unpack_crc = unpack_crc,
            .encoded = true,
        };
    }
    const properties = lzma2.defaultProperties(codec.default_dictionary);
    const lzma_options: lzma.Options = .{ .properties = properties, .unpack_size = header_size, .marker_required = false, .allow_eopm = true, .max_work = limits.codec_work };
    const scratch = try workspace.take(u8, lzma.encodeWorkspaceSizeBt(properties));
    const packed_size = try lzma.requiredSize(header_bytes, scratch, lzma_options);
    const compressed = try workspace.take(u8, packed_size);
    _ = try lzma.encode(header_bytes, compressed, scratch, lzma_options);
    if (!header_options.encrypt) {
        return .{
            .pack = compressed,
            .pack_size = compressed.len,
            .coded_size = compressed.len,
            .unpack_size = header_size,
            .compressed = true,
            .unpack_crc = unpack_crc,
            .encoded = true,
        };
    }
    const encrypted = try seal.encryptHeader(compressed, workspace, provider, header_options);
    return .{
        .pack = encrypted.data,
        .pack_size = encrypted.data.len,
        .coded_size = compressed.len,
        .unpack_size = header_size,
        .sealed = true,
        .compressed = true,
        .cycles = encrypted.num_cycles_power,
        .iv = encrypted.iv,
        .unpack_crc = unpack_crc,
        .encoded = true,
    };
}

fn writeNextHeader(writer: *std.Io.Writer, header: *const Header, pack_offset: u64) Exception!void {
    if (!header.encoded) {
        try io.writeBytes(writer, header.stored);
        return;
    }
    try io.writeBytes(writer, &.{0x17});
    try io.writeBytes(writer, &.{0x06});
    try wire.writeNumber(writer, pack_offset);
    try wire.writeNumber(writer, 1);
    try io.writeBytes(writer, &.{0x09});
    try wire.writeNumber(writer, header.pack_size);
    try io.writeBytes(writer, &.{0x00});
    try io.writeBytes(writer, &.{0x07});
    try io.writeBytes(writer, &.{0x0B});
    try wire.writeNumber(writer, 1);
    try io.writeBytes(writer, &.{0x00});
    const num_coders: usize = @as(usize, if (header.sealed) 1 else 0) + @as(usize, if (header.compressed) 1 else 0);
    try wire.writeNumber(writer, num_coders);
    if (header.sealed) try writeAesCoder(writer, header.cycles, &.{}, header.iv);
    if (header.compressed) try writeCoder(writer, .lzma);
    if (header.sealed and header.compressed) {
        try wire.writeNumber(writer, 1);
        try wire.writeNumber(writer, 0);
    }
    try io.writeBytes(writer, &.{0x0C});
    if (header.sealed and header.compressed) try wire.writeNumber(writer, header.coded_size);
    try wire.writeNumber(writer, header.unpack_size);
    try io.writeBytes(writer, &.{0x0A});
    try io.writeBytes(writer, &.{0x01});
    var unpack_digest: [4]u8 = undefined;
    std.mem.writeInt(u32, &unpack_digest, header.unpack_crc, .little);
    try io.writeBytes(writer, &unpack_digest);
    try io.writeBytes(writer, &.{0x00});
    try io.writeBytes(writer, &.{0x00});
}

fn measureNextHeader(header: *const Header, pack_offset: u64) Exception!usize {
    var counter = measurement.Counter.init(null);
    try writeNextHeader(&counter.writer, header, pack_offset);
    return measurement.measuredLength(&counter);
}

fn writeEmpty(output: []u8, provider: crypto.Provider) Exception!usize {
    if (output.len < model.start_header_size) return error.CapacityException;
    var start_header: [20]u8 = @splat(0);
    const start_header_crc = checksum.crc32With(provider, &start_header);
    var sink = binary.WriteCursor{ .buffer = output[0..model.start_header_size] };
    try sink.write(&model.signature);
    try sink.write(&model.version);
    try sink.writeInt(u32, start_header_crc, .little);
    try sink.write(&start_header);
    return model.start_header_size;
}

fn totalPackSize(plans: []const folder.Plan, packed_entries: []const PackedEntry) Exception!usize {
    var total: usize = 0;
    for (plans) |plan| total = try bounds.addUsize(total, packed_entries[plan.first].data.len);
    return total;
}

fn requiredSize(entries: []const Entry, packed_entries: []const PackedEntry, plans: []const folder.Plan, files: FilesPlan, workspace: *Workspace, provider: crypto.Provider, limits: Limits, header_options: HeaderOptions) Exception!usize {
    const pack_total = try totalPackSize(plans, packed_entries);
    const header = try encodeHeaderBytes(entries, packed_entries, plans, files, workspace, provider, limits, header_options);
    const next_header_size = try measureNextHeader(&header, pack_total);
    const total = try bounds.addUsize(model.start_header_size, try bounds.addUsize(pack_total, try bounds.addUsize(header.pack_size, next_header_size)));
    return total;
}

pub fn packedSize(entries: []const Entry, packed_entries: []const PackedEntry, workspace: *Workspace, provider: crypto.Provider, limits: Limits, header_options: HeaderOptions) Exception!usize {
    if (entries.len == 0) return model.start_header_size;
    const plans = try folder.plans(entries, packed_entries, workspace);
    const files = try planFiles(entries, workspace);
    return requiredSize(entries, packed_entries, plans, files, workspace, provider, limits, header_options);
}

pub fn write(entries: []const Entry, packed_entries: []const PackedEntry, output: []u8, workspace: *Workspace, provider: crypto.Provider, limits: Limits, header_options: HeaderOptions) Exception!usize {
    if (entries.len == 0) return writeEmpty(output, provider);
    const plans = try folder.plans(entries, packed_entries, workspace);
    const files = try planFiles(entries, workspace);
    const pack_total = try totalPackSize(plans, packed_entries);
    const header = try encodeHeaderBytes(entries, packed_entries, plans, files, workspace, provider, limits, header_options);
    const next_header_size = try measureNextHeader(&header, pack_total);
    const required = try bounds.addUsize(model.start_header_size, try bounds.addUsize(pack_total, try bounds.addUsize(header.pack_size, next_header_size)));
    if (output.len < required) return error.CapacityException;
    const header_offset = try bounds.addUsize(model.start_header_size, try bounds.addUsize(pack_total, header.pack_size));
    var header_writer = std.Io.Writer.fixed(output[header_offset..]);
    try writeNextHeader(&header_writer, &header, pack_total);
    const stored_header_size = header_writer.end;
    const header_crc = checksum.crc32With(provider, output[header_offset..][0..stored_header_size]);
    var start_header: [20]u8 = undefined;
    std.mem.writeInt(u64, start_header[0..8], pack_total + header.pack_size, .little);
    std.mem.writeInt(u64, start_header[8..16], stored_header_size, .little);
    std.mem.writeInt(u32, start_header[16..20], header_crc, .little);
    const start_header_crc = checksum.crc32With(provider, &start_header);
    var sink = binary.WriteCursor{ .buffer = output[0..required] };
    try sink.write(&model.signature);
    try sink.write(&model.version);
    try sink.writeInt(u32, start_header_crc, .little);
    try sink.write(&start_header);
    for (plans) |plan| try sink.write(packed_entries[plan.first].data);
    try sink.write(header.pack);
    if (sink.pos + stored_header_size != required) return error.InternalException;
    return required;
}

pub fn writeVolumes(entries: []const Entry, packed_entries: []const PackedEntry, output: []u8, volume_size: u64, workspace: *Workspace, provider: crypto.Provider, limits: Limits, header_options: HeaderOptions) Exception!model.VolumeLayout {
    const total = try write(entries, packed_entries, output, workspace, provider, limits, header_options);
    return volume.extents(total, volume_size);
}

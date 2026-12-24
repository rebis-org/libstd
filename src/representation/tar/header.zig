const std = @import("std");

const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");

const Exception = exception_prim.Exception;

pub const block_bytes: usize = 512;
pub const block_size: u64 = block_bytes;
pub const typeflag_regular: u8 = '0';
pub const typeflag_gnu_long_name: u8 = 'L';
pub const typeflag_gnu_long_link: u8 = 'K';
pub const typeflag_gnu_sparse: u8 = 'S';
pub const typeflag_gnu_multivol: u8 = 'M';
pub const typeflag_gnu_volume_label: u8 = 'V';
pub const typeflag_pax: u8 = 'x';
pub const typeflag_global_pax: u8 = 'g';
pub const max_sparse_segments: usize = 1024;
pub const max_name_field: usize = 100;
const max_prefix_field: usize = 155;

const RawHeader = extern struct {
    name: [100]u8,
    mode: [8]u8,
    uid: [8]u8,
    gid: [8]u8,
    size: [12]u8,
    modification_time: [12]u8,
    checksum: [8]u8,
    typeflag: u8,
    link_name: [100]u8,
    magic: [6]u8,
    version: [2]u8,
    user_name: [32]u8,
    group_name: [32]u8,
    devmajor: [8]u8,
    devminor: [8]u8,
    prefix: [155]u8,
    padding: [12]u8,
};

comptime {
    if (@sizeOf(RawHeader) != block_bytes) @compileError("tar header is 512 bytes");
    if (@offsetOf(RawHeader, "typeflag") != 156) @compileError("tar typeflag offset");
    if (@offsetOf(RawHeader, "link_name") != 157) @compileError("tar link name offset");
    if (@offsetOf(RawHeader, "magic") != 257) @compileError("tar magic offset");
    if (@offsetOf(RawHeader, "devmajor") != 329) @compileError("tar devmajor offset");
    if (@offsetOf(RawHeader, "prefix") != 345) @compileError("tar prefix offset");
}

pub const GnuLayout = struct {
    pub const multivol_offset = @offsetOf(RawHeader, "prefix");
    pub const sparse_entries = @offsetOf(RawHeader, "prefix") + 41;
    pub const sparse_entries_len = 96;
    pub const sparse_entries_per_header = 4;
    pub const extended_flag = 482;
    pub const real_size = 483;
    pub const extension_entries = 21;
    pub const extension_bytes = 504;
    pub const extension_flag = 504;
};

const checksum_offset = @offsetOf(RawHeader, "checksum");
const checksum_len = 8;

pub const Format = enum { posix, gnu };

pub const zero_block: [1024]u8 = @splat(0);
pub const nul_byte: [1]u8 = .{0};

pub const OldGnu = struct {
    header_offset: u64,
    stored_size: u64,
    realsize: u64,
};
pub const SparseMap = struct { map: []const u8, realsize: u64 };
pub const SparsePairs = struct { records: []const u8, realsize: u64 };

pub const Sparse = union(enum) {
    empty: u64,
    old_gnu: OldGnu,
    pax_map: SparseMap,
    pax_pairs: SparsePairs,
    pax_1_0: SparseMap,

    pub fn realsize(self: Sparse) u64 {
        return switch (self) {
            .empty => |value| value,
            .old_gnu => |value| value.realsize,
            .pax_map => |value| value.realsize,
            .pax_pairs => |value| value.realsize,
            .pax_1_0 => |value| value.realsize,
        };
    }

    pub fn forEach(self: Sparse, sink: *SparseSink) Exception!void {
        switch (self) {
            .empty => {},
            .old_gnu => |value| try forEachOldGnu(value, sink),
            .pax_map => |value| try forEachPaxMap(value.map, sink),
            .pax_pairs => |value| try forEachPaxPairs(value.records, sink),
            .pax_1_0 => |value| try forEachPax1(value.map, sink),
        }
    }

    pub fn decode(self: Sparse, archive: []const u8, data_offset: u64, output: []u8) Exception!void {
        const size = std.math.cast(usize, self.realsize()) orelse return error.ResourceException;
        if (output.len < size) return error.CapacityException;
        if (size == 0) return;
        @memset(output[0..size], 0);
        var sink = SparseSink{ .realsize = self.realsize(), .archive = archive, .data_offset = data_offset, .output = output[0..size] };
        try self.forEach(&sink);
    }
};

pub const EntryInfo = struct {
    name: []const u8,
    prefix: []const u8,
    link_name: []const u8,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    sparse: ?Sparse = null,
    modification_time: u64,
    typeflag: u8,
    devmajor: u32,
    devminor: u32,
    ordinal: u64 = 0,
    header_offset: u64 = 0,
    data_offset: u64 = 0,
};

pub const SparseSink = struct {
    realsize: u64,
    compute_realsize: bool = false,
    archive: []const u8,
    data_offset: u64,
    output: ?[]u8 = null,
    stream_offset: u64 = 0,
    previous_end: u64 = 0,
    count: usize = 0,
    stored: u64 = 0,

    fn add(self: *SparseSink, offset: u64, num_bytes: u64) Exception!void {
        if (num_bytes == 0) return error.DataException;
        if (self.count >= max_sparse_segments) return error.UnsupportedException;
        if (offset < self.previous_end) return error.DataException;
        const end = bounds.addU64(offset, num_bytes) catch return error.DataException;
        if (self.compute_realsize) {
            self.realsize = @max(self.realsize, end);
        } else if (end > self.realsize) {
            return error.DataException;
        }
        if (self.output) |out| {
            const start = std.math.cast(usize, offset) orelse return error.DataException;
            const len = std.math.cast(usize, num_bytes) orelse return error.DataException;
            if (start > out.len or len > out.len - start) return error.DataException;
            const source = bounds.addU64(self.data_offset, self.stream_offset) catch return error.DataException;
            const chunk = bounds.slice(self.archive, source, num_bytes) catch return error.DataException;
            @memcpy(out[start..][0..len], chunk);
        }
        self.stream_offset = bounds.addU64(self.stream_offset, num_bytes) catch return error.DataException;
        self.previous_end = end;
        self.count += 1;
        self.stored = bounds.addU64(self.stored, num_bytes) catch return error.DataException;
    }
};

pub const NameParts = struct {
    name: []const u8,
    prefix: []const u8,
    uses_long_name: bool,
};

pub const HeaderSpec = struct {
    name: []const u8,
    prefix: []const u8 = &.{},
    link_name: []const u8 = &.{},
    mode: u32 = 0o644,
    uid: u32 = 0,
    gid: u32 = 0,
    modification_time: u64 = 0,
    typeflag: u8 = typeflag_regular,
    size: u64 = 0,
    devmajor: u32 = 0,
    devminor: u32 = 0,
};

pub const Pax = struct {
    path: ?[]const u8 = null,
    link_name: ?[]const u8 = null,
    mode: ?u32 = null,
    uid: ?u32 = null,
    gid: ?u32 = null,
    size: ?u64 = null,
    modification_time: ?u64 = null,
    sparse_major: ?u64 = null,
    sparse_minor: ?u64 = null,
    sparse_name: ?[]const u8 = null,
    sparse_size: ?u64 = null,
    sparse_realsize: ?u64 = null,
    sparse_numblocks: ?u64 = null,
    sparse_map: ?[]const u8 = null,
    sparse_pax: ?[]const u8 = null,
};

const PaxKey = enum {
    path,
    link_name,
    mode,
    uid,
    gid,
    size,
    modification_time,
    sparse_major,
    sparse_minor,
    sparse_name,
    sparse_size,
    sparse_realsize,
    sparse_numblocks,
    sparse_map,
};

const pax_keys = std.StaticStringMap(PaxKey).initComptime(.{
    .{ "path", .path },
    .{ "linkpath", .link_name },
    .{ "mode", .mode },
    .{ "uid", .uid },
    .{ "gid", .gid },
    .{ "size", .size },
    .{ "mtime", .modification_time },
    .{ "GNU.sparse.major", .sparse_major },
    .{ "GNU.sparse.minor", .sparse_minor },
    .{ "GNU.sparse.name", .sparse_name },
    .{ "GNU.sparse.size", .sparse_size },
    .{ "GNU.sparse.realsize", .sparse_realsize },
    .{ "GNU.sparse.numblocks", .sparse_numblocks },
    .{ "GNU.sparse.map", .sparse_map },
});

pub const PaxRecord = struct { key: []const u8, text: []const u8 };

pub const PaxPlan = struct {
    records: [7]PaxRecord = undefined,
    count: usize = 0,
    len: u64 = 0,
};

const PaxRecordIterator = struct {
    data: []const u8,
    offset: usize = 0,

    fn next(self: *PaxRecordIterator) Exception!?PaxRecord {
        if (self.offset >= self.data.len) return null;
        const start = self.offset;
        var index = start;
        var length: u64 = 0;
        while (index < self.data.len and self.data[index] >= '0' and self.data[index] <= '9') : (index += 1) {
            length = std.math.mul(u64, length, 10) catch return error.DataException;
            length = std.math.add(u64, length, self.data[index] - '0') catch return error.DataException;
        }
        if (index == start or index == self.data.len or self.data[index] != ' ') return error.DataException;
        const record_len = std.math.cast(usize, length) orelse return error.ResourceException;
        if (record_len > self.data.len - start or record_len <= index - start + 2) return error.DataException;
        const record = self.data[start..][0..record_len];
        if (record[record.len - 1] != '\n') return error.DataException;
        const assignment = record[index - start + 1 .. record.len - 1];
        const equals = std.mem.findScalar(u8, assignment, '=') orelse return error.DataException;
        self.offset = start + record_len;
        return .{ .key = assignment[0..equals], .text = assignment[equals + 1 ..] };
    }
};

pub fn fieldSlice(field: []const u8) []const u8 {
    return field[0 .. std.mem.findScalar(u8, field, 0) orelse field.len];
}

fn narrowU32(value: u64) Exception!u32 {
    return std.math.cast(u32, value) orelse error.DataException;
}

pub fn readNumber(field: []const u8) Exception!u64 {
    if (field.len == 0) return error.DataException;
    if (field[0] & 0x80 != 0) {
        if (field[0] & 0x40 != 0) return error.DataException;
        var value: u64 = field[0] & 0x7f;
        for (field[1..]) |byte| {
            value = std.math.mul(u64, value, 256) catch return error.DataException;
            value = std.math.add(u64, value, byte) catch return error.DataException;
        }
        return value;
    }
    var start: usize = 0;
    while (start < field.len and (field[start] == ' ' or field[start] == 0)) : (start += 1) {}
    if (start == field.len) return 0;
    var value: u64 = 0;
    var index = start;
    while (index < field.len and field[index] >= '0' and field[index] <= '7') : (index += 1) {
        value = std.math.mul(u64, value, 8) catch return error.DataException;
        value = std.math.add(u64, value, field[index] - '0') catch return error.DataException;
    }
    if (index == start) return error.DataException;
    while (index < field.len) : (index += 1) {
        if (field[index] != 0 and field[index] != ' ') return error.DataException;
    }
    return value;
}

pub fn octalMax(field_len: usize) u64 {
    const bits = (field_len - 1) * 3;
    return if (bits >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(bits)) - 1;
}

pub fn overflows(value: u64, field_len: usize) bool {
    return value > octalMax(field_len);
}

pub fn writeNumber(field: []u8, value: u64) Exception!void {
    std.debug.assert(field.len > 0);
    @memset(field, 0);
    const bits = (field.len - 1) * 3;
    if (bits < 64 and value < (@as(u64, 1) << @intCast(bits))) {
        var remaining = value;
        var index = field.len - 1;
        while (index > 0) {
            index -= 1;
            field[index] = '0' + @as(u8, @truncate(remaining & 7));
            remaining >>= 3;
        }
        return;
    }
    if (field.len < 9 and value >> @intCast(8 * field.len - 2) != 0) return error.CallException;
    var remaining = value;
    var index = field.len;
    while (index > 1) {
        index -= 1;
        field[index] = @truncate(remaining);
        remaining >>= 8;
    }
    field[0] = 0x80 | @as(u8, @truncate(remaining));
}

fn writeField(field: []u8, value: []const u8) Exception!void {
    if (value.len > field.len) return error.CallException;
    @memset(field, 0);
    @memcpy(field[0..value.len], value);
}

fn checksum(block: []const u8) u64 {
    var sum: u64 = 0;
    for (block, 0..) |byte, index| {
        sum += if (index >= checksum_offset and index < checksum_offset + checksum_len) ' ' else byte;
    }
    return sum;
}

pub fn sealHeader(block: *[512]u8) void {
    var sum = checksum(block);
    var index: usize = checksum_offset + 6;
    while (index > checksum_offset) {
        index -= 1;
        block[index] = '0' + @as(u8, @truncate(sum & 7));
        sum >>= 3;
    }
    block[checksum_offset + 6] = 0;
    block[checksum_offset + 7] = ' ';
}

pub fn aligned(size: u64) Exception!u64 {
    const remainder = size % block_size;
    return if (remainder == 0) size else bounds.addU64(size, block_size - remainder);
}

pub fn alignedData(size: u64) Exception!u64 {
    return aligned(size) catch |err| switch (err) {
        error.ResourceException => error.DataException,
        else => err,
    };
}

pub fn padding(size: u64) u64 {
    return (block_size - size % block_size) % block_size;
}

pub fn isZeroBlock(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

fn decimal(value: []const u8) Exception!u64 {
    if (value.len == 0) return error.DataException;
    var result: u64 = 0;
    for (value) |byte| {
        if (byte < '0' or byte > '9') return error.DataException;
        result = std.math.mul(u64, result, 10) catch return error.DataException;
        result = std.math.add(u64, result, byte - '0') catch return error.DataException;
    }
    return result;
}

fn decimalSlice(buffer: []u8, value: u64) []const u8 {
    var rest = value;
    var index: usize = buffer.len;
    while (true) {
        index -= 1;
        buffer[index] = '0' + @as(u8, @truncate(rest % 10));
        rest /= 10;
        if (rest == 0) break;
    }
    return buffer[index..];
}

fn decimalDigits(value: u64) usize {
    var rest = value;
    var count: usize = 1;
    while (rest >= 10) : (rest /= 10) count += 1;
    return count;
}

fn paxRecordLen(key: []const u8, text: []const u8) Exception!u64 {
    const content = try bounds.addUsize(key.len, try bounds.addUsize(1, try bounds.addUsize(text.len, 1)));
    const content_u64: u64 = @intCast(content);
    var digits: u64 = 1;
    while (true) {
        const total = try bounds.addU64(digits, try bounds.addU64(1, content_u64));
        const actual: u64 = @intCast(decimalDigits(total));
        if (actual == digits) return total;
        digits = actual;
    }
}

pub fn paxWriteRecord(sink: anytype, key: []const u8, text: []const u8) Exception!void {
    const total = try paxRecordLen(key, text);
    var digits: [20]u8 = undefined;
    const prefix = decimalSlice(&digits, total);
    try sink.write(prefix);
    try sink.write(" ");
    try sink.write(key);
    try sink.write("=");
    try sink.write(text);
    try sink.write("\n");
}

pub fn paxEmpty(pax: Pax) bool {
    inline for (@typeInfo(Pax).@"struct".field_names) |name| {
        if (@field(pax, name) != null) return false;
    }
    return true;
}

pub fn paxMerge(target: *Pax, updates: Pax) void {
    inline for (@typeInfo(Pax).@"struct".field_names) |name| {
        if (@field(updates, name)) |value| @field(target, name) = value;
    }
}

fn setOnce(comptime T: type, slot: *?T, value: T) Exception!void {
    if (slot.* != null) return error.DataException;
    slot.* = value;
}

pub fn parsePax(data: []const u8) Exception!Pax {
    var pax = Pax{};
    var records = PaxRecordIterator{ .data = data };
    while (try records.next()) |record| {
        const key = pax_keys.get(record.key) orelse {
            if (std.mem.startsWith(u8, record.key, "GNU.sparse.offset") or std.mem.startsWith(u8, record.key, "GNU.sparse.numbytes")) {
                if (pax.sparse_pax == null) pax.sparse_pax = data;
            }
            continue;
        };
        switch (key) {
            .path => try setOnce([]const u8, &pax.path, record.text),
            .link_name => try setOnce([]const u8, &pax.link_name, record.text),
            .mode => try setOnce(u32, &pax.mode, std.math.cast(u32, try decimal(record.text)) orelse return error.DataException),
            .uid => try setOnce(u32, &pax.uid, std.math.cast(u32, try decimal(record.text)) orelse return error.DataException),
            .gid => try setOnce(u32, &pax.gid, std.math.cast(u32, try decimal(record.text)) orelse return error.DataException),
            .size => try setOnce(u64, &pax.size, try decimal(record.text)),
            .modification_time => {
                if (pax.modification_time != null) return error.DataException;
                const seconds_end = std.mem.findScalar(u8, record.text, '.') orelse record.text.len;
                pax.modification_time = try decimal(record.text[0..seconds_end]);
            },
            .sparse_major => try setOnce(u64, &pax.sparse_major, try decimal(record.text)),
            .sparse_minor => try setOnce(u64, &pax.sparse_minor, try decimal(record.text)),
            .sparse_name => try setOnce([]const u8, &pax.sparse_name, record.text),
            .sparse_size => try setOnce(u64, &pax.sparse_size, try decimal(record.text)),
            .sparse_realsize => try setOnce(u64, &pax.sparse_realsize, try decimal(record.text)),
            .sparse_numblocks => try setOnce(u64, &pax.sparse_numblocks, try decimal(record.text)),
            .sparse_map => try setOnce([]const u8, &pax.sparse_map, record.text),
        }
    }
    return pax;
}

pub fn applyPax(entry: *EntryInfo, pax: Pax) Exception!void {
    if (pax.path) |path| {
        if (path.len == 0 or std.mem.findScalar(u8, path, 0) != null) return error.DataException;
        entry.name = path;
        entry.prefix = &.{};
    }
    if (pax.link_name) |value| entry.link_name = value;
    if (pax.mode) |value| entry.mode = value;
    if (pax.uid) |value| entry.uid = value;
    if (pax.gid) |value| entry.gid = value;
    if (pax.size) |value| entry.size = value;
    if (pax.modification_time) |value| entry.modification_time = value;
}

pub fn sparseWanted(pax: Pax) bool {
    return pax.sparse_major != null or pax.sparse_size != null or pax.sparse_realsize != null or pax.sparse_map != null or pax.sparse_pax != null;
}

pub fn readSparseLine(bytes: []const u8, offset: *usize) Exception!u64 {
    var value: u64 = 0;
    var digits: usize = 0;
    while (true) {
        if (offset.* >= bytes.len) return error.DataException;
        const byte = bytes[offset.*];
        offset.* += 1;
        if (byte == '\n') {
            if (digits == 0) return error.DataException;
            return value;
        }
        if (byte < '0' or byte > '9') return error.DataException;
        digits += 1;
        value = std.math.mul(u64, value, 10) catch return error.DataException;
        value = std.math.add(u64, value, byte - '0') catch return error.DataException;
    }
}

fn forEachSparseEntry(bytes: []const u8, count: usize, sink: *SparseSink) Exception!void {
    var index: usize = 0;
    while (index < count) : (index += 1) {
        const entry = bytes[index * 24 ..][0..24];
        const offset = try readNumber(entry[0..12]);
        const num_bytes = try readNumber(entry[12..24]);
        if (offset == 0 and num_bytes == 0) continue;
        try sink.add(offset, num_bytes);
    }
}

fn forEachOldGnu(value: OldGnu, sink: *SparseSink) Exception!void {
    var block_index: u32 = 0;
    while (true) {
        const block_start = try bounds.addU64(value.header_offset, @as(u64, block_index) * block_size);
        const block = try bounds.slice(sink.archive, block_start, block_size);
        const entry_bytes = if (block_index == 0) block[GnuLayout.sparse_entries..][0..GnuLayout.sparse_entries_len] else block[0..GnuLayout.extension_bytes];
        const entry_count: usize = if (block_index == 0) GnuLayout.sparse_entries_per_header else GnuLayout.extension_entries;
        try forEachSparseEntry(entry_bytes, entry_count, sink);
        const flag = if (block_index == 0) block[GnuLayout.extended_flag] else block[GnuLayout.extension_flag];
        block_index += 1;
        if (flag == 0) break;
    }
    if (sink.stored != value.stored_size) return error.DataException;
}

fn forEachPaxMap(map: []const u8, sink: *SparseSink) Exception!void {
    var pending: ?u64 = null;
    var tokens = std.mem.splitScalar(u8, map, ',');
    while (tokens.next()) |token| {
        const value = try decimal(token);
        if (pending) |offset| {
            try sink.add(offset, value);
            pending = null;
        } else {
            pending = value;
        }
    }
    if (pending != null) return error.DataException;
}

fn forEachPaxPairs(data: []const u8, sink: *SparseSink) Exception!void {
    var records = PaxRecordIterator{ .data = data };
    var pending: ?u64 = null;
    while (try records.next()) |record| {
        if (std.mem.eql(u8, record.key, "GNU.sparse.offset")) {
            if (pending != null) return error.DataException;
            pending = try decimal(record.text);
        } else if (std.mem.eql(u8, record.key, "GNU.sparse.numbytes")) {
            const offset = pending orelse return error.DataException;
            try sink.add(offset, try decimal(record.text));
            pending = null;
        }
    }
    if (pending != null) return error.DataException;
}

fn forEachPax1(map: []const u8, sink: *SparseSink) Exception!void {
    var offset: usize = 0;
    const count = try readSparseLine(map, &offset);
    const count_usize = std.math.cast(usize, count) orelse return error.UnsupportedException;
    if (count_usize > max_sparse_segments) return error.UnsupportedException;
    var index: u64 = 0;
    while (index < count) : (index += 1) {
        const segment_offset = try readSparseLine(map, &offset);
        const num_bytes = try readSparseLine(map, &offset);
        try sink.add(segment_offset, num_bytes);
    }
    if (offset != map.len) return error.DataException;
}

pub fn validateType(typeflag: u8) Exception!void {
    switch (typeflag) {
        0, typeflag_regular, '1', '2', '3', '4', '5', '6', '7' => {},
        else => return error.UnsupportedException,
    }
}

pub fn validateEntryName(entry: EntryInfo) Exception!void {
    if (bounds.isAbsoluteOrTraversal(entry.name) or
        (entry.prefix.len > 0 and bounds.isAbsoluteOrTraversal(entry.prefix)) or
        std.mem.findScalar(u8, entry.name, 0) != null) return error.DataException;
}

fn validateWriteName(name: []const u8) Exception!void {
    if (bounds.isAbsoluteOrTraversal(name) or std.mem.findScalar(u8, name, 0) != null) return error.CallException;
    const trimmed = if (name[name.len - 1] == '/') name[0 .. name.len - 1] else name;
    if (trimmed.len == 0) return error.CallException;
    var components = std.mem.splitScalar(u8, trimmed, '/');
    while (components.next()) |component| {
        if (component.len == 0 or std.mem.eql(u8, component, ".") or std.mem.eql(u8, component, "..")) return error.CallException;
    }
}

pub fn nameParts(name: []const u8) Exception!NameParts {
    try validateWriteName(name);
    if (name.len <= max_name_field) return .{ .name = name, .prefix = &.{}, .uses_long_name = false };
    var index = name.len;
    while (index != 0) {
        index -= 1;
        if (name[index] != '/') continue;
        const suffix_len = name.len - index - 1;
        if (index <= max_prefix_field and suffix_len > 0 and suffix_len <= max_name_field) {
            return .{ .name = name[index + 1 ..], .prefix = name[0..index], .uses_long_name = false };
        }
    }
    return .{ .name = "././@LongLink", .prefix = &.{}, .uses_long_name = true };
}

pub fn dataSize(typeflag: u8, data: []const u8) Exception!u64 {
    const size: u64 = @intCast(data.len);
    return switch (typeflag) {
        0, typeflag_regular, '7' => size,
        '1', '2', '3', '4', '5', '6' => if (data.len == 0) 0 else error.CallException,
        else => error.CallException,
    };
}

pub fn parseHeader(block: []const u8) Exception!EntryInfo {
    std.debug.assert(block.len == block_bytes);
    const raw: *const RawHeader = @ptrCast(block.ptr);
    const recorded = try readNumber(&raw.checksum);
    if (recorded != checksum(block)) return error.IntegrityException;
    const ustar = std.mem.eql(u8, raw.magic[0..5], "ustar");
    const posix = ustar and std.mem.eql(u8, &raw.version, "00");
    return .{
        .name = fieldSlice(&raw.name),
        .prefix = if (posix) fieldSlice(&raw.prefix) else &.{},
        .link_name = fieldSlice(&raw.link_name),
        .mode = try narrowU32(try readNumber(&raw.mode)),
        .uid = try narrowU32(try readNumber(&raw.uid)),
        .gid = try narrowU32(try readNumber(&raw.gid)),
        .size = try readNumber(&raw.size),
        .modification_time = try readNumber(&raw.modification_time),
        .typeflag = if (raw.typeflag == 0) typeflag_regular else raw.typeflag,
        .devmajor = if (ustar) try narrowU32(try readNumber(&raw.devmajor)) else 0,
        .devminor = if (ustar) try narrowU32(try readNumber(&raw.devminor)) else 0,
    };
}

pub fn formatHeader(format: Format, spec: HeaderSpec, out: *[512]u8) Exception!void {
    @memset(out.*[0..], 0);
    const raw: *RawHeader = @ptrCast(out);
    try writeField(&raw.name, spec.name);
    try writeNumber(&raw.mode, spec.mode);
    try writeNumber(&raw.uid, spec.uid);
    try writeNumber(&raw.gid, spec.gid);
    try writeNumber(&raw.size, spec.size);
    try writeNumber(&raw.modification_time, spec.modification_time);
    raw.typeflag = spec.typeflag;
    try writeField(&raw.link_name, spec.link_name);
    switch (format) {
        .posix => {
            try writeField(&raw.magic, "ustar");
            try writeField(&raw.version, "00");
            try writeField(&raw.prefix, spec.prefix);
        },
        .gnu => {
            try writeField(&raw.magic, "ustar ");
            try writeField(&raw.version, " \x00");
        },
    }
    if (spec.typeflag == '3' or spec.typeflag == '4') {
        try writeNumber(&raw.devmajor, spec.devmajor);
        try writeNumber(&raw.devminor, spec.devminor);
    }
    sealHeader(out);
}

pub fn buildPaxPlan(entry: entry_mod.Manifest, data_size: u64, parts: NameParts, numbers: *[5][32]u8) Exception!PaxPlan {
    var plan = PaxPlan{};
    const name = if (entry.flags.name) entry.name else &.{};
    const link_name = if (entry.flags.link_name) entry.link_name else &.{};
    const mode: u64 = if (entry.flags.mode) entry.mode else 0o644;
    const uid: u64 = if (entry.flags.uid) entry.uid else 0;
    const gid: u64 = if (entry.flags.gid) entry.gid else 0;
    const mtime: u64 = if (entry.flags.mtime) entry.mtime else 0;
    if (parts.uses_long_name) {
        plan.records[plan.count] = .{ .key = "path", .text = name };
        plan.count += 1;
    }
    if (link_name.len > max_name_field) {
        plan.records[plan.count] = .{ .key = "linkpath", .text = link_name };
        plan.count += 1;
    }
    if (overflows(mode, 8)) {
        plan.records[plan.count] = .{ .key = "mode", .text = decimalSlice(&numbers[0], mode) };
        plan.count += 1;
    }
    if (overflows(uid, 8)) {
        plan.records[plan.count] = .{ .key = "uid", .text = decimalSlice(&numbers[1], uid) };
        plan.count += 1;
    }
    if (overflows(gid, 8)) {
        plan.records[plan.count] = .{ .key = "gid", .text = decimalSlice(&numbers[2], gid) };
        plan.count += 1;
    }
    if (overflows(data_size, 12)) {
        plan.records[plan.count] = .{ .key = "size", .text = decimalSlice(&numbers[3], data_size) };
        plan.count += 1;
    }
    if (overflows(mtime, 12)) {
        plan.records[plan.count] = .{ .key = "mtime", .text = decimalSlice(&numbers[4], mtime) };
        plan.count += 1;
    }
    for (plan.records[0..plan.count]) |record| plan.len = try bounds.addU64(plan.len, try paxRecordLen(record.key, record.text));
    return plan;
}

pub fn formatHeaderBlock(format: Format, name: []const u8, prefix: []const u8, link_name: []const u8, mode: u32, uid: u32, gid: u32, modification_time: u64, typeflag: u8, size: u64, devmajor: u32, devminor: u32, out: *[512]u8) Exception!void {
    return formatHeader(format, .{
        .name = name,
        .prefix = prefix,
        .link_name = link_name,
        .mode = mode,
        .uid = uid,
        .gid = gid,
        .modification_time = modification_time,
        .typeflag = typeflag,
        .size = size,
        .devmajor = devmajor,
        .devminor = devminor,
    }, out);
}

pub fn parseHeaderDataSize(block: []const u8) Exception!u64 {
    if (block.len < block_bytes) return error.DataException;
    const raw: *const RawHeader = @ptrCast(block.ptr);
    return readNumber(&raw.size);
}

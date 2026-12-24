const std = @import("std");

const binary = @import("substrate").binary;
const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");

const Exception = exception_prim.Exception;

pub const Format = enum { bin_le, bin_be, odc, newc, crc };

pub const trailer_name = "TRAILER!!!";

fn entryName(entry: entry_mod.Manifest) []const u8 {
    return if (entry.flags.name) entry.name else &.{};
}

fn entryData(entry: entry_mod.Manifest) []const u8 {
    return if (entry.flags.data) entry.data else &.{};
}

fn entryMode(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.mode) entry_mod.narrow(u32, entry.mode) else 0o644;
}

fn entryUid(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.uid) entry_mod.narrow(u32, entry.uid) else 0;
}

fn entryGid(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.gid) entry_mod.narrow(u32, entry.gid) else 0;
}

fn entryNlink(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.nlink) entry_mod.narrow(u32, entry.nlink) else 1;
}

fn entryMtime(entry: entry_mod.Manifest) u64 {
    return if (entry.flags.mtime) entry.mtime else 0;
}

fn entryDevmajor(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.devmajor) entry_mod.narrow(u32, entry.devmajor) else 0;
}

fn entryDevminor(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.devminor) entry_mod.narrow(u32, entry.devminor) else 0;
}

fn entryRdevmajor(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.rdevmajor) entry_mod.narrow(u32, entry.rdevmajor) else 0;
}

fn entryRdevminor(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.rdevminor) entry_mod.narrow(u32, entry.rdevminor) else 0;
}

pub const Record = struct {
    name: []const u8,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    modification_time: u64,
    ino: u32,
    nlink: u32,
    devmajor: u32,
    devminor: u32,
    device: u64,
    rdevmajor: u32,
    rdevminor: u32,
    rdevice: u64,
    format: Format,
    ordinal: u64,
    header_offset: u64,
    data_offset: u64,
};

const Encoding = enum { hex, octal, u16_le, u16_be, u32_le, u32_be };

const FieldId = enum {
    ino,
    mode,
    uid,
    gid,
    nlink,
    mtime,
    size,
    dev,
    devmajor,
    devminor,
    rdevice,
    rdevmajor,
    rdevminor,
    namesize,
    check,
};

const Field = struct {
    offset: usize,
    width: usize,
    encoding: Encoding,
    id: ?FieldId = null,
};

const Magic = union(enum) { ascii: []const u8, u16_le: u16, u16_be: u16 };

const Spec = struct {
    magic: Magic,
    name_align: u64,
    data_align: u64,
    final_align: u64,
    header_size: usize,
    fields: []const Field,
};

const Header = struct {
    ino: u32 = 0,
    mode: u32 = 0,
    uid: u32 = 0,
    gid: u32 = 0,
    nlink: u32 = 1,
    modification_time: u64 = 0,
    size: u64 = 0,
    devmajor: u32 = 0,
    devminor: u32 = 0,
    rdevmajor: u32 = 0,
    rdevminor: u32 = 0,
    device: u64 = 0,
    rdevice: u64 = 0,
    namesize: u64 = 0,
    check: u32 = 0,
};

fn magicLen(comptime magic: Magic) usize {
    return switch (magic) {
        .ascii => |bytes| bytes.len,
        .u16_le, .u16_be => 2,
    };
}

fn assertSpec(comptime spec: Spec) void {
    var end: usize = magicLen(spec.magic);
    for (spec.fields) |field| {
        if (field.offset != end) @compileError("cpio fields must tile the header");
        end += field.width;
    }
    if (end != spec.header_size) @compileError("cpio header size disagrees with its fields");
}

fn binaryFields(comptime little: bool) []const Field {
    const half: Encoding = if (little) .u16_le else .u16_be;
    const word: Encoding = if (little) .u32_le else .u32_be;
    return &.{
        .{ .offset = 2, .width = 2, .encoding = half, .id = .dev },
        .{ .offset = 4, .width = 2, .encoding = half, .id = .ino },
        .{ .offset = 6, .width = 2, .encoding = half, .id = .mode },
        .{ .offset = 8, .width = 2, .encoding = half, .id = .uid },
        .{ .offset = 10, .width = 2, .encoding = half, .id = .gid },
        .{ .offset = 12, .width = 2, .encoding = half, .id = .nlink },
        .{ .offset = 14, .width = 2, .encoding = half, .id = .rdevice },
        .{ .offset = 16, .width = 4, .encoding = word, .id = .mtime },
        .{ .offset = 20, .width = 2, .encoding = half, .id = .namesize },
        .{ .offset = 22, .width = 4, .encoding = word, .id = .size },
    };
}

fn specFor(comptime format: Format) Spec {
    const spec: Spec = switch (format) {
        .newc, .crc => .{
            .magic = .{ .ascii = if (format == .crc) "070702" else "070701" },
            .name_align = 4,
            .data_align = 4,
            .final_align = 512,
            .header_size = 110,
            .fields = &.{
                .{ .offset = 6, .width = 8, .encoding = .hex, .id = .ino },
                .{ .offset = 14, .width = 8, .encoding = .hex, .id = .mode },
                .{ .offset = 22, .width = 8, .encoding = .hex, .id = .uid },
                .{ .offset = 30, .width = 8, .encoding = .hex, .id = .gid },
                .{ .offset = 38, .width = 8, .encoding = .hex, .id = .nlink },
                .{ .offset = 46, .width = 8, .encoding = .hex, .id = .mtime },
                .{ .offset = 54, .width = 8, .encoding = .hex, .id = .size },
                .{ .offset = 62, .width = 8, .encoding = .hex, .id = .devmajor },
                .{ .offset = 70, .width = 8, .encoding = .hex, .id = .devminor },
                .{ .offset = 78, .width = 8, .encoding = .hex, .id = .rdevmajor },
                .{ .offset = 86, .width = 8, .encoding = .hex, .id = .rdevminor },
                .{ .offset = 94, .width = 8, .encoding = .hex, .id = .namesize },
                .{ .offset = 102, .width = 8, .encoding = .hex, .id = .check },
            },
        },
        .odc => .{
            .magic = .{ .ascii = "070707" },
            .name_align = 1,
            .data_align = 1,
            .final_align = 1,
            .header_size = 76,
            .fields = &.{
                .{ .offset = 6, .width = 6, .encoding = .octal, .id = .dev },
                .{ .offset = 12, .width = 6, .encoding = .octal, .id = .ino },
                .{ .offset = 18, .width = 6, .encoding = .octal, .id = .mode },
                .{ .offset = 24, .width = 6, .encoding = .octal, .id = .uid },
                .{ .offset = 30, .width = 6, .encoding = .octal, .id = .gid },
                .{ .offset = 36, .width = 6, .encoding = .octal, .id = .nlink },
                .{ .offset = 42, .width = 6, .encoding = .octal, .id = .rdevice },
                .{ .offset = 48, .width = 11, .encoding = .octal, .id = .mtime },
                .{ .offset = 59, .width = 6, .encoding = .octal, .id = .namesize },
                .{ .offset = 65, .width = 11, .encoding = .octal, .id = .size },
            },
        },
        .bin_le, .bin_be => .{
            .magic = if (format == .bin_le) .{ .u16_le = 0o070707 } else .{ .u16_be = 0o070707 },
            .name_align = 2,
            .data_align = 2,
            .final_align = 1,
            .header_size = 26,
            .fields = binaryFields(format == .bin_le),
        },
    };
    comptime assertSpec(spec);
    return spec;
}

const Wire = struct {
    header_size: usize,
    name_align: u64,
    data_align: u64,
    final_align: u64,
};

const wire_table = blk: {
    var table: [std.meta.tags(Format).len]Wire = undefined;
    for (std.meta.tags(Format)) |format| {
        const spec = specFor(format);
        table[@backingInt(format)] = .{
            .header_size = spec.header_size,
            .name_align = spec.name_align,
            .data_align = spec.data_align,
            .final_align = spec.final_align,
        };
    }
    break :blk table;
};

fn wireFor(format: Format) Wire {
    return wire_table[@backingInt(format)];
}

const max_header_size = blk: {
    var largest: usize = 0;
    for (wire_table) |wire| largest = @max(largest, wire.header_size);
    break :blk largest;
};

fn sniff(bytes: []const u8) Exception!Format {
    if (bytes.len < 6) return error.DataException;
    if (std.mem.eql(u8, bytes[0..6], "070707")) return .odc;
    if (std.mem.eql(u8, bytes[0..6], "070701")) return .newc;
    if (std.mem.eql(u8, bytes[0..6], "070702")) return .crc;
    const big = std.mem.readInt(u16, bytes[0..2], .big);
    const little = std.mem.readInt(u16, bytes[0..2], .little);
    if (big == 0o070707) return .bin_be;
    if (little == 0o070707) return .bin_le;
    return error.DataException;
}

fn parseFor(format: Format, bytes: []const u8) Exception!Header {
    return switch (format) {
        .newc => parseWith(.newc, bytes),
        .crc => parseWith(.crc, bytes),
        .odc => parseWith(.odc, bytes),
        .bin_le => parseWith(.bin_le, bytes),
        .bin_be => parseWith(.bin_be, bytes),
    };
}

fn parseWith(comptime format: Format, bytes: []const u8) Exception!Header {
    const spec = comptime specFor(format);
    if (bytes.len < spec.header_size) return error.DataException;
    var values: Header = .{};
    inline for (spec.fields) |field| {
        const raw = switch (field.encoding) {
            .hex => try parseDigits(16, bytes[field.offset..][0..field.width]),
            .octal => try parseDigits(8, bytes[field.offset..][0..field.width]),
            .u16_le => std.mem.readInt(u16, bytes[field.offset..][0..2], .little),
            .u16_be => std.mem.readInt(u16, bytes[field.offset..][0..2], .big),
            .u32_le => std.mem.readInt(u32, bytes[field.offset..][0..4], .little),
            .u32_be => std.mem.readInt(u32, bytes[field.offset..][0..4], .big),
        };
        if (field.id) |field_id| setField(&values, field_id, raw);
    }
    switch (format) {
        .odc, .bin_le, .bin_be => {
            values.mode = normalizeMode(values.mode);
            values.devmajor = @intCast(values.device >> 8);
            values.devminor = @intCast(values.device & 0xff);
            values.rdevmajor = @intCast(values.rdevice >> 8);
            values.rdevminor = @intCast(values.rdevice & 0xff);
        },
        .newc, .crc => {},
    }
    if (format == .newc or format == .crc) {
        values.device = (@as(u64, values.devmajor) << 32) | values.devminor;
        values.rdevice = (@as(u64, values.rdevmajor) << 32) | values.rdevminor;
    }
    return values;
}

fn setField(values: *Header, id: FieldId, raw: u64) void {
    switch (id) {
        .ino => values.ino = @intCast(raw),
        .mode => values.mode = @intCast(raw),
        .uid => values.uid = @intCast(raw),
        .gid => values.gid = @intCast(raw),
        .nlink => values.nlink = @intCast(raw),
        .mtime => values.modification_time = raw,
        .size => values.size = raw,
        .dev => values.device = raw,
        .devmajor => values.devmajor = @intCast(raw),
        .devminor => values.devminor = @intCast(raw),
        .rdevice => values.rdevice = raw,
        .rdevmajor => values.rdevmajor = @intCast(raw),
        .rdevminor => values.rdevminor = @intCast(raw),
        .namesize => values.namesize = raw,
        .check => values.check = @intCast(raw),
    }
}

fn fieldValue(values: Header, id: FieldId) u64 {
    return switch (id) {
        .ino => values.ino,
        .mode => values.mode,
        .uid => values.uid,
        .gid => values.gid,
        .nlink => values.nlink,
        .mtime => values.modification_time,
        .size => values.size,
        .dev => values.device,
        .devmajor => values.devmajor,
        .devminor => values.devminor,
        .rdevice => values.rdevice,
        .rdevmajor => values.rdevmajor,
        .rdevminor => values.rdevminor,
        .namesize => values.namesize,
        .check => values.check,
    };
}

fn fieldMax(encoding: Encoding, width: usize) u64 {
    return switch (encoding) {
        .hex => (@as(u64, 1) << @intCast(4 * width)) - 1,
        .octal => (@as(u64, 1) << @intCast(3 * width)) - 1,
        .u16_le, .u16_be => 0xffff,
        .u32_le, .u32_be => 0xffff_ffff,
    };
}

fn checkHeader(comptime format: Format, values: Header) Exception!void {
    const spec = comptime specFor(format);
    inline for (spec.fields) |field| {
        if (field.id) |field_id| {
            if (fieldValue(values, field_id) > fieldMax(field.encoding, field.width)) {
                return error.CallException;
            }
        }
    }
}

fn normalizeMode(raw: u32) u32 {
    const mode = raw & 0o177777;
    return if (mode & 0o170000 == 0) mode | 0o100000 else mode;
}

fn entryHeader(entry: entry_mod.Manifest, ino: u32) Exception!Header {
    const name = entryName(entry);
    if (std.mem.eql(u8, name, trailer_name)) return error.CallException;
    try entry_mod.validateName(name);
    const namesize = std.math.add(usize, name.len, 1) catch return error.CallException;
    const mode = try entryMode(entry);
    const devmajor = try entryDevmajor(entry);
    const devminor = try entryDevminor(entry);
    const rdevmajor = try entryRdevmajor(entry);
    const rdevminor = try entryRdevminor(entry);
    return .{
        .ino = ino,
        .mode = normalizeMode(mode),
        .uid = try entryUid(entry),
        .gid = try entryGid(entry),
        .nlink = try entryNlink(entry),
        .modification_time = entryMtime(entry),
        .size = @intCast(entryData(entry).len),
        .devmajor = devmajor,
        .devminor = devminor,
        .device = (@as(u64, devmajor) << 8) | devminor,
        .rdevmajor = rdevmajor,
        .rdevminor = rdevminor,
        .rdevice = (@as(u64, rdevmajor) << 8) | rdevminor,
        .namesize = @intCast(namesize),
    };
}

fn trailerHeader() Header {
    return .{ .nlink = 1, .namesize = trailer_name.len + 1 };
}

pub fn entryIno(entry: entry_mod.Manifest, index: usize) Exception!u32 {
    const ino: u32 = if (entry.flags.ino) try entry_mod.narrow(u32, entry.ino) else 0;
    if (ino != 0) return ino;
    const next = std.math.add(usize, index, 1) catch return error.CallException;
    return std.math.cast(u32, next) orelse return error.CallException;
}

fn writeDigits(sink: anytype, comptime base: u8, width: usize, value: u64) Exception!void {
    const digits: []const u8 = if (base == 16) "0123456789abcdef" else "01234567";
    var buf: [11]u8 = undefined;
    var rest = value;
    var index = width;
    while (index > 0) {
        index -= 1;
        buf[index] = digits[@intCast(rest % base)];
        rest /= base;
    }
    if (rest != 0) return error.CallException;
    try sink.write(buf[0..width]);
}

fn writeField(sink: anytype, field: Field, raw: u64) Exception!void {
    switch (field.encoding) {
        .hex => try writeDigits(sink, 16, field.width, raw),
        .octal => try writeDigits(sink, 8, field.width, raw),
        .u16_le => {
            var bytes: [2]u8 = undefined;
            std.mem.writeInt(u16, &bytes, @intCast(raw), .little);
            try sink.write(&bytes);
        },
        .u16_be => {
            var bytes: [2]u8 = undefined;
            std.mem.writeInt(u16, &bytes, @intCast(raw), .big);
            try sink.write(&bytes);
        },
        .u32_le => {
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, @intCast(raw), .little);
            try sink.write(&bytes);
        },
        .u32_be => {
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, @intCast(raw), .big);
            try sink.write(&bytes);
        },
    }
}

fn emitHeader(sink: anytype, comptime format: Format, values: Header) Exception!void {
    const spec = comptime specFor(format);
    switch (spec.magic) {
        .ascii => |bytes| try sink.write(bytes),
        .u16_le => |value| {
            var bytes: [2]u8 = undefined;
            std.mem.writeInt(u16, &bytes, value, .little);
            try sink.write(&bytes);
        },
        .u16_be => |value| {
            var bytes: [2]u8 = undefined;
            std.mem.writeInt(u16, &bytes, value, .big);
            try sink.write(&bytes);
        },
    }
    inline for (spec.fields) |field| {
        const raw = if (field.id) |field_id| fieldValue(values, field_id) else 0;
        try writeField(sink, field, raw);
    }
}

fn writePad(sink: anytype, offset: u64, alignment: u64) Exception!void {
    const pad = paddingTo(offset, alignment);
    if (pad == 0) return;
    const zeros: [512]u8 = @splat(0);
    try sink.write(zeros[0..@intCast(pad)]);
}

fn emitRecord(sink: anytype, comptime format: Format, values: Header, name: []const u8, data: []const u8) Exception!void {
    const wire = comptime specFor(format);
    try checkHeader(format, values);
    try emitHeader(sink, format, values);
    try sink.write(name);
    try sink.write("\x00");
    try writePad(sink, sink.pos, wire.name_align);
    try sink.write(data);
    try writePad(sink, sink.pos, wire.data_align);
}

fn emitEntry(sink: anytype, comptime format: Format, entry: entry_mod.Manifest, ino: u32) Exception!void {
    const values = try entryHeader(entry, ino);
    try emitRecord(sink, format, values, entryName(entry), entryData(entry));
}

fn emitTrailer(sink: anytype, comptime format: Format) Exception!void {
    const wire = comptime specFor(format);
    const values = trailerHeader();
    try checkHeader(format, values);
    try emitHeader(sink, format, values);
    try sink.write(trailer_name);
    try sink.write("\x00");
    try writePad(sink, sink.pos, wire.name_align);
    try writePad(sink, sink.pos, wire.final_align);
}

pub fn writeNewcRecord(sink: anytype, entry: entry_mod.Manifest, ino: u32) Exception!void {
    return emitEntry(sink, .newc, entry, ino);
}

pub fn writeNewcTrailer(sink: anytype) Exception!void {
    return emitTrailer(sink, .newc);
}

fn archiveSizeWith(comptime format: Format, entries: []const entry_mod.Manifest) Exception!u64 {
    if (comptime format != .newc and format != .odc) return error.UnsupportedException;
    const spec = comptime specFor(format);
    var total: u64 = 0;
    for (entries, 0..) |entry, index| {
        const ino = try entryIno(entry, index);
        const values = try entryHeader(entry, ino);
        try checkHeader(format, values);
        total = try bounds.addU64(total, @intCast(spec.header_size));
        total = try bounds.addU64(total, values.namesize);
        total = try bounds.addU64(total, paddingTo(total, spec.name_align));
        total = try bounds.addU64(total, values.size);
        total = try bounds.addU64(total, paddingTo(total, spec.data_align));
    }
    const values = trailerHeader();
    try checkHeader(format, values);
    total = try bounds.addU64(total, @intCast(spec.header_size));
    total = try bounds.addU64(total, values.namesize);
    total = try bounds.addU64(total, paddingTo(total, spec.name_align));
    total = try bounds.addU64(total, paddingTo(total, spec.final_align));
    return total;
}

fn encodeWith(comptime format: Format, entries: []const entry_mod.Manifest, output: []u8) Exception!usize {
    if (comptime format != .newc and format != .odc) return error.UnsupportedException;
    var sink = binary.WriteCursor{ .buffer = output };
    for (entries, 0..) |entry, index| {
        const ino = try entryIno(entry, index);
        switch (format) {
            .newc => try emitEntry(&sink, .newc, entry, ino),
            .odc => try emitEntry(&sink, .odc, entry, ino),
            else => unreachable,
        }
    }
    switch (format) {
        .newc => try emitTrailer(&sink, .newc),
        .odc => try emitTrailer(&sink, .odc),
        else => unreachable,
    }
    return sink.pos;
}

pub fn archiveSize(entries: []const entry_mod.Manifest) Exception!u64 {
    return archiveSizeWith(.newc, entries);
}

pub fn archiveSizeOdc(entries: []const entry_mod.Manifest) Exception!u64 {
    return archiveSizeWith(.odc, entries);
}

pub fn encode(entries: []const entry_mod.Manifest, output: []u8) Exception!usize {
    return encodeWith(.newc, entries, output);
}

pub fn encodeOdc(entries: []const entry_mod.Manifest, output: []u8) Exception!usize {
    return encodeWith(.odc, entries, output);
}

fn paddingTo(offset: u64, alignment: u64) u64 {
    const rem = offset % alignment;
    return if (rem == 0) 0 else alignment - rem;
}

fn parseDigits(comptime base: u64, field: []const u8) Exception!u64 {
    var value: u64 = 0;
    for (field) |byte| {
        const digit = switch (base) {
            8 => try octDigit(byte),
            16 => try hexDigit(byte),
            else => unreachable,
        };
        value = std.math.mul(u64, value, base) catch return error.DataException;
        value = std.math.add(u64, value, digit) catch return error.DataException;
    }
    return value;
}

fn octDigit(byte: u8) Exception!u64 {
    if (byte < '0' or byte > '7') return error.DataException;
    return byte - '0';
}

fn hexDigit(byte: u8) Exception!u64 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => return error.DataException,
    };
}

fn parseName(bytes: []const u8) Exception![]const u8 {
    if (bytes.len == 0 or bytes[bytes.len - 1] != 0) return error.DataException;
    const name = bytes[0 .. bytes.len - 1];
    if (std.mem.findScalar(u8, name, 0) != null) return error.DataException;
    entry_mod.validateName(name) catch return error.DataException;
    return name;
}

pub const Slice = struct {
    bytes: []const u8,

    pub fn viewAt(self: Slice, offset: u64, length: u64) Exception![]const u8 {
        const start = std.math.cast(usize, offset) orelse return error.ResourceException;
        const count = std.math.cast(usize, length) orelse return error.ResourceException;
        if (start > self.bytes.len or count > self.bytes.len - start) return error.DataException;
        return self.bytes[start..][0..count];
    }
};

pub fn Inner(comptime Source: type) type {
    return struct {
        const Self = @This();
        const has_view = @hasDecl(Source, "viewAt");

        pub const scratch_size: usize = if (has_view) 0 else 4096;

        source: *Source,
        name_buf: []u8,
        pos: u64 = 0,
        ordinal: u64 = 0,
        pending: ?Record = null,
        pending_view: []const u8 = &.{},
        pending_remaining: u64 = 0,
        pending_check: u32 = 0,
        done: bool = false,

        pub fn open(source: *Source, scratch: []u8) Exception!Self {
            if (comptime !has_view) {
                if (scratch.len < scratch_size) return error.CapacityException;
            }
            return .{
                .source = source,
                .name_buf = if (comptime has_view) &.{} else scratch[0..scratch_size],
            };
        }

        pub fn next(self: *Self) Exception!?Record {
            if (self.done) return null;
            if (self.pending != null) _ = try self.skipData();
            const header_offset = self.pos;
            var head: [max_header_size]u8 = undefined;
            try self.readExact(head[0..6]);
            const format = try sniff(head[0..6]);
            const wire = wireFor(format);
            try self.readExact(head[6..wire.header_size]);
            const values = try parseFor(format, head[0..wire.header_size]);
            if (values.namesize == 0) return error.DataException;
            const name = try self.readName(values.namesize);
            try self.skipPadding(wire.name_align);
            const data_offset = self.pos;
            if (std.mem.eql(u8, name, trailer_name)) {
                if (values.size != 0) return error.DataException;
                self.done = true;
                return null;
            }
            const record = Record{
                .name = name,
                .mode = values.mode,
                .uid = values.uid,
                .gid = values.gid,
                .size = values.size,
                .modification_time = values.modification_time,
                .ino = values.ino,
                .nlink = values.nlink,
                .devmajor = values.devmajor,
                .devminor = values.devminor,
                .device = values.device,
                .rdevmajor = values.rdevmajor,
                .rdevminor = values.rdevminor,
                .rdevice = values.rdevice,
                .format = format,
                .ordinal = self.ordinal,
                .header_offset = header_offset,
                .data_offset = data_offset,
            };
            self.ordinal = try bounds.addU64(self.ordinal, 1);
            self.pending_check = values.check;
            self.pending_remaining = values.size;
            if (comptime has_view) {
                const data = try self.source.viewAt(self.pos, values.size);
                self.pos += values.size;
                try self.skipPadding(wire.data_align);
                self.pending_view = data;
                self.pending_remaining = 0;
            }
            self.pending = record;
            return record;
        }

        pub fn readData(self: *Self, writer: *std.Io.Writer) Exception!usize {
            const record = self.pending orelse return error.CallException;
            const total = std.math.cast(usize, record.size) orelse return error.ResourceException;
            if (comptime has_view) {
                writer.writeAll(self.pending_view) catch |err| switch (err) {
                    error.WriteFailed => return error.IoException,
                };
                if (record.format == .crc) {
                    var sum: u32 = 0;
                    for (self.pending_view) |byte| sum +%= byte;
                    if (sum != self.pending_check) return error.IntegrityException;
                }
                self.pending = null;
                self.pending_view = &.{};
                return total;
            }
            var staged: [512]u8 = undefined;
            var sum: u32 = 0;
            while (self.pending_remaining > 0) {
                const want: usize = @intCast(@min(self.pending_remaining, @as(u64, staged.len)));
                const got = try self.source.take(staged[0..want]);
                if (got == 0) return error.DataException;
                self.pending_remaining -= got;
                self.pos += got;
                if (record.format == .crc) {
                    for (staged[0..got]) |byte| sum +%= byte;
                }
                writer.writeAll(staged[0..got]) catch |err| switch (err) {
                    error.WriteFailed => return error.IoException,
                };
            }
            try self.skipPadding(wireFor(record.format).data_align);
            self.pending = null;
            if (record.format == .crc and sum != self.pending_check) return error.IntegrityException;
            return total;
        }

        pub fn skipData(self: *Self) Exception!usize {
            const record = self.pending orelse return 0;
            const total = std.math.cast(usize, record.size) orelse return error.ResourceException;
            if (comptime !has_view) {
                if (self.pending_remaining != 0) {
                    try self.source.discard(self.pending_remaining);
                    self.pos += self.pending_remaining;
                    self.pending_remaining = 0;
                }
                try self.skipPadding(wireFor(record.format).data_align);
            }
            self.pending = null;
            self.pending_view = &.{};
            return total;
        }

        fn readName(self: *Self, namesize: u64) Exception![]const u8 {
            if (comptime has_view) {
                const bytes = try self.source.viewAt(self.pos, namesize);
                self.pos += namesize;
                return parseName(bytes);
            }
            const capacity: u64 = @intCast(self.name_buf.len);
            if (namesize > capacity) return error.UnsupportedException;
            const count: usize = @intCast(namesize);
            const bytes = self.name_buf[0..count];
            try self.readExact(bytes);
            return parseName(bytes);
        }

        fn readExact(self: *Self, destination: []u8) Exception!void {
            if (comptime has_view) {
                const bytes = try self.source.viewAt(self.pos, destination.len);
                @memcpy(destination, bytes);
                self.pos += destination.len;
                return;
            }
            var written: usize = 0;
            while (written < destination.len) {
                const got = try self.source.take(destination[written..]);
                if (got == 0) return error.DataException;
                written += got;
                self.pos += got;
            }
        }

        fn skip(self: *Self, count: u64) Exception!void {
            if (count == 0) return;
            if (comptime has_view) {
                _ = try self.source.viewAt(self.pos, count);
                self.pos += count;
            } else {
                try self.source.discard(count);
                self.pos += count;
            }
        }

        fn skipPadding(self: *Self, alignment: u64) Exception!void {
            const pad = paddingTo(self.pos, alignment);
            if (pad != 0) try self.skip(pad);
        }
    };
}

pub fn inspectCount(archive: []const u8) Exception!u64 {
    var slice = Slice{ .bytes = archive };
    var cursor = try Inner(Slice).open(&slice, &.{});
    var count: u64 = 0;
    while (try cursor.next() != null) count = try bounds.addU64(count, 1);
    return count;
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64) Exception!Record {
    var slice = Slice{ .bytes = archive };
    var cursor = try Inner(Slice).open(&slice, &.{});
    while (try cursor.next()) |record| {
        if (record.ordinal == ordinal) return record;
    }
    return error.DataException;
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8) Exception!usize {
    var slice = Slice{ .bytes = archive };
    var cursor = try Inner(Slice).open(&slice, &.{});
    while (try cursor.next()) |record| {
        if (record.ordinal != ordinal) continue;
        const size = std.math.cast(usize, record.size) orelse return error.ResourceException;
        if (output.len < size) return error.CapacityException;
        var writer = std.Io.Writer.fixed(output[0..size]);
        _ = try cursor.readData(&writer);
        return size;
    }
    return error.DataException;
}

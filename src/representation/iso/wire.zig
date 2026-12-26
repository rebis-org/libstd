const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;

const tree = @import("../tree.zig");

const Exception = exception_prim.Exception;
pub const max_dir_depth: u32 = tree.max_directory_depth;

pub const sector_size: usize = 2048;
pub const pvd_sector: u64 = 16;

pub const descriptor_terminator: u8 = 255;
pub const descriptor_primary: u8 = 1;
pub const descriptor_supplementary: u8 = 2;
pub const volume_descriptor_magic = "CD001";

pub const flag_directory: u8 = 1 << 1;
pub const flag_associated: u8 = 1 << 2;
pub const flag_multi_extent: u8 = 1 << 7;

const rr_size_sp: usize = 7;
const rr_size_px: usize = 44;
const rr_er_id = "IEEE_P1282";
const rr_er_descriptor = "THE IEEE P1282 PROTOCOL PROVIDES SUPPORT FOR POSIX FILE SYSTEM SEMANTICS.";
const rr_er_source = "PLEASE CONTACT THE IEEE STANDARDS DEPARTMENT, PISCATAWAY, NJ, USA FOR THE P1282 SPECIFICATION.";
const rr_er_payload = rr_er_id ++ rr_er_descriptor ++ rr_er_source;
const rr_size_er: usize = 4 + 4 + rr_er_payload.len;
const rr_size_dot_sua: usize = rr_size_sp + rr_size_er;

pub const dot_record_size: usize = recordLength(1, 0);
pub const root_dot_record_size: usize = recordLength(1, rr_size_dot_sua);

pub fn readU16Both(raw: []const u8) Exception!u16 {
    const little = std.mem.readInt(u16, raw[0..2], .little);
    const big = std.mem.readInt(u16, raw[2..4], .big);
    if (little != big) return error.DataException;
    return little;
}

pub fn readU32Both(raw: []const u8) Exception!u32 {
    const little = std.mem.readInt(u32, raw[0..4], .little);
    const big = std.mem.readInt(u32, raw[4..8], .big);
    if (little != big) return error.DataException;
    return little;
}

pub fn writeU16Both(out: []u8, value: u16) void {
    std.mem.writeInt(u16, out[0..2], value, .little);
    std.mem.writeInt(u16, out[2..4], value, .big);
}

pub fn writeU32Both(out: []u8, value: u32) void {
    std.mem.writeInt(u32, out[0..4], value, .little);
    std.mem.writeInt(u32, out[4..8], value, .big);
}

pub const Record = struct {
    extent: u32,
    size: u32,
    flags: u8,
    name: []const u8,
    rr_name: ?[]const u8,
    skip: usize,
    is_dot: bool,
    is_dotdot: bool,
    is_interleaved: bool,
    has_extended_attributes: bool,
};

pub fn parseRecord(dir: []const u8, at: usize) Exception!Record {
    if (at >= dir.len) return error.DataException;
    const length = dir[at];
    if (length < 34 or length > dir.len - at) return error.DataException;
    const raw = dir[at..][0..length];
    const name_len = raw[32];
    if (name_len == 0 or 33 + name_len > length) return error.DataException;
    const sua_start = 33 + name_len + (1 - (name_len & 1));
    var rr_name: ?[]const u8 = null;
    if (sua_start <= length) {
        const sua = raw[sua_start..];
        var offset: usize = 0;
        while (offset + 4 <= sua.len) {
            const entry_len: usize = sua[offset + 2];
            if (entry_len < 4 or offset + entry_len > sua.len) break;
            if (sua[offset] == 'N' and sua[offset + 1] == 'M' and entry_len >= 5 and (sua[offset + 4] & 1) == 0) {
                rr_name = std.mem.trimEnd(u8, sua[offset + 5 .. offset + entry_len], "\x00");
            }
            offset += entry_len;
        }
    }
    return .{
        .extent = try readU32Both(raw[2..10]),
        .size = try readU32Both(raw[10..18]),
        .flags = raw[25],
        .name = raw[33 .. 33 + name_len],
        .rr_name = rr_name,
        .skip = length,
        .is_dot = name_len == 1 and raw[33] == 0,
        .is_dotdot = name_len == 1 and raw[33] == 1,
        .is_interleaved = raw[26] != 0 or raw[27] != 0,
        .has_extended_attributes = raw[1] != 0,
    };
}

fn nameArea(stored_len: usize) usize {
    return stored_len + (1 - (stored_len & 1));
}

pub fn recordLength(stored_len: usize, sua_len: usize) usize {
    return 33 + nameArea(stored_len) + sua_len;
}

fn rrSizeNm(name_len: usize) usize {
    const total = 4 + 1 + name_len;
    return total + (total & 1);
}

pub fn dirRecordSize(name_len: usize, with_version: bool) usize {
    const stored = if (with_version) name_len + 2 else name_len;
    return recordLength(stored, rr_size_px + rrSizeNm(name_len));
}

pub fn writeBaseRecord(out: []u8, extent: u32, size: u32, directory: bool, name_len: u8, name_byte: u8) void {
    @memset(out[0..34], 0);
    out[0] = 34;
    out[1] = 0;
    writeU32Both(out[2..10], extent);
    writeU32Both(out[10..18], size);
    const record_date = [_]u8{ 126, 1, 1, 0, 0, 0, 0 };
    @memcpy(out[18..25], &record_date);
    out[25] = if (directory) flag_directory else 0;
    out[26] = 0;
    out[27] = 0;
    writeU16Both(out[28..32], 1);
    out[32] = name_len;
    out[33] = name_byte;
}

fn rrHead(out: []u8, first: u8, second: u8, length: usize) void {
    std.debug.assert(length <= 255);
    out[0] = first;
    out[1] = second;
    out[2] = @intCast(length);
    out[3] = 1;
}

pub fn writeRrSp(out: []u8) usize {
    rrHead(out, 'S', 'P', rr_size_sp);
    out[4] = 0xbe;
    out[5] = 0xef;
    out[6] = 0;
    return rr_size_sp;
}

pub fn writeRrEr(out: []u8) usize {
    rrHead(out, 'E', 'R', rr_size_er);
    out[4] = @intCast(rr_er_id.len);
    out[5] = @intCast(rr_er_descriptor.len);
    out[6] = @intCast(rr_er_source.len);
    out[7] = 0;
    var at: usize = 8;
    @memcpy(out[at..][0..rr_er_id.len], rr_er_id);
    at += rr_er_id.len;
    @memcpy(out[at..][0..rr_er_descriptor.len], rr_er_descriptor);
    at += rr_er_descriptor.len;
    @memcpy(out[at..][0..rr_er_source.len], rr_er_source);
    return rr_size_er;
}

pub fn writeRrPx(out: []u8, mode: u32, serial: u32) usize {
    rrHead(out, 'P', 'X', rr_size_px);
    writeU32Both(out[4..12], mode);
    writeU32Both(out[12..20], 1);
    writeU32Both(out[20..28], 0);
    writeU32Both(out[28..36], 0);
    writeU32Both(out[36..44], serial);
    return rr_size_px;
}

pub fn writeRrNm(out: []u8, name: []const u8) usize {
    const length = rrSizeNm(name.len);
    rrHead(out, 'N', 'M', length);
    out[4] = 0;
    @memcpy(out[5 .. 5 + name.len], name);
    if (length != 5 + name.len) out[5 + name.len] = 0;
    return length;
}

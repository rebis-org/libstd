const std = @import("std");

const bounds = @import("substrate").primitive.bounds;
const crypto = @import("substrate").primitive.crypto;
const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");

const Exception = exception_prim.Exception;

pub fn isDirectoryName(name: []const u8) bool {
    return name.len != 0 and name[name.len - 1] == '/';
}

const dos_epoch_floor: u64 = 315_532_800;
const dos_epoch_ceiling: u64 = 4_354_819_198;

pub const DosStamp = struct { time: u16, date: u16 };

pub fn dosStamp(unix_seconds: u64) DosStamp {
    const seconds = if (unix_seconds < dos_epoch_floor) dos_epoch_floor else @min(unix_seconds, dos_epoch_ceiling);
    const civil = civilFromDays(seconds / 86_400);
    const clock = seconds % 86_400;
    const year: u32 = @intCast(civil.year - 1980);
    return .{
        .time = @intCast(((clock / 3600) << 11) | (((clock % 3600) / 60) << 5) | ((clock % 60) / 2)),
        .date = @intCast((year << 9) | (@as(u32, @intCast(civil.month)) << 5) | @as(u32, @intCast(civil.day))),
    };
}

pub fn externalAttributes(permissions: u32, directory: bool) u32 {
    const kind: u32 = if (directory) 0o040000 else 0o100000;
    const dos_directory: u32 = if (directory) 0x0010 else 0;
    return ((kind | (permissions & 0o7777)) << 16) | dos_directory;
}

pub fn typeflagFor(name: []const u8, external_attributes: u32) u8 {
    if (isDirectoryName(name)) return '5';
    const kind: u32 = (external_attributes >> 16) & 0o170000;
    return switch (kind) {
        0o120000 => '2',
        0o060000 => '3',
        0o020000 => '4',
        0o010000 => '6',
        else => '0',
    };
}

const Civil = struct { year: u64, month: u64, day: u64 };

fn civilFromDays(days: u64) Civil {
    const shifted = days + 719_468;
    const era = shifted / 146_097;
    const day_of_era = shifted - era * 146_097;
    const year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    const year = year_of_era + era * 400;
    const day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    const month_index = (5 * day_of_year + 2) / 153;
    const day = day_of_year - (153 * month_index + 2) / 5 + 1;
    const month = if (month_index < 10) month_index + 3 else month_index - 9;
    return .{ .year = if (month <= 2) year + 1 else year, .month = month, .day = day };
}

pub fn zip64Needed(entry_count: usize, central_bytes: usize, central_start: usize) bool {
    return entry_count >= std.math.maxInt(u16) or
        central_bytes >= std.math.maxInt(u32) or
        central_start >= std.math.maxInt(u32);
}

pub const flag_encrypted: u16 = 0x0001;
pub const flag_lzma_eopm: u16 = 0x0002;
pub const flag_data_descriptor: u16 = 0x0008;
pub const flag_patched: u16 = 0x0020;
pub const flag_strong_encryption: u16 = 0x0040;
pub const flag_utf8: u16 = 0x0800;
pub const flag_masked_directory: u16 = 0x2000;

pub const method_store: u16 = 0;
pub const method_shrink: u16 = 1;
pub const method_implode: u16 = 6;
pub const method_deflate: u16 = 8;
pub const method_deflate64: u16 = 9;
pub const method_bzip2: u16 = 12;
pub const method_lzma: u16 = 14;
pub const method_zstd: u16 = 93;
pub const method_xz: u16 = 95;
pub const method_jpeg: u16 = 96;
pub const method_wavpack: u16 = 97;
pub const method_ppmd: u16 = 98;
pub const method_winzip_aes: u16 = 99;

pub const Entry = struct {
    name: []const u8,
    data: []const u8,
    extra: []const u8 = &.{},
    comment: []const u8 = &.{},
    method: u16 = method_deflate,
    flags: u16 = flag_utf8,
    dos_time: u16 = 0,
    dos_date: u16 = 0,
    version_made_by: u16 = 0x0314,
    internal_attributes: u16 = 0,
    external_attributes: u32 = 0,
    encrypted: bool = false,
    zipcrypto: bool = false,
    password: []const u8 = &.{},
    salt: [16]u8 = @splat(0),
    salt_length: u8 = 0,
    aes_strength: u8 = 3,
    kdf_rounds_limit: u64 = 0,
    password_lifetime: u64 = 0,
};

pub const Info = struct {
    name: []const u8,
    method: u16,
    flags: u16,
    name_encoding: entry_mod.NameEncoding,
    dos_time: u16,
    crc: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    local_offset: usize,
    ordinal: usize,
    version_made_by: u16,
    internal_attributes: u16,
    external_attributes: u32,
    encrypted: bool = false,
    aes_strength: u8 = 0,
    aes_version: u16 = 0,
    actual_method: u16 = 0,
    extra: []const u8 = &.{},
    typeflag: u8 = '0',
};

pub const Options = struct {
    password: ?[]const u8 = null,
    kdf_rounds_limit: u64 = 0,
    password_lifetime: u64 = 0,
    failure_cause: *crypto.FailureCause,
    staging: []u8 = &.{},
    scratch: []u8 = &.{},
    history: []u8 = &.{},
    provider: crypto.Provider = crypto.default_provider,
};

pub fn validatePath(name: []const u8, flags: u16, bad: Exception) Exception!void {
    if (bounds.isAbsoluteOrTraversal(name)) return bad;
    if (std.mem.findScalar(u8, name, 0) != null) return bad;
    if (flags & flag_utf8 != 0 and !std.unicode.utf8ValidateSlice(name)) return bad;
}

pub const writable_flags: u16 = flag_utf8 | flag_data_descriptor | flag_lzma_eopm;

pub fn validateWriteFields(entry: Entry) Exception!void {
    if (entry.name.len == 0 or entry.name.len > std.math.maxInt(u16) or
        entry.extra.len > std.math.maxInt(u16) or entry.comment.len > std.math.maxInt(u16)) return error.CallException;
    if (entry.flags & ~writable_flags != 0 or (entry.flags & flag_utf8 != 0 and !std.unicode.utf8ValidateSlice(entry.name))) return error.UnsupportedException;
    try validatePath(entry.name, entry.flags, error.CallException);
    if (isDirectoryName(entry.name) and entry.data.len != 0) return error.CallException;
    if (entry.dos_date == 0) return error.CallException;
    if (((entry.external_attributes >> 16) & 0o7777) == 0) return error.CallException;
}

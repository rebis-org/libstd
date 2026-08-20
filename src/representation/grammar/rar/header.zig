const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception = @import("../../../common/primitive/exception.zig");
const crypto_mod = @import("crypto.zig");

const Exception = exception.Exception;
const Crypt = crypto_mod.Crypt;
const DecodeOptions = crypto_mod.DecodeOptions;
pub const rar5_crypt_hashmac = crypto_mod.rar5_crypt_hashmac;
pub const rar5_crypt_pswcheck = crypto_mod.rar5_crypt_pswcheck;

pub const Family = enum { rar4, rar5 };

pub const SplitPart = struct {
    volume: usize,
    offset: usize,
    packed_size: usize,
};

pub const File = struct {
    name: []const u8,
    size: u64,
    crc: u32 = 0,
    has_crc: bool = true,
    method: u8 = 0,
    unpack_version: u8 = 0,
    window_bytes: u64 = 0,
    mtime: u64 = 0,
    solid: bool = false,
    is_directory: bool = false,
    file_flags: u16 = 0,
    dict_bits: u6 = 0,
    compression: u64 = 0,
    identity_flags: u16 = 0,
    blake2: ?[32]u8 = null,
    crypt: ?Crypt = null,
    split_before: bool = false,
    split_after: bool = false,
};

pub const Main = struct {
    volume: bool = false,
    volnum: ?u64 = null,
};

pub const Kind = enum { main, file, service, end, other };

pub const Header = struct {
    family: Family,
    kind: Kind,
    flags: u64,
    data_offset: u64 = 0,
    data_size: u64 = 0,
    main: Main = .{},
    file: ?File = null,
    end_next_volume: bool = false,
    end_volume: bool = false,
};

pub const Entry = struct {
    name: []const u8,
    size: u64,
    data_offset: u64,
    packed_size: u64,
    crc: u32,
    has_crc: bool,
    ordinal: usize,
    family: Family,
    method: u8,
    unpack_version: u8,
    window_bytes: u64,
    mtime: u64,
    solid: bool,
    is_directory: bool,
    blake2: ?[32]u8,
    crypt: ?Crypt,
    parts: []const SplitPart = &.{},
};

pub const rar4_name_stage_max: usize = 65535;

pub const rar4_signature = [7]u8{ 0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00 };
pub const rar5_signature = [8]u8{ 0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00 };

const sfx_scan_limit: usize = 0x400000;

pub const Located = struct { family: Family, offset: usize };

pub fn detect(archive: []const u8, provider: crypto.Provider) Exception!Located {
    if (archive.len >= rar4_signature.len and
        std.mem.eql(u8, archive[0..rar4_signature.len], &rar4_signature))
        return .{ .family = .rar4, .offset = 0 };
    if (archive.len >= rar5_signature.len and
        std.mem.eql(u8, archive[0..rar5_signature.len], &rar5_signature))
        return .{ .family = .rar5, .offset = 0 };
    if (archive.len < rar4_signature.len) return error.DataException;

    const limit = @min(archive.len, sfx_scan_limit);
    var offset: usize = 0;
    while (offset + rar4_signature.len <= limit) : (offset += 1) {
        if (offset + rar5_signature.len <= limit and
            std.mem.eql(u8, archive[offset..][0..rar5_signature.len], &rar5_signature))
        {
            var cursor = offset + rar5_signature.len;
            const block = parseRar5Block(archive, &cursor, provider) catch continue;
            if (block.header_type == rar5_type_main) return .{ .family = .rar5, .offset = offset };
        } else if (std.mem.eql(u8, archive[offset..][0..rar4_signature.len], &rar4_signature)) {
            const header = parseRar4Header(archive, offset + rar4_signature.len, provider) catch continue;
            if (header.header_type == rar4_main) return .{ .family = .rar4, .offset = offset };
        }
    }
    return error.DataException;
}

pub const rar5_type_main: u64 = 1;
pub const rar5_type_file: u64 = 2;
pub const rar5_type_service: u64 = 3;
pub const rar5_type_encryption: u64 = 4;
pub const rar5_type_end: u64 = 5;
pub const rar5_flag_extra: u64 = 0x0001;
pub const rar5_flag_data: u64 = 0x0002;
pub const rar5_flag_skip_if_unknown: u64 = 0x0004;
pub const rar5_flag_split_before: u64 = 0x0008;
pub const rar5_flag_split_after: u64 = 0x0010;
pub const rar5_flag_child: u64 = 0x0020;
pub const rar5_flag_inherited: u64 = 0x0040;
pub const rar5_archive_volume: u64 = 0x0001;
pub const rar5_archive_volnum: u64 = 0x0002;
pub const rar5_archive_protect: u64 = 0x0008;
pub const rar5_main_extra_locator: u64 = 0x01;
pub const rar5_locator_qlist: u64 = 0x01;
pub const rar5_locator_rr: u64 = 0x02;
pub const rar5_earc_next_volume: u64 = 0x0001;
pub const rar5_file_directory: u64 = 0x0001;
pub const rar5_file_mtime: u64 = 0x0002;
pub const rar5_file_crc32: u64 = 0x0004;
const rar5_file_size_unknown: u64 = 0x0008;
pub const rar5_extra_crypt: u64 = 0x01;
pub const rar5_extra_hash: u64 = 0x02;
pub const rar5_extra_redir: u64 = 0x05;
pub const rar5_extra_subdata: u64 = 0x07;
pub const rar5_hash_blake2sp: u64 = 0x00;

const Rar5Block = struct {
    header_type: u64,
    flags: u64,
    data_offset: u64 = 0,
    data_size: u64 = 0,
    file_flags: u64 = 0,
    unpacked_size: u64 = 0,
    data_crc32: u32 = 0,
    compression: u64 = 0,
    name: []const u8 = &.{},
    blake2: ?[32]u8 = null,
    is_directory: bool = false,
    archive_flags: u64 = 0,
    archive_volnum: u64 = 0,
    mtime: u64 = 0,
    crypt: ?Crypt = null,
    enc_lg2count: u8 = 0,
    enc_salt: [16]u8 = @splat(0),
    enc_pswcheck: ?[8]u8 = null,
};

fn parseRar5FileBody(provider: crypto.Provider, cursor: *binary.ReadCursor, flags: u64, extra_size: u64, result: *Rar5Block) Exception!void {
    result.file_flags = try cursor.readUleb128();
    result.unpacked_size = try cursor.readUleb128();
    _ = try cursor.readUleb128();
    if (result.file_flags & rar5_file_mtime != 0) {
        result.mtime = try cursor.readU32Le();
    }
    if (result.file_flags & rar5_file_crc32 != 0) {
        result.data_crc32 = try cursor.readU32Le();
    }
    result.compression = try cursor.readUleb128();
    _ = try cursor.readUleb128();
    const name_length = try cursor.readUleb128();
    result.name = try cursor.readSlice(std.math.cast(usize, name_length) orelse return error.ResourceException);
    result.is_directory = result.file_flags & rar5_file_directory != 0;
    if (flags & rar5_flag_extra != 0) {
        const extra_size_usize = std.math.cast(usize, extra_size) orelse return error.ResourceException;
        if (extra_size_usize > cursor.remaining()) return error.DataException;
        const extra = try cursor.readSlice(extra_size_usize);
        var extra_cursor = binary.ReadCursor.init(extra);
        while (extra_cursor.remaining() >= 2) {
            const record_start = extra_cursor.pos;
            const record_size = try extra_cursor.readUleb128();
            if (record_size == 0) break;
            const after_size: u64 = @intCast(extra.len - extra_cursor.pos);
            if (record_size > after_size) return error.DataException;
            const type_start = extra_cursor.pos;
            const record_type = try extra_cursor.readUleb128();
            const type_size = extra_cursor.pos - type_start;
            if (record_size < type_size) return error.DataException;
            const record_data_size = std.math.cast(usize, record_size - type_size) orelse return error.ResourceException;
            const size_len = extra_cursor.pos - record_start - type_size;
            switch (record_type) {
                rar5_extra_redir => _ = try extra_cursor.readSlice(record_data_size),
                rar5_extra_crypt => {
                    var record_cursor = binary.ReadCursor.init(try extra_cursor.readSlice(record_data_size));
                    const version = try record_cursor.readUleb128();
                    const enc_flags = try record_cursor.readUleb128();
                    if (version > 0) return error.UnsupportedException;
                    const lg2count = try record_cursor.readU8();
                    var crypt: Crypt = .{ .rar5 = .{
                        .lg2count = lg2count,
                        .salt = undefined,
                        .iv = undefined,
                        .pswcheck = null,
                        .hashmac = enc_flags & crypto_mod.rar5_crypt_hashmac != 0,
                    } };
                    @memcpy(&crypt.rar5.salt, try record_cursor.readSlice(16));
                    @memcpy(&crypt.rar5.iv, try record_cursor.readSlice(16));
                    if (enc_flags & crypto_mod.rar5_crypt_pswcheck != 0) {
                        const check_bytes = try record_cursor.readSlice(8);
                        var check: [8]u8 = undefined;
                        @memcpy(&check, check_bytes);
                        const csum_bytes = try record_cursor.readSlice(4);
                        var csum: [4]u8 = undefined;
                        @memcpy(&csum, csum_bytes);
                        if (crypto_mod.rar5PswCheckValid(provider, &check, &csum)) crypt.rar5.pswcheck = check;
                    }
                    result.crypt = crypt;
                },
                rar5_extra_hash => {
                    const record_data = try extra_cursor.readSlice(record_data_size);
                    var record_cursor = binary.ReadCursor.init(record_data);
                    const hash_type = try record_cursor.readUleb128();
                    if (hash_type == rar5_hash_blake2sp) {
                        const hash_bytes = try record_cursor.readSlice(32);
                        var hash: [32]u8 = undefined;
                        @memcpy(&hash, hash_bytes);
                        result.blake2 = hash;
                    }
                },
                else => _ = try extra_cursor.readSlice(record_data_size),
            }
            if (extra_cursor.pos - record_start != size_len + type_size + record_data_size) return error.DataException;
        }
        if (extra_cursor.remaining() != 0) return error.DataException;
    }
}

fn parseRar5Block(archive: []const u8, cursor: *usize, provider: crypto.Provider) Exception!Rar5Block {
    const crc_offset = cursor.*;
    const crc_bytes = try bounds.slice(archive, crc_offset, 4);
    cursor.* = try bounds.addUsize(cursor.*, 4);
    const header_start = cursor.*;
    var size_reader = binary.ReadCursor.init(archive[cursor.*..]);
    const size = try size_reader.readUleb128();
    if (size == 0 or size > 2 * 1024 * 1024) return error.DataException;
    const header_body_start = cursor.* + size_reader.pos;
    const header_body_end = try bounds.addUsize(header_body_start, std.math.cast(usize, size) orelse return error.ResourceException);
    if (header_body_end > archive.len) return error.DataException;
    const recorded_crc = std.mem.readInt(u32, crc_bytes[0..4], .little);
    const computed_crc = checksum.crc32With(provider, archive[header_start..header_body_end]);
    if (computed_crc != recorded_crc) return error.IntegrityException;
    var body_cursor = binary.ReadCursor.init(archive[header_body_start..header_body_end]);
    var block = try finishRar5Block(provider, &body_cursor);
    block.data_offset = header_body_end;
    const data_end = try bounds.addUsize(header_body_end, std.math.cast(usize, block.data_size) orelse return error.ResourceException);
    if (data_end > archive.len) return error.DataException;
    cursor.* = data_end;
    return block;
}

fn finishRar5Block(provider: crypto.Provider, body: *binary.ReadCursor) Exception!Rar5Block {
    const header_type = try body.readUleb128();
    const flags = try body.readUleb128();
    var extra_size: u64 = 0;
    if (flags & rar5_flag_extra != 0) extra_size = try body.readUleb128();
    var data_size: u64 = 0;
    if (flags & rar5_flag_data != 0) data_size = try body.readUleb128();
    const extra_remaining: usize = if (flags & rar5_flag_extra != 0)
        std.math.cast(usize, extra_size) orelse return error.ResourceException
    else
        0;
    if (extra_remaining > body.remaining()) return error.DataException;

    var result: Rar5Block = .{
        .header_type = header_type,
        .flags = flags,
        .data_size = data_size,
    };

    switch (header_type) {
        rar5_type_main => {
            result.archive_flags = try body.readUleb128();
            if (result.archive_flags & rar5_archive_volnum != 0) {
                result.archive_volnum = try body.readUleb128();
            }
        },
        rar5_type_file, rar5_type_service => {
            try parseRar5FileBody(provider, body, flags, extra_size, &result);
            if (body.remaining() != 0) return error.DataException;
        },
        rar5_type_encryption => {
            const version = try body.readUleb128();
            const enc_flags = try body.readUleb128();
            if (version > 0) return error.UnsupportedException;
            result.enc_lg2count = try body.readU8();
            @memcpy(&result.enc_salt, try body.readSlice(16));
            if (enc_flags & crypto_mod.rar5_crypt_pswcheck != 0) {
                const check_bytes = try body.readSlice(8);
                var check: [8]u8 = undefined;
                @memcpy(&check, check_bytes);
                const csum_bytes = try body.readSlice(4);
                var csum: [4]u8 = undefined;
                @memcpy(&csum, csum_bytes);
                if (crypto_mod.rar5PswCheckValid(provider, &check, &csum)) result.enc_pswcheck = check;
            }
        },
        rar5_type_end => {
            result.archive_flags = try body.readUleb128();
        },
        else => {},
    }
    switch (header_type) {
        rar5_type_main, rar5_type_encryption, rar5_type_end => {
            if (body.remaining() != extra_remaining) return error.DataException;
        },
        else => {},
    }
    return result;
}

fn parseRar5BlockEncrypted(
    archive: []const u8,
    cursor: *usize,
    keys: *const crypto_mod.Rar5Keys,
    provider: crypto.Provider,
    scratch: []u8,
) Exception!Rar5Block {
    const iv_bytes = try bounds.slice(archive, cursor.*, 16);
    cursor.* = try bounds.addUsize(cursor.*, 16);
    const first = try bounds.slice(archive, cursor.*, 16);
    if (scratch.len < 16) return error.CapacityException;
    crypto.aesCbcDecrypt(provider, keys.key[0..], iv_bytes[0..16].*, scratch[0..16], first) catch return error.DataException;
    const recorded_crc = std.mem.readInt(u32, scratch[0..4], .little);
    var size_cursor = binary.ReadCursor.init(scratch[4..16]);
    const block_size = size_cursor.readUleb128() catch return error.DataException;
    if (block_size == 0 or block_size > 2 * 1024 * 1024) return error.DataException;
    const size_bytes = size_cursor.pos;
    const header_size = try bounds.addUsize(try bounds.addUsize(4, size_bytes), std.math.cast(usize, block_size) orelse return error.ResourceException);
    if (header_size > std.math.maxInt(usize) - 15) return error.ResourceException;
    const enc_len = std.mem.alignForward(usize, header_size, 16);
    if (scratch.len < enc_len) return error.CapacityException;
    if (enc_len > 16) {
        const rest_start = try bounds.addUsize(cursor.*, 16);
        const rest = try bounds.slice(archive, rest_start, enc_len - 16);
        crypto.aesCbcDecrypt(provider, keys.key[0..], first[0..16].*, scratch[16..enc_len], rest) catch return error.DataException;
    }
    if (checksum.crc32With(provider, scratch[4..header_size]) != recorded_crc) return error.IntegrityException;
    var body_cursor = binary.ReadCursor.init(scratch[4 + size_bytes .. header_size]);
    var block = try finishRar5Block(provider, &body_cursor);
    const block_end = try bounds.addUsize(cursor.*, enc_len);
    block.data_offset = block_end;
    const data_end = try bounds.addUsize(block_end, std.math.cast(usize, block.data_size) orelse return error.ResourceException);
    if (data_end > archive.len) return error.DataException;
    cursor.* = data_end;
    return block;
}

fn windowBitsCeil(window_bytes: u64) u6 {
    const bits: u6 = @intCast(64 - @clz(window_bytes -| 1));
    return @max(bits, 17);
}

fn rar5Compression(block: *const Rar5Block) Exception!File {
    var file: File = .{
        .name = block.name,
        .size = block.unpacked_size,
        .crc = block.data_crc32,
        .has_crc = block.file_flags & rar5_file_crc32 != 0,
        .mtime = block.mtime,
        .is_directory = block.is_directory,
        .compression = block.compression,
        .blake2 = block.blake2,
        .crypt = block.crypt,
        .split_before = block.flags & rar5_flag_split_before != 0,
        .split_after = block.flags & rar5_flag_split_after != 0,
    };
    if (block.is_directory) return file;
    if (block.file_flags & rar5_file_size_unknown != 0) return error.UnsupportedException;
    if (block.flags & rar5_flag_data == 0) return error.UnsupportedException;
    const method = (block.compression >> 7) & 0x7;
    const algo_raw: u8 = @intCast(block.compression & 0x3F);
    const compat_flag = (block.compression >> 20) & 1 != 0;
    if (method == 0) {
        file.method = 0;
    } else {
        if (method > 5) return error.UnsupportedException;
        if (algo_raw > 1) return error.UnsupportedException;
        const window_bits_field: u6 = @intCast((block.compression >> 10) & (if (algo_raw == 0) @as(u64, 0x0F) else 0x1F));
        var window_bytes: u64 = @as(u64, 0x20000) << window_bits_field;
        if (algo_raw == 1) {
            window_bytes += window_bytes / 32 * ((block.compression >> 15) & 0x1F);
            if (window_bytes > 0x1000000000) return error.UnsupportedException;
        }
        file.method = @intCast(method);
        file.unpack_version = if (compat_flag) 50 else if (algo_raw == 0) 50 else 70;
        file.dict_bits = windowBitsCeil(window_bytes);
        file.solid = (block.compression >> 6) & 1 != 0;
        file.window_bytes = @as(u64, 1) << file.dict_bits;
    }
    if (block.file_flags & rar5_file_crc32 == 0 and block.blake2 == null)
        return error.UnsupportedException;
    return file;
}

fn rar5Header(block: Rar5Block) Exception!Header {
    var header: Header = .{
        .family = .rar5,
        .kind = .other,
        .flags = block.flags,
        .data_offset = block.data_offset,
        .data_size = block.data_size,
    };
    switch (block.header_type) {
        rar5_type_main => {
            header.kind = .main;
            header.main.volume = block.archive_flags & rar5_archive_volume != 0;
            header.main.volnum = if (block.archive_flags & rar5_archive_volnum != 0) block.archive_volnum else null;
        },
        rar5_type_file => {
            header.kind = .file;
            header.file = try rar5Compression(&block);
        },
        rar5_type_service => header.kind = .service,
        rar5_type_end => {
            header.kind = .end;
            header.end_next_volume = block.archive_flags & rar5_earc_next_volume != 0;
            header.end_volume = block.archive_flags & rar5_archive_volume != 0;
        },
        else => {},
    }
    return header;
}

pub const Rar5Reader = struct {
    archive: []const u8,
    cursor: usize,
    keys: ?crypto_mod.Rar5Keys = null,

    pub fn init(archive: []const u8, offset: usize) Rar5Reader {
        return .{ .archive = archive, .cursor = offset + rar5_signature.len };
    }

    pub fn next(self: *Rar5Reader, opts: DecodeOptions) Exception!?Header {
        while (self.cursor < self.archive.len) {
            const block = if (self.keys) |*keys|
                try parseRar5BlockEncrypted(self.archive, &self.cursor, keys, opts.provider, opts.scratch)
            else
                try parseRar5Block(self.archive, &self.cursor, opts.provider);
            if (block.header_type == rar5_type_encryption) {
                if (block.enc_lg2count > 24) return error.UnsupportedException;
                const password = opts.password orelse return error.UnsupportedException;
                const keys = try crypto_mod.rar5Kdf(password, &block.enc_salt, block.enc_lg2count, opts);
                if (block.enc_pswcheck) |expected| {
                    if (!crypto.constantTimeEql(&crypto_mod.rar5PswCheck(&keys.pswcheck), &expected)) {
                        if (opts.failure_cause) |cause| cause.* = .wrong_password;
                        return error.IntegrityException;
                    }
                }
                self.keys = keys;
                continue;
            }
            return try rar5Header(block);
        }
        return null;
    }
};

pub const rar4_mark: u8 = 0x72;
pub const rar4_main: u8 = 0x73;
pub const rar4_file: u8 = 0x74;
pub const rar4_cmt: u8 = 0x75;
pub const rar4_av: u8 = 0x76;
pub const rar4_old_service: u8 = 0x77;
pub const rar4_protect: u8 = 0x78;
pub const rar4_sign: u8 = 0x79;
pub const rar4_service: u8 = 0x7a;
pub const rar4_end: u8 = 0x7b;
pub const rar4_long_block: u16 = 0x8000;
pub const rar4_lhd_large: u16 = 0x0100;
pub const rar4_lhd_split_before: u16 = 0x0001;
pub const rar4_lhd_split_after: u16 = 0x0002;
pub const rar4_lhd_password: u16 = 0x0004;
pub const rar4_lhd_solid: u16 = 0x0010;
pub const rar4_host_unix: u8 = 3;
pub const rar4_mhd_volume: u16 = 0x0001;
pub const rar4_mhd_comment: u16 = 0x0002;
pub const rar4_mhd_password: u16 = 0x0080;
pub const rar4_window_mask: u16 = 0x00e0;
pub const rar4_window_directory: u16 = 0x00e0;
pub const rar4_old_sub_uo: u16 = 0x101;
pub const rar4_lhd_salt: u16 = 0x0400;

const Rar4Header = struct {
    header_type: u8,
    flags: u16,
    head_size: u16,
    data_size: u64,
    header_offset: usize,
    enc_source: ?[]const u8 = null,
    enc_len: usize = 0,
};

fn rar4CrcCoverage(header_type: u8, flags: u16, head_size: u16, source: []const u8, offset: usize) usize {
    return switch (header_type) {
        rar4_sign, rar4_av => 0,
        rar4_cmt => @min(@as(usize, head_size), 13),
        rar4_main => if (flags & rar4_mhd_comment != 0) @min(@as(usize, head_size), 13) else head_size,
        rar4_old_service => if (head_size >= 13 and
            std.mem.readInt(u16, source[offset + 11 ..][0..2], .little) == rar4_old_sub_uo) 0 else head_size,
        else => head_size,
    };
}

fn rar4DataSize(header_type: u8, flags: u16, head_size: u16, source: []const u8, offset: usize) u64 {
    const reads_add = switch (header_type) {
        rar4_file, rar4_service, rar4_protect, rar4_old_service => true,
        rar4_main, rar4_cmt, rar4_end => false,
        else => flags & rar4_long_block != 0,
    };
    if (!reads_add or head_size < 11) return 0;
    return std.mem.readInt(u32, source[offset + 7 ..][0..4], .little);
}

fn parseRar4Header(archive: []const u8, offset: usize, provider: crypto.Provider) Exception!Rar4Header {
    const head = try bounds.slice(archive, offset, 7);
    const head_size = std.mem.readInt(u16, head[5..7], .little);
    if (head_size < 7) return error.DataException;
    const header_end = try bounds.addUsize(offset, head_size);
    if (header_end > archive.len) return error.DataException;
    const flags = std.mem.readInt(u16, head[3..5], .little);
    if (head[2] != rar4_mark) {
        const coverage = rar4CrcCoverage(head[2], flags, head_size, archive, offset);
        if (coverage != 0) {
            const stored_crc = std.mem.readInt(u16, head[0..2], .little);
            const computed_crc: u16 = @truncate(checksum.crc32With(provider, archive[offset + 2 ..][0 .. coverage - 2]));
            if (stored_crc != computed_crc) return error.IntegrityException;
        }
    }
    return .{
        .header_type = head[2],
        .flags = flags,
        .head_size = head_size,
        .data_size = rar4DataSize(head[2], flags, head_size, archive, offset),
        .header_offset = offset,
        .enc_len = head_size,
    };
}

const Rar4File = struct {
    header: Rar4Header,
    packed_size: u64,
    unpacked_size: u64,
    file_crc: u32,
    unpack_version: u8,
    method: u8,
    name: []const u8,
    is_directory: bool,
    host_os: u8,
    mtime: u32,
    salt: ?[8]u8,
};

fn parseRar4File(archive: []const u8, header: Rar4Header) Exception!Rar4File {
    var packed_size: u64 = header.data_size;
    if (header.head_size < 11) return error.DataException;
    const fields_offset = try bounds.addUsize(header.header_offset, 11);
    const fields_end = try bounds.addUsize(header.header_offset, header.head_size);
    if (fields_end > archive.len) return error.DataException;
    var cursor = binary.ReadCursor.init(archive[fields_offset..fields_end]);
    const unpacked_size_low = try cursor.readU32Le();
    const host_os = try cursor.readU8();
    const file_crc = try cursor.readU32Le();
    const mtime = try cursor.readU32Le();
    const unpack_version = try cursor.readU8();
    const method_raw = try cursor.readU8();
    const name_size = std.mem.readInt(u16, &(try cursor.readBytes(2)), .little);
    _ = try cursor.readU32Le();
    var unpacked_size: u64 = unpacked_size_low;
    if (header.flags & rar4_lhd_large != 0) {
        const packed_high = try cursor.readU32Le();
        const unpacked_high = try cursor.readU32Le();
        packed_size |= @as(u64, packed_high) << 32;
        unpacked_size |= @as(u64, unpacked_high) << 32;
    }
    const name = try cursor.readSlice(name_size);
    var salt: ?[8]u8 = null;
    if (header.flags & rar4_lhd_salt != 0) {
        const salt_bytes = try cursor.readSlice(8);
        var salt_copy: [8]u8 = undefined;
        @memcpy(&salt_copy, salt_bytes);
        salt = salt_copy;
    }

    const is_directory = (header.flags & rar4_window_mask) == rar4_window_directory;

    return .{
        .header = header,
        .packed_size = packed_size,
        .unpacked_size = unpacked_size,
        .file_crc = file_crc,
        .unpack_version = unpack_version,
        .method = method_raw -% 0x30,
        .name = name,
        .is_directory = is_directory,
        .host_os = host_os,
        .mtime = mtime,
        .salt = salt,
    };
}

fn dictBitsRar4(file_flags: u16) u5 {
    const dict_code: u5 = @intCast((file_flags >> 5) & 7);
    return if (dict_code > 6) 22 else 16 + dict_code;
}

fn rar4File(file: Rar4File) Exception!File {
    var result: File = .{
        .name = file.name,
        .size = file.unpacked_size,
        .crc = file.file_crc,
        .has_crc = true,
        .mtime = if (file.host_os == rar4_host_unix) file.mtime else 0,
        .is_directory = file.is_directory,
        .file_flags = file.header.flags,
        .identity_flags = file.header.flags & ~(rar4_lhd_split_before | rar4_lhd_split_after),
        .split_before = file.header.flags & rar4_lhd_split_before != 0,
        .split_after = file.header.flags & rar4_lhd_split_after != 0,
        .unpack_version = file.unpack_version,
    };
    if (file.header.flags & rar4_lhd_password != 0) {
        if (file.unpack_version != 29 and file.unpack_version != 36) return error.UnsupportedException;
        const salt = file.salt orelse return error.DataException;
        result.crypt = Crypt{ .rar4 = .{ .salt = salt } };
    }
    if (file.is_directory) return result;
    if (file.method > 5) return error.UnsupportedException;
    if (file.unpack_version != 20 and file.unpack_version != 26 and
        file.unpack_version != 29 and file.unpack_version != 36)
        return error.UnsupportedException;
    const unknown_size = if (file.header.flags & rar4_lhd_large != 0)
        file.unpacked_size == std.math.maxInt(u64)
    else
        file.unpacked_size == 0xffffffff;
    if (unknown_size) return error.UnsupportedException;
    result.method = file.method;
    result.solid = file.header.flags & rar4_lhd_solid != 0;
    result.window_bytes = if (file.method == 0) 0 else @as(u64, 1) << dictBitsRar4(file.header.flags);
    return result;
}

pub const Rar4HeaderCrypt = struct {
    utf16: [2 * 512]u8,
    utf16_len: usize,
    salt_memo: [8]u8 = undefined,
    have_salt: bool = false,
    keys: crypto_mod.Rar4Keys = undefined,
};

fn parseRar4HeaderEncrypted(
    archive: []const u8,
    offset: usize,
    hcrypt: *Rar4HeaderCrypt,
    opts: DecodeOptions,
    scratch: []u8,
) Exception!Rar4Header {
    const salt = try bounds.slice(archive, offset, 8);
    if (!hcrypt.have_salt or !std.mem.eql(u8, &hcrypt.salt_memo, salt)) {
        var salt_bytes: [8]u8 = undefined;
        @memcpy(&salt_bytes, salt);
        hcrypt.keys = try crypto_mod.rar4Kdf(hcrypt.utf16[0..hcrypt.utf16_len], &salt_bytes, opts);
        @memcpy(&hcrypt.salt_memo, &salt_bytes);
        hcrypt.have_salt = true;
    }
    const provider = opts.provider;
    const cipher_start = try bounds.addUsize(offset, 8);
    const first = try bounds.slice(archive, cipher_start, 16);
    if (scratch.len < 16) return error.CapacityException;
    crypto.aesCbcDecrypt(provider, hcrypt.keys.key[0..], hcrypt.keys.iv, scratch[0..16], first) catch return error.DataException;
    const head_size = std.mem.readInt(u16, scratch[5..7], .little);
    if (head_size < 7) return error.DataException;
    const crypt_len = std.mem.alignForward(usize, head_size, 16);
    if (scratch.len < crypt_len) return error.CapacityException;
    if (crypt_len > 16) {
        const rest_start = try bounds.addUsize(cipher_start, 16);
        const rest = try bounds.slice(archive, rest_start, crypt_len - 16);
        crypto.aesCbcDecrypt(provider, hcrypt.keys.key[0..], first[0..16].*, scratch[16..crypt_len], rest) catch return error.DataException;
    }
    const header_type = scratch[2];
    const flags = std.mem.readInt(u16, scratch[3..5], .little);
    const coverage = rar4CrcCoverage(header_type, flags, head_size, scratch, 0);
    if (coverage != 0) {
        const stored_crc = std.mem.readInt(u16, scratch[0..2], .little);
        const computed_crc: u16 = @truncate(checksum.crc32With(provider, scratch[2..][0 .. coverage - 2]));
        if (stored_crc != computed_crc) return error.IntegrityException;
    }
    return .{
        .header_type = header_type,
        .flags = flags,
        .head_size = head_size,
        .data_size = rar4DataSize(header_type, flags, head_size, scratch, 0),
        .header_offset = 0,
        .enc_source = scratch[0..crypt_len],
        .enc_len = 8 + crypt_len,
    };
}

pub const Rar4Reader = struct {
    archive: []const u8,
    cursor: usize,
    crypt: ?Rar4HeaderCrypt = null,

    pub fn init(archive: []const u8, offset: usize) Rar4Reader {
        return .{ .archive = archive, .cursor = offset };
    }

    pub fn next(self: *Rar4Reader, opts: DecodeOptions) Exception!?Header {
        while (self.cursor < self.archive.len) {
            if (self.archive.len - self.cursor < 7) return error.DataException;
            var header: Rar4Header = undefined;
            var source: []const u8 = self.archive;
            if (self.crypt) |*hcrypt| {
                header = try parseRar4HeaderEncrypted(self.archive, self.cursor, hcrypt, opts, opts.scratch);
                source = header.enc_source.?;
            } else {
                header = try parseRar4Header(self.archive, self.cursor, opts.provider);
            }

            var result: Header = .{
                .family = .rar4,
                .kind = .other,
                .flags = header.flags,
            };
            var data_size = header.data_size;
            const data_offset = try bounds.addUsize(self.cursor, header.enc_len);

            switch (header.header_type) {
                rar4_mark => {},
                rar4_main => {
                    result.kind = .main;
                    result.main.volume = header.flags & rar4_mhd_volume != 0;
                    if (header.flags & rar4_mhd_password != 0) {
                        const password = opts.password orelse return error.UnsupportedException;
                        if (self.crypt == null) {
                            var utf16_buffer: [2 * 512]u8 = undefined;
                            const utf16 = try crypto_mod.passwordToUtf16Le(password, &utf16_buffer);
                            self.crypt = .{ .utf16 = utf16_buffer, .utf16_len = utf16.len };
                        }
                    }
                },
                rar4_file => {
                    const file = try parseRar4File(source, header);
                    result.kind = .file;
                    result.file = try rar4File(file);
                    data_size = file.packed_size;
                },
                rar4_end => result.kind = .end,
                else => result.kind = .service,
            }

            result.data_offset = data_offset;
            result.data_size = data_size;
            const data_end = try bounds.addUsize(data_offset, std.math.cast(usize, data_size) orelse return error.ResourceException);
            if (data_end > self.archive.len) return error.DataException;
            self.cursor = data_end;
            return result;
        }
        return null;
    }
};

pub fn rar4DisplayName(name: []const u8, stage: []u8) Exception![]const u8 {
    if (std.mem.findScalar(u8, name, '\\') == null) return name;
    if (stage.len < name.len) return error.CapacityException;
    @memcpy(stage[0..name.len], name);
    for (stage[0..name.len]) |*byte| {
        if (byte.* == '\\') byte.* = '/';
    }
    return stage[0..name.len];
}

pub fn entry(header: Header, ordinal: usize, packed_total: u64, data_offset: u64, opts: DecodeOptions) Exception!Entry {
    const file = header.file orelse return error.InternalException;
    const name = if (header.family == .rar4)
        try rar4DisplayName(file.name, opts.name_scratch)
    else
        file.name;
    if (bounds.isAbsoluteOrTraversal(name) or std.mem.findScalar(u8, name, 0) != null) {
        return error.DataException;
    }
    if (header.family == .rar5 and file.method == 0 and !file.is_directory) {
        if (file.crypt) |_| {
            if (packed_total < file.size or packed_total > file.size + 15) return error.DataException;
        } else if (packed_total != file.size) return error.DataException;
    }
    return .{
        .name = name,
        .size = file.size,
        .data_offset = data_offset,
        .packed_size = packed_total,
        .crc = file.crc,
        .has_crc = file.has_crc,
        .ordinal = ordinal,
        .family = header.family,
        .method = file.method,
        .unpack_version = file.unpack_version,
        .window_bytes = file.window_bytes,
        .mtime = file.mtime,
        .solid = file.solid,
        .is_directory = file.is_directory,
        .blake2 = file.blake2,
        .crypt = file.crypt,
    };
}

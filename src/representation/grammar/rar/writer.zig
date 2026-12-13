const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception = @import("../../../common/primitive/exception.zig");
const rar = @import("archive.zig");
const crypto_mod = @import("crypto.zig");
const finder = @import("finder.zig");
const header = @import("header.zig");
const pack = @import("pack.zig");
const recovery = @import("recovery.zig");

const Exception = exception.Exception;
pub const LzToken = finder.LzToken;
pub const pack50Sizes = pack.workspacesFor;

pub const RarEntry = struct {
    name: []const u8,
    data: []const u8 = &.{},
    mtime: u32 = 0,
    is_directory: bool = false,
    method: u8 = 0,
};

pub const WriteOptions = struct {
    password: []const u8 = &.{},
    encrypt_headers: bool = false,
    kdf_lg2_count: u8 = 15,
    kdf_rounds_limit: u64 = 0,
    failure_cause: ?*crypto.FailureCause = null,
    volume_size: usize = 0,
    recovery_percent: u16 = 0,
};

pub const WriteBuffers = struct {
    hash: []u32,
    hash2: []u32,
    hash3: []u32,
    bt_left: []u32,
    bt_right: []u32,
    tokens: []finder.LzToken,
    staging: []u8,
    packed_buf: []u8,
    packed_sizes: []usize,
    crypt_salts: [][16]u8 = &.{},
    crypt_ivs: [][16]u8 = &.{},
    rs_exp: []u16 = &.{},
    rs_log: []u32 = &.{},
};

pub fn packedBound(entry: RarEntry) usize {
    return packedBoundEx(entry, false);
}

pub fn packedBoundEx(entry: RarEntry, encrypted: bool) usize {
    const slack: usize = if (encrypted) 15 else 0;
    if (entry.is_directory or entry.data.len == 0 or entry.method == 0) return entry.data.len + slack;
    return entry.data.len * pack.max_expansion + pack.output_slack + slack;
}

fn writeVint(value: u64, out: []u8) usize {
    var cursor = binary.WriteCursor.init(out);
    cursor.writeUleb128(value) catch unreachable;
    return cursor.pos;
}

fn vintSize(value: u64) usize {
    var v = value;
    var size: usize = 1;
    while (v > 0x7F) {
        v >>= 7;
        size += 1;
    }
    return size;
}

fn writeVintFixed4(value: u64, out: *[4]u8) void {
    for (0..3) |n| out[n] = @intCast(((value >> @intCast(7 * n)) & 0x7F) | 0x80);
    out[3] = @intCast(value >> 21);
}

fn compressionInfoVint(method: u3) u64 {
    return (@as(u64, method) << 7) | (@as(u64, 3) << 10);
}

const crypt_payload_size = 1 + 1 + 1 + 16 + 16 + 8 + 4;
const crypt_record_size = 1 + crypt_payload_size;
const crypt_extra_size = 1 + crypt_record_size;

const max_header_bytes = 8192;

const Builder = struct {
    out: []u8,
    len: usize = 0,

    fn vint(self: *Builder, value: u64) void {
        self.len += writeVint(value, self.out[self.len..]);
    }

    fn u8Value(self: *Builder, value: u8) void {
        self.out[self.len] = value;
        self.len += 1;
    }

    fn u32le(self: *Builder, value: u32) void {
        std.mem.writeInt(u32, self.out[self.len..][0..4], value, .little);
        self.len += 4;
    }

    fn bytes(self: *Builder, data: []const u8) void {
        @memcpy(self.out[self.len..][0..data.len], data);
        self.len += data.len;
    }

    fn fixed4(self: *Builder, value: u64) void {
        writeVintFixed4(value, self.out[self.len..][0..4]);
        self.len += 4;
    }

    fn contents(self: *const Builder) []const u8 {
        return self.out[0..self.len];
    }
};

const Block = struct {
    contents: []const u8,
    data: []const u8 = &.{},
    encrypted: bool = false,

    fn headerLen(contents_len: usize, encrypted: bool) usize {
        const plain = 4 + vintSize(contents_len) + contents_len;
        return if (encrypted) 16 + std.mem.alignForward(usize, plain, 16) else plain;
    }

    fn size(self: Block) usize {
        return headerLen(self.contents.len, self.encrypted) + self.data.len;
    }

    fn emit(
        self: Block,
        out: []u8,
        pos: usize,
        header_keys: ?*const crypto_mod.Rar5Keys,
        provider: crypto.Provider,
    ) Exception!usize {
        var size_buf: [10]u8 = undefined;
        const size_len = writeVint(self.contents.len, &size_buf);
        var crc_state = checksum.Crc32.init({});
        crc_state.update(size_buf[0..size_len]);
        crc_state.update(self.contents);
        const plain_len = 4 + size_len + self.contents.len;
        var written: usize = 0;
        if (self.encrypted) {
            const padded = std.mem.alignForward(usize, plain_len, 16);
            if (out.len < pos + 16 + padded + self.data.len) return error.CapacityException;
            var iv: [16]u8 = undefined;
            try crypto.fillRandom(&iv);
            @memcpy(out[pos..][0..16], &iv);
            const region = out[pos + 16 ..][0..padded];
            std.mem.writeInt(u32, region[0..4], crc_state.final({}), .little);
            @memcpy(region[4..][0..size_len], size_buf[0..size_len]);
            @memcpy(region[4 + size_len ..][0..self.contents.len], self.contents);
            @memset(region[plain_len..], 0);
            try crypto.aesCbcEncrypt(provider, header_keys.?.key[0..], iv, region, region);
            written = pos + 16 + padded;
        } else {
            if (out.len < pos + plain_len + self.data.len) return error.CapacityException;
            std.mem.writeInt(u32, out[pos..][0..4], crc_state.final({}), .little);
            var cursor = pos + 4;
            @memcpy(out[cursor..][0..size_len], size_buf[0..size_len]);
            cursor += size_len;
            @memcpy(out[cursor..][0..self.contents.len], self.contents);
            written = pos + plain_len;
        }
        if (self.data.len > 0) {
            @memcpy(out[written..][0..self.data.len], self.data);
            written += self.data.len;
        }
        return written;
    }
};

const FileCrypt = struct {
    salt: [16]u8,
    iv: [16]u8,
    pswcheck: [8]u8,
    csum: [4]u8,
};

fn pswCheckCsum(pswcheck: *const [8]u8, provider: crypto.Provider) [4]u8 {
    var sha = crypto.Sha256.bind(provider, .{});
    sha.update(pswcheck);
    const digest = sha.finalResult();
    return digest[0..4].*;
}

fn buildMain(
    builder: *Builder,
    pos: usize,
    volume_index: usize,
    multi: bool,
    recovery_offset: ?usize,
) Exception!void {
    builder.vint(header.rar5_type_main);
    var block_flags: u64 = 0;
    if (recovery_offset != null) block_flags |= header.rar5_flag_extra | header.rar5_flag_skip_if_unknown;
    builder.vint(block_flags);
    if (recovery_offset != null) builder.vint(11);
    var archive_flags: u64 = 0;
    if (multi) archive_flags |= header.rar5_archive_volume;
    if (volume_index >= 1) archive_flags |= header.rar5_archive_volnum;
    if (recovery_offset != null) archive_flags |= header.rar5_archive_protect;
    builder.vint(archive_flags);
    if (volume_index >= 1) builder.vint(volume_index);
    if (recovery_offset) |ro| {
        if (ro < pos) return error.InternalException;
        const rel = ro - pos;
        if (rel >= 1 << 28) return error.CallException;
        builder.vint(10);
        builder.vint(header.rar5_main_extra_locator);
        builder.u8Value(@intCast(header.rar5_locator_qlist | header.rar5_locator_rr));
        builder.fixed4(0);
        builder.fixed4(rel);
    }
}

fn buildEncryption(builder: *Builder, lg2count: u8, salt: *const [16]u8, pswcheck: *const [8]u8, check_csum: *const [4]u8) void {
    builder.vint(header.rar5_type_encryption);
    builder.vint(0);
    builder.vint(0);
    builder.vint(crypto_mod.rar5_crypt_pswcheck);
    builder.u8Value(lg2count);
    builder.bytes(salt);
    builder.bytes(pswcheck);
    builder.bytes(check_csum);
}

fn buildEnd(builder: *Builder, next_volume: bool) void {
    builder.vint(header.rar5_type_end);
    builder.vint(0);
    builder.vint(if (next_volume) header.rar5_earc_next_volume else 0);
}

fn buildRr(builder: *Builder, percent: u64, data_size: usize) void {
    builder.vint(header.rar5_type_service);
    builder.vint(header.rar5_flag_extra | header.rar5_flag_data | header.rar5_flag_skip_if_unknown);
    const subdata = 1 + vintSize(percent);
    builder.vint(subdata + 1);
    builder.vint(data_size);
    builder.vint(0);
    builder.vint(data_size);
    builder.vint(0);
    builder.vint(0);
    builder.vint(1);
    builder.u8Value(2);
    builder.u8Value('R');
    builder.u8Value('R');
    builder.vint(subdata);
    builder.vint(header.rar5_extra_subdata);
    builder.vint(percent);
}

fn buildFile(
    builder: *Builder,
    entry: RarEntry,
    packed_len: usize,
    data_crc: u32,
    crypt: ?FileCrypt,
    split_before: bool,
    split_after: bool,
    options: WriteOptions,
) void {
    const data_encrypted = options.password.len != 0 and !entry.is_directory;
    var file_flags: u64 = header.rar5_file_mtime;
    if (entry.is_directory) {
        file_flags |= header.rar5_file_directory;
    } else {
        file_flags |= header.rar5_file_crc32;
    }
    const attributes: u64 = if (entry.is_directory) 0o40755 else 0o100644;

    builder.vint(header.rar5_type_file);
    var block_flags: u64 = header.rar5_flag_data;
    if (split_before) block_flags |= header.rar5_flag_split_before;
    if (split_after) block_flags |= header.rar5_flag_split_after;
    if (data_encrypted) block_flags |= header.rar5_flag_extra;
    builder.vint(block_flags);
    if (data_encrypted) builder.vint(crypt_extra_size);
    builder.vint(if (entry.is_directory) 0 else packed_len);

    builder.vint(file_flags);
    builder.vint(if (entry.is_directory) 0 else entry.data.len);
    builder.vint(attributes);
    builder.u32le(entry.mtime);
    if (!entry.is_directory) builder.u32le(data_crc);
    builder.vint(if (entry.method == 0) 0 else compressionInfoVint(@intCast(entry.method)));
    builder.vint(1);
    builder.vint(entry.name.len);
    builder.bytes(entry.name);

    if (data_encrypted) {
        const meta = crypt orelse FileCrypt{
            .salt = @splat(0),
            .iv = @splat(0),
            .pswcheck = @splat(0),
            .csum = @splat(0),
        };
        builder.vint(crypt_record_size);
        builder.vint(header.rar5_extra_crypt);
        builder.vint(0);
        builder.vint(crypto_mod.rar5_crypt_pswcheck | crypto_mod.rar5_crypt_hashmac);
        builder.u8Value(options.kdf_lg2_count);
        builder.bytes(&meta.salt);
        builder.bytes(&meta.iv);
        builder.bytes(&meta.pswcheck);
        builder.bytes(&meta.csum);
    }
}

fn fileHeaderSize(entry: RarEntry, packed_len: usize, split_before: bool, split_after: bool, options: WriteOptions) usize {
    var buffer: [max_header_bytes]u8 = undefined;
    var builder = Builder{ .out = &buffer };
    buildFile(&builder, entry, packed_len, 0, null, split_before, split_after, options);
    return (Block{ .contents = builder.contents(), .encrypted = options.encrypt_headers }).size();
}

fn mainSize(volume_index: usize, multi: bool, recovery_offset: ?usize, options: WriteOptions) Exception!usize {
    var buffer: [max_header_bytes]u8 = undefined;
    var builder = Builder{ .out = &buffer };
    try buildMain(&builder, 0, volume_index, multi, recovery_offset);
    return Block.headerLen(builder.len, options.encrypt_headers);
}

fn encryptionSize() usize {
    var buffer: [max_header_bytes]u8 = undefined;
    var salt: [16]u8 = @splat(0);
    var pswcheck: [8]u8 = @splat(0);
    var csum: [4]u8 = @splat(0);
    var builder = Builder{ .out = &buffer };
    buildEncryption(&builder, 0, &salt, &pswcheck, &csum);
    return Block.headerLen(builder.len, false);
}

fn endSize(options: WriteOptions) usize {
    var buffer: [max_header_bytes]u8 = undefined;
    var builder = Builder{ .out = &buffer };
    buildEnd(&builder, false);
    return Block.headerLen(builder.len, options.encrypt_headers);
}

fn rrSize(percent: u64, data_size: usize) usize {
    var buffer: [max_header_bytes]u8 = undefined;
    var builder = Builder{ .out = &buffer };
    buildRr(&builder, percent, data_size);
    return Block.headerLen(builder.len, false);
}

fn checkWriteEntries(entries: []const RarEntry, options: WriteOptions) Exception!void {
    if (options.encrypt_headers and options.password.len == 0) return error.CallException;
    if (options.kdf_lg2_count > 24) return error.CallException;
    if (options.recovery_percent > 1000) return error.CallException;
    if (options.recovery_percent != 0 and (options.volume_size != 0 or options.encrypt_headers)) return error.CallException;
    for (entries) |entry| {
        if (entry.name.len > 4096) return error.CallException;
        if (entry.method > 5) return error.CallException;
    }
    if (entries.len > 65535) return error.ResourceException;
}

fn packEntries(entries: []const RarEntry, ws: *WriteBuffers, options: WriteOptions, provider: crypto.Provider) Exception!usize {
    const data_encryption = options.password.len != 0;
    const with_rr = options.recovery_percent != 0;
    var total: usize = undefined;
    if (options.encrypt_headers) {
        total = header.rar5_signature.len + encryptionSize() + (try mainSize(0, false, null, options)) + endSize(options);
    } else if (with_rr) {
        total = header.rar5_signature.len + (try mainSize(0, false, 0, options));
    } else {
        total = header.rar5_signature.len + (try mainSize(0, false, null, options)) + endSize(options);
    }
    var packed_cursor: usize = 0;
    for (entries, 0..) |entry, i| {
        var packed_len: usize = if (entry.is_directory or entry.data.len == 0 or entry.method == 0) blk: {
            if (ws.packed_buf.len - packed_cursor < entry.data.len) return error.InternalException;
            @memcpy(ws.packed_buf[packed_cursor .. packed_cursor + entry.data.len], entry.data);
            break :blk entry.data.len;
        } else blk: {
            const bound = packedBoundEx(entry, data_encryption and !entry.is_directory);
            if (ws.packed_buf.len - packed_cursor < bound) return error.InternalException;
            const slice = ws.packed_buf[packed_cursor .. packed_cursor + bound];
            const sizes = pack.workspacesFor(entry.data.len);
            if (ws.hash.len < sizes.hash_words or ws.hash2.len < sizes.hash2_words or
                ws.hash3.len < sizes.hash3_words or ws.bt_left.len < sizes.bt_words or
                ws.bt_right.len < sizes.bt_words or ws.tokens.len < sizes.token_count or
                ws.staging.len < sizes.staging_bytes) return error.InternalException;
            const written = try pack.compressBlock(entry.data, @intCast(entry.method), true, .{
                .hash = ws.hash,
                .hash2 = ws.hash2,
                .hash3 = ws.hash3,
                .bt_left = ws.bt_left,
                .bt_right = ws.bt_right,
                .tokens = ws.tokens,
                .staging = ws.staging,
            }, slice);
            break :blk written;
        };
        if (data_encryption and !entry.is_directory) {
            if (ws.crypt_salts.len < entries.len) return error.InternalException;
            try crypto.fillRandom(&ws.crypt_salts[i]);
            if (options.volume_size == 0) {
                if (ws.crypt_ivs.len < entries.len) return error.InternalException;
                try crypto.fillRandom(&ws.crypt_ivs[i]);
                const decode_opts: crypto_mod.DecodeOptions = .{
                    .kdf_rounds_limit = options.kdf_rounds_limit,
                    .failure_cause = options.failure_cause,
                    .provider = provider,
                };
                const keys = try crypto_mod.rar5Kdf(options.password, &ws.crypt_salts[i], options.kdf_lg2_count, decode_opts);
                const padded = std.mem.alignForward(usize, packed_len, crypto.block_length);
                if (ws.packed_buf.len - packed_cursor < padded) return error.InternalException;
                @memset(ws.packed_buf[packed_cursor + packed_len .. packed_cursor + padded], 0);
                crypto.aesCbcEncrypt(provider, keys.key[0..], ws.crypt_ivs[i], ws.packed_buf[packed_cursor .. packed_cursor + padded], ws.packed_buf[packed_cursor .. packed_cursor + padded]) catch return error.CallException;
                packed_len = padded;
            }
        }
        if (ws.packed_sizes.len < entries.len) return error.InternalException;
        ws.packed_sizes[i] = packed_len;
        packed_cursor = try bounds.addUsize(packed_cursor, packed_len);
        total = try bounds.addUsize(total, fileHeaderSize(entry, packed_len, false, false, options) + packed_len);
    }
    if (with_rr) {
        const rr_offset = total;
        if (rr_offset - header.rar5_signature.len >= 1 << 28) return error.CallException;
        const layout = try recovery.layoutFor(rr_offset, options.recovery_percent);
        const data_len = try layout.dataLen();
        if (ws.rs_exp.len < recovery.gf_exp_len or ws.rs_log.len < recovery.gf_log_len) return error.InternalException;
        total = try bounds.addUsize(total, rrSize(options.recovery_percent, data_len) + data_len);
        total = try bounds.addUsize(total, endSize(options));
    }
    return total;
}

fn writeSize(entries: []const RarEntry, ws: *WriteBuffers, options: WriteOptions, provider: crypto.Provider) Exception!usize {
    if (options.volume_size != 0) return error.CallException;
    try checkWriteEntries(entries, options);
    return packEntries(entries, ws, options, provider);
}

pub fn rarWriteSize(entries: []const RarEntry, ws: *WriteBuffers) Exception!usize {
    return rarWriteSizeEx(entries, ws, .{});
}

pub fn rarWriteSizeEx(entries: []const RarEntry, ws: *WriteBuffers, options: WriteOptions) Exception!usize {
    return writeSize(entries, ws, options, crypto.default_provider);
}

fn emitMain(
    output: []u8,
    pos: usize,
    volume_index: usize,
    multi: bool,
    recovery_offset: ?usize,
    options: WriteOptions,
    header_keys: ?*const crypto_mod.Rar5Keys,
    provider: crypto.Provider,
) Exception!usize {
    var buffer: [max_header_bytes]u8 = undefined;
    var builder = Builder{ .out = &buffer };
    try buildMain(&builder, pos, volume_index, multi, recovery_offset);
    const block = Block{ .contents = builder.contents(), .encrypted = options.encrypt_headers };
    return block.emit(output, pos, header_keys, provider);
}

fn emitEnd(
    output: []u8,
    pos: usize,
    next_volume: bool,
    options: WriteOptions,
    header_keys: ?*const crypto_mod.Rar5Keys,
    provider: crypto.Provider,
) Exception!usize {
    var buffer: [max_header_bytes]u8 = undefined;
    var builder = Builder{ .out = &buffer };
    buildEnd(&builder, next_volume);
    const block = Block{ .contents = builder.contents(), .encrypted = options.encrypt_headers };
    return block.emit(output, pos, header_keys, provider);
}

const FileSeal = struct { crc: u32, crypt: ?FileCrypt = null };

fn sealFile(entry: RarEntry, ws: *WriteBuffers, index: usize, options: WriteOptions, provider: crypto.Provider) Exception!FileSeal {
    var crc: u32 = if (entry.is_directory) 0 else checksum.crc32With(provider, entry.data);
    if (options.password.len == 0 or entry.is_directory) return .{ .crc = crc };
    const keys = try crypto_mod.rar5Kdf(options.password, &ws.crypt_salts[index], options.kdf_lg2_count, .{ .provider = provider });
    crc = crypto_mod.rar5CrcMac(provider, crc, &keys.hash_key);
    const pswcheck = crypto_mod.rar5PswCheck(&keys.pswcheck);
    return .{
        .crc = crc,
        .crypt = .{
            .salt = ws.crypt_salts[index],
            .iv = ws.crypt_ivs[index],
            .pswcheck = pswcheck,
            .csum = pswCheckCsum(&pswcheck, provider),
        },
    };
}

pub fn rarEncode(entries: []const RarEntry, output: []u8, ws: *WriteBuffers, provider: crypto.Provider) Exception!usize {
    return rarEncodeEx(entries, output, ws, provider, .{});
}

pub fn rarEncodeEx(entries: []const RarEntry, output: []u8, ws: *WriteBuffers, provider: crypto.Provider, options: WriteOptions) Exception!usize {
    if (options.volume_size != 0) return error.CallException;
    const with_rr = options.recovery_percent != 0;
    const required = try writeSize(entries, ws, options, provider);
    if (output.len < required) return error.CapacityException;

    var header_keys: ?crypto_mod.Rar5Keys = null;
    var header_salt: [16]u8 = @splat(0);
    if (options.encrypt_headers) {
        const decode_opts: crypto_mod.DecodeOptions = .{
            .kdf_rounds_limit = options.kdf_rounds_limit,
            .failure_cause = options.failure_cause,
            .provider = provider,
        };
        try crypto.fillRandom(&header_salt);
        header_keys = try crypto_mod.rar5Kdf(options.password, &header_salt, options.kdf_lg2_count, decode_opts);
    }

    var rr_offset: usize = 0;
    if (with_rr) {
        rr_offset = header.rar5_signature.len + (try mainSize(0, false, 0, options));
        for (entries, 0..) |entry, i| {
            rr_offset = try bounds.addUsize(rr_offset, fileHeaderSize(entry, ws.packed_sizes[i], false, false, options) + ws.packed_sizes[i]);
        }
    }

    var pos: usize = 0;
    @memcpy(output[pos..][0..header.rar5_signature.len], &header.rar5_signature);
    pos += header.rar5_signature.len;
    if (options.encrypt_headers) {
        const pswcheck = crypto_mod.rar5PswCheck(&header_keys.?.pswcheck);
        const csum = pswCheckCsum(&pswcheck, provider);
        var buffer: [max_header_bytes]u8 = undefined;
        var builder = Builder{ .out = &buffer };
        buildEncryption(&builder, options.kdf_lg2_count, &header_salt, &pswcheck, &csum);
        pos = try (Block{ .contents = builder.contents() }).emit(output, pos, null, provider);
        pos = try emitMain(output, pos, 0, false, null, options, &header_keys.?, provider);
    } else {
        pos = try emitMain(output, pos, 0, false, if (with_rr) rr_offset else null, options, null, provider);
    }

    var i: usize = 0;
    var cursor: usize = 0;
    while (i < entries.len) : (i += 1) {
        const entry = entries[i];
        const packed_len = ws.packed_sizes[i];
        const packed_slice = ws.packed_buf[cursor .. cursor + packed_len];
        const seal = try sealFile(entry, ws, i, options, provider);
        var buffer: [max_header_bytes]u8 = undefined;
        var builder = Builder{ .out = &buffer };
        buildFile(&builder, entry, packed_len, seal.crc, seal.crypt, false, false, options);
        const block = Block{ .contents = builder.contents(), .data = packed_slice, .encrypted = options.encrypt_headers };
        pos = try block.emit(output, pos, if (options.encrypt_headers) &header_keys.? else null, provider);
        cursor = try bounds.addUsize(cursor, packed_len);
    }

    if (with_rr) {
        if (pos != rr_offset) return error.InternalException;
        const layout = try recovery.layoutFor(rr_offset, options.recovery_percent);
        const data_len = try layout.dataLen();
        var slot: u64 = undefined;
        try crypto.fillRandom(std.mem.asBytes(&slot));
        var buffer: [max_header_bytes]u8 = undefined;
        var builder = Builder{ .out = &buffer };
        buildRr(&builder, options.recovery_percent, data_len);
        pos = try (Block{ .contents = builder.contents() }).emit(output, pos, null, provider);
        try recovery.initTables(ws.rs_exp, ws.rs_log);
        try recovery.encodeUnits(output[0..rr_offset], layout, slot, output[pos..][0..data_len], ws.rs_exp, ws.rs_log);
        pos = try bounds.addUsize(pos, data_len);
    }

    pos = try emitEnd(output, pos, false, options, if (options.encrypt_headers) &header_keys.? else null, provider);
    return pos;
}

pub const VolumePart = struct {
    entry_index: usize,
    data_offset: usize,
    data_len: usize,
    part_len: usize,
    split_before: bool,
    split_after: bool,
};

pub const VolumeStep = union(enum) {
    volume: usize,
    part: VolumePart,
    end: bool,
};

pub const VolumePlan = struct {
    count: usize,
    total: usize,
};

fn volumePrefixSize(volume_index: usize, options: WriteOptions) Exception!usize {
    var size: usize = header.rar5_signature.len;
    if (options.encrypt_headers) {
        size += encryptionSize() + (try mainSize(volume_index, true, null, options));
    } else {
        size += try mainSize(volume_index, true, null, options);
    }
    return size;
}

fn partSize(entry: RarEntry, part_len: usize, split_before: bool, split_after: bool, options: WriteOptions) usize {
    return fileHeaderSize(entry, part_len, split_before, split_after, options) + part_len;
}

fn layoutVolumes(
    entries: []const RarEntry,
    ws: *const WriteBuffers,
    options: WriteOptions,
    ctx: anytype,
    comptime onStep: fn (@TypeOf(ctx), VolumeStep) Exception!void,
) Exception!void {
    const data_encryption = options.password.len != 0;
    var volume: usize = 0;
    var used: usize = try volumePrefixSize(0, options) + endSize(options);
    if (used > options.volume_size) return error.CallException;
    try onStep(ctx, .{ .volume = 0 });
    var stream_base: usize = 0;
    for (entries, 0..) |entry, ei| {
        const encrypted = data_encryption and !entry.is_directory;
        const raw = ws.packed_sizes[ei];
        const padded_total: usize = if (encrypted) std.mem.alignForward(usize, raw, crypto.block_length) else raw;
        const step: usize = if (encrypted) crypto.block_length else 1;
        var offset: usize = 0;
        var first = true;
        while (true) {
            const free = options.volume_size - used;
            var ds: usize = @min(padded_total - offset, free);
            if (encrypted) ds &= ~@as(usize, crypto.block_length - 1);
            while (ds > 0 and partSize(entry, ds, !first, offset + ds < padded_total, options) > free) ds -= step;
            const remaining = padded_total - offset;
            const min_ds: usize = if (remaining == 0) 0 else step;
            const fits = ds >= min_ds and partSize(entry, ds, !first, offset + ds < padded_total, options) <= free;
            if (!fits) {
                const fresh_used = try volumePrefixSize(volume, options) + endSize(options);
                if (used == fresh_used) return error.CallException;
                try onStep(ctx, .{ .end = true });
                volume += 1;
                used = try volumePrefixSize(volume, options) + endSize(options);
                if (used > options.volume_size) return error.CallException;
                try onStep(ctx, .{ .volume = volume });
                continue;
            }
            const is_last = offset + ds >= padded_total;
            const data_len: usize = if (is_last) raw - offset else ds;
            try onStep(ctx, .{ .part = .{
                .entry_index = ei,
                .data_offset = try bounds.addUsize(stream_base, offset),
                .data_len = data_len,
                .part_len = ds,
                .split_before = !first,
                .split_after = !is_last,
            } });
            used = try bounds.addUsize(used, partSize(entry, ds, !first, !is_last, options));
            if (is_last) break;
            offset += ds;
            first = false;
            try onStep(ctx, .{ .end = true });
            volume += 1;
            used = try volumePrefixSize(volume, options) + endSize(options);
            if (used > options.volume_size) return error.CallException;
            try onStep(ctx, .{ .volume = volume });
        }
        stream_base = try bounds.addUsize(stream_base, raw);
    }
    try onStep(ctx, .{ .end = false });
}

const VolumeSizeCtx = struct {
    entries: []const RarEntry,
    options: WriteOptions,
    count: usize = 0,
    total: usize = 0,

    fn step(self: *VolumeSizeCtx, s: VolumeStep) Exception!void {
        switch (s) {
            .volume => |v| {
                self.count = v + 1;
                self.total = try bounds.addUsize(self.total, try volumePrefixSize(v, self.options));
            },
            .part => |p| {
                self.total = try bounds.addUsize(self.total, partSize(self.entries[p.entry_index], p.part_len, p.split_before, p.split_after, self.options));
            },
            .end => {
                self.total = try bounds.addUsize(self.total, endSize(self.options));
            },
        }
    }
};

const VolumeEmitCtx = struct {
    entries: []const RarEntry,
    options: WriteOptions,
    ws: *WriteBuffers,
    provider: crypto.Provider,
    header_keys: ?*const crypto_mod.Rar5Keys,
    header_salt: *const [16]u8,
    header_pswcheck: *const [8]u8,
    header_csum: *const [4]u8,
    output: []u8,
    volume_slices: [][]u8,
    pos: usize = 0,
    volume_start: usize = 0,
    volume_index: usize = 0,
    current: usize = std.math.maxInt(usize),
    data_keys: crypto_mod.Rar5Keys = undefined,
    entry_iv: [16]u8 = undefined,
    chain_iv: [16]u8 = undefined,

    fn step(self: *VolumeEmitCtx, s: VolumeStep) Exception!void {
        switch (s) {
            .volume => |v| {
                self.volume_start = self.pos;
                self.volume_index = v;
                if (self.output.len < self.pos + header.rar5_signature.len) return error.CapacityException;
                @memcpy(self.output[self.pos..][0..header.rar5_signature.len], &header.rar5_signature);
                self.pos += header.rar5_signature.len;
                if (self.options.encrypt_headers) {
                    var buffer: [max_header_bytes]u8 = undefined;
                    var builder = Builder{ .out = &buffer };
                    buildEncryption(&builder, self.options.kdf_lg2_count, self.header_salt, self.header_pswcheck, self.header_csum);
                    self.pos = try (Block{ .contents = builder.contents() }).emit(self.output, self.pos, null, self.provider);
                    self.pos = try emitMain(self.output, self.pos, v, true, null, self.options, self.header_keys, self.provider);
                } else {
                    self.pos = try emitMain(self.output, self.pos, v, true, null, self.options, null, self.provider);
                }
            },
            .part => |p| {
                const entry = self.entries[p.entry_index];
                const encrypted = self.options.password.len != 0 and !entry.is_directory;
                if (p.entry_index != self.current) {
                    self.current = p.entry_index;
                    try crypto.fillRandom(&self.entry_iv);
                    if (encrypted) {
                        const decode_opts: crypto_mod.DecodeOptions = .{
                            .kdf_rounds_limit = self.options.kdf_rounds_limit,
                            .failure_cause = self.options.failure_cause,
                            .provider = self.provider,
                        };
                        self.data_keys = try crypto_mod.rar5Kdf(self.options.password, &self.ws.crypt_salts[p.entry_index], self.options.kdf_lg2_count, decode_opts);
                        self.chain_iv = self.entry_iv;
                    }
                }
                var wire: []const u8 = undefined;
                if (encrypted) {
                    const data_end = try bounds.addUsize(p.data_offset, p.data_len);
                    if (self.ws.packed_buf.len < data_end) return error.InternalException;
                    if (self.ws.staging.len < p.part_len) return error.InternalException;
                    @memcpy(self.ws.staging[0..p.data_len], self.ws.packed_buf[p.data_offset..][0..p.data_len]);
                    @memset(self.ws.staging[p.data_len..p.part_len], 0);
                    crypto.aesCbcEncrypt(self.provider, self.data_keys.key[0..], self.chain_iv, self.ws.staging[0..p.part_len], self.ws.staging[0..p.part_len]) catch return error.CallException;
                    wire = self.ws.staging[0..p.part_len];
                    if (p.split_after) self.chain_iv = self.ws.staging[p.part_len - crypto.block_length ..][0..crypto.block_length].*;
                } else {
                    const data_end = try bounds.addUsize(p.data_offset, p.data_len);
                    if (self.ws.packed_buf.len < data_end) return error.InternalException;
                    wire = self.ws.packed_buf[p.data_offset..][0..p.data_len];
                    if (wire.len != p.part_len) return error.InternalException;
                }
                var data_crc: u32 = 0;
                if (p.split_after) {
                    const pc = checksum.crc32With(self.provider, wire);
                    data_crc = if (encrypted) crypto_mod.rar5CrcMac(self.provider, pc, &self.data_keys.hash_key) else pc;
                } else {
                    const pc = if (entry.is_directory) 0 else checksum.crc32With(self.provider, entry.data);
                    data_crc = if (encrypted) crypto_mod.rar5CrcMac(self.provider, pc, &self.data_keys.hash_key) else pc;
                }
                var meta: ?FileCrypt = null;
                if (encrypted) {
                    const pswcheck = crypto_mod.rar5PswCheck(&self.data_keys.pswcheck);
                    meta = .{
                        .salt = self.ws.crypt_salts[p.entry_index],
                        .iv = self.entry_iv,
                        .pswcheck = pswcheck,
                        .csum = pswCheckCsum(&pswcheck, self.provider),
                    };
                }
                var buffer: [max_header_bytes]u8 = undefined;
                var builder = Builder{ .out = &buffer };
                buildFile(&builder, entry, p.part_len, data_crc, meta, p.split_before, p.split_after, self.options);
                const block = Block{ .contents = builder.contents(), .data = wire, .encrypted = self.options.encrypt_headers };
                self.pos = try block.emit(self.output, self.pos, self.header_keys, self.provider);
            },
            .end => |has_next| {
                self.pos = try emitEnd(self.output, self.pos, has_next, self.options, self.header_keys, self.provider);
                if (self.volume_slices.len <= self.volume_index) return error.CapacityException;
                self.volume_slices[self.volume_index] = self.output[self.volume_start..self.pos];
            },
        }
    }
};

pub fn rarVolumeSize(entries: []const RarEntry, ws: *WriteBuffers, options: WriteOptions) Exception!VolumePlan {
    if (options.volume_size == 0) return error.CallException;
    try checkWriteEntries(entries, options);
    _ = try packEntries(entries, ws, options, crypto.default_provider);
    var ctx = VolumeSizeCtx{ .entries = entries, .options = options };
    try layoutVolumes(entries, ws, options, &ctx, VolumeSizeCtx.step);
    return .{ .count = ctx.count, .total = ctx.total };
}

pub fn rarEncodeVolumes(entries: []const RarEntry, output: []u8, volume_slices: [][]u8, ws: *WriteBuffers, provider: crypto.Provider, options: WriteOptions) Exception!usize {
    if (options.volume_size == 0) return error.CallException;
    try checkWriteEntries(entries, options);
    _ = try packEntries(entries, ws, options, provider);

    var header_keys: ?crypto_mod.Rar5Keys = null;
    var header_salt: [16]u8 = @splat(0);
    var header_pswcheck: [8]u8 = @splat(0);
    var header_csum: [4]u8 = @splat(0);
    if (options.encrypt_headers) {
        const decode_opts: crypto_mod.DecodeOptions = .{
            .kdf_rounds_limit = options.kdf_rounds_limit,
            .failure_cause = options.failure_cause,
            .provider = provider,
        };
        try crypto.fillRandom(&header_salt);
        header_keys = try crypto_mod.rar5Kdf(options.password, &header_salt, options.kdf_lg2_count, decode_opts);
        header_pswcheck = crypto_mod.rar5PswCheck(&header_keys.?.pswcheck);
        header_csum = pswCheckCsum(&header_pswcheck, provider);
    }

    var ctx = VolumeEmitCtx{
        .entries = entries,
        .options = options,
        .ws = ws,
        .provider = provider,
        .header_keys = if (options.encrypt_headers) &header_keys.? else null,
        .header_salt = &header_salt,
        .header_pswcheck = &header_pswcheck,
        .header_csum = &header_csum,
        .output = output,
        .volume_slices = volume_slices,
    };
    try layoutVolumes(entries, ws, options, &ctx, VolumeEmitCtx.step);
    return ctx.volume_index + 1;
}

const VolumeTestWrite = struct {
    ws: WriteBuffers = .{
        .hash = &.{},
        .hash2 = &.{},
        .hash3 = &.{},
        .bt_left = &.{},
        .bt_right = &.{},
        .tokens = &.{},
        .staging = &.{},
        .packed_buf = &.{},
        .packed_sizes = &.{},
    },
    plan: VolumePlan = .{ .count = 0, .total = 0 },
    output: []u8 = &.{},
    volume_slices: [][]u8 = &.{},
    view: [][]const u8 = &.{},
    written: usize = 0,

    fn init(allocator: std.mem.Allocator, entries: []const RarEntry, options: WriteOptions) Exception!VolumeTestWrite {
        var self = VolumeTestWrite{};
        errdefer self.deinit(allocator);
        const sizes = pack.workspacesFor(maxEntryInput(entries));
        const data_encryption = options.password.len != 0;
        var stage_bound: usize = sizes.staging_bytes;
        var packed_total: usize = 0;
        for (entries) |e| {
            const encrypted = data_encryption and !e.is_directory;
            packed_total += packedBoundEx(e, encrypted);
            if (encrypted) stage_bound = @max(stage_bound, std.mem.alignForward(usize, packedBoundEx(e, true), crypto.block_length));
        }
        self.ws.hash = allocator.alloc(u32, sizes.hash_words) catch return error.ResourceException;
        self.ws.hash2 = allocator.alloc(u32, sizes.hash2_words) catch return error.ResourceException;
        self.ws.hash3 = allocator.alloc(u32, sizes.hash3_words) catch return error.ResourceException;
        self.ws.bt_left = allocator.alloc(u32, sizes.bt_words) catch return error.ResourceException;
        self.ws.bt_right = allocator.alloc(u32, sizes.bt_words) catch return error.ResourceException;
        self.ws.tokens = allocator.alloc(finder.LzToken, sizes.token_count) catch return error.ResourceException;
        self.ws.staging = allocator.alloc(u8, stage_bound) catch return error.ResourceException;
        self.ws.packed_buf = allocator.alloc(u8, packed_total) catch return error.ResourceException;
        self.ws.packed_sizes = allocator.alloc(usize, entries.len) catch return error.ResourceException;
        if (data_encryption) self.ws.crypt_salts = allocator.alloc([16]u8, entries.len) catch return error.ResourceException;
        self.plan = try rarVolumeSize(entries, &self.ws, options);
        self.output = allocator.alloc(u8, self.plan.total) catch return error.ResourceException;
        self.volume_slices = allocator.alloc([]u8, self.plan.count) catch return error.ResourceException;
        self.written = try rarEncodeVolumes(entries, self.output, self.volume_slices, &self.ws, crypto.default_provider, options);
        self.view = allocator.alloc([]const u8, self.plan.count) catch return error.ResourceException;
        for (self.view, self.volume_slices) |*dst, src| dst.* = src;
        return self;
    }

    fn deinit(self: *VolumeTestWrite, allocator: std.mem.Allocator) void {
        allocator.free(self.view);
        allocator.free(self.volume_slices);
        allocator.free(self.output);
        allocator.free(self.ws.crypt_salts);
        allocator.free(self.ws.packed_sizes);
        allocator.free(self.ws.packed_buf);
        allocator.free(self.ws.staging);
        allocator.free(self.ws.tokens);
        allocator.free(self.ws.bt_right);
        allocator.free(self.ws.bt_left);
        allocator.free(self.ws.hash3);
        allocator.free(self.ws.hash2);
        allocator.free(self.ws.hash);
    }
};

fn maxEntryInput(entries: []const RarEntry) usize {
    var max_input: usize = 0;
    for (entries) |e| max_input = @max(max_input, e.data.len);
    return max_input;
}

const VolumeTestDecode = struct {
    state_store: []u64 = &.{},
    window: []u8 = &.{},
    table_pool: []u16 = &.{},
    pending: []rar.PendingFilter = &.{},
    filter_scratch: []u8 = &.{},
    ppm_heap: []u8 = &.{},

    fn init(allocator: std.mem.Allocator) Exception!VolumeTestDecode {
        var self = VolumeTestDecode{};
        errdefer self.deinit(allocator);
        self.window = allocator.alloc(u8, 1 << 20) catch return error.ResourceException;
        self.state_store = allocator.alloc(u64, (rar.max_unpacker_bytes + 7) / 8) catch return error.ResourceException;
        self.table_pool = allocator.alloc(u16, rar.table_pool_words) catch return error.ResourceException;
        self.pending = allocator.alloc(rar.PendingFilter, rar.max_pending) catch return error.ResourceException;
        self.filter_scratch = allocator.alloc(u8, (1 << 20) + rar.filter_scratch_extra) catch return error.ResourceException;
        self.ppm_heap = allocator.alloc(u8, 1 << 20) catch return error.ResourceException;
        return self;
    }

    fn buffers(self: *VolumeTestDecode, split_parts: []rar.SplitPart, packed_stage: []u8) rar.DecodeBuffers {
        return .{
            .state = std.mem.sliceAsBytes(self.state_store),
            .window = self.window,
            .table_pool = self.table_pool,
            .pending = self.pending,
            .filter_scratch = self.filter_scratch,
            .ppm_heap = self.ppm_heap,
            .split_parts = split_parts,
            .packed_stage = packed_stage,
        };
    }

    fn deinit(self: *VolumeTestDecode, allocator: std.mem.Allocator) void {
        allocator.free(self.ppm_heap);
        allocator.free(self.filter_scratch);
        allocator.free(self.pending);
        allocator.free(self.table_pool);
        allocator.free(self.state_store);
        allocator.free(self.window);
    }
};

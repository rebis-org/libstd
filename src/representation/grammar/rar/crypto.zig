const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception = @import("../../../common/primitive/exception.zig");

const Exception = exception.Exception;

pub const DecodeOptions = struct {
    password: ?[]const u8 = null,
    scratch: []u8 = &.{},
    kdf_rounds_limit: u64 = 0,
    password_lifetime: u64 = 0,
    failure_cause: ?*crypto.FailureCause = null,
    kdf_memo: ?*Rar5KdfMemo = null,
    name_scratch: []u8 = &.{},
    provider: crypto.Provider = crypto.default_provider,
};

pub const Crypt = union(enum) {
    rar5: struct {
        lg2count: u8,
        salt: [16]u8,
        iv: [16]u8,
        pswcheck: ?[8]u8,
        hashmac: bool,
    },
    rar4: struct {
        salt: [8]u8,
    },
};

const rar5_kdf_lg2_count_max = 24;

pub const rar5_crypt_pswcheck: u64 = 0x0001;
pub const rar5_crypt_hashmac: u64 = 0x0002;

pub const Rar5Keys = struct { key: [32]u8, hash_key: [32]u8, pswcheck: [32]u8 };

pub const Rar5KdfMemo = struct {
    populated: bool = false,
    lg2count: u8 = 0,
    salt: [16]u8 = @splat(0),
    password_fp: [16]u8 = @splat(0),
    keys: Rar5Keys = undefined,
};

pub fn rar5Kdf(password: []const u8, salt: *const [16]u8, lg2count: u8, opts: DecodeOptions) Exception!Rar5Keys {
    if (lg2count > rar5_kdf_lg2_count_max) return error.UnsupportedException;
    const rounds: u64 = @as(u64, 1) << @intCast(lg2count);
    if (opts.kdf_rounds_limit != 0 and rounds > opts.kdf_rounds_limit) {
        if (opts.failure_cause) |cause| cause.* = .kdf_limit;
        return error.ResourceException;
    }
    var password_fp: [16]u8 = @splat(0);
    if (opts.kdf_memo != null) {
        var fp_sha = crypto.Sha256.bind(opts.provider, .{});
        fp_sha.update(password);
        const fp_full = fp_sha.finalResult();
        @memcpy(&password_fp, fp_full[0..16]);
        if (opts.kdf_memo.?.populated and
            opts.kdf_memo.?.lg2count == lg2count and
            std.mem.eql(u8, &opts.kdf_memo.?.salt, salt) and
            std.mem.eql(u8, &opts.kdf_memo.?.password_fp, &password_fp))
        {
            return opts.kdf_memo.?.keys;
        }
    }
    var salt_block: [20]u8 = undefined;
    @memcpy(salt_block[0..16], salt);
    @memcpy(salt_block[16..20], &[_]u8{ 0, 0, 0, 1 });
    var u_value: [32]u8 = undefined;
    crypto.hmacSha256(opts.provider, &u_value, &salt_block, password);
    var accumulator: [32]u8 = u_value;
    const rounds32: u32 = @intCast(rounds);
    var keys: Rar5Keys = undefined;
    var iteration: u32 = 1;
    while (iteration < rounds32) : (iteration += 1) {
        crypto.hmacSha256(opts.provider, &u_value, &u_value, password);
        for (&accumulator, u_value) |*byte, other| byte.* ^= other;
    }
    keys.key = accumulator;
    for (0..16) |_| {
        crypto.hmacSha256(opts.provider, &u_value, &u_value, password);
        for (&accumulator, u_value) |*byte, other| byte.* ^= other;
    }
    keys.hash_key = accumulator;
    for (0..16) |_| {
        crypto.hmacSha256(opts.provider, &u_value, &u_value, password);
        for (&accumulator, u_value) |*byte, other| byte.* ^= other;
    }
    keys.pswcheck = accumulator;
    if (opts.kdf_memo) |memo| {
        memo.populated = true;
        memo.lg2count = lg2count;
        memo.salt = salt.*;
        memo.password_fp = password_fp;
        memo.keys = keys;
    }
    return keys;
}

pub fn rar5PswCheck(kdf_value: *const [32]u8) [8]u8 {
    var check: [8]u8 = @splat(0);
    for (kdf_value, 0..) |byte, i| check[i % 8] ^= byte;
    return check;
}

pub fn rar5PswCheckValid(provider: crypto.Provider, check: *const [8]u8, csum: *const [4]u8) bool {
    var sha = crypto.Sha256.bind(provider, .{});
    sha.update(check);
    const digest = sha.finalResult();
    return std.mem.eql(u8, digest[0..4], csum);
}

pub fn rar5CrcMac(provider: crypto.Provider, crc: u32, hash_key: *const [32]u8) u32 {
    var raw: [4]u8 = undefined;
    std.mem.writeInt(u32, &raw, crc, .little);
    var digest: [32]u8 = undefined;
    crypto.hmacSha256(provider, &digest, &raw, hash_key);
    var mac: u32 = 0;
    for (digest, 0..) |byte, i| mac ^= @as(u32, byte) << @intCast((i & 3) * 8);
    return mac;
}

pub fn rar5BlakeMac(provider: crypto.Provider, digest: *const [32]u8, hash_key: *const [32]u8) [32]u8 {
    var mac: [32]u8 = undefined;
    crypto.hmacSha256(provider, &mac, digest, hash_key);
    return mac;
}

pub const Rar4Keys = struct { key: [16]u8, iv: [16]u8 };

const Rar29Sha1 = struct {
    state: [5]u32,
    count: u64,
    buffer: [64]u8,

    fn init() Rar29Sha1 {
        return .{
            .state = .{ 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 },
            .count = 0,
            .buffer = @splat(0),
        };
    }

    fn transform(state: *[5]u32, block_bytes: *const [64]u8, workspace: *[16]u32) void {
        var w: [80]u32 = undefined;
        for (0..16) |i| w[i] = @byteSwap(std.mem.readInt(u32, block_bytes[i * 4 ..][0..4], .little));
        for (16..80) |i| w[i] = std.math.rotl(u32, w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        var a = state[0];
        var b = state[1];
        var c = state[2];
        var d = state[3];
        var e = state[4];
        for (0..80) |i| {
            const third = i / 20;
            const f: u32 = switch (third) {
                0 => (b & (c ^ d)) ^ d,
                1, 3 => b ^ c ^ d,
                else => (b & c) | (d & (b | c)),
            };
            const k: u32 = switch (third) {
                0 => 0x5A827999,
                1 => 0x6ED9EBA1,
                2 => 0x8F1BBCDC,
                else => 0xCA62C1D6,
            };
            const t = std.math.rotl(u32, a, 5) +% f +% e +% k +% w[i];
            e = d;
            d = c;
            c = std.math.rotl(u32, b, 30);
            b = a;
            a = t;
        }
        state[0] +%= a;
        state[1] +%= b;
        state[2] +%= c;
        state[3] +%= d;
        state[4] +%= e;
        for (0..16) |word| workspace[word] = w[64 + word];
    }

    fn process(self: *Rar29Sha1, data: []const u8) void {
        var workspace: [16]u32 = undefined;
        var i: usize = 0;
        var j: usize = @intCast(self.count & 63);
        self.count += data.len;
        if (j + data.len > 63) {
            i = 64 - j;
            @memcpy(self.buffer[j..], data[0..i]);
            transform(&self.state, &self.buffer, &workspace);
            while (i + 63 < data.len) : (i += 64) {
                transform(&self.state, data[i..][0..64], &workspace);
            }
            j = 0;
        }
        if (data.len > i) {
            @memcpy(self.buffer[j..][0 .. data.len - i], data[i..]);
        }
    }

    fn processRar29(self: *Rar29Sha1, data: []u8) void {
        var workspace: [16]u32 = undefined;
        var i: usize = 0;
        var j: usize = @intCast(self.count & 63);
        self.count += data.len;
        if (j + data.len > 63) {
            i = 64 - j;
            @memcpy(self.buffer[j..], data[0..i]);
            transform(&self.state, &self.buffer, &workspace);
            while (i + 63 < data.len) : (i += 64) {
                transform(&self.state, data[i..][0..64], &workspace);
                for (0..16) |word| {
                    std.mem.writeInt(u32, data[i + word * 4 ..][0..4], workspace[word], .little);
                }
            }
            j = 0;
        }
        if (data.len > i) {
            @memcpy(self.buffer[j..][0 .. data.len - i], data[i..]);
        }
    }

    fn done(self: *const Rar29Sha1) [5]u32 {
        var copy = self.*;
        var workspace: [16]u32 = undefined;
        const bit_length = copy.count * 8;
        var buf_pos: usize = @intCast(copy.count & 0x3f);
        copy.buffer[buf_pos] = 0x80;
        buf_pos += 1;
        if (buf_pos != 56) {
            if (buf_pos > 56) {
                @memset(copy.buffer[buf_pos..], 0);
                buf_pos = 0;
            }
            if (buf_pos == 0) transform(&copy.state, &copy.buffer, &workspace);
            @memset(copy.buffer[buf_pos..56], 0);
        }
        std.mem.writeInt(u64, copy.buffer[56..64], bit_length, .big);
        transform(&copy.state, &copy.buffer, &workspace);
        return copy.state;
    }
};

pub fn rar4Kdf(password_utf16le: []const u8, salt: ?[]const u8, opts: DecodeOptions) Exception!Rar4Keys {
    const password = if (password_utf16le.len > 254) password_utf16le[0..254] else password_utf16le;
    const hash_rounds: u32 = 0x40000;
    if (opts.kdf_rounds_limit != 0 and hash_rounds > opts.kdf_rounds_limit) {
        if (opts.failure_cause) |cause| cause.* = .kdf_limit;
        return error.ResourceException;
    }
    var raw: [2 * 512 + 8]u8 = undefined;
    if (password.len > raw.len - 8) return error.UnsupportedException;
    @memcpy(raw[0..password.len], password);
    var raw_len = password.len;
    if (salt) |salt_bytes| {
        @memcpy(raw[raw_len..][0..salt_bytes.len], salt_bytes);
        raw_len += salt_bytes.len;
    }
    var sha = Rar29Sha1.init();
    var keys: Rar4Keys = undefined;
    var round: u32 = 0;
    while (round < hash_rounds) : (round += 1) {
        sha.processRar29(raw[0..raw_len]);
        var round_le24: [3]u8 = .{ @truncate(round), @truncate(round >> 8), @truncate(round >> 16) };
        sha.process(&round_le24);
        if (round % (hash_rounds / 16) == 0) {
            const digest = sha.done();
            keys.iv[round / (hash_rounds / 16)] = @truncate(digest[4]);
        }
    }
    const digest = sha.done();
    for (0..4) |i| {
        for (0..4) |j| {
            keys.key[i * 4 + j] = @truncate(digest[i] >> @intCast(j * 8));
        }
    }
    return keys;
}

pub fn passwordToUtf16Le(password: []const u8, utf16le: []u8) Exception![]u8 {
    var cursor = binary.WriteCursor.init(utf16le);
    var i: usize = 0;
    while (i < password.len) {
        const len = std.unicode.utf8ByteSequenceLength(password[i]) catch return error.DataException;
        if (i + len > password.len) return error.DataException;
        const code_point: u21 = switch (len) {
            1 => password[i],
            2 => std.unicode.utf8Decode2(password[i..][0..2].*) catch return error.DataException,
            3 => std.unicode.utf8Decode3(password[i..][0..3].*) catch return error.DataException,
            4 => std.unicode.utf8Decode4(password[i..][0..4].*) catch return error.DataException,
            else => unreachable,
        };
        i += len;
        cursor.writeUtf16Le(code_point) catch return error.ResourceException;
    }
    return utf16le[0..cursor.pos];
}

pub const Decryptor = struct {
    provider: crypto.Provider,
    key: union(enum) { rar5: [32]u8, rar4: [16]u8 },
    chain_iv: [16]u8,

    pub fn init(crypt: Crypt, password: []const u8, opts: DecodeOptions, payload_len: usize) Exception!Decryptor {
        if (opts.password_lifetime != 0 and payload_len > opts.password_lifetime) {
            if (opts.failure_cause) |cause| cause.* = .password_lifetime;
            return error.ResourceException;
        }
        return switch (crypt) {
            .rar5 => |c| blk: {
                const keys = try rar5Kdf(password, &c.salt, c.lg2count, opts);
                if (c.pswcheck) |expected| {
                    if (!crypto.constantTimeEql(&rar5PswCheck(&keys.pswcheck), &expected)) {
                        if (opts.failure_cause) |cause| cause.* = .wrong_password;
                        return error.DataException;
                    }
                }
                break :blk .{
                    .provider = opts.provider,
                    .key = .{ .rar5 = keys.key },
                    .chain_iv = c.iv,
                };
            },
            .rar4 => |c| blk: {
                var utf16_buffer: [2 * 512]u8 = undefined;
                const utf16 = try passwordToUtf16Le(password, &utf16_buffer);
                const keys = try rar4Kdf(utf16, &c.salt, opts);
                break :blk .{
                    .provider = opts.provider,
                    .key = .{ .rar4 = keys.key },
                    .chain_iv = keys.iv,
                };
            },
        };
    }

    pub fn decryptPart(self: *Decryptor, destination: []u8, source: []const u8) Exception!void {
        if (source.len % crypto.block_length != 0) return error.DataException;
        const key: []const u8 = switch (self.key) {
            .rar5 => |k| &k,
            .rar4 => |k| &k,
        };
        crypto.aesCbcDecrypt(self.provider, key, self.chain_iv, destination, source) catch return error.DataException;
        if (source.len > 0) {
            self.chain_iv = source[source.len - crypto.block_length ..][0..crypto.block_length].*;
        }
    }
};

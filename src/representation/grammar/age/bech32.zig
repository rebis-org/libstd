const std = @import("std");

const Exception = @import("../../../common/primitive/exception.zig").Exception;

const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const generators = [5]u32{ 0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3 };
const key_len = 32;
const data_words = 52;
const checksum_len = 6;

pub const Key = [key_len]u8;

fn polymod(values: []const u5) u32 {
    var chk: u32 = 1;
    for (values) |value| {
        const top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ value;
        inline for (generators, 0..) |generator, index| {
            if ((top >> @intCast(index)) & 1 != 0) chk ^= generator;
        }
    }
    return chk;
}

fn expandHrp(comptime hrp: []const u8, out: []u5) []u5 {
    var index: usize = 0;
    for (hrp) |c| {
        out[index] = @intCast(c >> 5);
        index += 1;
    }
    out[index] = 0;
    index += 1;
    for (hrp) |c| {
        out[index] = @intCast(c & 0x1f);
        index += 1;
    }
    return out[0..index];
}

fn encodeWords(key: Key, out: *[data_words]u5) void {
    var accumulator: u32 = 0;
    var bits: u5 = 0;
    var index: usize = 0;
    for (key) |byte| {
        accumulator = (accumulator << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[index] = @intCast((accumulator >> bits) & 0x1f);
            index += 1;
        }
    }
    if (bits != 0) {
        out[index] = @intCast((accumulator << (5 - bits)) & 0x1f);
        index += 1;
    }
    std.debug.assert(index == data_words);
}

fn decodeWords(words: []const u5) Exception!Key {
    var accumulator: u32 = 0;
    var bits: u5 = 0;
    var index: usize = 0;
    var key: Key = undefined;
    for (words) |value| {
        accumulator = (accumulator << 5) | value;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            key[index] = @intCast((accumulator >> bits) & 0xff);
            index += 1;
        }
    }
    if (bits >= 5 or (accumulator & ((@as(u32, 1) << bits) - 1)) != 0) return error.DataException;
    if (index != key_len) return error.DataException;
    return key;
}

fn encode(comptime hrp: []const u8, comptime uppercase: bool, key: Key, out: []u8) Exception![]const u8 {
    const total = hrp.len + 1 + data_words + checksum_len;
    if (out.len < total) return error.CapacityException;
    var words: [data_words]u5 = undefined;
    encodeWords(key, &words);
    var expanded: [2 * hrp.len + 1]u5 = undefined;
    const hrp_words = expandHrp(hrp, &expanded);
    var values: [2 * hrp.len + 1 + data_words + checksum_len]u5 = undefined;
    @memcpy(values[0..hrp_words.len], hrp_words);
    @memcpy(values[hrp_words.len..][0..data_words], &words);
    for (0..checksum_len) |index| values[hrp_words.len + data_words + index] = 0;
    const checksum = polymod(&values) ^ 1;
    @memcpy(out[0..hrp.len], hrp);
    out[hrp.len] = '1';
    for (words, 0..) |value, index| out[hrp.len + 1 + index] = charset[value];
    for (0..checksum_len) |index| {
        const shift: u5 = @intCast(5 * (5 - index));
        out[hrp.len + 1 + data_words + index] = charset[@intCast((checksum >> shift) & 0x1f)];
    }
    if (uppercase) {
        for (out[0..total]) |*c| c.* = std.ascii.toUpper(c.*);
    }
    return out[0..total];
}

fn decode(comptime hrp: []const u8, text: []const u8) Exception!Key {
    const total = hrp.len + 1 + data_words + checksum_len;
    if (text.len != total) return error.DataException;
    var lower_buf: [total]u8 = undefined;
    var lower = false;
    var upper = false;
    for (text, 0..) |c, index| {
        if (c < 33 or c > 126) return error.DataException;
        if (c >= 'a' and c <= 'z') lower = true;
        if (c >= 'A' and c <= 'Z') upper = true;
        lower_buf[index] = std.ascii.toLower(c);
    }
    if (lower and upper) return error.DataException;
    if (lower_buf[hrp.len] != '1') return error.DataException;
    if (!std.mem.eql(u8, lower_buf[0..hrp.len], hrp)) return error.DataException;
    var words: [data_words + checksum_len]u5 = undefined;
    for (lower_buf[hrp.len + 1 ..], 0..) |c, index| {
        const value = std.mem.findScalar(u8, charset, c) orelse return error.DataException;
        words[index] = @intCast(value);
    }
    var expanded: [2 * hrp.len + 1]u5 = undefined;
    const hrp_words = expandHrp(hrp, &expanded);
    var values: [2 * hrp.len + 1 + data_words + checksum_len]u5 = undefined;
    @memcpy(values[0..hrp_words.len], hrp_words);
    @memcpy(values[hrp_words.len..][0..words.len], &words);
    if (polymod(&values) != 1) return error.DataException;
    return decodeWords(words[0..data_words]);
}

pub fn encodeSecret(key: Key, out: []u8) Exception![]const u8 {
    return encode("age-secret-key-", true, key, out);
}

pub fn encodeRecipient(key: Key, out: []u8) Exception![]const u8 {
    return encode("age", false, key, out);
}

pub fn decodeSecret(text: []const u8) Exception!Key {
    return decode("age-secret-key-", text);
}

pub fn decodeRecipient(text: []const u8) Exception!Key {
    return decode("age", text);
}

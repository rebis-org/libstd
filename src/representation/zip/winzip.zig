const std = @import("std");

const crypto = @import("substrate").primitive.crypto;
const exception_prim = @import("substrate").primitive.exception;

const Exception = exception_prim.Exception;

pub const winzip_verify_length = 2;
pub const winzip_pbkdf2_rounds = 1000;
pub const winzip_hmac_length = 10;

pub fn winzipKeyLength(strength: u8) Exception!usize {
    return switch (strength) {
        1 => 16,
        2 => 24,
        3 => 32,
        else => error.UnsupportedException,
    };
}

pub fn winzipSaltLength(strength: u8) Exception!usize {
    return (try winzipKeyLength(strength)) / 2;
}

pub fn winzipDeriveKey(provider: crypto.Provider, password: []const u8, salt: []const u8, key_length: usize, out: []u8) Exception!void {
    if (key_length != 16 and key_length != 24 and key_length != 32) return error.CallException;
    const derived_length = std.math.add(usize, 2 * key_length, winzip_verify_length) catch return error.ResourceException;
    if (out.len < derived_length) return error.CallException;
    try crypto.pbkdf2HmacSha1(provider, out[0..derived_length], password, salt, @intCast(winzip_pbkdf2_rounds));
    return;
}

pub fn winzipCtr(provider: crypto.Provider, key: []const u8, destination: []u8, source: []const u8) Exception!void {
    if (destination.len < source.len) return error.CallException;
    if (key.len != 16 and key.len != 24 and key.len != 32) return error.CallException;
    var counter: [16]u8 = @splat(0);
    counter[0] = 1;
    var offset: usize = 0;
    while (offset < source.len) : (offset += 16) {
        const keystream = try crypto.aesEncryptBlock(provider, key, counter);
        const count = @min(16, source.len - offset);
        for (0..count) |index| destination[offset + index] = source[offset + index] ^ keystream[index];
        var byte_index: usize = 0;
        while (byte_index < 8) : (byte_index += 1) {
            counter[byte_index] +%= 1;
            if (counter[byte_index] != 0) break;
        }
        if (byte_index == 8) return error.ResourceException;
    }
}

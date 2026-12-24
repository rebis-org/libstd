const std = @import("std");

const crypto = @import("substrate").primitive.crypto;
const exception_prim = @import("substrate").primitive.exception;
const io = @import("substrate").primitive.io;

const kdf = @import("kdf.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");
const Options = @import("options.zig").Options;

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;

pub const Cipher = struct {
    num_cycles: u8 = 0,
    salt: []const u8 = &.{},
    iv: [16]u8 = @splat(0),
    iv_size: u8 = 0,
};

pub const Encrypted = struct {
    data: []const u8,
    iv: [16]u8,
    salt: [16]u8,
    salt_length: u8,
    num_cycles_power: u8,
};

fn encryptBytes(
    password: []const u8,
    salt: []const u8,
    cycles_power: u8,
    iv_input: [16]u8,
    iv_set: bool,
    kdf_rounds_limit: u64,
    password_lifetime: u64,
    cleartext: []const u8,
    workspace: *Workspace,
    provider: crypto.Provider,
    failure_cause: ?*crypto.FailureCause,
) Exception!Encrypted {
    if (password.len == 0) return error.CallException;
    if (cycles_power > kdf.seven_zip_cycles_max) return error.CallException;
    if (salt.len > 16) return error.CallException;
    const cycles = if (cycles_power == 0) kdf.seven_zip_default_cycles else cycles_power;
    const rounds: u64 = @as(u64, 1) << @intCast(cycles);
    if (kdf_rounds_limit != 0 and kdf_rounds_limit < rounds) {
        if (failure_cause) |cause| cause.* = .kdf_limit;
        return error.ResourceException;
    }
    const padded_size = std.mem.alignForward(usize, cleartext.len, crypto.block_length);
    if (password_lifetime != 0 and padded_size > password_lifetime) {
        if (failure_cause) |cause| cause.* = .password_lifetime;
        return error.ResourceException;
    }
    const password_utf16 = try wire.passwordToUtf16(password, workspace);
    var key: [kdf.seven_zip_key_length]u8 = undefined;
    try kdf.sevenZipKdf(provider, password_utf16, salt, cycles, &key);
    const padded = try workspace.take(u8, padded_size);
    @memset(padded[cleartext.len..], 0);
    @memcpy(padded[0..cleartext.len], cleartext);
    var iv = iv_input;
    if (!iv_set) try crypto.fillRandom(&iv);
    try crypto.aesCbcEncrypt(provider, &key, iv, padded, padded);
    var full_salt: [16]u8 = @splat(0);
    @memcpy(full_salt[0..salt.len], salt);
    return .{
        .data = padded,
        .iv = iv,
        .salt = full_salt,
        .salt_length = @intCast(salt.len),
        .num_cycles_power = cycles,
    };
}

pub fn encrypt(seal_options: model.Seal, cleartext: []const u8, workspace: *Workspace, provider: crypto.Provider, failure_cause: *crypto.FailureCause) Exception!Encrypted {
    if (seal_options.salt_length > 16) return error.CallException;
    return encryptBytes(
        seal_options.password,
        seal_options.salt[0..seal_options.salt_length],
        seal_options.num_cycles_power,
        seal_options.iv,
        seal_options.iv_set,
        seal_options.kdf_rounds_limit,
        seal_options.password_lifetime,
        cleartext,
        workspace,
        provider,
        failure_cause,
    );
}

pub fn encryptHeader(cleartext: []const u8, workspace: *Workspace, provider: crypto.Provider, header: model.HeaderOptions) Exception!Encrypted {
    return encryptBytes(
        header.password,
        &.{},
        header.num_cycles_power,
        @splat(0),
        false,
        header.kdf_rounds_limit,
        header.password_lifetime,
        cleartext,
        workspace,
        provider,
        header.failure_cause,
    );
}

pub fn parseCipher(attributes: []const u8) Exception!Cipher {
    if (attributes.len == 0) return error.DataException;
    const first = attributes[0];
    const num_cycles = first & 0x3F;
    if (num_cycles > kdf.seven_zip_cycles_max and num_cycles != 0x3F) return error.UnsupportedException;
    if ((first & 0xC0) == 0) {
        if (attributes.len != 1) return error.DataException;
        return .{ .num_cycles = num_cycles };
    }
    if (attributes.len <= 1) return error.DataException;
    const second = attributes[1];
    const salt_size = @as(usize, (first >> 7) & 1) + (second >> 4);
    const iv_size = @as(usize, (first >> 6) & 1) + (second & 0x0F);
    if (attributes.len != 2 + salt_size + iv_size) return error.DataException;
    var iv: [16]u8 = @splat(0);
    @memcpy(iv[0..iv_size], attributes[2 + salt_size ..][0..iv_size]);
    return .{
        .num_cycles = num_cycles,
        .salt = attributes[2..][0..salt_size],
        .iv = iv,
        .iv_size = @intCast(iv_size),
    };
}

pub fn decrypt(encrypted: bool, cipher: Cipher, data: []const u8, workspace: *Workspace, options: *const Options) Exception![]const u8 {
    if (!encrypted) return data;
    const password = options.password orelse return error.UnsupportedException;
    const rounds: u64 = if (cipher.num_cycles == 0x3F) 0 else @as(u64, 1) << @intCast(cipher.num_cycles);
    if (options.kdf_rounds_limit != 0 and rounds > options.kdf_rounds_limit) {
        options.failure_cause.* = .kdf_limit;
        return error.ResourceException;
    }
    if (options.password_lifetime != 0 and data.len > options.password_lifetime) {
        options.failure_cause.* = .password_lifetime;
        return error.ResourceException;
    }
    const password_utf16 = try wire.passwordToUtf16(password, workspace);
    var key: [kdf.seven_zip_key_length]u8 = undefined;
    if (cipher.num_cycles == 0x3F) {
        const material_size = 64;
        if (cipher.salt.len + password_utf16.len > material_size) return error.UnsupportedException;
        var key_material: [material_size]u8 = @splat(0);
        @memcpy(key_material[0..cipher.salt.len], cipher.salt);
        @memcpy(key_material[cipher.salt.len..][0..password_utf16.len], password_utf16);
        @memcpy(&key, key_material[0..kdf.seven_zip_key_length]);
    } else {
        try kdf.sevenZipKdf(options.provider, password_utf16, cipher.salt, cipher.num_cycles, &key);
    }
    const decrypted = try workspace.take(u8, data.len);
    try crypto.aesCbcDecrypt(options.provider, &key, cipher.iv, decrypted, data);
    return decrypted;
}

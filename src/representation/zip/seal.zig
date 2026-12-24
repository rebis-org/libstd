const std = @import("std");

const binary = @import("substrate").binary;
const bounds = @import("substrate").primitive.bounds;
const checksum = @import("substrate").primitive.checksum;
const crypto = @import("substrate").primitive.crypto;
const exception_prim = @import("substrate").primitive.exception;

const codec = @import("codec.zig");
const model = @import("model.zig");
const winzip = @import("winzip.zig");
const wire = @import("wire.zig");
const zipcrypto = @import("zipcrypto.zig");

const Exception = exception_prim.Exception;

pub fn isAes(entry: model.Entry) bool {
    return entry.encrypted and !entry.zipcrypto;
}

pub fn hasDescriptor(entry: model.Entry) bool {
    return entry.flags & model.flag_data_descriptor != 0 and !isAes(entry);
}

pub fn effectiveFlags(entry: model.Entry) u16 {
    var flags = entry.flags;
    if (entry.method == model.method_lzma) flags |= model.flag_lzma_eopm;
    if (entry.encrypted) flags |= model.flag_encrypted;
    if (isAes(entry)) flags &= ~@as(u16, model.flag_data_descriptor);
    return flags;
}

pub fn methodField(entry: model.Entry) u16 {
    return if (isAes(entry)) model.method_winzip_aes else entry.method;
}

pub fn crcField(entry: model.Entry, crc: u32) u32 {
    return if (isAes(entry)) 0 else crc;
}

pub fn versionFor(entry: model.Entry, zip64: bool) u16 {
    if (isAes(entry)) return wire.winzip_aes_version_needed;
    if (zip64) return 45;
    return codec.versionNeeded(entry.method);
}

pub fn extraLength(entry: model.Entry) usize {
    return if (isAes(entry)) wire.winzip_aes_extra_record_length else 0;
}

pub fn overhead(entry: model.Entry) Exception!usize {
    if (!entry.encrypted) return 0;
    if (entry.zipcrypto) return 12;
    const salt_length = try winzip.winzipSaltLength(entry.aes_strength);
    return try bounds.addUsize(try bounds.addUsize(salt_length, winzip.winzip_verify_length), winzip.winzip_hmac_length);
}

pub fn writeExtra(sink: *binary.WriteCursor, entry: model.Entry) Exception!void {
    if (!isAes(entry)) return;
    try wire.putU16(sink, wire.winzip_aes_extra_id);
    try wire.putU16(sink, wire.winzip_aes_extra_data_length);
    try wire.putU16(sink, wire.winzip_aes_version);
    try sink.write(wire.winzip_aes_vendor);
    try sink.write(&.{entry.aes_strength});
    try wire.putU16(sink, entry.method);
}

fn saltFor(entry: model.Entry, salt_length: usize) Exception![16]u8 {
    if (entry.salt_length != 0) return entry.salt;
    var salt: [16]u8 = undefined;
    try crypto.fillRandom(salt[0..salt_length]);
    return salt;
}

pub const Encoder = union(enum) {
    clear: struct { start: usize },
    zipcrypto: struct { keys: zipcrypto.Keys, start: usize },
    aes: struct { derived: [66]u8, key_length: usize, start: usize },

    pub fn begin(entry: model.Entry, sink: *binary.WriteCursor, provider: crypto.Provider, crc: u32) Exception!Encoder {
        if (!entry.encrypted) return .{ .clear = .{ .start = sink.pos } };
        if (entry.zipcrypto) {
            var keys = zipcrypto.Keys.init(entry.password);
            var header: [12]u8 = undefined;
            try crypto.fillRandom(header[0..11]);
            header[11] = if (entry.flags & model.flag_data_descriptor != 0) @truncate(entry.dos_time >> 8) else @truncate(crc >> 24);
            keys.encrypt(&header, &header);
            try sink.write(&header);
            return .{ .zipcrypto = .{ .keys = keys, .start = sink.pos } };
        }
        const salt_length = try winzip.winzipSaltLength(entry.aes_strength);
        const key_length = try winzip.winzipKeyLength(entry.aes_strength);
        const salt = try saltFor(entry, salt_length);
        var derived: [66]u8 = undefined;
        try winzip.winzipDeriveKey(provider, entry.password, salt[0..salt_length], key_length, derived[0 .. 2 * key_length + winzip.winzip_verify_length]);
        try sink.write(salt[0..salt_length]);
        try sink.write(derived[2 * key_length ..][0..winzip.winzip_verify_length]);
        return .{ .aes = .{ .derived = derived, .key_length = key_length, .start = sink.pos } };
    }

    pub fn payloadStart(self: Encoder) usize {
        return switch (self) {
            .clear => |state| state.start,
            .zipcrypto => |state| state.start,
            .aes => |state| state.start,
        };
    }

    pub fn finish(self: *Encoder, sink: *binary.WriteCursor, provider: crypto.Provider) Exception!void {
        switch (self.*) {
            .clear => {},
            .zipcrypto => {
                const state = &self.zipcrypto;
                const payload = sink.buffer[state.start..sink.pos];
                state.keys.encrypt(payload, payload);
            },
            .aes => {
                const state = &self.aes;
                const payload = sink.buffer[state.start..sink.pos];
                try winzip.winzipCtr(provider, state.derived[0..state.key_length], payload, payload);
                var mac: [crypto.hmac_sha1_length]u8 = undefined;
                crypto.hmacSha1(provider, &mac, payload, state.derived[state.key_length..][0..state.key_length]);
                try sink.write(mac[0..winzip.winzip_hmac_length]);
            },
        }
    }
};

fn verify(entry: model.Info, output: []const u8, decoded: usize, provider: crypto.Provider, value: u32, check_crc: bool) Exception!usize {
    if (decoded != entry.uncompressed_size) return error.DataException;
    if (check_crc and checksum.crc32With(provider, output[0..decoded]) != value) return error.IntegrityException;
    return decoded;
}

pub fn decode(entry: model.Info, compressed: []const u8, output: []u8, options: model.Options) Exception!usize {
    const spec = codec.find(entry.actual_method) orelse return error.UnsupportedException;
    if (entry.flags & model.flag_encrypted == 0) {
        if (entry.method == model.method_winzip_aes) return error.DataException;
        const decoded = try spec.decode(entry, compressed, output, options);
        return verify(entry, output, decoded, options.provider, entry.crc, true);
    }
    const password = options.password orelse return error.UnsupportedException;
    if (entry.method == model.method_winzip_aes) return decodeAes(entry, spec, compressed, output, options, password);
    return decodeZipCrypto(entry, spec, compressed, output, options, password);
}

fn decodeAes(entry: model.Info, spec: *const codec.Spec, compressed: []const u8, output: []u8, options: model.Options, password: []const u8) Exception!usize {
    if (entry.aes_version != 1 and entry.aes_version != 2) return error.UnsupportedException;
    const key_length = try winzip.winzipKeyLength(entry.aes_strength);
    const salt_length = try winzip.winzipSaltLength(entry.aes_strength);
    const header_length = try bounds.addUsize(try bounds.addUsize(salt_length, winzip.winzip_verify_length), winzip.winzip_hmac_length);
    if (entry.compressed_size < header_length) return error.DataException;
    const ciphertext_size = entry.compressed_size - header_length;
    if (options.kdf_rounds_limit != 0 and options.kdf_rounds_limit < winzip.winzip_pbkdf2_rounds) {
        options.failure_cause.* = .kdf_limit;
        return error.ResourceException;
    }
    if (options.password_lifetime != 0 and ciphertext_size > options.password_lifetime) {
        options.failure_cause.* = .password_lifetime;
        return error.ResourceException;
    }
    const derived_length = try bounds.addUsize(2 * key_length, winzip.winzip_verify_length);
    var derived: [66]u8 = undefined;
    try winzip.winzipDeriveKey(options.provider, password, compressed[0..salt_length], key_length, derived[0..derived_length]);
    const stored_verify = compressed[salt_length..][0..winzip.winzip_verify_length];
    if (!crypto.constantTimeEql(derived[2 * key_length .. derived_length], stored_verify)) {
        options.failure_cause.* = .wrong_password;
        return error.DataException;
    }
    const ciphertext = compressed[header_length - winzip.winzip_hmac_length ..][0..ciphertext_size];
    const stored_hmac = compressed[entry.compressed_size - winzip.winzip_hmac_length ..];
    var mac: [crypto.hmac_sha1_length]u8 = undefined;
    crypto.hmacSha1(options.provider, &mac, ciphertext, derived[key_length..][0..key_length]);
    if (!crypto.constantTimeEql(mac[0..winzip.winzip_hmac_length], stored_hmac)) return error.IntegrityException;
    if (options.staging.len < ciphertext_size) return error.CapacityException;
    try winzip.winzipCtr(options.provider, derived[0..key_length], options.staging[0..ciphertext_size], ciphertext);
    const decoded = try spec.decode(entry, options.staging[0..ciphertext_size], output, options);
    return verify(entry, output, decoded, options.provider, entry.crc, entry.aes_version == 1);
}

fn decodeZipCrypto(entry: model.Info, spec: *const codec.Spec, compressed: []const u8, output: []u8, options: model.Options, password: []const u8) Exception!usize {
    if (entry.compressed_size < 12) return error.DataException;
    const ciphertext_size = entry.compressed_size - 12;
    if (options.password_lifetime != 0 and ciphertext_size > options.password_lifetime) {
        options.failure_cause.* = .password_lifetime;
        return error.ResourceException;
    }
    if (options.staging.len < ciphertext_size) return error.CapacityException;
    var keys = zipcrypto.Keys.init(password);
    var header: [12]u8 = undefined;
    @memcpy(&header, compressed[0..12]);
    keys.decrypt(&header, &header);
    const check_byte: u8 = if (entry.flags & model.flag_data_descriptor != 0) @truncate(entry.dos_time >> 8) else @truncate(entry.crc >> 24);
    if (header[11] != check_byte) {
        options.failure_cause.* = .wrong_password;
        return error.DataException;
    }
    keys.decrypt(options.staging[0..ciphertext_size], compressed[12..]);
    const decoded = try spec.decode(entry, options.staging[0..ciphertext_size], output, options);
    return verify(entry, output, decoded, options.provider, entry.crc, true);
}

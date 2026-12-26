const std = @import("std");

const crypto_prim = @import("substrate").primitive.crypto;
const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const bech32 = @import("bech32.zig");
pub const vectors = @import("vectors.zig");

const b64_pad = std.base64.standard;
const b64 = std.base64.standard_no_pad;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const X25519 = std.crypto.dh.X25519;
const scrypt = std.crypto.pwhash.scrypt;
pub const Exception = exception_prim.Exception;

fn entryData(entry: entry_mod.Manifest) []const u8 {
    return if (entry.flags.data) entry.data else &.{};
}

pub const scrypt_work_factor_max: u8 = 22;

const version_line = "age-encryption.org/v1";
const x25519_type = "X25519";
const scrypt_type = "scrypt";
const x25519_info = "age-encryption.org/v1/X25519";
const scrypt_label = "age-encryption.org/v1/scrypt";
const header_info = "header";
const payload_info = "payload";
const armor_begin = "-----BEGIN AGE ENCRYPTED FILE-----";
const armor_end = "-----END AGE ENCRYPTED FILE-----";

const file_key_len = 16;
const tag_len = 16;
const sealed_key_len = file_key_len + tag_len;
const mac_len = 32;
const salt_len = 16;
const share_len = 32;

const mac_encoded_len = b64.Encoder.calcSize(mac_len);
const body_encoded_len = b64.Encoder.calcSize(sealed_key_len);
const salt_encoded_len = b64.Encoder.calcSize(salt_len);
const share_encoded_len = b64.Encoder.calcSize(share_len);

const chunk_size = 64 * 1024;
const encrypted_chunk_size = chunk_size + tag_len;
const payload_nonce_len = 16;
const header_max_bytes = 2 * 1024 * 1024;
const max_stanzas = 1024;
const max_stanza_args = 128;
const header_buffer_size = 256;
const armor_whitespace_max = 1024;
const armor_line_size = 48;

const zero_nonce: [12]u8 = std.mem.zeroes([12]u8);

const FileKey = [file_key_len]u8;
const SealedKey = [sealed_key_len]u8;
const Mac = [mac_len]u8;

pub const Options = struct {
    password: []const u8 = &.{},
    identity: []const u8 = &.{},
    recipient: []const u8 = &.{},
    work_factor: u8 = 18,
    armor: bool = false,
};

pub const Identity = struct {
    secret: [share_len]u8,

    pub fn fromString(text: []const u8) Exception!Identity {
        return .{ .secret = bech32.decodeSecret(text) catch return error.CallException };
    }

    pub fn toString(self: Identity, out: []u8) Exception![]const u8 {
        return bech32.encodeSecret(self.secret, out);
    }

    pub fn recipientString(self: Identity, out: []u8) Exception![]const u8 {
        return bech32.encodeRecipient(X25519.recoverPublicKey(self.secret), out);
    }
};

pub const Recipient = struct {
    public: [share_len]u8,

    pub fn fromString(text: []const u8) Exception!Recipient {
        return .{ .public = bech32.decodeRecipient(text) catch return error.CallException };
    }
};

const Cursor = struct {
    buf: []u8,
    pos: usize = 0,

    fn write(self: *Cursor, bytes: []const u8) Exception!void {
        if (bytes.len > self.buf.len - self.pos) return error.CapacityException;
        @memcpy(self.buf[self.pos..][0..bytes.len], bytes);
        self.pos += bytes.len;
    }

    fn byte(self: *Cursor, value: u8) Exception!void {
        try self.write(&.{value});
    }
};

const ArmorWriter = struct {
    cursor: *Cursor,
    line: [armor_line_size]u8 = undefined,
    line_len: usize = 0,

    fn write(self: *ArmorWriter, bytes: []const u8) Exception!void {
        var pos: usize = 0;
        while (pos < bytes.len) {
            const take = @min(armor_line_size - self.line_len, bytes.len - pos);
            @memcpy(self.line[self.line_len..][0..take], bytes[pos..][0..take]);
            self.line_len += take;
            pos += take;
            if (self.line_len == armor_line_size) try self.flush();
        }
    }

    fn finish(self: *ArmorWriter) Exception!void {
        if (self.line_len != 0) try self.flush();
        try self.cursor.write(armor_end ++ "\n");
    }

    fn flush(self: *ArmorWriter) Exception!void {
        var encoded: [64]u8 = undefined;
        const text = b64_pad.Encoder.encode(&encoded, self.line[0..self.line_len]);
        try self.cursor.write(text);
        try self.cursor.byte('\n');
        self.line_len = 0;
    }
};

const Header = struct {
    mac: Mac,
    mac_line_start: usize,
    payload_offset: usize,
    body_start: usize,
    has_scrypt: bool,
};

const Stanza = union(enum) {
    x25519: struct { share: [share_len]u8, body: SealedKey },
    scrypt: struct { salt: [salt_len]u8, work_factor: u32, body: SealedKey },
    unknown,
};

const Footer = struct {
    mac: Mac,
    mac_line_start: usize,
    payload_offset: usize,
};

const Item = union(enum) {
    stanza: Stanza,
    footer: Footer,
};

const StanzaIterator = struct {
    input: []const u8,
    pos: usize,

    fn nextLine(self: *StanzaIterator) Exception![]const u8 {
        if (self.pos >= self.input.len) return error.DataException;
        const eol = std.mem.findScalarPos(u8, self.input, self.pos, '\n') orelse return error.DataException;
        const line = self.input[self.pos..eol];
        self.pos = eol + 1;
        if (self.pos > header_max_bytes) return error.DataException;
        return line;
    }

    fn next(self: *StanzaIterator) Exception!Item {
        const line = try self.nextLine();
        if (std.mem.startsWith(u8, line, "---")) return .{ .footer = try parseFooter(self.pos, line) };
        return .{ .stanza = try self.parseStanza(line) };
    }

    fn parseFooter(pos: usize, line: []const u8) Exception!Footer {
        if (line.len != 4 + mac_encoded_len or line[3] != ' ') return error.DataException;
        var mac: Mac = undefined;
        try decodeFixed(&mac, line[4..]);
        return .{ .mac = mac, .mac_line_start = pos - line.len - 1, .payload_offset = pos };
    }

    fn parseStanza(self: *StanzaIterator, line: []const u8) Exception!Stanza {
        if (!std.mem.startsWith(u8, line, "-> ") or line.len == 3) return error.DataException;
        var tokens = std.mem.splitScalar(u8, line[3..], ' ');
        const stanza_type = tokens.next() orelse return error.DataException;
        if (!isValidArgument(stanza_type)) return error.DataException;
        var first: []const u8 = &.{};
        var second: []const u8 = &.{};
        var arg_count: usize = 0;
        while (tokens.next()) |argument| {
            if (!isValidArgument(argument)) return error.DataException;
            if (arg_count == max_stanza_args) return error.DataException;
            if (arg_count == 0) first = argument;
            if (arg_count == 1) second = argument;
            arg_count += 1;
        }
        const kind = kindOf(stanza_type);
        var share: [share_len]u8 = undefined;
        var salt: [salt_len]u8 = undefined;
        var work_factor: u32 = 0;
        switch (kind) {
            .x25519 => {
                if (arg_count != 1) return error.DataException;
                try decodeFixed(&share, first);
            },
            .scrypt => {
                if (arg_count != 2) return error.DataException;
                try decodeFixed(&salt, first);
                work_factor = try parseWorkFactor(second);
            },
            .unknown => {},
        }
        var body: SealedKey = undefined;
        var body_len: usize = 0;
        while (true) {
            const body_line = try self.nextLine();
            if (std.mem.startsWith(u8, body_line, "-> ") or std.mem.startsWith(u8, body_line, "--- ")) {
                self.pos -= body_line.len + 1;
                break;
            }
            const length = b64.Decoder.calcSizeForSlice(body_line) catch return error.DataException;
            if (length > armor_line_size) return error.DataException;
            var decoded: [armor_line_size]u8 = undefined;
            b64.Decoder.decode(decoded[0..length], body_line) catch return error.DataException;
            if (kind != .unknown) {
                if (length > sealed_key_len - body_len) return error.DataException;
                @memcpy(body[body_len..][0..length], decoded[0..length]);
            }
            body_len = std.math.add(usize, body_len, length) catch return error.DataException;
            if (length < armor_line_size) break;
        }
        if (kind != .unknown and body_len != sealed_key_len) return error.DataException;
        return switch (kind) {
            .x25519 => .{ .x25519 = .{ .share = share, .body = body } },
            .scrypt => .{ .scrypt = .{ .salt = salt, .work_factor = work_factor, .body = body } },
            .unknown => .unknown,
        };
    }
};

const StanzaKind = enum { x25519, scrypt, unknown };

fn kindOf(stanza_type: []const u8) StanzaKind {
    if (std.mem.eql(u8, stanza_type, x25519_type)) return .x25519;
    if (std.mem.eql(u8, stanza_type, scrypt_type)) return .scrypt;
    return .unknown;
}

fn isValidArgument(argument: []const u8) bool {
    if (argument.len == 0) return false;
    for (argument) |c| {
        if (c < 33 or c > 126) return false;
    }
    return true;
}

fn parseWorkFactor(text: []const u8) Exception!u32 {
    if (text.len == 0 or text[0] == '0' or text[0] == '+') return error.DataException;
    for (text) |c| {
        if (c < '0' or c > '9') return error.DataException;
    }
    return std.fmt.parseInt(u32, text, 10) catch return error.DataException;
}

fn decodeFixed(dst: []u8, src: []const u8) Exception!void {
    const length = b64.Decoder.calcSizeForSlice(src) catch return error.DataException;
    if (length != dst.len) return error.DataException;
    b64.Decoder.decode(dst, src) catch return error.DataException;
}

fn parseHeader(input: []const u8) Exception!Header {
    const first_eol = std.mem.findScalar(u8, input, '\n') orelse return error.DataException;
    const version = input[0..first_eol];
    if (!std.mem.eql(u8, version, version_line)) {
        if (std.mem.startsWith(u8, version, "age-encryption.org/")) return error.UnsupportedException;
        return error.DataException;
    }
    const body_start = first_eol + 1;
    if (body_start > header_max_bytes) return error.DataException;
    var iterator = StanzaIterator{ .input = input, .pos = body_start };
    var count: usize = 0;
    var has_scrypt = false;
    while (true) {
        switch (try iterator.next()) {
            .stanza => |stanza| {
                count += 1;
                if (count > max_stanzas) return error.DataException;
                if (stanza == .scrypt) has_scrypt = true;
            },
            .footer => |footer| {
                if (count == 0 or (has_scrypt and count != 1)) return error.DataException;
                return .{
                    .mac = footer.mac,
                    .mac_line_start = footer.mac_line_start,
                    .payload_offset = footer.payload_offset,
                    .body_start = body_start,
                    .has_scrypt = has_scrypt,
                };
            },
        }
    }
}

fn hmacSha256(out: *[32]u8, message: []const u8, key: []const u8) void {
    var mac = crypto_prim.HmacSha256.bind(crypto_prim.default_provider, key);
    mac.update(message);
    mac.final(out);
}

fn hkdfSha256(ikm: []const u8, salt: []const u8, info: []const u8) [32]u8 {
    var prk: [32]u8 = undefined;
    hmacSha256(&prk, ikm, salt);
    var out: [32]u8 = undefined;
    var mac = crypto_prim.HmacSha256.bind(crypto_prim.default_provider, &prk);
    mac.update(info);
    mac.update(&.{1});
    mac.final(&out);
    return out;
}

fn headerMacKey(file_key: FileKey) [32]u8 {
    return hkdfSha256(&file_key, "", header_info);
}

fn payloadKey(file_key: FileKey, nonce: [payload_nonce_len]u8) [32]u8 {
    return hkdfSha256(&file_key, &nonce, payload_info);
}

fn sealFileKey(file_key: FileKey, wrap_key: [32]u8) SealedKey {
    var body: SealedKey = undefined;
    var tag: [tag_len]u8 = undefined;
    ChaCha20Poly1305.encrypt(body[0..file_key_len], &tag, &file_key, "", zero_nonce, wrap_key);
    body[file_key_len..][0..tag_len].* = tag;
    return body;
}

fn openFileKey(body: SealedKey, wrap_key: [32]u8) Exception!FileKey {
    var file_key: FileKey = undefined;
    ChaCha20Poly1305.decrypt(&file_key, body[0..file_key_len], body[file_key_len..][0..tag_len].*, "", zero_nonce, wrap_key) catch return error.IntegrityException;
    return file_key;
}

fn x25519WrapKey(shared: [32]u8, share: [32]u8, recipient: [32]u8) [32]u8 {
    var salt: [64]u8 = undefined;
    salt[0..32].* = share;
    salt[32..64].* = recipient;
    return hkdfSha256(&shared, &salt, x25519_info);
}

fn scryptScratch(work_factor: u8) Exception!usize {
    if (work_factor < 1 or work_factor > scrypt_work_factor_max) return error.UnsupportedException;
    const bytes = @as(u64, 1024) << @intCast(work_factor);
    const total = std.math.add(u64, bytes, 4096) catch return error.ResourceException;
    return std.math.cast(usize, total) orelse return error.ResourceException;
}

fn scryptWrapKey(password: []const u8, salt: [salt_len]u8, work_factor: u8, scratch: []u8) Exception![32]u8 {
    const needed = try scryptScratch(work_factor);
    if (scratch.len < needed) return error.CapacityException;
    var full_salt: [scrypt_label.len + salt_len]u8 = undefined;
    @memcpy(full_salt[0..scrypt_label.len], scrypt_label);
    @memcpy(full_salt[scrypt_label.len..], &salt);
    var allocator = std.heap.FixedBufferAllocator.init(scratch[0..needed]);
    var key: [32]u8 = undefined;
    scrypt.kdf(allocator.allocator(), &key, password, &full_salt, .{ .ln = @intCast(work_factor), .r = 8, .p = 1 }) catch |err| switch (err) {
        error.OutOfMemory => return error.CapacityException,
        error.WeakParameters, error.OutputTooLong => return error.DataException,
        else => return error.InternalException,
    };
    return key;
}

const Kind = union(enum) {
    scrypt: u8,
    x25519: [share_len]u8,
};

const Plan = struct {
    kind: Kind,
    header_len: usize,
    payload_len: u64,
    total_len: u64,
};

fn decimalDigits(work_factor: u8) usize {
    return if (work_factor < 10) 1 else 2;
}

fn scryptStanzaSize(work_factor: u8) usize {
    return 10 + salt_encoded_len + 1 + decimalDigits(work_factor) + 1 + body_encoded_len + 1;
}

fn x25519StanzaSize() usize {
    return 10 + share_encoded_len + 1 + body_encoded_len + 1;
}

fn headerSizeFor(kind: Kind) usize {
    const stanza_len = switch (kind) {
        .scrypt => |work_factor| scryptStanzaSize(work_factor),
        .x25519 => x25519StanzaSize(),
    };
    return version_line.len + 1 + stanza_len + 4 + mac_encoded_len + 1;
}

fn payloadCiphertextLen(plain_len: u64) Exception!u64 {
    const chunks = if (plain_len == 0) 1 else (plain_len - 1) / chunk_size + 1;
    const overhead = std.math.mul(u64, chunks, tag_len) catch return error.ResourceException;
    const with_plain = std.math.add(u64, plain_len, overhead) catch return error.ResourceException;
    return std.math.add(u64, with_plain, payload_nonce_len) catch return error.ResourceException;
}

fn armoredLen(binary_len: u64) Exception!u64 {
    const full_lines = binary_len / armor_line_size;
    const remainder = binary_len % armor_line_size;
    const body = std.math.mul(u64, full_lines, 65) catch return error.ResourceException;
    const tail: u64 = if (remainder == 0) 0 else @as(u64, b64_pad.Encoder.calcSize(@intCast(remainder))) + 1;
    const with_begin = std.math.add(u64, armor_begin.len + 1, body) catch return error.ResourceException;
    const with_tail = std.math.add(u64, with_begin, tail) catch return error.ResourceException;
    return std.math.add(u64, with_tail, armor_end.len + 1) catch return error.ResourceException;
}

fn validateEncodeCredentials(options: Options) Exception!void {
    if ((options.password.len != 0) == (options.recipient.len != 0)) return error.CallException;
}

fn plan(plain_len: usize, options: Options) Exception!Plan {
    try validateEncodeCredentials(options);
    const kind: Kind = if (options.password.len != 0) blk: {
        if (options.work_factor < 1 or options.work_factor > scrypt_work_factor_max) return error.UnsupportedException;
        break :blk .{ .scrypt = options.work_factor };
    } else blk: {
        const recipient = try Recipient.fromString(options.recipient);
        break :blk .{ .x25519 = recipient.public };
    };
    const header_len = headerSizeFor(kind);
    const payload_len = try payloadCiphertextLen(@as(u64, plain_len));
    const binary_len = std.math.add(u64, @intCast(header_len), payload_len) catch return error.ResourceException;
    const total_len = if (options.armor) try armoredLen(binary_len) else binary_len;
    return .{ .kind = kind, .header_len = header_len, .payload_len = payload_len, .total_len = total_len };
}

pub fn archiveSize(entries: []const entry_mod.Manifest, options: Options) Exception!u64 {
    if (entries.len != 1) return error.CallException;
    return (try plan(entryData(entries[0]).len, options)).total_len;
}

pub fn writeScratchSize(options: Options) Exception!usize {
    try validateEncodeCredentials(options);
    if (options.password.len == 0) return 0;
    return scryptScratch(options.work_factor);
}

fn kdfReserve(options: Options) Exception!usize {
    if (options.password.len == 0) return 0;
    return scryptScratch(options.work_factor);
}

fn armorDecodedMax(input_len: usize) Exception!usize {
    const body = std.math.mul(usize, input_len / 4, 3) catch return error.ResourceException;
    return std.math.add(usize, body, 3) catch return error.ResourceException;
}

pub fn readScratchSize(options: Options, input: []const u8) Exception!usize {
    const kdf = try kdfReserve(options);
    const armor = if (isArmored(input)) try armorDecodedMax(input.len) else 0;
    return std.math.add(usize, kdf, armor) catch return error.ResourceException;
}

fn writeDecimal(cursor: *Cursor, value: u8) Exception!void {
    if (value < 10) {
        try cursor.byte(@as(u8, '0') + value);
        return;
    }
    try cursor.byte(@as(u8, '0') + value / 10);
    try cursor.byte(@as(u8, '0') + value % 10);
}

fn writeHeader(out: []u8, file_key: FileKey, kind: Kind, password: []const u8, scratch: []u8) Exception!usize {
    var cursor = Cursor{ .buf = out };
    try cursor.write(version_line ++ "\n");
    switch (kind) {
        .scrypt => |work_factor| {
            var salt: [salt_len]u8 = undefined;
            try crypto_prim.fillRandom(&salt);
            var salt_text: [salt_encoded_len]u8 = undefined;
            const salt_encoded = b64.Encoder.encode(&salt_text, &salt);
            try cursor.write("-> scrypt ");
            try cursor.write(salt_encoded);
            try cursor.byte(' ');
            try writeDecimal(&cursor, work_factor);
            try cursor.byte('\n');
            const wrap_key = try scryptWrapKey(password, salt, work_factor, scratch);
            const body = sealFileKey(file_key, wrap_key);
            var body_text: [body_encoded_len]u8 = undefined;
            try cursor.write(b64.Encoder.encode(&body_text, &body));
            try cursor.byte('\n');
        },
        .x25519 => |recipient| {
            var ephemeral: [share_len]u8 = undefined;
            try crypto_prim.fillRandom(&ephemeral);
            const share = X25519.recoverPublicKey(ephemeral);
            const shared = X25519.scalarmult(ephemeral, recipient) catch return error.CallException;
            const wrap_key = x25519WrapKey(shared, share, recipient);
            var share_text: [share_encoded_len]u8 = undefined;
            try cursor.write("-> X25519 ");
            try cursor.write(b64.Encoder.encode(&share_text, &share));
            try cursor.byte('\n');
            const body = sealFileKey(file_key, wrap_key);
            var body_text: [body_encoded_len]u8 = undefined;
            try cursor.write(b64.Encoder.encode(&body_text, &body));
            try cursor.byte('\n');
        },
    }
    try cursor.write("---");
    const mac_key = headerMacKey(file_key);
    var mac: Mac = undefined;
    hmacSha256(&mac, cursor.buf[0..cursor.pos], &mac_key);
    try cursor.byte(' ');
    var mac_text: [mac_encoded_len]u8 = undefined;
    try cursor.write(b64.Encoder.encode(&mac_text, &mac));
    try cursor.byte('\n');
    return cursor.pos;
}

fn sealChunk(key: [32]u8, counter: u64, final: bool, plain: []const u8, dest: []u8) void {
    std.debug.assert(dest.len == plain.len + tag_len);
    var tag: [tag_len]u8 = undefined;
    ChaCha20Poly1305.encrypt(dest[0..plain.len], &tag, plain, "", chunkNonce(counter, final), key);
    dest[plain.len..][0..tag_len].* = tag;
}

fn encryptPayload(file_key: FileKey, nonce: [payload_nonce_len]u8, source: []const u8, dest: []u8) void {
    dest[0..payload_nonce_len].* = nonce;
    const key = payloadKey(file_key, nonce);
    var pos: usize = 0;
    var offset: usize = payload_nonce_len;
    var counter: u64 = 0;
    while (true) {
        const take = @min(chunk_size, source.len - pos);
        const final = pos + take == source.len;
        sealChunk(key, counter, final, source[pos..][0..take], dest[offset..][0 .. take + tag_len]);
        pos += take;
        offset += take + tag_len;
        counter += 1;
        if (final) break;
    }
    std.debug.assert(offset == dest.len);
}

pub fn encode(entries: []const entry_mod.Manifest, output: []u8, scratch: []u8, options: Options) Exception!usize {
    if (entries.len != 1) return error.CallException;
    const source = entryData(entries[0]);
    const selected = try plan(source.len, options);
    const total = std.math.cast(usize, selected.total_len) orelse return error.CapacityException;
    if (output.len < total) return error.CapacityException;
    var file_key: FileKey = undefined;
    try crypto_prim.fillRandom(&file_key);
    var nonce: [payload_nonce_len]u8 = undefined;
    try crypto_prim.fillRandom(&nonce);
    var header: [header_buffer_size]u8 = undefined;
    const header_len = try writeHeader(&header, file_key, selected.kind, options.password, scratch);
    std.debug.assert(header_len == selected.header_len);
    if (!options.armor) {
        @memcpy(output[0..header_len], header[0..header_len]);
        const payload_len: usize = @intCast(selected.payload_len);
        encryptPayload(file_key, nonce, source, output[header_len..][0..payload_len]);
        return header_len + payload_len;
    }
    var cursor = Cursor{ .buf = output };
    try cursor.write(armor_begin ++ "\n");
    var armor = ArmorWriter{ .cursor = &cursor };
    try armor.write(header[0..header_len]);
    try armor.write(&nonce);
    const key = payloadKey(file_key, nonce);
    var encrypted: [encrypted_chunk_size]u8 = undefined;
    var pos: usize = 0;
    var counter: u64 = 0;
    while (true) {
        const take = @min(chunk_size, source.len - pos);
        const final = pos + take == source.len;
        sealChunk(key, counter, final, source[pos..][0..take], encrypted[0 .. take + tag_len]);
        try armor.write(encrypted[0 .. take + tag_len]);
        pos += take;
        counter += 1;
        if (final) break;
    }
    try armor.finish();
    std.debug.assert(cursor.pos == total);
    return cursor.pos;
}

fn chunkNonce(counter: u64, final: bool) [12]u8 {
    var nonce: [12]u8 = std.mem.zeroes([12]u8);
    std.mem.writeInt(u64, nonce[3..11], counter, .big);
    nonce[11] = @intFromBool(final);
    return nonce;
}

fn chunkCount(ciphertext_payload: usize) Exception!usize {
    if (ciphertext_payload < tag_len) return error.DataException;
    const rounded = std.math.add(usize, ciphertext_payload, encrypted_chunk_size - 1) catch return error.DataException;
    const chunks = rounded / encrypted_chunk_size;
    const overhead = std.math.mul(usize, chunks, tag_len) catch return error.DataException;
    const plaintext = ciphertext_payload - overhead;
    const expected = if (plaintext == 0) 1 else (plaintext - 1) / chunk_size + 1;
    if (expected != chunks) return error.DataException;
    return chunks;
}

const Layout = struct {
    chunks: usize,
    plaintext: usize,
};

fn payloadLayout(payload: []const u8) Exception!Layout {
    if (payload.len < payload_nonce_len) return error.DataException;
    const ciphertext_payload = payload.len - payload_nonce_len;
    const chunks = try chunkCount(ciphertext_payload);
    const overhead = std.math.mul(usize, chunks, tag_len) catch return error.DataException;
    return .{ .chunks = chunks, .plaintext = ciphertext_payload - overhead };
}

fn decryptPayload(file_key: FileKey, payload: []const u8, layout: Layout, output: []u8) Exception!void {
    const nonce: [payload_nonce_len]u8 = payload[0..payload_nonce_len].*;
    const key = payloadKey(file_key, nonce);
    var offset: usize = payload_nonce_len;
    var written: usize = 0;
    var counter: usize = 0;
    while (counter < layout.chunks) : (counter += 1) {
        const final = counter + 1 == layout.chunks;
        const take = if (final) layout.plaintext - written else chunk_size;
        const tag = payload[offset + take ..][0..tag_len].*;
        ChaCha20Poly1305.decrypt(output[written..][0..take], payload[offset..][0..take], tag, "", chunkNonce(@intCast(counter), final), key) catch return error.IntegrityException;
        offset += take + tag_len;
        written += take;
    }
    std.debug.assert(offset == payload.len);
    std.debug.assert(written == layout.plaintext);
}

fn verifyHeaderMac(input: []const u8, header: Header, file_key: FileKey) Exception!void {
    const mac_key = headerMacKey(file_key);
    var mac: Mac = undefined;
    hmacSha256(&mac, input[0 .. header.mac_line_start + 3], &mac_key);
    if (!crypto_prim.constantTimeEql(&mac, &header.mac)) return error.IntegrityException;
}

fn unwrapFileKey(input: []const u8, header: Header, options: Options, scratch: []u8, kdf: usize) Exception![file_key_len]u8 {
    var iterator = StanzaIterator{ .input = input, .pos = header.body_start };
    if (header.has_scrypt) {
        if (options.password.len == 0) {
            return if (options.identity.len != 0) error.IntegrityException else error.CallException;
        }
        while (true) {
            switch (try iterator.next()) {
                .stanza => |stanza| switch (stanza) {
                    .scrypt => |selected| {
                        if (selected.work_factor > scrypt_work_factor_max) return error.UnsupportedException;
                        if (selected.work_factor > @as(u32, options.work_factor)) return error.ResourceException;
                        if (scratch.len < kdf) return error.CapacityException;
                        const wrap_key = try scryptWrapKey(options.password, selected.salt, @intCast(selected.work_factor), scratch[0..kdf]);
                        return try openFileKey(selected.body, wrap_key);
                    },
                    else => {},
                },
                .footer => return error.DataException,
            }
        }
    }
    if (options.identity.len != 0) {
        const identity = Identity.fromString(options.identity) catch return error.CallException;
        while (true) {
            switch (try iterator.next()) {
                .stanza => |stanza| switch (stanza) {
                    .x25519 => |selected| {
                        const shared = X25519.scalarmult(identity.secret, selected.share) catch return error.DataException;
                        const wrap_key = x25519WrapKey(shared, selected.share, X25519.recoverPublicKey(identity.secret));
                        const file_key = openFileKey(selected.body, wrap_key) catch |err| switch (err) {
                            error.IntegrityException => continue,
                            else => return err,
                        };
                        return file_key;
                    },
                    else => {},
                },
                .footer => break,
            }
        }
        return error.IntegrityException;
    }
    if (options.password.len != 0) return error.IntegrityException;
    return error.CallException;
}

pub fn decodedSize(input: []const u8, options: Options, scratch: []u8) Exception!u64 {
    const kdf = try kdfReserve(options);
    const binary = try peel(input, scratch, kdf);
    const header = try parseHeader(binary);
    const file_key = try unwrapFileKey(binary, header, options, scratch, kdf);
    try verifyHeaderMac(binary, header, file_key);
    const layout = try payloadLayout(binary[header.payload_offset..]);
    return @as(u64, layout.plaintext);
}

pub fn inspectCount(input: []const u8, scratch: []u8) Exception!u64 {
    const binary = if (isArmored(input)) try dearmor(input, scratch) else input;
    _ = try parseHeader(binary);
    return 1;
}

pub fn inspectCountEx(input: []const u8, options: Options, scratch: []u8) Exception!u64 {
    _ = try decodedSize(input, options, scratch);
    return 1;
}

pub fn inspectOrdinal(input: []const u8, ordinal: u64, options: Options, scratch: []u8) Exception!entry_mod.Info {
    if (ordinal != 0) return error.DataException;
    return .{
        .size = try decodedSize(input, options, scratch),
        .method = .store,
        .encrypted = true,
    };
}

pub fn decodeOrdinal(input: []const u8, ordinal: u64, output: []u8, scratch: []u8, options: Options) Exception!usize {
    if (ordinal != 0) return error.DataException;
    const kdf = try kdfReserve(options);
    const binary = try peel(input, scratch, kdf);
    const header = try parseHeader(binary);
    const file_key = try unwrapFileKey(binary, header, options, scratch, kdf);
    try verifyHeaderMac(binary, header, file_key);
    const payload = binary[header.payload_offset..];
    const layout = try payloadLayout(payload);
    if (output.len < layout.plaintext) return error.CapacityException;
    try decryptPayload(file_key, payload, layout, output);
    return layout.plaintext;
}

fn peel(input: []const u8, scratch: []u8, kdf: usize) Exception![]const u8 {
    if (!isArmored(input)) return input;
    if (scratch.len < kdf) return error.CapacityException;
    return dearmor(input, scratch[kdf..]);
}

fn isArmored(input: []const u8) bool {
    return armorStart(input) != null;
}

fn armorStart(input: []const u8) ?usize {
    var pos: usize = 0;
    var whitespace: usize = 0;
    while (pos < input.len) {
        const line_end = std.mem.findScalarPos(u8, input, pos, '\n') orelse input.len;
        const next = if (line_end < input.len) line_end + 1 else input.len;
        const content = std.mem.trimEnd(u8, input[pos..line_end], " \t\r");
        if (content.len == 0) {
            whitespace += next - pos;
            if (whitespace > armor_whitespace_max) return null;
            pos = next;
            continue;
        }
        var line = input[pos..line_end];
        if (line.len != 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
        if (!std.mem.eql(u8, line, armor_begin)) return null;
        return next;
    }
    return null;
}

fn nextArmorLine(input: []const u8, pos: *usize) Exception![]const u8 {
    if (pos.* >= input.len) return error.DataException;
    const eol = std.mem.findScalarPos(u8, input, pos.*, '\n') orelse input.len;
    var line = input[pos.*..eol];
    pos.* = if (eol < input.len) eol + 1 else input.len;
    if (line.len != 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
    return line;
}

fn finishArmor(input: []const u8, pos: usize, dest: []u8, written: usize) Exception![]const u8 {
    var whitespace: usize = 0;
    for (input[pos..]) |c| {
        if (c != ' ' and c != '\t' and c != '\n' and c != '\r') return error.DataException;
        whitespace += 1;
        if (whitespace > armor_whitespace_max) return error.DataException;
    }
    return dest[0..written];
}

fn dearmor(input: []const u8, dest: []u8) Exception![]const u8 {
    var pos = armorStart(input) orelse return input;
    var written: usize = 0;
    while (true) {
        const line = try nextArmorLine(input, &pos);
        if (std.mem.eql(u8, line, armor_end)) return finishArmor(input, pos, dest, written);
        if (line.len == 0 or line.len > 64) return error.DataException;
        if (std.mem.findScalar(u8, line, '\r') != null) return error.DataException;
        const length = b64_pad.Decoder.calcSizeForSlice(line) catch return error.DataException;
        if (length > armor_line_size) return error.DataException;
        if (length > dest.len - written) return error.CapacityException;
        b64_pad.Decoder.decode(dest[written..][0..length], line) catch return error.DataException;
        written += length;
        if (length < armor_line_size) {
            const footer = try nextArmorLine(input, &pos);
            if (!std.mem.eql(u8, footer, armor_end)) return error.DataException;
            return finishArmor(input, pos, dest, written);
        }
    }
}

fn hexBytes(comptime text: []const u8) [text.len / 2]u8 {
    var out: [text.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

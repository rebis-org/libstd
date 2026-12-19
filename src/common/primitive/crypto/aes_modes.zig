const std = @import("std");

const options = @import("options");
const seam = @import("seam");

const aes = @import("../cipher/aes/catalog.zig");
const Exception = @import("../exception.zig").Exception;

pub const block_length = 16;

pub const Direction = enum { encrypt, decrypt };

fn BlockCipher(comptime S: type, comptime direction: Direction) type {
    const method = if (direction == .encrypt) "encrypt" else "decrypt";
    return union(enum) {
        bits128: if (direction == .encrypt) S.Enc128 else S.Dec128,
        bits192: if (direction == .encrypt) S.Enc192 else S.Dec192,
        bits256: if (direction == .encrypt) S.Enc256 else S.Dec256,

        fn init(key: []const u8) Exception!@This() {
            return switch (key.len) {
                16 => .{ .bits128 = switch (direction) {
                    .encrypt => S.Enc128.init(key[0..16].*),
                    .decrypt => S.Dec128.init(key[0..16].*),
                } },
                24 => .{ .bits192 = switch (direction) {
                    .encrypt => S.Enc192.init(key[0..24].*),
                    .decrypt => S.Dec192.init(key[0..24].*),
                } },
                32 => .{ .bits256 = switch (direction) {
                    .encrypt => S.Enc256.init(key[0..32].*),
                    .decrypt => S.Dec256.init(key[0..32].*),
                } },
                else => error.CallException,
            };
        }

        fn cryptBlock(self: @This(), dst: *[block_length]u8, src: *const [block_length]u8) void {
            switch (self) {
                inline else => |ctx| @call(.auto, @field(@TypeOf(ctx), method), .{ ctx, dst, src }),
            }
        }

        fn cryptWide4(self: @This(), dst: *[64]u8, src: *const [64]u8) void {
            switch (self) {
                inline else => |ctx| @call(.auto, @field(@TypeOf(ctx), method ++ "Wide4"), .{ ctx, dst, src }),
            }
        }
    };
}

fn aesBlockWith(comptime S: type, comptime direction: Direction, key: []const u8, block: [block_length]u8) Exception![block_length]u8 {
    const ctx = try BlockCipher(S, direction).init(key);
    var out: [block_length]u8 = undefined;
    ctx.cryptBlock(&out, &block);
    return out;
}

fn aesBlock(comptime direction: Direction, provider: seam.Provider, key: []const u8, block: [block_length]u8) Exception![block_length]u8 {
    return seam.serve(options.aes_impl, provider, aes.suite_onprem, aes.suite_offprem, aes.suite_vendor, aes.suite_system, aesBlockWith, .{ direction, key, block });
}

fn CipherState(comptime direction: Direction) type {
    if (comptime options.aes_impl == .mergeable) {
        if (aes.suite_system) |SystemSuite| {
            return union(enum) {
                onprem: BlockCipher(aes.suite_onprem, direction),
                offprem: BlockCipher(aes.suite_offprem, direction),
                vendor: BlockCipher(aes.suite_vendor, direction),
                system: BlockCipher(SystemSuite, direction),
            };
        }
        return union(enum) {
            onprem: BlockCipher(aes.suite_onprem, direction),
            offprem: BlockCipher(aes.suite_offprem, direction),
            vendor: BlockCipher(aes.suite_vendor, direction),
        };
    }
    return union(enum) {
        selected: BlockCipher(switch (options.aes_impl) {
            .onprem => aes.suite_onprem,
            .offprem => aes.suite_offprem,
            .vendor => aes.suite_vendor,
            .system => aes.suite_system orelse @compileError("the system aes implementation is absent for this capability"),
            .mergeable => unreachable,
        }, direction),
    };
}

fn DirectionCipher(comptime direction: Direction) type {
    return struct {
        const Self = @This();

        state: CipherState(direction),

        pub fn init(provider: seam.Provider, key: []const u8) Exception!Self {
            if (comptime options.aes_impl == .mergeable) {
                const state: CipherState(direction) = switch (provider) {
                    .onprem => .{ .onprem = try BlockCipher(aes.suite_onprem, direction).init(key) },
                    .offprem => .{ .offprem = try BlockCipher(aes.suite_offprem, direction).init(key) },
                    .vendor => .{ .vendor = try BlockCipher(aes.suite_vendor, direction).init(key) },
                    .system => if (aes.suite_system) |SystemSuite|
                        .{ .system = try BlockCipher(SystemSuite, direction).init(key) }
                    else
                        return error.UnsupportedException,
                };
                return .{ .state = state };
            }
            const state: CipherState(direction) = switch (options.aes_impl) {
                .onprem => .{ .selected = try BlockCipher(aes.suite_onprem, direction).init(key) },
                .offprem => .{ .selected = try BlockCipher(aes.suite_offprem, direction).init(key) },
                .vendor => .{ .selected = try BlockCipher(aes.suite_vendor, direction).init(key) },
                .system => .{ .selected = try BlockCipher(aes.suite_system orelse @compileError("the system aes implementation is absent for this capability"), direction).init(key) },
                .mergeable => unreachable,
            };
            return .{ .state = state };
        }

        pub fn cryptBlock(self: *const Self, dst: *[block_length]u8, src: *const [block_length]u8) void {
            switch (self.state) {
                inline else => |*ctx| ctx.cryptBlock(dst, src),
            }
        }
    };
}

pub const Encryptor = DirectionCipher(.encrypt);
pub const Decryptor = DirectionCipher(.decrypt);

pub fn encryptBlock(provider: seam.Provider, key: []const u8, block: [block_length]u8) Exception![block_length]u8 {
    return aesBlock(.encrypt, provider, key, block);
}

pub fn decryptBlock(provider: seam.Provider, key: []const u8, block: [block_length]u8) Exception![block_length]u8 {
    return aesBlock(.decrypt, provider, key, block);
}

fn winzipCtrWith(comptime S: type, key: []const u8, destination: []u8, source: []const u8) Exception!void {
    if (destination.len < source.len) return error.CallException;
    const ctx = try BlockCipher(S, .encrypt).init(key);
    var counter: [block_length]u8 = @splat(0);
    counter[0] = 1;
    var offset: usize = 0;
    if (comptime @hasDecl(S.Enc128, "encryptWide4")) {
        var lo = std.mem.readInt(u64, counter[0..8], .little);
        while (offset + 64 <= source.len and lo <= std.math.maxInt(u64) - 4) {
            var counters: [64]u8 = undefined;
            inline for (0..4) |j| {
                counters[j * block_length ..][0..block_length].* = counter;
                std.mem.writeInt(u64, counters[j * block_length ..][0..8], lo +% j, .little);
            }
            var keystream: [64]u8 = undefined;
            ctx.cryptWide4(&keystream, &counters);
            for (0..64) |index| destination[offset + index] = source[offset + index] ^ keystream[index];
            offset += 64;
            lo += 4;
            std.mem.writeInt(u64, counter[0..8], lo, .little);
        }
    }
    while (offset < source.len) : (offset += block_length) {
        var keystream: [block_length]u8 = undefined;
        ctx.cryptBlock(&keystream, &counter);
        const count = @min(block_length, source.len - offset);
        for (0..count) |index| destination[offset + index] = source[offset + index] ^ keystream[index];
        var byte_index: usize = 0;
        while (byte_index < 8) : (byte_index += 1) {
            counter[byte_index] +%= 1;
            if (counter[byte_index] != 0) break;
        }
        if (byte_index == 8) return error.ResourceException;
    }
}

pub fn winzipCtr(provider: seam.Provider, key: []const u8, destination: []u8, source: []const u8) Exception!void {
    return seam.serve(options.aes_impl, provider, aes.suite_onprem, aes.suite_offprem, aes.suite_vendor, aes.suite_system, winzipCtrWith, .{ key, destination, source });
}

fn aesCbcEncryptWith(comptime S: type, key: []const u8, iv: [block_length]u8, destination: []u8, source: []const u8) Exception!void {
    if (source.len % block_length != 0 or destination.len < source.len) return error.CallException;
    const ctx = try BlockCipher(S, .encrypt).init(key);
    var previous = iv;
    var offset: usize = 0;
    while (offset < source.len) : (offset += block_length) {
        var block: [block_length]u8 = undefined;
        for (0..block_length) |index| block[index] = source[offset + index] ^ previous[index];
        ctx.cryptBlock(destination[offset..][0..block_length], &block);
        @memcpy(&previous, destination[offset..][0..block_length]);
    }
    return;
}

fn aesCbcWith(comptime S: type, comptime direction: Direction, key: []const u8, iv: [block_length]u8, destination: []u8, source: []const u8) Exception!void {
    return switch (direction) {
        .encrypt => aesCbcEncryptWith(S, key, iv, destination, source),
        .decrypt => aesCbcDecryptWith(S, key, iv, destination, source),
    };
}

fn aesCbc(comptime direction: Direction, provider: seam.Provider, key: []const u8, iv: [block_length]u8, destination: []u8, source: []const u8) Exception!void {
    return seam.serve(options.aes_impl, provider, aes.suite_onprem, aes.suite_offprem, aes.suite_vendor, aes.suite_system, aesCbcWith, .{ direction, key, iv, destination, source });
}

pub fn aesCbcEncrypt(provider: seam.Provider, key: []const u8, iv: [block_length]u8, destination: []u8, source: []const u8) Exception!void {
    return aesCbc(.encrypt, provider, key, iv, destination, source);
}

fn aesCbcDecryptWith(comptime S: type, key: []const u8, iv: [block_length]u8, destination: []u8, source: []const u8) Exception!void {
    if (source.len % block_length != 0 or destination.len < source.len) return error.CallException;
    const ctx = try BlockCipher(S, .decrypt).init(key);
    var previous = iv;
    var offset: usize = 0;
    if (comptime @hasDecl(S.Dec128, "decryptWide4")) {
        while (offset + 64 <= source.len) {
            var cipher: [64]u8 = undefined;
            @memcpy(&cipher, source[offset..][0..64]);
            var raw: [64]u8 = undefined;
            ctx.cryptWide4(&raw, &cipher);
            for (0..block_length) |index| destination[offset + index] = raw[index] ^ previous[index];
            for (block_length..64) |index| destination[offset + index] = raw[index] ^ cipher[index - block_length];
            @memcpy(&previous, cipher[48..64]);
            offset += 64;
        }
    }
    while (offset < source.len) : (offset += block_length) {
        const cipher_block: [block_length]u8 = source[offset..][0..block_length].*;
        var decrypted: [block_length]u8 = undefined;
        ctx.cryptBlock(&decrypted, &cipher_block);
        for (0..block_length) |index| destination[offset + index] = decrypted[index] ^ previous[index];
        previous = cipher_block;
    }
    return;
}

pub fn aesCbcDecrypt(provider: seam.Provider, key: []const u8, iv: [block_length]u8, destination: []u8, source: []const u8) Exception!void {
    return aesCbc(.decrypt, provider, key, iv, destination, source);
}

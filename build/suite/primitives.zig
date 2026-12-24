const std = @import("std");

const options = @import("options");
const binary_leb128 = @import("substrate").binary;
const checksum = @import("substrate").primitive.checksum;
const crypto = @import("substrate").primitive.crypto;

const harness = @import("harness.zig");
const steps = @import("steps.zig");
const typed = @import("typed.zig");

fn require(ok: bool) !void {
    if (!ok) return error.CheckFailed;
}

fn requireError(result: anytype, expected: anyerror) !void {
    if (result) |_| return error.ExpectedFailure else |err| try require(err == expected);
}

fn hexEncode(digest: anytype) [digest.len * 2]u8 {
    const hex_chars = "0123456789abcdef";
    var hex: [digest.len * 2]u8 = undefined;
    for (digest, 0..) |byte, index| {
        hex[2 * index] = hex_chars[byte >> 4];
        hex[2 * index + 1] = hex_chars[byte & 0xf];
    }
    return hex;
}

fn xxh64(input: []const u8) u64 {
    var hasher = checksum.XxHash64.init(0);
    hasher.update(input);
    return hasher.final({});
}

fn sha256Hex(input: []const u8) [64]u8 {
    var hasher = crypto.Sha256.init(.{});
    hasher.update(input);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return hexEncode(digest);
}

fn sha1Hex(input: []const u8) [40]u8 {
    var hasher = crypto.Sha1.init(.{});
    hasher.update(input);
    var digest: [20]u8 = undefined;
    hasher.final(&digest);
    return hexEncode(digest);
}

fn hmacSha1Hex(message: []const u8, key: []const u8) [40]u8 {
    var digest: [20]u8 = undefined;
    crypto.hmacSha1(crypto.default_provider, &digest, message, key);
    return hexEncode(digest);
}

fn pbkdf2Sha1(password: []const u8, salt: []const u8, rounds: u32) [20]u8 {
    var output: [20]u8 = undefined;
    crypto.pbkdf2HmacSha1(crypto.default_provider, &output, password, salt, rounds) catch unreachable;
    return output;
}

fn hmacSha256Hex(message: []const u8, key: []const u8) [64]u8 {
    var digest: [32]u8 = undefined;
    crypto.hmacSha256(crypto.default_provider, &digest, message, key);
    return hexEncode(digest);
}

fn pbkdf2Sha256(password: []const u8, salt: []const u8, rounds: u32) [32]u8 {
    var output: [32]u8 = undefined;
    crypto.pbkdf2HmacSha256(crypto.default_provider, &output, password, salt, rounds) catch unreachable;
    return output;
}

fn sanityBuffer() [256]u8 {
    var buffer: [256]u8 = undefined;
    var generator: u64 = 0x9e37_79b1;
    for (&buffer) |*byte| {
        byte.* = @truncate(generator >> 56);
        generator *%= 0x9e37_79b1_85eb_ca8d;
    }
    return buffer;
}

fn runChecksums() !void {
    try require(checksum.crc32("") == 0x0000_0000);
    try require(checksum.crc32("abc") == 0x3524_41C2);
    try require(checksum.crc32("123456789") == 0xCBF4_3926);
    try require(xxh64("") == 0xEF46_DB37_51D8_E999);
    try require(xxh64("a") == 0xD24E_C4F1_A98C_6E5B);
    try require(xxh64("abc") == 0x44BC_2CF5_AD77_0999);
    try require(checksum.xxh64("") == 0xEF46_DB37_51D8_E999);
    const lengths = [_]struct { length: usize, expected: u64 }{
        .{ .length = 31, .expected = 0x299B_39A2_90E6_D783 },
        .{ .length = 32, .expected = 0x18B2_1649_2BB4_4B70 },
        .{ .length = 33, .expected = 0x55C8_DC3E_578F_5B59 },
        .{ .length = 63, .expected = 0xA9EF_BE0F_A0F3_F4E7 },
        .{ .length = 64, .expected = 0xEF55_8F8A_CAC2_B5CD },
        .{ .length = 65, .expected = 0xDE0F_20DC_2631_AF7A },
        .{ .length = 256, .expected = 0x5E3F_5BF9_4D57_4981 },
    };
    const buffer = sanityBuffer();
    for (lengths) |entry| {
        try require(xxh64(buffer[0..entry.length]) == entry.expected);
        var hasher = checksum.XxHash64.init(0);
        var offset: usize = 0;
        while (offset < entry.length) {
            const end = @min(offset + 7, entry.length);
            hasher.update(buffer[offset..end]);
            offset = end;
        }
        try require(hasher.final({}) == entry.expected);
    }
}

fn runSha256() !void {
    try require(std.mem.eql(u8, &sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    try require(std.mem.eql(u8, &sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    try require(std.mem.eql(u8, &sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    const lengths = [_]struct { length: usize, expected: [64]u8 }{
        .{ .length = 55, .expected = "5b39a58741c0585914865dce2e4d3a36464014c084fbd725976ed33cbb482f0f".* },
        .{ .length = 56, .expected = "0882d13811deba21bbb6c5176d22da6db6672fba8c92db7672870d3e0497631d".* },
        .{ .length = 64, .expected = "151818c81c5d18649d637e2c3ad20e393d590a9fe65c6c72eb89f62b1738f940".* },
        .{ .length = 65, .expected = "faec206ffcbf1a972b4b7fe39b3bcedaac1223c2327f83ec43d6ca0f070dbfd6".* },
    };
    const buffer = sanityBuffer();
    for (lengths) |entry| {
        const input = buffer[0..entry.length];
        try require(std.mem.eql(u8, &sha256Hex(input), &entry.expected));
        var hasher = crypto.Sha256.init(.{});
        var offset: usize = 0;
        while (offset < input.len) {
            const end = @min(offset + 11, input.len);
            hasher.update(input[offset..end]);
            offset = end;
        }
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        try require(std.mem.eql(u8, &hexEncode(digest), &entry.expected));
    }
}

fn runStateBoundary(_: *harness.Runner) anyerror!void {
    const buffer = sanityBuffer();
    const whole = buffer[0..97];
    const cut: usize = 41;
    inline for (.{ crypto.Sha1, crypto.Sha256 }) |H| {
        var state = H.init(.{});
        state.update(whole[0..cut]);
        const prefix = state.finalResult();
        const prefix_again = state.finalResult();
        try require(std.mem.eql(u8, &prefix, &prefix_again));
        state.update(whole[cut..]);
        const complete = state.finalResult();
        var fresh = H.init(.{});
        fresh.update(whole);
        const expected = fresh.finalResult();
        try require(std.mem.eql(u8, &complete, &expected));
        var final_state = H.init(.{});
        final_state.update(whole[0..cut]);
        var first_out: [H.digest_length]u8 = undefined;
        final_state.final(&first_out);
        try require(std.mem.eql(u8, &first_out, &prefix));
        final_state.update(whole[cut..]);
        const after_final = final_state.finalResult();
        try require(std.mem.eql(u8, &after_final, &expected));
    }
    const mac_key: [20]u8 = @splat(0x0b);
    inline for (.{ crypto.HmacSha1, crypto.HmacSha256 }) |M| {
        var state = M.bind(crypto.default_provider, &mac_key);
        state.update(whole[0..cut]);
        const prefix = state.finalResult();
        const prefix_again = state.finalResult();
        try require(std.mem.eql(u8, &prefix, &prefix_again));
        state.update(whole[cut..]);
        const complete = state.finalResult();
        var fresh = M.bind(crypto.default_provider, &mac_key);
        fresh.update(whole);
        const expected = fresh.finalResult();
        try require(std.mem.eql(u8, &complete, &expected));
        var final_state = M.bind(crypto.default_provider, &mac_key);
        final_state.update(whole[0..cut]);
        var first_out: [M.mac_length]u8 = undefined;
        final_state.final(&first_out);
        final_state.update(whole[cut..]);
        var second_out: [M.mac_length]u8 = undefined;
        final_state.final(&second_out);
        try require(std.mem.eql(u8, &second_out, &expected));
    }
    inline for (1..9) |lanes| {
        const Mb = crypto.Sha256Mb(lanes);
        var mb = Mb.init();
        var messages: [lanes][64]u8 = undefined;
        var lengths: [lanes]usize = undefined;
        var cuts: [lanes]usize = undefined;
        var expected: [lanes][32]u8 = undefined;
        for (0..lanes) |lane| {
            lengths[lane] = 16 + lane * 6;
            for (0..lengths[lane]) |index| {
                messages[lane][index] = buffer[(index * 7 + lane * 19) % buffer.len];
            }
            cuts[lane] = lengths[lane] / 2;
            var hasher = crypto.Sha256.init(.{});
            hasher.update(messages[lane][0..lengths[lane]]);
            expected[lane] = hasher.finalResult();
        }
        for (0..lanes) |lane| mb.update(lane, messages[lane][0..cuts[lane]]);
        for (0..lanes) |lane| mb.update(lane, messages[lane][cuts[lane]..lengths[lane]]);
        for (0..lanes) |lane| {
            const got = mb.finalResult(lane);
            try require(std.mem.eql(u8, &got, &expected[lane]));
            const again = mb.finalResult(lane);
            try require(std.mem.eql(u8, &again, &expected[lane]));
            var out: [Mb.digest_length]u8 = undefined;
            mb.final(lane, &out);
            try require(std.mem.eql(u8, &out, &expected[lane]));
        }
    }
    if (options.sha256_impl == .mergeable and !options.system_openssl) {
        try requireError(crypto.Sha256Mb(2).bind(.system), error.UnsupportedException);
    }
    if (options.pbkdf2_impl == .mergeable and options.hmac_impl != .system and options.hmac_impl != .mergeable) {
        var dk: [32]u8 = undefined;
        try requireError(crypto.pbkdf2HmacSha1(.system, dk[0..20], "password", "salt", 1), error.UnsupportedException);
        try requireError(crypto.pbkdf2HmacSha256(.system, &dk, "password", "salt", 1), error.UnsupportedException);
    }
    if (options.primitives_impl != .mergeable) return;
    if (options.sha1_impl == .mergeable) {
        var on = crypto.Sha1.bind(.onprem, .{});
        on.update(whole);
        var off = crypto.Sha1.bind(.offprem, .{});
        off.update(whole);
        const on_digest = on.finalResult();
        const off_digest = off.finalResult();
        try require(std.mem.eql(u8, &on_digest, &off_digest));
    }
    if (options.sha256_impl == .mergeable) {
        var on = crypto.Sha256.bind(.onprem, .{});
        on.update(whole);
        var off = crypto.Sha256.bind(.offprem, .{});
        off.update(whole);
        const on_digest = on.finalResult();
        const off_digest = off.finalResult();
        try require(std.mem.eql(u8, &on_digest, &off_digest));
        inline for (.{ 1, 4, 8 }) |lanes| {
            const Mb = crypto.Sha256Mb(lanes);
            var mb_on = try Mb.bind(.onprem);
            var mb_off = try Mb.bind(.offprem);
            for (0..lanes) |lane| {
                mb_on.update(lane, whole);
                mb_off.update(lane, whole);
            }
            for (0..lanes) |lane| {
                const lane_on = mb_on.finalResult(lane);
                const lane_off = mb_off.finalResult(lane);
                try require(std.mem.eql(u8, &lane_on, &lane_off));
            }
        }
    }
    if (options.hmac_impl == .mergeable) {
        const key = buffer[0..33];
        var mac1_on = crypto.HmacSha1.bind(.onprem, key);
        mac1_on.update(whole);
        var mac1_off = crypto.HmacSha1.bind(.offprem, key);
        mac1_off.update(whole);
        const mac1_a = mac1_on.finalResult();
        const mac1_b = mac1_off.finalResult();
        try require(std.mem.eql(u8, &mac1_a, &mac1_b));
        var mac2_on = crypto.HmacSha256.bind(.onprem, key);
        mac2_on.update(whole);
        var mac2_off = crypto.HmacSha256.bind(.offprem, key);
        mac2_off.update(whole);
        const mac2_a = mac2_on.finalResult();
        const mac2_b = mac2_off.finalResult();
        try require(std.mem.eql(u8, &mac2_a, &mac2_b));
    }
    if (options.pbkdf2_impl == .mergeable) {
        var sha1_on: [25]u8 = undefined;
        var sha1_off: [25]u8 = undefined;
        try crypto.pbkdf2HmacSha1(.onprem, &sha1_on, "password", "salt", 7);
        try crypto.pbkdf2HmacSha1(.offprem, &sha1_off, "password", "salt", 7);
        try require(std.mem.eql(u8, &sha1_on, &sha1_off));
        var sha256_on: [40]u8 = undefined;
        var sha256_off: [40]u8 = undefined;
        try crypto.pbkdf2HmacSha256(.onprem, &sha256_on, "password", "salt", 7);
        try crypto.pbkdf2HmacSha256(.offprem, &sha256_off, "password", "salt", 7);
        try require(std.mem.eql(u8, &sha256_on, &sha256_off));
    }
    if (options.aes_impl == .mergeable) {
        inline for (.{ &fips_128_key, &fips_192_key, &fips_256_key }) |key| {
            const block_on = try crypto.aesEncryptBlock(.onprem, key, fips_plaintext);
            const block_off = try crypto.aesEncryptBlock(.offprem, key, fips_plaintext);
            try require(std.mem.eql(u8, &block_on, &block_off));
            const back_on = try crypto.aesDecryptBlock(.onprem, key, block_on);
            const back_off = try crypto.aesDecryptBlock(.offprem, key, block_off);
            try require(std.mem.eql(u8, &back_on, &back_off));
            try require(std.mem.eql(u8, &back_on, &fips_plaintext));
        }
        const cbc_iv = [16]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
        const cbc_plain = buffer[0..32].*;
        inline for (.{ &fips_192_key, &fips_256_key }) |key| {
            var cbc_on: [32]u8 = undefined;
            var cbc_off: [32]u8 = undefined;
            try crypto.aesCbcEncrypt(.onprem, key, cbc_iv, &cbc_on, &cbc_plain);
            try crypto.aesCbcEncrypt(.offprem, key, cbc_iv, &cbc_off, &cbc_plain);
            try require(std.mem.eql(u8, &cbc_on, &cbc_off));
            var cbc_back: [32]u8 = undefined;
            try crypto.aesCbcDecrypt(.onprem, key, cbc_iv, &cbc_back, &cbc_on);
            try require(std.mem.eql(u8, &cbc_back, &cbc_plain));
        }
    }
}

fn runHmac() !void {
    try require(std.mem.eql(u8, &sha1Hex("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d"));
    try require(std.mem.eql(u8, &sha1Hex(""), "da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    const short_key: [20]u8 = @splat(0x0b);
    try require(std.mem.eql(u8, &hmacSha1Hex("Hi There", &short_key), "b617318655057264e28bc0b6fb378c8ef146be00"));
    const long_key: [80]u8 = @splat(0xaa);
    try require(std.mem.eql(u8, &hmacSha1Hex("Test Using Larger Than Block-Size Key - Hash Key First", &long_key), "aa4ae5e15272d00e95705637ce8a3b55ed402112"));
    try require(std.mem.eql(u8, &hmacSha1Hex("Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data", &long_key), "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"));
    try require(std.mem.eql(u8, &pbkdf2Sha1("password", "salt", 1), &.{ 0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60, 0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6 }));
    try require(std.mem.eql(u8, &pbkdf2Sha1("password", "salt", 2), &.{ 0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e, 0xd9, 0x2a, 0xce, 0x1d, 0x41, 0xf0, 0xd8, 0xde, 0x89, 0x57 }));
    try require(std.mem.eql(u8, &hmacSha256Hex("Hi There", &short_key), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    try require(std.mem.eql(u8, &hmacSha256Hex("what do ya want for nothing", "Jefe"), "a0f14ba018012b764b32dc157ce0a20e8322dae09da80cae035670ce0879e5d4"));
    const longer_key: [131]u8 = @splat(0xaa);
    try require(std.mem.eql(u8, &hmacSha256Hex("Test Using Larger Than Block-Size Key - Hash Key First", &longer_key), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    try require(std.mem.eql(u8, &pbkdf2Sha256("password", "salt", 1), &.{ 0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b }));
    try require(std.mem.eql(u8, &pbkdf2Sha256("password", "salt", 2), &.{ 0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0, 0x6d, 0xd0, 0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf, 0xd6, 0xe2, 0xd8, 0x5a, 0x95, 0x47, 0x4c, 0x43 }));
    var long_sha1: [25]u8 = undefined;
    try crypto.pbkdf2HmacSha1(crypto.default_provider, &long_sha1, "passwordPASSWORDpassword", "saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096);
    try require(std.mem.eql(u8, &long_sha1, &.{ 0x3d, 0x2e, 0xec, 0x4f, 0xe4, 0x1c, 0x84, 0x9b, 0x80, 0xc8, 0xd8, 0x36, 0x62, 0xc0, 0xe4, 0x4a, 0x8b, 0x29, 0x1a, 0x96, 0x4c, 0xf2, 0xf0, 0x70, 0x38 }));
    var long_sha256: [64]u8 = undefined;
    var reference_sha256: [64]u8 = undefined;
    try crypto.pbkdf2HmacSha256(crypto.default_provider, &long_sha256, "password", "salt", 9);
    try std.crypto.pwhash.pbkdf2(&reference_sha256, "password", "salt", 9, std.crypto.auth.hmac.Hmac(std.crypto.hash.sha2.Sha256));
    try require(std.mem.eql(u8, &long_sha256, &reference_sha256));
}

fn requireAesBlock(key: []const u8, plaintext: [16]u8, expected: []const u8) !void {
    const encrypted = try crypto.aesEncryptBlock(crypto.default_provider, key, plaintext);
    try require(std.mem.eql(u8, &encrypted, expected));
    const decrypted = try crypto.aesDecryptBlock(crypto.default_provider, key, encrypted);
    try require(std.mem.eql(u8, &decrypted, &plaintext));
}

const fips_plaintext = [16]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
const fips_128_key = [16]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
const fips_192_key = [24]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17 };
const fips_256_key = [32]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };

fn runAes() !void {
    try requireAesBlock(&fips_128_key, fips_plaintext, &.{ 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a });
    try requireAesBlock(&fips_192_key, fips_plaintext, &.{ 0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91 });
    try requireAesBlock(&fips_256_key, fips_plaintext, &.{ 0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89 });
    const cbc192_key = hexDecode("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b");
    const cbc192_iv = hexDecode("000102030405060708090a0b0c0d0e0f");
    const cbc192_plain = hexDecode("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    const cbc192_cipher = hexDecode("4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a");
    var cbc192_out: [32]u8 = undefined;
    try crypto.aesCbcEncrypt(crypto.default_provider, &cbc192_key, cbc192_iv, &cbc192_out, &cbc192_plain);
    try require(std.mem.eql(u8, &cbc192_out, &cbc192_cipher));
    var cbc192_back: [32]u8 = undefined;
    try crypto.aesCbcDecrypt(crypto.default_provider, &cbc192_key, cbc192_iv, &cbc192_back, &cbc192_out);
    try require(std.mem.eql(u8, &cbc192_back, &cbc192_plain));
    const cbc_iv = [16]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    const cbc_plaintext = [32]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    var cbc_output: [32]u8 = undefined;
    try crypto.aesCbcEncrypt(crypto.default_provider, &fips_256_key, cbc_iv, &cbc_output, &cbc_plaintext);
    try require(std.mem.eql(u8, &cbc_output, &.{ 0x78, 0xe1, 0x6b, 0x06, 0x81, 0x7a, 0x44, 0x53, 0xab, 0xef, 0x8a, 0x23, 0x5f, 0xa9, 0xfa, 0x51, 0x6a, 0xea, 0x1e, 0x89, 0x29, 0xf1, 0xa7, 0xa7, 0xee, 0xb3, 0x45, 0x08, 0x22, 0xe7, 0x66, 0xf8 }));
    var cbc_back: [32]u8 = undefined;
    try crypto.aesCbcDecrypt(crypto.default_provider, &fips_256_key, cbc_iv, &cbc_back, &cbc_output);
    try require(std.mem.eql(u8, &cbc_back, &cbc_plaintext));
    try crypto.aesCbcEncrypt(crypto.default_provider, &fips_256_key, cbc_iv, &cbc_output, &.{});
}

fn runLeb128Boundary(_: *harness.Runner) anyerror!void {
    const ten = [_]u8{ 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
    var cursor_ten = binary_leb128.ReadCursor.init(&ten);
    const value = try cursor_ten.readUleb128();
    try require(value == (@as(u64, 1) << 63));

    const eleven = [_]u8{ 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
    var cursor_eleven = binary_leb128.ReadCursor.init(&eleven);
    try requireError(cursor_eleven.readUleb128(), error.DataException);
}

pub fn run(_: *harness.Runner) anyerror!void {
    try runChecksums();
    try runSha256();
    try runHmac();
    try runAes();
}

pub const scenario = harness.Scenario{
    .name = "primitives vectors",
    .suite = "primitives",
    .run = run,
    .workspace_size = 256,
    .output_size = 64,
    .encoded_size = 64,
};

fn be32(value: u32) [4]u8 {
    var encoded: [4]u8 = undefined;
    std.mem.writeInt(u32, &encoded, value, .big);
    return encoded;
}

fn be64(value: u64) [8]u8 {
    var encoded: [8]u8 = undefined;
    std.mem.writeInt(u64, &encoded, value, .big);
    return encoded;
}

fn hexDecode(comptime hex: []const u8) [hex.len / 2]u8 {
    var decoded: [hex.len / 2]u8 = undefined;
    for (0..decoded.len) |index| {
        decoded[index] = std.fmt.parseInt(u8, hex[2 * index .. 2 * index + 2], 16) catch unreachable;
    }
    return decoded;
}

fn cryptoParamBytes(ordinal: u32, bytes: []const u8) steps.Option {
    return steps.bytesOption(harness.param_family_crypto, ordinal, bytes);
}

fn cryptoParamScalar(ordinal: u32, value: u64) steps.Option {
    return steps.scalarOption(harness.param_family_crypto, ordinal, value);
}

fn paramOrdinal(option: *const steps.Option) u64 {
    return option.tag & 0xffff;
}

fn findParamBytes(params: []const steps.Option, ordinal: u64) ?[]const u8 {
    for (params) |*param| {
        if (param.kind == typed.option_kind.bytes and paramOrdinal(param) == ordinal) return param.bytes;
    }
    return null;
}

fn findParamScalar(params: []const steps.Option, ordinal: u64) ?u64 {
    for (params) |*param| {
        if (param.kind == typed.option_kind.scalar and paramOrdinal(param) == ordinal) return param.scalar;
    }
    return null;
}

fn digestDirect(profile: harness.Id, input: []const u8, params: []const steps.Option, out: []u8) !usize {
    const ids = harness.ids;
    if (harness.isIdEqual(profile, ids.crc32)) {
        std.mem.writeInt(u32, out[0..4], checksum.crc32(input), .big);
        return 4;
    }
    if (harness.isIdEqual(profile, ids.adler32)) {
        std.mem.writeInt(u32, out[0..4], checksum.adler32(input), .big);
        return 4;
    }
    if (harness.isIdEqual(profile, ids.xxh32)) {
        const seed: u32 = @intCast(findParamScalar(params, 1) orelse 0);
        var hasher = checksum.XxHash32.init(seed);
        hasher.update(input);
        std.mem.writeInt(u32, out[0..4], hasher.final({}), .big);
        return 4;
    }
    if (harness.isIdEqual(profile, ids.xxh64)) {
        const seed: u64 = findParamScalar(params, 1) orelse 0;
        var hasher = checksum.XxHash64.init(seed);
        hasher.update(input);
        std.mem.writeInt(u64, out[0..8], hasher.final({}), .big);
        return 8;
    }
    if (harness.isIdEqual(profile, ids.sha1)) {
        var state = crypto.Sha1.init(.{});
        state.update(input);
        state.final(out[0..20]);
        return 20;
    }
    if (harness.isIdEqual(profile, ids.sha256)) {
        var state = crypto.Sha256.init(.{});
        state.update(input);
        state.final(out[0..32]);
        return 32;
    }
    if (harness.isIdEqual(profile, ids.hmac_sha1)) {
        const key = findParamBytes(params, 1) orelse return error.MissingKey;
        crypto.hmacSha1(crypto.default_provider, out[0..20], input, key);
        return 20;
    }
    if (harness.isIdEqual(profile, ids.hmac_sha256)) {
        const key = findParamBytes(params, 1) orelse return error.MissingKey;
        crypto.hmacSha256(crypto.default_provider, out[0..32], input, key);
        return 32;
    }
    if (harness.isIdEqual(profile, ids.pbkdf2)) {
        const salt = findParamBytes(params, 1) orelse return error.MissingKey;
        const rounds: u32 = @intCast(findParamScalar(params, 2) orelse return error.MissingRounds);
        const dk_len: usize = @intCast(findParamScalar(params, 3) orelse return error.MissingLength);
        if (dk_len > out.len) return error.OutputTooLong;
        try crypto.pbkdf2HmacSha1(crypto.default_provider, out[0..dk_len], input, salt, rounds);
        return dk_len;
    }
    if (harness.isIdEqual(profile, ids.aes)) {
        return input.len;
    }
    return error.UnknownProfile;
}

fn expectDigest(r: *harness.Runner, profile: harness.Id, input: []const u8, params: []const steps.Option, expected: []const u8) !void {
    _ = r;
    var out: [64]u8 = @splat(0xa5);
    const produced = try digestDirect(profile, input, params, &out);
    try require(produced == expected.len);
    try require(std.mem.eql(u8, out[0..produced], expected));
    try require(harness.allBytesEqual(out[produced..], 0xa5));
}

fn expectQuerySize(r: *harness.Runner, profile: harness.Id, input: []const u8, params: []const steps.Option, expected: u64) !void {
    _ = r;
    var out: [64]u8 = undefined;
    const produced = try digestDirect(profile, input, params, &out);
    try require(produced == expected);
}

fn expectAesRoundtrip(r: *harness.Runner, key: []const u8, plaintext: []const u8, ciphertext: []const u8) !void {
    _ = r;
    try require(plaintext.len == ciphertext.len and plaintext.len % 16 == 0);
    var encrypted: [32]u8 = @splat(0xa5);
    var offset: usize = 0;
    while (offset < plaintext.len) : (offset += 16) {
        const block: [16]u8 = plaintext[offset..][0..16].*;
        const transformed = try crypto.aesEncryptBlock(crypto.default_provider, key, block);
        @memcpy(encrypted[offset..][0..16], &transformed);
    }
    try require(std.mem.eql(u8, encrypted[0..ciphertext.len], ciphertext));
    try require(harness.allBytesEqual(encrypted[ciphertext.len..], 0xa5));
    var decrypted: [32]u8 = @splat(0xa5);
    offset = 0;
    while (offset < ciphertext.len) : (offset += 16) {
        const block: [16]u8 = ciphertext[offset..][0..16].*;
        const transformed = try crypto.aesDecryptBlock(crypto.default_provider, key, block);
        @memcpy(decrypted[offset..][0..16], &transformed);
    }
    try require(std.mem.eql(u8, decrypted[0..plaintext.len], plaintext));
    try require(harness.allBytesEqual(decrypted[plaintext.len..], 0xa5));
}

fn runDigestBoundary(r: *harness.Runner) anyerror!void {
    const crc32_answer = be32(0xcbf43926);
    try expectDigest(r, harness.ids.crc32, "123456789", &.{}, &crc32_answer);
    const adler32_answer = be32(0x11e60398);
    try expectDigest(r, harness.ids.adler32, "Wikipedia", &.{}, &adler32_answer);
    const xxh32_answer = be32(0x02cc5d05);
    try expectDigest(r, harness.ids.xxh32, "", &.{}, &xxh32_answer);
    const xxh64_answer = be64(0xef46db3751d8e999);
    try expectDigest(r, harness.ids.xxh64, "", &.{}, &xxh64_answer);
    const sha1_answer = hexDecode("a9993e364706816aba3e25717850c26c9cd0d89d");
    try expectDigest(r, harness.ids.sha1, "abc", &.{}, &sha1_answer);
    const sha256_answer = hexDecode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    try expectDigest(r, harness.ids.sha256, "abc", &.{}, &sha256_answer);
    const hmac_sha1_answer = hexDecode("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    try expectDigest(r, harness.ids.hmac_sha1, "what do ya want for nothing?", &.{cryptoParamBytes(1, "Jefe")}, &hmac_sha1_answer);
    const hmac_sha256_answer = hexDecode("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    try expectDigest(r, harness.ids.hmac_sha256, "what do ya want for nothing?", &.{cryptoParamBytes(1, "Jefe")}, &hmac_sha256_answer);
    const pbkdf2_answer = hexDecode("0c60c80f961f0e71f3a9b524af6012062fe037a6");
    try expectDigest(r, harness.ids.pbkdf2, "password", &.{
        cryptoParamBytes(1, "salt"),
        cryptoParamScalar(2, 1),
        cryptoParamScalar(3, 20),
    }, &pbkdf2_answer);

    const buffer = sanityBuffer();
    const input = buffer[0..97];
    const crc32_cross = be32(checksum.crc32(input));
    try expectDigest(r, harness.ids.crc32, input, &.{}, &crc32_cross);
    const adler32_cross = be32(checksum.adler32(input));
    try expectDigest(r, harness.ids.adler32, input, &.{}, &adler32_cross);
    const xxh32_cross = be32(checksum.xxh32(input));
    try expectDigest(r, harness.ids.xxh32, input, &.{}, &xxh32_cross);
    const xxh64_cross = be64(checksum.xxh64(input));
    try expectDigest(r, harness.ids.xxh64, input, &.{}, &xxh64_cross);
    const seed: u64 = 0x1234_5678;
    var seeded = checksum.XxHash64.init(seed);
    seeded.update(input);
    const seeded_cross = be64(seeded.final({}));
    try expectDigest(r, harness.ids.xxh64, input, &.{cryptoParamScalar(1, seed)}, &seeded_cross);
    var sha1_cross: [20]u8 = undefined;
    var sha1_state = crypto.Sha1.init(.{});
    sha1_state.update(input);
    sha1_state.final(&sha1_cross);
    try expectDigest(r, harness.ids.sha1, input, &.{}, &sha1_cross);
    var sha256_cross: [32]u8 = undefined;
    var sha256_state = crypto.Sha256.init(.{});
    sha256_state.update(input);
    sha256_state.final(&sha256_cross);
    try expectDigest(r, harness.ids.sha256, input, &.{}, &sha256_cross);
    const mac_key: [20]u8 = @splat(0x0b);
    var hmac_cross: [20]u8 = undefined;
    crypto.hmacSha1(crypto.default_provider, &hmac_cross, input, &mac_key);
    try expectDigest(r, harness.ids.hmac_sha1, input, &.{cryptoParamBytes(1, &mac_key)}, &hmac_cross);

    try expectQuerySize(r, harness.ids.crc32, input, &.{}, 4);
    try expectQuerySize(r, harness.ids.xxh64, input, &.{}, 8);
    try expectQuerySize(r, harness.ids.sha256, input, &.{}, 32);
    try expectQuerySize(r, harness.ids.hmac_sha1, input, &.{cryptoParamBytes(1, &mac_key)}, 20);
    try expectQuerySize(r, harness.ids.pbkdf2, "password", &.{
        cryptoParamBytes(1, "salt"),
        cryptoParamScalar(2, 1),
        cryptoParamScalar(3, 20),
    }, 20);
}

fn runAesBoundary(r: *harness.Runner) anyerror!void {
    const fips_cipher_128 = hexDecode("69c4e0d86a7b0430d8cdb78070b4c55a");
    const fips_cipher_256 = hexDecode("8ea2b7ca516745bfeafc49904b496089");
    try expectAesRoundtrip(r, &fips_128_key, &fips_plaintext, &fips_cipher_128);
    try expectAesRoundtrip(r, &fips_256_key, &fips_plaintext, &fips_cipher_256);
    const double_plain = fips_plaintext ++ fips_plaintext;
    const double_cipher = fips_cipher_256 ++ fips_cipher_256;
    try expectAesRoundtrip(r, &fips_256_key, &double_plain, &double_cipher);
    try expectQuerySize(r, harness.ids.aes, &fips_plaintext, &.{cryptoParamBytes(1, &fips_128_key)}, 16);
}

fn runRejectBoundary(r: *harness.Runner) anyerror!void {
    _ = r;
    var dk: [20]u8 = undefined;
    try requireError(crypto.pbkdf2HmacSha1(crypto.default_provider, &dk, "password", "salt", 0), error.CallException);
}

pub const api_scenarios = harness.scenarios("primitives", &.{}, &.{
    .{
        .name = "primitive digest boundary",
        .run = runDigestBoundary,
        .workspace_size = 4096,
        .output_size = 64,
        .encoded_size = 64,
    },
    .{
        .name = "primitive aes boundary",
        .run = runAesBoundary,
        .workspace_size = 4096,
        .output_size = 64,
        .encoded_size = 64,
    },
    .{
        .name = "primitive rejection boundary",
        .run = runRejectBoundary,
        .workspace_size = 4096,
        .output_size = 64,
        .encoded_size = 64,
    },
    .{
        .name = "primitive state boundary",
        .run = runStateBoundary,
        .workspace_size = 4096,
        .output_size = 64,
        .encoded_size = 64,
    },
    .{
        .name = "LEB128 boundary",
        .run = runLeb128Boundary,
        .workspace_size = 4096,
        .output_size = 64,
        .encoded_size = 64,
    },
});

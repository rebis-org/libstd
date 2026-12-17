const std = @import("std");

const checksum = @import("checksum");
const crypto = @import("crypto");
const options = @import("options");

const harness = @import("harness.zig");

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
    const salt_bytes = [_]u8{ 0x01, 0x02 };
    inline for (.{ 0, 15, 20, 33 }) |bad_length| {
        var rejected: [2 * 32 + 2]u8 = undefined;
        try requireError(crypto.winzipDeriveKey(crypto.default_provider, "secret", &salt_bytes, bad_length, &rejected), error.CallException);
    }
    inline for (.{ 16, 24, 32 }) |key_length| {
        const derived_length = 2 * key_length + crypto.winzip_verify_length;
        var derived: [2 * 32 + 2]u8 = @splat(0);
        try crypto.winzipDeriveKey(crypto.default_provider, "secret", &salt_bytes, key_length, &derived);
        var direct: [2 * 32 + 2]u8 = @splat(0);
        try crypto.pbkdf2HmacSha1(crypto.default_provider, direct[0..derived_length], "secret", &salt_bytes, crypto.winzip_pbkdf2_rounds);
        try require(std.mem.eql(u8, derived[0..derived_length], direct[0..derived_length]));
        try requireError(crypto.winzipDeriveKey(crypto.default_provider, "secret", &salt_bytes, key_length, derived[0 .. derived_length - 1]), error.CallException);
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
        var kdf_on: [crypto.seven_zip_key_length]u8 = undefined;
        var kdf_off: [crypto.seven_zip_key_length]u8 = undefined;
        try crypto.sevenZipKdf(.onprem, "password123", &salt_bytes, 4, &kdf_on);
        try crypto.sevenZipKdf(.offprem, "password123", &salt_bytes, 4, &kdf_off);
        try require(std.mem.eql(u8, &kdf_on, &kdf_off));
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
        const v = buffer[0..96];
        inline for (.{ &fips_128_key, &fips_192_key, &fips_256_key }) |key| {
            var ctr_on: [96]u8 = undefined;
            var ctr_off: [96]u8 = undefined;
            try crypto.winzipCtr(.onprem, key, &ctr_on, v);
            try crypto.winzipCtr(.offprem, key, &ctr_off, v);
            try require(std.mem.eql(u8, &ctr_on, &ctr_off));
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

fn requireCtr(key: []const u8, block_1: []const u8, block_ff: []const u8, block_100: []const u8) !void {
    var source: [16 * 257]u8 = @splat(0);
    var output: [16 * 257]u8 = undefined;
    try crypto.winzipCtr(crypto.default_provider, key, &output, &source);
    try require(std.mem.eql(u8, output[0..16], block_1));
    try require(std.mem.eql(u8, output[254 * 16 .. 255 * 16], block_ff));
    try require(std.mem.eql(u8, output[255 * 16 .. 256 * 16], block_100));
}

const fips_plaintext = [16]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
const fips_128_key = [16]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
const fips_192_key = [24]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17 };
const fips_256_key = [32]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };

fn runAes() !void {
    try requireAesBlock(&fips_128_key, fips_plaintext, &.{ 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a });
    try requireAesBlock(&fips_192_key, fips_plaintext, &.{ 0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91 });
    try requireAesBlock(&fips_256_key, fips_plaintext, &.{ 0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89 });
    try requireCtr(&fips_128_key, &.{ 0xe3, 0x7c, 0xd3, 0x63, 0xdd, 0x7c, 0x87, 0xa0, 0x9a, 0xff, 0x0e, 0x3e, 0x60, 0xe0, 0x9c, 0x82 }, &.{ 0xe7, 0x03, 0x90, 0x5a, 0xe4, 0x39, 0x87, 0x96, 0xf0, 0x14, 0x95, 0x32, 0x9e, 0x43, 0xda, 0xc7 }, &.{ 0x9e, 0xb1, 0xb6, 0x3c, 0x7e, 0xfe, 0x31, 0xc9, 0xa4, 0x6b, 0xb9, 0x87, 0xba, 0xaf, 0x39, 0x08 });
    try requireCtr(&fips_192_key, &.{ 0x09, 0x4a, 0x72, 0x3c, 0xea, 0xf7, 0xf7, 0xb7, 0x32, 0xe0, 0x5b, 0x90, 0xd3, 0x5b, 0x8c, 0xf1 }, &.{ 0x34, 0x02, 0xc5, 0xd3, 0xf7, 0xb1, 0x61, 0x6e, 0xe7, 0x60, 0xb4, 0xb7, 0x01, 0x85, 0x6d, 0xec }, &.{ 0xf0, 0xf0, 0x78, 0x1f, 0x2a, 0x95, 0x21, 0x8d, 0x73, 0x44, 0x77, 0x0a, 0xd9, 0x5a, 0x91, 0xed });
    try requireCtr(&fips_256_key, &.{ 0xc7, 0xb5, 0x19, 0x84, 0x6a, 0x11, 0x41, 0x1c, 0xd6, 0xac, 0x07, 0xcb, 0x03, 0xf8, 0x01, 0xa8 }, &.{ 0xd9, 0xa3, 0x73, 0x31, 0xc9, 0xc2, 0xda, 0x94, 0x96, 0x17, 0x37, 0xf7, 0xf7, 0x32, 0x2b, 0xd6 }, &.{ 0x05, 0xd9, 0x59, 0x2c, 0xef, 0xc7, 0x83, 0x4b, 0xf6, 0x97, 0x76, 0x61, 0x48, 0x68, 0xa1, 0x51 });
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
    const invalid_key: [15]u8 = @splat(0);
    const zeros_16: [16]u8 = @splat(0);
    var invalid_out: [16]u8 = undefined;
    if (crypto.winzipCtr(crypto.default_provider, &invalid_key, &invalid_out, &zeros_16)) |_| return error.ExpectedInvalidCall else |err| {
        try require(err == error.CallException);
    }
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

const mode_primitive = harness.Mode{
    .sizing = harness.size_measured,
    .commit_write = harness.commit_confirmed,
    .commit_read = harness.commit_confirmed,
    .caps_query = harness.cap_read | harness.cap_size | harness.cap_replay,
    .caps_io = harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay,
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

fn cryptoParamBytes(ordinal: u32, bytes: []const u8) harness.Node {
    return harness.paramBytes(harness.param_family_crypto, ordinal, harness.cmds, bytes);
}

fn cryptoParamScalar(ordinal: u32, value: u64) harness.Node {
    return harness.paramScalar(harness.param_family_crypto, ordinal, harness.cmds, value);
}

fn expectWrite(r: *harness.Runner, input: []const u8, sink: []u8, params: []const harness.Node) !void {
    var nodes: [5]harness.Node = @splat(harness.Node.init());
    nodes[0] = harness.sourceSpan(input);
    nodes[1] = harness.sinkSpan(sink);
    for (params, 0..) |param, index| nodes[2 + index] = param;
    try harness.expect(r, harness.ids.write, nodes[0 .. 2 + params.len], .{ .ctx = true }, harness.Status.ok);
}

fn expectDigest(r: *harness.Runner, profile: harness.Id, input: []const u8, params: []const harness.Node, expected: []const u8) !void {
    harness.setup(r, profile, mode_primitive);
    var sink: [64]u8 = @splat(0xa5);
    try expectWrite(r, input, &sink, params);
    try require(r.response.byte_length == expected.len);
    try require(std.mem.eql(u8, sink[0..expected.len], expected));
    try require(harness.allBytesEqual(sink[expected.len..], 0xa5));
}

fn expectQuerySize(r: *harness.Runner, profile: harness.Id, input: []const u8, params: []const harness.Node, expected: u64) !void {
    harness.setup(r, profile, mode_primitive);
    var nodes: [5]harness.Node = @splat(harness.Node.init());
    nodes[0] = harness.paramTargetCommand(harness.ids.write);
    nodes[1] = harness.sourceSpan(input);
    for (params, 0..) |param, index| nodes[2 + index] = param;
    try harness.expect(r, harness.ids.query, nodes[0 .. 2 + params.len], .{ .ctx = true }, harness.Status.ok);
    try require(r.response.byte_length == expected);
}

fn expectAesRoundtrip(r: *harness.Runner, key: []const u8, plaintext: []const u8, ciphertext: []const u8) !void {
    harness.setup(r, harness.ids.aes, mode_primitive);
    var encrypted: [32]u8 = @splat(0xa5);
    try expectWrite(r, plaintext, &encrypted, &.{cryptoParamBytes(1, key)});
    try require(std.mem.eql(u8, encrypted[0..ciphertext.len], ciphertext));
    try require(harness.allBytesEqual(encrypted[ciphertext.len..], 0xa5));
    var decrypted: [32]u8 = @splat(0xa5);
    var nodes: [5]harness.Node = @splat(harness.Node.init());
    nodes[0] = harness.sourceSpan(encrypted[0..ciphertext.len]);
    nodes[1] = harness.sinkSpan(&decrypted);
    nodes[2] = cryptoParamBytes(1, key);
    try harness.expect(r, harness.ids.read, nodes[0..3], .{ .ctx = true }, harness.Status.ok);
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
    try runAesBatching(r);
}

const aes_batch_length: usize = 4096;
const aes_batch_input_length: usize = aes_batch_length * 2 + 48;

const AesSink = struct {
    buffer: []u8,
    offset: usize = 0,
    calls: usize = 0,
    accept_limit: usize = std.math.maxInt(usize),
    fail_after: usize = std.math.maxInt(usize),
    accepted: usize = 0,
    last_status: u32 = harness.Status.ok,
};

fn aesSinkCallback(envelope: *harness.Call) callconv(.c) u32 {
    const sink: *AesSink = @ptrCast(@alignCast(envelope.callback_context orelse return harness.Status.unsupported));
    const response = envelope.response orelse return harness.Status.unsupported;
    if (!harness.isIdEqual(envelope.operation, harness.catalog.callback_write)) return harness.Status.unsupported;
    var n: usize = @intCast(envelope.request.?.byte_length);
    if (n > sink.accept_limit) n = sink.accept_limit;
    if (sink.offset + n > sink.buffer.len) n = sink.buffer.len - sink.offset;
    sink.calls += 1;
    if (sink.accepted + n > sink.fail_after) {
        sink.last_status = harness.Status.insufficient_capacity;
        return sink.last_status;
    }
    if (n > 0) @memcpy(sink.buffer[sink.offset..][0..n], envelope.request.?.bytes.?[0..n]);
    sink.offset += n;
    sink.accepted += n;
    response.byte_length = n;
    return harness.Status.ok;
}

fn runAesBatching(r: *harness.Runner) anyerror!void {
    const buffer = sanityBuffer();
    var input: [aes_batch_input_length]u8 = undefined;
    for (&input, 0..) |*byte, index| byte.* = buffer[index % buffer.len];
    var expected: [aes_batch_input_length]u8 = undefined;
    var offset: usize = 0;
    while (offset < input.len) : (offset += crypto.block_length) {
        const transformed = try crypto.aesEncryptBlock(crypto.default_provider, &fips_256_key, input[offset..][0..crypto.block_length].*);
        @memcpy(expected[offset..][0..crypto.block_length], &transformed);
    }
    var encrypted: [aes_batch_input_length]u8 = @splat(0xa5);
    harness.setup(r, harness.ids.aes, mode_primitive);
    try expectWrite(r, &input, &encrypted, &.{cryptoParamBytes(1, &fips_256_key)});
    try require(r.response.byte_length == input.len);
    try require(std.mem.eql(u8, &encrypted, &expected));
    var decrypted: [aes_batch_input_length]u8 = @splat(0xa5);
    var nodes: [5]harness.Node = @splat(harness.Node.init());
    nodes[0] = harness.sourceSpan(&encrypted);
    nodes[1] = harness.sinkSpan(&decrypted);
    nodes[2] = cryptoParamBytes(1, &fips_256_key);
    try harness.expect(r, harness.ids.read, nodes[0..3], .{ .ctx = true }, harness.Status.ok);
    try require(r.response.byte_length == input.len);
    try require(std.mem.eql(u8, &decrypted, &input));
    var callback_buffer: [aes_batch_input_length]u8 = @splat(0xa5);
    var sink = AesSink{ .buffer = &callback_buffer };
    var callback_nodes: [5]harness.Node = @splat(harness.Node.init());
    callback_nodes[0] = harness.sourceSpan(&input);
    callback_nodes[1] = harness.sinkCallbackNode(0, 0);
    callback_nodes[2] = cryptoParamBytes(1, &fips_256_key);
    harness.setup(r, harness.ids.aes, mode_primitive);
    try harness.expect(r, harness.ids.write, callback_nodes[0..3], .{ .ctx = true, .callback = aesSinkCallback, .context = &sink }, harness.Status.ok);
    try require(sink.offset == input.len);
    try require(std.mem.eql(u8, &callback_buffer, &expected));
    try require(sink.calls == (aes_batch_input_length + aes_batch_length - 1) / aes_batch_length);
    var fail_buffer: [aes_batch_input_length]u8 = @splat(0xa5);
    var fail_sink = AesSink{ .buffer = &fail_buffer, .accept_limit = 64, .fail_after = 1000 };
    var downstream = harness.scalarNode(harness.ids.diagnostic_downstream_status);
    var diagnostic = harness.node(null, 0);
    diagnostic.child = &downstream;
    harness.setup(r, harness.ids.aes, mode_primitive);
    _ = harness.call(r, harness.ids.write, callback_nodes[0..3], .{ .ctx = true, .callback = aesSinkCallback, .context = &fail_sink, .diagnostic = &diagnostic });
    try harness.requireStatus(r, harness.Status.io_failure);
    try require(fail_sink.last_status == harness.Status.insufficient_capacity);
    try require(downstream.value_low == harness.Status.insufficient_capacity);
    try require(fail_sink.accepted == 960);
    try require(fail_sink.offset == 960);
    try require(std.mem.eql(u8, fail_buffer[0..960], expected[0..960]));
    try require(harness.allBytesEqual(fail_buffer[960..], 0xa5));
}

fn runRejectBoundary(r: *harness.Runner) anyerror!void {
    const buffer = sanityBuffer();
    const input = buffer[0..97];
    var sink: [64]u8 = undefined;

    harness.setup(r, harness.ids.crc32, mode_primitive);
    try harness.expect(r, harness.ids.read, &.{ harness.sourceSpan(input), harness.sinkSpan(&sink) }, .{ .ctx = true }, harness.Status.unsupported);

    harness.setup(r, harness.ids.crc32, mode_primitive);
    try harness.expect(r, harness.ids.query, &.{ harness.paramTargetCommand(harness.ids.read), harness.sourceSpan(input) }, .{ .ctx = true }, harness.Status.unsupported);

    harness.setup(r, harness.ids.crc32, mode_primitive);
    try harness.expect(r, harness.ids.query, &.{harness.sourceSpan(input)}, .{ .ctx = true }, harness.Status.invalid_call);

    harness.setup(r, harness.ids.crc32, mode_primitive);
    try harness.expect(r, harness.ids.write, &.{ harness.sourceSpan(input), harness.sinkSpan(&sink) }, .{}, harness.Status.unsupported);

    var mode_nodes: [5]harness.Node = @splat(harness.Node.init());
    mode_nodes[0] = harness.sourceSpan(input);
    mode_nodes[1] = harness.sinkSpan(&sink);
    mode_nodes[2] = harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay);
    mode_nodes[3] = harness.sizingModeParam(harness.size_measured);
    mode_nodes[4] = harness.commitModeParam(harness.commit_tentative);
    harness.setup(r, harness.ids.crc32, mode_primitive);
    try harness.expect(r, harness.ids.write, mode_nodes[0..5], .{}, harness.Status.unsupported);

    mode_nodes[3] = harness.sizingModeParam(harness.size_metadata_exact);
    mode_nodes[4] = harness.commitModeParam(harness.commit_confirmed);
    harness.setup(r, harness.ids.crc32, mode_primitive);
    try harness.expect(r, harness.ids.write, mode_nodes[0..5], .{}, harness.Status.unsupported);

    var small: [3]u8 = undefined;
    harness.setup(r, harness.ids.crc32, mode_primitive);
    try harness.expectCapacity(r, harness.ids.write, &.{ harness.sourceSpan(input), harness.sinkSpan(&small) }, .{ .ctx = true }, 4, 3, &small);

    harness.setup(r, harness.ids.hmac_sha1, mode_primitive);
    try harness.reject(r, harness.ids.write, &.{ harness.sourceSpan(input), harness.sinkSpan(&sink) }, .{ .ctx = true }, harness.Status.invalid_call, &sink);

    harness.setup(r, harness.ids.pbkdf2, mode_primitive);
    try harness.reject(r, harness.ids.write, &.{
        harness.sourceSpan("password"),
        harness.sinkSpan(&sink),
        cryptoParamBytes(1, "salt"),
        cryptoParamScalar(2, 1),
    }, .{ .ctx = true }, harness.Status.invalid_call, &sink);

    harness.setup(r, harness.ids.pbkdf2, mode_primitive);
    try harness.reject(r, harness.ids.write, &.{
        harness.sourceSpan("password"),
        harness.sinkSpan(&sink),
        cryptoParamBytes(1, "salt"),
        cryptoParamScalar(2, 0),
        cryptoParamScalar(3, 20),
    }, .{ .ctx = true }, harness.Status.invalid_call, &sink);

    var derived: [19]u8 = undefined;
    harness.setup(r, harness.ids.pbkdf2, mode_primitive);
    try harness.expectCapacity(r, harness.ids.write, &.{
        harness.sourceSpan("password"),
        harness.sinkSpan(&derived),
        cryptoParamBytes(1, "salt"),
        cryptoParamScalar(2, 1),
        cryptoParamScalar(3, 20),
    }, .{ .ctx = true }, 20, 19, &derived);

    harness.setup(r, harness.ids.pbkdf2, mode_primitive);
    try harness.reject(r, harness.ids.write, &.{
        harness.sourceSpan("password"),
        harness.sinkSpan(&sink),
        cryptoParamBytes(1, "salt"),
        cryptoParamScalar(2, 1),
        cryptoParamScalar(3, 4097),
    }, .{ .ctx = true }, harness.Status.resource_limit, &sink);

    harness.setup(r, harness.ids.aes, mode_primitive);
    try harness.reject(r, harness.ids.write, &.{
        harness.sourceSpan(&fips_plaintext),
        harness.sinkSpan(&sink),
        cryptoParamBytes(1, &fips_192_key),
    }, .{ .ctx = true }, harness.Status.invalid_call, &sink);

    const odd_input = fips_plaintext ++ [1]u8{0};
    harness.setup(r, harness.ids.aes, mode_primitive);
    try harness.reject(r, harness.ids.write, &.{
        harness.sourceSpan(&odd_input),
        harness.sinkSpan(&sink),
        cryptoParamBytes(1, &fips_128_key),
    }, .{ .ctx = true }, harness.Status.invalid_call, &sink);

    harness.setup(r, harness.ids.aes, mode_primitive);
    try harness.reject(r, harness.ids.read, &.{
        harness.sourceSpan(&odd_input),
        harness.sinkSpan(&sink),
        cryptoParamBytes(1, &fips_128_key),
    }, .{ .ctx = true }, harness.Status.invalid_call, &sink);

    var tiny: [15]u8 = undefined;
    harness.setup(r, harness.ids.aes, mode_primitive);
    try harness.expectCapacity(r, harness.ids.write, &.{
        harness.sourceSpan(&fips_plaintext),
        harness.sinkSpan(&tiny),
        cryptoParamBytes(1, &fips_128_key),
    }, .{ .ctx = true }, 16, 15, &tiny);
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
});

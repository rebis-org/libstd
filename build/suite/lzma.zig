const std = @import("std");

const abi = @import("abi.zig");
const catalog = @import("catalog.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");
const steps = @import("steps.zig");
const typed = @import("typed.zig");

const Runner = harness.Runner;

var lzma_file_input: [48]u8 = undefined;

fn lzmaParams(r: *Runner, out: *[steps.max_extra]steps.Option) usize {
    out[0] = steps.scalarOption(harness.param_family_lzma, harness.lzma_dictionary, r.lzma_dictionary);
    var count: usize = 1;
    if (r.lzma_match_finder) |value| {
        out[count] = steps.scalarOption(harness.param_family_lzma, harness.lzma_match_finder, value);
        count += 1;
    }
    return count;
}

fn setupLzma(r: *Runner, profile_id: harness.Id, dictionary: u64) void {
    r.profile_id = profile_id;
    r.lzma_dictionary = dictionary;
    r.sink_accept = 3;
}

const lzma_invalid = [_]u8{ 0x5d, 0x00, 0x10, 0x00, 0x00, 0x00 };
const lzma2_invalid = [_]u8{0x03};
const lzma2_invalid_reset = [_]u8{ 0x90, 0x00, 0x00, 0x00, 0x05 };
const lzma2_invalid_props = [_]u8{ 0xC0, 0x00, 0x00, 0x00, 0x05, 0x5d };

fn sinkCallbackWriteParity(r: *Runner) !void {
    var callback_compressed: [256]u8 = undefined;
    var source = typed.Source.span(r.input);
    var sink = typed.Sink.staged(r.gpa, &callback_compressed);
    defer sink.deinit();
    _ = steps.transfer(r, .{ .params = &lzmaParams }, typed.verb.encode, &source, &sink);
    try harness.requireStatus(r, abi.Status.ok);
    if (sink.pos != r.encoded_len or !std.mem.eql(u8, callback_compressed[0..r.encoded_len], r.encoded[0..r.encoded_len])) {
        return error.CallbackWriteParityMismatch;
    }
}

fn longRoundtrip(r: *Runner) !void {
    var long_input: [600]u8 = undefined;
    var long_compressed: [768]u8 = undefined;
    var long_decompressed: [768]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &long_input);
    _ = steps.write(r, .{ .params = &lzmaParams }, &long_input, &long_compressed);
    try harness.requireStatus(r, abi.Status.ok);
    const long_compressed_size: usize = @intCast(r.response.byte_length);
    _ = steps.query(r, .{ .params = &lzmaParams }, typed.verb.decode, long_compressed[0..long_compressed_size]);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != long_input.len) return error.LongReadCapacity;
    const long_decompressed_size: usize = @intCast(r.response.byte_length);
    _ = steps.read(r, .{ .params = &lzmaParams }, long_compressed[0..long_compressed_size], long_decompressed[0..long_decompressed_size]);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != long_decompressed_size or !std.mem.eql(u8, long_decompressed[0..long_input.len], &long_input)) {
        return error.LongRoundtripMismatch;
    }
}

fn missingDictionary(r: *Runner) !void {
    try steps.expect(r, .{}, typed.verb.encode, r.input, r.encoded, abi.Status.invalid_call);
}

fn smallDictionary(r: *Runner) !void {
    const dictionary = [_]steps.Option{steps.scalarOption(harness.param_family_lzma, harness.lzma_dictionary, 1024)};
    try steps.expect(r, .{ .extra = &dictionary }, typed.verb.encode, r.input, r.encoded, abi.Status.invalid_call);
}

fn limitQueryWrite(r: *Runner) !void {
    _ = steps.query(r, .{ .params = &lzmaParams, .limit = r.input.len + r.encoded_len - 1 }, typed.verb.encode, r.input);
    try harness.requireStatus(r, abi.Status.resource_limit);
}

fn limitQueryRead(r: *Runner) !void {
    _ = steps.query(r, .{ .params = &lzmaParams, .limit = r.encoded_len + r.input.len - 1 }, typed.verb.decode, r.encoded[0..r.encoded_len]);
    try harness.requireStatus(r, abi.Status.resource_limit);
}

fn runRoundtrip(r: *Runner, profile_id: harness.Id, invalid: []const u8, extra_steps: []const *const fn (r: *Runner) anyerror!void) anyerror!void {
    var lzma_corpus_buffer: [72]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &lzma_corpus_buffer);
    setupLzma(r, profile_id, 4096);
    r.input = lzma_corpus_buffer[0..48];
    r.invalid = invalid;
    r.invalid_status = abi.Status.invalid_data;
    try steps.roundtripHead(&lzmaParams, r);
    try sinkCallbackWriteParity(r);
    try steps.readCallbackSink(&lzmaParams, r);
    try steps.invalidReject(&lzmaParams, r);
    for (extra_steps) |step| try step(r);
    try limitQueryWrite(r);
    try limitQueryRead(r);
    try steps.capacitySmallSink(&lzmaParams, r);
}

pub fn runLzma(r: *Runner) anyerror!void {
    try runRoundtrip(r, harness.ids.lzma, &lzma_invalid, &.{ &longRoundtrip, &missingDictionary, &smallDictionary });
}

fn invalidResetState(r: *Runner) !void {
    r.invalid = &lzma2_invalid_reset;
    try steps.invalidReject(&lzmaParams, r);
}

fn invalidNewProps(r: *Runner) !void {
    r.invalid = &lzma2_invalid_props;
    try steps.invalidReject(&lzmaParams, r);
}

pub fn runLzma2(r: *Runner) anyerror!void {
    if (harness.leafVendorSkip(r, "the vendor lzma2 encoder floors the dictionary at 1 MiB; this scenario requests 4 KiB.")) return;
    try runRoundtrip(r, harness.ids.lzma2, &lzma2_invalid, &.{ &invalidResetState, &invalidNewProps });
}

fn runLzma2VendorDictionary(r: *Runner) !void {
    var input: [256]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &input);
    setupLzma(r, harness.ids.lzma2, 1 << 20);
    r.input = &input;
    r.invalid = &lzma2_invalid;
    r.invalid_status = abi.Status.invalid_data;
    try steps.roundtrip(&lzmaParams, r);
}

fn runLzma2CopyTrailing(r: *Runner) !void {
    setupLzma(r, harness.ids.lzma2, 1 << 20);
    const stream = [_]u8{ 0x01, 0x00, 0x03, 'A', 'B', 'C', 'D', 0x00, 0xde, 0xad };
    var output: [4]u8 = undefined;
    _ = steps.read(r, .{ .params = &lzmaParams }, &stream, &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 4 or !std.mem.eql(u8, &output, "ABCD")) return error.CopyTrailingMismatch;
}

fn runLzma2CapacitySmallSink(r: *Runner) !void {
    setupLzma(r, harness.ids.lzma2, 1 << 20);
    const stream = [_]u8{ 0x01, 0x00, 0x03, 'A', 'B', 'C', 'D', 0x00 };
    var output: [2]u8 = @splat(0xa5);
    try steps.expectCapacity(r, .{ .params = &lzmaParams }, typed.verb.decode, &stream, &output, 4);
}

fn lzmaFileForeign(r: *Runner) !void {
    var output: [4096]u8 = undefined;
    const decoded = lib.lzmaAloneDecode(r.encoded[0..r.encoded_len], &output);
    if (decoded == null or decoded.? != r.input.len or !std.mem.eql(u8, output[0..r.input.len], r.input)) {
        return error.ReferenceToolRejectedOutput;
    }
}

fn lzmaFileWrite(r: *Runner) !void {
    corpus.fillTiled(r.corpus_index, &lzma_file_input);
    setupLzma(r, harness.ids.lzma_file, 4096);
    r.input = &lzma_file_input;
    _ = steps.write(r, .{ .params = &lzmaParams }, &lzma_file_input, r.encoded);
    try harness.requireStatus(r, abi.Status.ok);
    r.encoded_len = @intCast(r.response.byte_length);
    if (r.encoded_len <= 13 or r.encoded[0] != 0x5d) return error.LzmaFileHeaderShape;
}

fn lzmaFileRead(r: *Runner) !void {
    _ = steps.query(r, .{}, typed.verb.decode, r.encoded[0..r.encoded_len]);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != r.input.len) return error.LzmaFileQueryLength;
    _ = steps.read(r, .{}, r.encoded[0..r.encoded_len], r.output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != r.input.len or !std.mem.eql(u8, r.output[0..r.input.len], r.input)) {
        return error.LzmaFileReadMismatch;
    }
}

fn lzmaFileCases(r: *Runner) !void {
    if (r.encoded_len <= 16) {
        var truncated: [16]u8 = undefined;
        @memcpy(truncated[0..r.encoded_len], r.encoded[0..r.encoded_len]);
        _ = steps.read(r, .{}, truncated[0 .. r.encoded_len - 4], r.output);
        if (r.status == abi.Status.ok) return error.TruncatedLzmaFileAccepted;
    }
    var clamped: [256]u8 = undefined;
    @memcpy(clamped[0..r.encoded_len], r.encoded[0..r.encoded_len]);
    @memset(clamped[1..5], 0);
    _ = steps.read(r, .{}, clamped[0..r.encoded_len], r.output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != r.input.len or !std.mem.eql(u8, r.output[0..r.input.len], r.input)) {
        return error.ClampedLzmaFileMismatch;
    }
    var oversized: [256]u8 = undefined;
    @memcpy(oversized[0..r.encoded_len], r.encoded[0..r.encoded_len]);
    oversized[1] = 0x01;
    oversized[2] = 0x00;
    oversized[3] = 0x00;
    oversized[4] = 0x41;
    try steps.reject(r, .{}, typed.verb.decode, oversized[0..r.encoded_len], r.output, abi.Status.unsupported);
    const truncated_header = [_]u8{ 0x5d, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    try steps.reject(r, .{}, typed.verb.decode, &truncated_header, r.output, abi.Status.invalid_data);
}

fn lzmaFileProperties(r: *Runner) !void {
    var input: [48]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &input);
    setupLzma(r, harness.ids.lzma_file, 4096);
    r.input = &input;
    const properties = [_]steps.Option{
        steps.scalarOption(harness.param_family_lzma, harness.lzma_dictionary, 4096),
        steps.scalarOption(harness.param_family_lzma, 6, 146),
    };
    _ = steps.write(r, .{ .extra = &properties }, &input, r.encoded);
    try harness.requireStatus(r, abi.Status.ok);
    const encoded_len: usize = @intCast(r.response.byte_length);
    if (encoded_len <= 13 or r.encoded[0] != 146) return error.LzmaFilePropertiesHeader;
    var output: [48]u8 = undefined;
    _ = steps.read(r, .{ .extra = &properties }, r.encoded[0..encoded_len], &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len or !std.mem.eql(u8, output[0..input.len], &input)) {
        return error.LzmaFilePropertiesRoundtrip;
    }
    const invalid = [_]steps.Option{
        steps.scalarOption(harness.param_family_lzma, harness.lzma_dictionary, 4096),
        steps.scalarOption(harness.param_family_lzma, 6, 225),
    };
    try steps.reject(r, .{ .extra = &invalid }, typed.verb.encode, &input, r.encoded, abi.Status.invalid_call);
}

pub fn runLzmaFile(r: *Runner) anyerror!void {
    if (harness.leafVendorSkip(r, "the lzma-file decoder binds the raw lzma leaf, which the vendor leaf implementation does not serve.")) return;
    try lzmaFileWrite(r);
    try lzmaFileRead(r);
    try lzmaFileCases(r);
    try lzmaFileForeign(r);
    try lzmaFileProperties(r);
}

pub fn runLzmaLarge(r: *Runner) anyerror!void {
    var input: [1 << 20]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &input);
    setupLzma(r, harness.ids.lzma, 128 << 20);
    r.lzma_match_finder = 0;
    r.input = &input;
    r.write_exact = true;
    try steps.tQueryWrite(&lzmaParams, r);
    try steps.tWriteSpan(&lzmaParams, r);
    try steps.tReadSpan(&lzmaParams, r);
}

pub fn runIncompressible(r: *Runner) anyerror!void {
    if (harness.leafVendorSkip(r, "the vendor lzma2 encoder floors the dictionary at 1 MiB; this scenario requests 4 KiB.")) return;
    var input: [1 << 20]u8 = undefined;
    for (&input, 0..) |*byte, i| byte.* = @truncate((i * 31 + 17) & 0xff);
    setupLzma(r, harness.ids.lzma2, 4096);
    r.input = &input;
    try steps.tQueryWrite(&lzmaParams, r);
    try steps.tWriteSpan(&lzmaParams, r);
    try steps.tQueryRead(&lzmaParams, r);
    try steps.tReadSpan(&lzmaParams, r);
}

pub fn runMultichunk(r: *Runner) anyerror!void {
    if (harness.leafVendorSkip(r, "the vendor lzma2 encoder floors the dictionary at 1 MiB; this scenario requests 4 KiB.")) return;
    var input: [(1 << 21) + 1024]u8 = undefined;
    @memset(&input, 'A');
    setupLzma(r, harness.ids.lzma2, 4096);
    r.input = &input;
    try steps.tQueryWrite(&lzmaParams, r);
    try steps.tWriteSpan(&lzmaParams, r);
    try steps.tQueryRead(&lzmaParams, r);
    try steps.tReadSpan(&lzmaParams, r);
    const raw_unpack: usize = ((@as(usize, r.encoded[0] & 0x1F)) << 16) | (@as(usize, r.encoded[1]) << 8) | r.encoded[2];
    const first_unpack = raw_unpack + 1;
    const first_pack: usize = ((@as(usize, r.encoded[3]) << 8) | r.encoded[4]) + 1;
    const next_offset = 1 + 4 + 1 + first_pack;
    if ((r.encoded[0] & 0x80) == 0) return error.UnexpectedChunkControl;
    if (first_unpack != (1 << 21)) return error.UnexpectedFirstChunkSize;
    if (next_offset >= r.encoded_len - 1) return error.ChunkLayoutMismatch;
    if (next_offset >= r.encoded.len or r.encoded[next_offset] != 0x80) return error.UnexpectedEndMarker;
}

fn dictionaryCap(r: *Runner) !void {
    const candidates = [_]u64{ 4096, @as(u64, 1) << 30, (@as(u64, 1) << 30) + 1 };
    const expected = [_]u32{ abi.Status.ok, abi.Status.insufficient_capacity, abi.Status.invalid_call };
    const input = "dictionary cap";
    for (candidates, 0..) |candidate, index| {
        const dictionary = [_]steps.Option{if (abi.isIdEqual(r.profile_id, harness.ids.xz))
            steps.scalarOption(harness.param_family_xz, 4, candidate)
        else
            steps.scalarOption(harness.param_family_lzma, harness.lzma_dictionary, candidate)};
        _ = steps.query(r, .{ .extra = &dictionary }, typed.verb.encode, input);
        try harness.requireStatus(r, expected[index]);
    }
}

fn setupCap(r: *Runner, profile_id: harness.Id) void {
    r.profile_id = profile_id;
}

pub fn runLzmaCap(r: *Runner) anyerror!void {
    setupCap(r, harness.ids.lzma);
    try dictionaryCap(r);
}

pub fn runLzma2Cap(r: *Runner) anyerror!void {
    if (harness.leafVendorSkip(r, "the vendor lzma2 encoder floors the dictionary at 1 MiB; this scenario requests 4 KiB.")) return;
    setupCap(r, harness.ids.lzma2);
    try dictionaryCap(r);
}

pub fn runXzCap(r: *Runner) anyerror!void {
    setupCap(r, harness.ids.xz);
    try dictionaryCap(r);
}

pub fn runOversizeRestore(r: *Runner) anyerror!void {
    if (harness.leafVendorSkip(r, "the vendor lzma2 encoder's chunk layout is the vendor library's, not the first-party greedy estimate.")) return;
    var input: [65536 + 77312]u8 = undefined;
    var state: u64 = 0x12345678;
    for (0..65536) |i| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        input[i] = @truncate(state >> 32);
    }
    state = 0x5eed1234 + 77312 * 4 + 11;
    for (0..77312) |i| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        input[65536 + i] = if (((i / 2048) & 1) == 0) 'a' + @as(u8, @truncate(state % 26)) else @truncate(state >> 32);
    }
    setupLzma(r, harness.ids.lzma2, 1 << 23);
    r.input = &input;
    try steps.tQueryWrite(&lzmaParams, r);
    try steps.tWriteSpan(&lzmaParams, r);
    try steps.tQueryRead(&lzmaParams, r);
    try steps.tReadSpan(&lzmaParams, r);
    var pos: usize = 0;
    var restored = false;
    while (true) {
        const control = r.encoded[pos];
        if (control == 0x00) break;
        if (control >= 0x80) {
            const pack = ((@as(usize, r.encoded[pos + 3]) << 8) | r.encoded[pos + 4]) + 1;
            pos += (if (control >= 0xC0) @as(usize, 6) else 5) + pack;
        } else {
            const unpack = ((@as(usize, r.encoded[pos + 1]) << 8) | r.encoded[pos + 2]) + 1;
            if (control == 0x01 and pos != 0) return error.UnexpectedMidstreamReset;
            if (control == 0x02 and unpack >= 8192) restored = true;
            pos += 3 + unpack;
        }
    }
    if (pos + 1 != r.encoded_len) return error.ChunkLayoutMismatch;
    if (!restored) return error.ExpectedOversizeRestore;
}

pub fn runCopyFloor(r: *Runner) anyerror!void {
    if (harness.leafVendorSkip(r, "the vendor lzma2 encoder floors the dictionary at 1 MiB; this scenario requests 4 KiB.")) return;
    var input: [48 << 10]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0xc09f10);
    prng.fill(&input);
    setupLzma(r, harness.ids.lzma2, 4096);
    r.input = &input;
    try steps.tQueryWrite(&lzmaParams, r);
    try steps.tWriteSpan(&lzmaParams, r);
    try steps.tQueryRead(&lzmaParams, r);
    try steps.tReadSpan(&lzmaParams, r);
    var pos: usize = 0;
    var chunks: usize = 0;
    while (true) {
        const control = r.encoded[pos];
        if (control == 0x00) break;
        if (control >= 0x80) return error.UnexpectedCompressedChunk;
        if (control != (if (pos == 0) @as(u8, 0x01) else 0x02)) return error.UnexpectedChunkControl;
        const unpack = ((@as(usize, r.encoded[pos + 1]) << 8) | r.encoded[pos + 2]) + 1;
        pos += 3 + unpack;
        chunks += 1;
    }
    if (pos + 1 != r.encoded_len) return error.ChunkLayoutMismatch;
    if (chunks == 0) return error.UnexpectedChunkControl;
}

const midstream_reset_pack = [_]u8{ 0x00, 0x00, 0x02, 0x0f, 0x57, 0x00, 0xc2, 0x48, 0xf8, 0xb2, 0xf1, 0x19, 0x52, 0xc8, 0x9a, 0xd6, 0x54, 0xb6, 0xa1, 0xd4, 0xe6, 0x05, 0x40, 0x9c, 0xd4, 0x50, 0xfa, 0x32, 0x00, 0x00 };

pub fn runMidstreamReset(r: *Runner) anyerror!void {
    var plain: [196]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(7);
    prng.fill(plain[0..32]);
    for (plain[32..96], 32..) |*b, i| b.* = @intCast((i * 5 + 1) % 31);
    for (plain[96..196], 0..) |*b, i| b.* = @intCast((i * 7) % 23);
    var stream: [256]u8 = undefined;
    var n: usize = 0;
    stream[n] = 0x01;
    stream[n + 1] = 0;
    stream[n + 2] = 31;
    n += 3;
    @memcpy(stream[n..][0..32], plain[0..32]);
    n += 32;
    stream[n] = 0x01;
    stream[n + 1] = 0;
    stream[n + 2] = 63;
    n += 3;
    @memcpy(stream[n..][0..64], plain[32..96]);
    n += 64;
    const pack_len = midstream_reset_pack.len;
    stream[n] = 0xE0;
    stream[n + 1] = 0;
    stream[n + 2] = 99;
    stream[n + 3] = 0;
    stream[n + 4] = pack_len - 1;
    stream[n + 5] = 0x5d;
    n += 6;
    @memcpy(stream[n..][0..pack_len], &midstream_reset_pack);
    n += pack_len;
    stream[n] = 0x00;
    n += 1;
    r.input = &plain;
    @memcpy(r.encoded[0..n], stream[0..n]);
    r.encoded_len = n;
    setupLzma(r, harness.ids.lzma2, 1 << 20);
    try steps.tQueryRead(&lzmaParams, r);
    try steps.tReadSpan(&lzmaParams, r);
}

pub fn runMixedChunks(r: *Runner) anyerror!void {
    var input: [(64 << 10) + (2 << 20)]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x5eed);
    prng.fill(input[0..(64 << 10)]);
    const pattern = "the quick brown fox jumps over the lazy dog 0123456789";
    for (input[(64 << 10)..], (64 << 10)..) |*byte, i| byte.* = pattern[i % pattern.len];
    setupLzma(r, harness.ids.lzma2, 1 << 20);
    r.input = &input;
    try steps.tQueryWrite(&lzmaParams, r);
    try steps.tWriteSpan(&lzmaParams, r);
    try steps.tQueryRead(&lzmaParams, r);
    try steps.tReadSpan(&lzmaParams, r);
    var pos: usize = 0;
    var first_compressed: ?u8 = null;
    while (true) {
        const control = r.encoded[pos];
        if (control == 0x00) break;
        if (control >= 0x80) {
            const pack: usize = ((@as(usize, r.encoded[pos + 3]) << 8) | r.encoded[pos + 4]) + 1;
            if (first_compressed == null) first_compressed = control & 0xE0;
            pos += (if (control >= 0xC0) @as(usize, 6) else 5) + pack;
        } else {
            const unpack: usize = ((@as(usize, r.encoded[pos + 1]) << 8) | r.encoded[pos + 2]) + 1;
            if (pos == 0) {
                if (control != 0x01) return error.UnexpectedChunkControl;
            } else if (control != 0x02) return error.UnexpectedChunkControl;
            pos += 3 + unpack;
        }
    }
    const fc = first_compressed orelse return error.UnexpectedChunkControl;
    if (fc != 0xC0 and fc != 0xE0) return error.UnexpectedChunkControl;
}

const lzma_alone_header_size = 13;

fn lzmaAloneEncode(r: *Runner, input: []const u8, declared_size: ?usize, out: []u8) !usize {
    const dict: u64 = @max(input.len, 4096);
    const saved_profile = r.profile_id;
    const saved_dictionary = r.lzma_dictionary;
    const saved_match_finder = r.lzma_match_finder;
    defer {
        r.profile_id = saved_profile;
        r.lzma_dictionary = saved_dictionary;
        r.lzma_match_finder = saved_match_finder;
    }
    r.profile_id = harness.ids.lzma;
    r.lzma_dictionary = dict;
    r.lzma_match_finder = null;
    const payload_buf = out[lzma_alone_header_size..];
    _ = steps.write(r, .{ .params = &lzmaParams }, input, payload_buf);
    try harness.requireStatus(r, abi.Status.ok);
    const payload_len: usize = @intCast(r.response.byte_length);
    out[0] = 0x5d;
    std.mem.writeInt(u32, out[1..5], @intCast(dict), .little);
    const size = declared_size orelse std.math.maxInt(u64);
    std.mem.writeInt(u64, out[5..13], size, .little);
    return lzma_alone_header_size + payload_len;
}

fn lzmaAloneEncodeSized(r: *Runner, input: []const u8, out: []u8) !usize {
    _ = steps.write(r, .{ .params = &lzmaParams }, input, out);
    try harness.requireStatus(r, abi.Status.ok);
    return @intCast(r.response.byte_length);
}

fn declaredCase(comptime input: []const u8, comptime declared_delta: i32, comptime sized: bool, comptime sink_extra: usize, comptime query_first: bool, comptime expect_invalid: bool) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            if (harness.leafVendorSkip(r, "the lzma-file decoder binds the raw lzma leaf, which the vendor leaf implementation does not serve.")) return;
            const declared: usize = @intCast(@as(i32, @intCast(input.len)) + declared_delta);
            var encoded: [512]u8 = undefined;
            var output: [declared + sink_extra]u8 = undefined;
            setupLzma(r, harness.ids.lzma_file, 4096);
            const encoded_len = if (sized) try lzmaAloneEncodeSized(r, input, &encoded) else try lzmaAloneEncode(r, input, declared, &encoded);
            if (query_first) {
                _ = steps.query(r, .{}, typed.verb.decode, encoded[0..encoded_len]);
                try harness.requireStatus(r, abi.Status.ok);
                if (r.response.byte_length != input.len) return error.DeclaredQueryLength;
                try steps.readOk(r, .{}, encoded[0..encoded_len], &output);
                if (r.response.byte_length != input.len or !std.mem.eql(u8, &output, input)) {
                    return error.DeclaredReadMismatch;
                }
                return;
            }
            @memset(&output, 0xa5);
            _ = steps.read(r, .{ .params = &lzmaParams }, encoded[0..encoded_len], &output);
            if (expect_invalid) {
                try harness.requireStatus(r, abi.Status.invalid_data);
                if (declared_delta > 0) {
                    if (!std.mem.eql(u8, output[0..input.len], input)) return error.DeclaredPrefixMismatch;
                    if (!harness.allBytesEqual(output[input.len..declared], 0xa5)) return error.DeclaredTailChanged;
                } else {
                    if (!std.mem.eql(u8, &output, input[0..declared])) return error.DeclaredPrefixMismatch;
                }
                return;
            }
            try harness.requireStatus(r, abi.Status.ok);
            if (r.response.byte_length != declared) return error.DeclaredByteLengthMismatch;
            if (!std.mem.eql(u8, output[0..declared], input[0..declared])) return error.DeclaredReadMismatch;
            if (sink_extra > 0 and !harness.allBytesEqual(output[declared..], 0xa5)) return error.DeclaredTailChanged;
        }
    }.run;
}

const CountingSource = struct {
    data: []const u8,
    offset: usize = 0,
    size_calls: usize = 0,
    read_calls: usize = 0,
    rewind_calls: usize = 0,
    declared: usize = 0,
    sized: bool = false,
};

fn countingRead(userdata: ?*anyopaque, out: ?*anyopaque, capacity: u64, length: *u64, state: *typed.State, fault: *typed.Fault) callconv(.c) typed.records.Status {
    const ctx: *CountingSource = @ptrCast(@alignCast(userdata orelse return typed.machine_status.fail));
    fault.* = typed.emptyFault();
    ctx.read_calls += 1;
    const cap: usize = @intCast(capacity);
    const remaining = ctx.data.len - ctx.offset;
    const n = @min(cap, remaining);
    if (n > 0) {
        const dst: [*]u8 = @ptrCast(out orelse return typed.machine_status.fail);
        @memcpy(dst[0..n], ctx.data[ctx.offset .. ctx.offset + n]);
    }
    ctx.offset += n;
    length.* = n;
    state.* = if (ctx.offset >= ctx.data.len) typed.state.end else typed.state.more;
    return typed.machine_status.ok;
}

fn countingSize(userdata: ?*anyopaque, bytes: *u64, fault: *typed.Fault) callconv(.c) typed.records.Status {
    const ctx: *CountingSource = @ptrCast(@alignCast(userdata orelse return typed.machine_status.fail));
    fault.* = typed.emptyFault();
    if (!ctx.sized) {
        ctx.sized = true;
        ctx.size_calls += 1;
        ctx.declared = ctx.data.len;
    }
    bytes.* = ctx.declared;
    return typed.machine_status.ok;
}

fn countingSeek(userdata: ?*anyopaque, offset: i64, origin: u32, position: *u64, fault: *typed.Fault) callconv(.c) typed.records.Status {
    const ctx: *CountingSource = @ptrCast(@alignCast(userdata orelse return typed.machine_status.fail));
    fault.* = typed.emptyFault();
    const base: i128 = switch (origin) {
        0 => 0,
        1 => @intCast(ctx.offset),
        2 => @intCast(ctx.data.len),
        else => return typed.machine_status.fail,
    };
    const target = base + offset;
    if (target < 0 or target > ctx.data.len) return typed.machine_status.fail;
    if (origin == 2) ctx.rewind_calls += 1;
    ctx.offset = @intCast(target);
    position.* = @intCast(target);
    return typed.machine_status.ok;
}

fn readFromCountingSource(r: *Runner, ctx: *CountingSource, encoded: []const u8, output: []u8) !void {
    var sink = typed.Sink.staged(r.gpa, output);
    defer sink.deinit();
    const source_stream = typed.customReadStream(ctx, countingRead, countingSeek, countingSize);
    const sink_stream = sink.stream();
    var plan = typed.profilePlan(r.profile_id, typed.verb.decode, &source_stream, &sink_stream, .{}) orelse return error.SourceOnceProfile;
    var session = typed.Session.init(&plan);
    var status = session.probe();
    if (status != abi.Status.ok) {
        r.status = status;
        r.fault = session.fault;
        r.resolution = session.resolution;
        return;
    }
    if (session.resolution.prefix_needed > 0) {
        const take = @min(@as(usize, @intCast(session.resolution.prefix_needed)), encoded.len);
        plan.prefix = encoded.ptr;
        plan.prefix_len = take;
        ctx.offset = take;
        status = session.probe();
        if (status != abi.Status.ok) {
            r.status = status;
            r.fault = session.fault;
            r.resolution = session.resolution;
            return;
        }
    }
    var storage_len: usize = @intCast(session.resolution.storage_size);
    if (storage_len == 0) storage_len = 1;
    var storage: []u8 = &.{};
    var attempts: usize = 0;
    while (attempts < 3) : (attempts += 1) {
        storage = try r.gpa.alloc(u8, storage_len + 16);
        const offset = std.mem.alignForward(usize, @intFromPtr(storage.ptr), 16) - @intFromPtr(storage.ptr);
        const aligned = storage[offset..][0..storage_len];
        status = session.open(aligned);
        if (status == abi.Status.insufficient_capacity and session.fault.cause == typed.cause.capacity and session.fault.required > storage_len) {
            r.gpa.free(storage);
            storage_len = @intCast(session.fault.required);
            ctx.offset = 0;
            if (plan.prefix_len > 0) ctx.offset = plan.prefix_len;
            session = typed.Session.init(&plan);
            status = session.probe();
            if (status != abi.Status.ok) break;
            continue;
        }
        break;
    }
    defer if (storage.len != 0) r.gpa.free(storage);
    if (status == abi.Status.ok) {
        while (true) {
            status = session.advance(typed.op.run);
            if (status != abi.Status.ok or session.progress.state == typed.state.end) break;
        }
    }
    if (status == abi.Status.ok) {
        const produced: usize = @intCast(session.produced);
        r.response.byte_length = produced;
        const published = sink.publish();
        if (published != abi.Status.ok) status = published;
    }
    r.status = status;
    r.fault = session.fault;
    r.resolution = session.resolution;
    r.progress = session.progress;
    if (session.handle != null) _ = session.close();
}

fn runLzmaFileSourceOnce(r: *Runner) !void {
    if (harness.leafVendorSkip(r, "the lzma-file decoder binds the raw lzma leaf, which the vendor leaf implementation does not serve.")) return;
    const input = "callback source consumed exactly once";
    var encoded: [512]u8 = undefined;
    setupLzma(r, harness.ids.lzma_file, 4096);
    const encoded_len = try lzmaAloneEncodeSized(r, input, &encoded);
    var output: [input.len]u8 = undefined;
    var ctx = CountingSource{ .data = encoded[0..encoded_len] };
    try readFromCountingSource(r, &ctx, encoded[0..encoded_len], &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len or !std.mem.eql(u8, &output, input)) {
        return error.SourceOnceMismatch;
    }
    if (ctx.size_calls != 1 or ctx.read_calls < 1 or ctx.rewind_calls != 0) {
        return error.SourceOnceCount;
    }
}

fn runLzmaFileMarkerMode(r: *Runner) !void {
    if (harness.leafVendorSkip(r, "the lzma-file decoder binds the raw lzma leaf, which the vendor leaf implementation does not serve.")) return;
    const input = "marker-mode lzma-alone two-pass route";
    var encoded: [512]u8 = undefined;
    setupLzma(r, harness.ids.lzma_file, 4096);
    const encoded_len = try lzmaAloneEncode(r, input, null, &encoded);
    _ = steps.query(r, .{}, typed.verb.decode, encoded[0..encoded_len]);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len) return error.MarkerQueryLength;
    var output: [input.len]u8 = undefined;
    _ = steps.read(r, .{}, encoded[0..encoded_len], &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len or !std.mem.eql(u8, &output, input)) {
        return error.MarkerDirectMismatch;
    }
    var callback_output: [input.len]u8 = undefined;
    var callback_source = typed.Source.span(encoded[0..encoded_len]);
    var callback_sink = typed.Sink.staged(r.gpa, &callback_output);
    defer callback_sink.deinit();
    _ = steps.transfer(r, .{}, typed.verb.decode, &callback_source, &callback_sink);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len or !std.mem.eql(u8, &callback_output, input)) {
        return error.MarkerCallbackMismatch;
    }
    var small: [1]u8 = undefined;
    try steps.reject(r, .{}, typed.verb.decode, encoded[0..encoded_len], &small, abi.Status.insufficient_capacity);
}

fn runLzma2Empty(r: *Runner) !void {
    setupLzma(r, harness.ids.lzma2, 4096);
    const stream = [_]u8{0x00};
    _ = steps.query(r, .{ .params = &lzmaParams }, typed.verb.decode, &stream);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 0) return error.EmptyQueryLength;
    var empty_output: [0]u8 = .{};
    _ = steps.read(r, .{ .params = &lzmaParams }, &stream, &empty_output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 0) return error.EmptyReadLength;
}

fn runLzma2TrailingGarbage(r: *Runner) !void {
    if (harness.leafVendorSkip(r, "the vendor lzma2 encoder floors the dictionary at 1 MiB; this scenario requests 4 KiB.")) return;
    const input = "trailing garbage after control_end";
    setupLzma(r, harness.ids.lzma2, 4096);
    r.input = input;
    try steps.tQueryWrite(&lzmaParams, r);
    try steps.tWriteSpan(&lzmaParams, r);
    var stream: [512]u8 = undefined;
    @memcpy(stream[0..r.encoded_len], r.encoded[0..r.encoded_len]);
    stream[r.encoded_len] = 0xde;
    stream[r.encoded_len + 1] = 0xad;
    const stream_len = r.encoded_len + 2;
    _ = steps.query(r, .{ .params = &lzmaParams }, typed.verb.decode, stream[0..stream_len]);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len) return error.TrailingQueryLength;
    var output: [input.len]u8 = undefined;
    _ = steps.read(r, .{ .params = &lzmaParams }, stream[0..stream_len], &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len or !std.mem.eql(u8, &output, input)) {
        return error.TrailingReadMismatch;
    }
}

fn runLzma2SingleByte(r: *Runner) !void {
    setupLzma(r, harness.ids.lzma2, 4096);
    const stream = [_]u8{ 0x01, 0x00, 0x00, 'X', 0x00 };
    var output: [1]u8 = undefined;
    _ = steps.read(r, .{ .params = &lzmaParams }, &stream, &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 1 or output[0] != 'X') return error.SingleByteMismatch;
}

fn runLzma2PackBounds(r: *Runner) !void {
    if (harness.leafVendorSkip(r, "the vendor lzma2 encoder floors the dictionary at 1 MiB; this scenario requests 4 KiB.")) return;
    var input: [512]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &input);
    setupLzma(r, harness.ids.lzma2, 4096);
    r.input = &input;
    try steps.tQueryWrite(&lzmaParams, r);
    try steps.tWriteSpan(&lzmaParams, r);
    var pos: usize = 0;
    while (true) {
        if (pos >= r.encoded_len) return error.BoundsWalkOverflow;
        const control = r.encoded[pos];
        if (control == 0x00) break;
        if (control & 0x80 != 0) {
            if (pos + 5 > r.encoded_len) return error.BoundsHeaderTruncated;
            const pack = ((@as(usize, r.encoded[pos + 3]) << 8) | r.encoded[pos + 4]) + 1;
            if (pack < 5 or pack > 65536) return error.BoundsPackSize;
            const header_len: usize = if (control >= 0xC0) 6 else 5;
            pos += header_len + pack;
        } else {
            if (pos + 3 > r.encoded_len) return error.BoundsCopyTruncated;
            const unpack = ((@as(usize, r.encoded[pos + 1]) << 8) | r.encoded[pos + 2]) + 1;
            if (unpack > 1 << 20) return error.BoundsUnpackSize;
            pos += 3 + unpack;
        }
    }
    if (pos + 1 != r.encoded_len) return error.BoundsLayoutMismatch;
}

fn runLzma2BadPackSize(r: *Runner) !void {
    setupLzma(r, harness.ids.lzma2, 4096);
    const stream = [_]u8{ 0xC0, 0x00, 0x00, 0x00, 0x02, 0x5d };
    var output: [16]u8 = undefined;
    try steps.reject(r, .{ .params = &lzmaParams }, typed.verb.decode, &stream, &output, abi.Status.invalid_data);
}

fn runLzma2TruncatedHeader(r: *Runner) !void {
    setupLzma(r, harness.ids.lzma2, 4096);
    const stream = [_]u8{ 0xC0, 0x00 };
    var output: [16]u8 = undefined;
    try steps.reject(r, .{ .params = &lzmaParams }, typed.verb.decode, &stream, &output, abi.Status.invalid_data);
}

fn runLzma2CorruptPayload(r: *Runner) !void {
    if (harness.leafVendorSkip(r, "the vendor lzma2 encoder floors the dictionary at 1 MiB; this scenario requests 4 KiB.")) return;
    var input: [48]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &input);
    setupLzma(r, harness.ids.lzma2, 4096);
    r.input = &input;
    try steps.tQueryWrite(&lzmaParams, r);
    try steps.tWriteSpan(&lzmaParams, r);
    var pos: usize = 0;
    while (true) {
        if (pos >= r.encoded_len) return error.CorruptNoCompressedChunk;
        const control = r.encoded[pos];
        if (control == 0x00) return error.CorruptNoCompressedChunk;
        if (control & 0x80 != 0) break;
        const unpack = ((@as(usize, r.encoded[pos + 1]) << 8) | r.encoded[pos + 2]) + 1;
        pos += 3 + unpack;
    }
    const header_len: usize = if (r.encoded[pos] >= 0xC0) 6 else 5;
    if (r.encoded_len <= pos + header_len) return error.CorruptNoCompressedChunk;
    r.encoded[pos + header_len] ^= 0xff;
    var output: [48]u8 = undefined;
    @memset(&output, 0xa5);
    _ = steps.read(r, .{ .params = &lzmaParams }, r.encoded[0..r.encoded_len], &output);
    if (r.status == abi.Status.ok) return error.CorruptPayloadAccepted;
}

const Timespec = extern struct { sec: c_long, nsec: c_long };
extern "c" fn clock_gettime(clk_id: c_int, tp: *Timespec) c_int;
const CLOCK_REALTIME = 0;

fn nowNs() u64 {
    var ts: Timespec = undefined;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn scanSize(input: []const u8) !?usize {
    const control_end_byte: u8 = 0x00;
    const control_copy_reset_dic: u8 = 0x01;
    const control_copy: u8 = 0x02;
    const control_lzma_new_props: u8 = 0xC0;
    const control_lzma_new_props_reset_dic: u8 = 0xE0;
    const max_pack_size = 1 << 16;
    const chunk_max_unpacked_local = 1 << 20;
    var pos: usize = 0;
    var total: usize = 0;
    var need_properties = true;
    var need_dictionary_reset = true;
    while (pos < input.len) {
        const control = input[pos];
        pos += 1;
        if (control == control_end_byte) return total;
        if (control >= control_lzma_new_props_reset_dic or control == control_copy_reset_dic) {
            need_properties = true;
            need_dictionary_reset = true;
        } else if (need_dictionary_reset) {
            return error.DataException;
        }
        if (control & 0x80 != 0) {
            if (pos + 2 > input.len) return error.DataException;
            const unpack_size = (((@as(usize, control & 0x0F) << 16) | (@as(usize, input[pos]) << 8) | input[pos + 1]) + 1);
            pos += 2;
            if (pos + 2 > input.len) return error.DataException;
            const pack_size = ((@as(usize, input[pos]) << 8) | input[pos + 1]) + 1;
            pos += 2;
            if (unpack_size > chunk_max_unpacked_local or pack_size < 5 or pack_size > max_pack_size) return error.DataException;
            if (control >= control_lzma_new_props) {
                if (pos >= input.len) return error.DataException;
                pos += 1;
                need_properties = false;
                if (control >= control_lzma_new_props_reset_dic) need_dictionary_reset = false;
            } else {
                if (need_properties) return error.DataException;
            }
            pos += pack_size;
            if (pos > input.len) return error.DataException;
            total = std.math.add(usize, total, unpack_size) catch return error.ResourceException;
        } else {
            if (control != control_copy_reset_dic and control != control_copy) return error.DataException;
            if (pos + 2 > input.len) return error.DataException;
            const unpack_size = ((@as(usize, input[pos]) << 8) | input[pos + 1]) + 1;
            pos += 2;
            if (unpack_size > chunk_max_unpacked_local) return error.DataException;
            if (need_dictionary_reset) need_dictionary_reset = false;
            pos += unpack_size;
            if (pos > input.len) return error.DataException;
            total = std.math.add(usize, total, unpack_size) catch return error.ResourceException;
        }
    }
    return error.DataException;
}

pub fn runScanTiming(r: *Runner) !void {
    const input_len = 4 << 20;
    const chunk_size = 1 << 16;
    const chunks = input_len / chunk_size;
    const stream_len = chunks * (3 + chunk_size) + 1;
    const stream = try r.gpa.alloc(u8, stream_len);
    defer r.gpa.free(stream);
    var pos: usize = 0;
    for (0..chunks) |i| {
        stream[pos] = if (i == 0) 0x01 else 0x02;
        pos += 1;
        const size_minus_1 = chunk_size - 1;
        stream[pos] = @truncate(size_minus_1 >> 8);
        stream[pos + 1] = @truncate(size_minus_1);
        pos += 2;
        const base = i * chunk_size;
        for (0..chunk_size) |j| stream[pos + j] = @truncate((base + j) & 0xff);
        pos += chunk_size;
    }
    stream[pos] = 0x00;
    setupLzma(r, harness.ids.lzma2, 4096);
    const scan_size = try scanSize(stream[0..stream_len]);
    if (scan_size != input_len) return error.ScanSizeMismatch;
    const iterations: usize = 1000;
    const scan_start = nowNs();
    for (0..iterations) |_| _ = try scanSize(stream[0..stream_len]);
    const scan_end = nowNs();
    const scan_total_ns: u64 = @intCast(scan_end - scan_start);
    const scan_ns = scan_total_ns / iterations;
    const decode_start = nowNs();
    _ = steps.read(r, .{ .params = &lzmaParams }, stream[0..stream_len], r.output[0..input_len]);
    const decode_end = nowNs();
    try harness.requireStatus(r, abi.Status.ok);
    const decode_ns: u64 = @intCast(decode_end - decode_start);
    if (r.response.byte_length != input_len) return error.ScanDecodeLength;
    for (0..input_len) |i| {
        if (r.output[i] != @as(u8, @truncate(i & 0xff))) return error.ScanDecodeMismatch;
    }
    const scan_ms = @as(f64, @floatFromInt(scan_ns)) / 1.0e6;
    const decode_ms = @as(f64, @floatFromInt(decode_ns)) / 1.0e6;
    std.debug.print("scanSize timing: input_len={d} iterations={d} scan_per_call_ns={d} ({d:.3} ms) decode_ns={d} ({d:.3} ms) fraction={d:.4}%.\n", .{
        input_len,
        iterations,
        scan_ns,
        scan_ms,
        decode_ns,
        decode_ms,
        @as(f64, @floatFromInt(scan_ns)) * 100.0 / @as(f64, @floatFromInt(decode_ns)),
    });
}

const lzma_base: harness.Plan = .{ .label = "", .run = undefined, .workspace_size = undefined, .output_size = 256, .encoded_size = 256 };

pub const scenarios = harness.scenarios(
    "lzma",
    harness.planRows(lzma_base, &.{
        .{ .label = "lzma roundtrip", .run = runLzma, .workspace_size = 1310720 },
        .{ .label = "lzma file", .run = runLzmaFile, .workspace_size = 1310720 },
        .{ .label = "lzma2 roundtrip", .run = runLzma2, .workspace_size = 3670016 },
        .{ .label = "lzma large dictionary", .run = runLzmaLarge, .workspace_size = 680 * 1024 * 1024, .output_size = 1 << 20, .encoded_size = (1 << 20) + 65536 },
    }),
    &.{
        .{ .name = "lzma file declared equal", .run = declaredCase("equal-size declared-size lzma-alone path", 0, true, 0, true, false), .workspace_size = 1310720, .output_size = 256, .encoded_size = 512 },
        .{ .name = "lzma file declared equal marker", .run = declaredCase("declared size with redundant end marker payload", 0, false, 0, false, false), .workspace_size = 1310720, .output_size = 256, .encoded_size = 512 },
        .{ .name = "lzma file declared greater", .run = declaredCase("declared greater than actual decoded count pattern", 100, false, 0, false, true), .workspace_size = 1310720, .output_size = 256, .encoded_size = 512 },
        .{ .name = "lzma file declared sink larger", .run = declaredCase("declared count is published with a larger sink", 0, true, 64, false, false), .workspace_size = 1310720, .output_size = 256, .encoded_size = 512 },
        .{ .name = "lzma file declared less", .run = declaredCase("declared less than actual decoded count pattern", -1, false, 0, false, true), .workspace_size = 1310720, .output_size = 256, .encoded_size = 512 },
        .{ .name = "lzma file source once", .run = runLzmaFileSourceOnce, .workspace_size = 1310720, .output_size = 256, .encoded_size = 512 },
        .{ .name = "lzma file marker mode", .run = runLzmaFileMarkerMode, .workspace_size = 1310720, .output_size = 256, .encoded_size = 512 },
        .{ .name = "lzma2 empty", .run = runLzma2Empty, .workspace_size = 3670016, .output_size = 16, .encoded_size = 64 },
        .{ .name = "lzma2 trailing garbage", .run = runLzma2TrailingGarbage, .workspace_size = 3670016, .output_size = 256, .encoded_size = 512 },
        .{ .name = "lzma2 single byte", .run = runLzma2SingleByte, .workspace_size = 3670016, .output_size = 16, .encoded_size = 16 },
        .{ .name = "lzma2 pack bounds", .run = runLzma2PackBounds, .workspace_size = 3670016, .output_size = 512, .encoded_size = 1024 },
        .{ .name = "lzma2 bad pack size", .run = runLzma2BadPackSize, .workspace_size = 3670016, .output_size = 16, .encoded_size = 16 },
        .{ .name = "lzma2 truncated header", .run = runLzma2TruncatedHeader, .workspace_size = 3670016, .output_size = 16, .encoded_size = 16 },
        .{ .name = "lzma2 corrupt payload", .run = runLzma2CorruptPayload, .workspace_size = 3670016, .output_size = 48, .encoded_size = 512 },
        .{ .name = "lzma2 incompressible", .run = runIncompressible, .workspace_size = 3 * 1024 * 1024, .output_size = 1 << 20, .encoded_size = (1 << 20) + 4096 },
        .{ .name = "lzma2 multichunk", .run = runMultichunk, .workspace_size = 8 * 1024 * 1024, .output_size = (1 << 21) + 1024, .encoded_size = 65536 },
        .{ .name = "lzma2 midstream reset", .run = runMidstreamReset, .workspace_size = 3670016, .output_size = 4096, .encoded_size = 1024 },
        .{ .name = "lzma2 mixed chunks", .run = runMixedChunks, .workspace_size = 48 * 1024 * 1024, .output_size = (64 << 10) + (2 << 20), .encoded_size = (1 << 20) + 4096 },
        .{ .name = "lzma2 copy floor", .run = runCopyFloor, .workspace_size = 3 * 1024 * 1024, .output_size = 48 << 10, .encoded_size = (48 << 10) + 2048 },
        .{ .name = "lzma2 oversize restore", .run = runOversizeRestore, .workspace_size = 240 * 1024 * 1024, .output_size = 142848 + 16, .encoded_size = 142848 + 4096 },
        .{ .name = "lzma dictionary cap provisional", .run = runLzmaCap, .workspace_size = 1310720, .output_size = 16, .encoded_size = 256 },
        .{ .name = "lzma2 dictionary cap provisional", .run = runLzma2Cap, .workspace_size = 3670016, .output_size = 16, .encoded_size = 256 },
        .{ .name = "xz dictionary cap confirmed", .run = runXzCap, .workspace_size = 8 * 1024 * 1024, .output_size = 16, .encoded_size = 256 },
        .{ .name = "lzma2 scan timing", .run = runScanTiming, .workspace_size = 4 * 1024 * 1024, .output_size = 4 << 20, .encoded_size = 64 },
        .{ .name = "lzma2 one mebibyte dictionary roundtrip", .run = runLzma2VendorDictionary, .workspace_size = 64 * 1024 * 1024, .output_size = 256, .encoded_size = 4096 },
        .{ .name = "lzma2 copy trailing garbage", .run = runLzma2CopyTrailing, .workspace_size = 8 * 1024 * 1024, .output_size = 16, .encoded_size = 64 },
        .{ .name = "lzma2 copy small sink", .run = runLzma2CapacitySmallSink, .workspace_size = 8 * 1024 * 1024, .output_size = 16, .encoded_size = 64 },
    },
);

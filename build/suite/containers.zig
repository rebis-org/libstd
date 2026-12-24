const std = @import("std");

const checksum = @import("substrate").primitive.checksum;

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");
const steps = @import("steps.zig");
const typed = @import("typed.zig");

const Runner = harness.Runner;

fn setupContainer(r: *Runner, profile_id: harness.Id) void {
    r.profile_id = profile_id;
    r.input = r.corpus_buffer[0..32];
    r.sink_accept = 3;
    r.write_exact = true;
    r.invalid_status = abi.Status.invalid_data;
    r.invalid = &.{0x06};
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
}

fn runZlib(r: *Runner) anyerror!void {
    setupContainer(r, harness.ids.zlib);
    try steps.roundtrip(&steps.tNoParams, r);
    try steps.writeLimitReject(&steps.tNoParams, r);
    if (!lib.zlibValid(r.encoded[0..r.encoded_len])) return error.ReferenceToolRejectedOutput;
    var fixture_input: [65536]u8 = undefined;
    var compressed: [131072]u8 = undefined;
    var decoded: [65536]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &fixture_input);
    try steps.oracleFixture(r, lib.zlibCompress, &fixture_input, &compressed, &decoded);
    r.encoded[r.encoded_len - 1] ^= 0xff;
    try steps.reject(r, .{}, typed.verb.decode, r.encoded[0..r.encoded_len], r.output, abi.Status.integrity_failure);
}

fn runLz4(r: *Runner) anyerror!void {
    setupContainer(r, harness.ids.lz4);
    try steps.roundtrip(&steps.tNoParams, r);
    if (!lib.lz4Valid(r.encoded[0..r.encoded_len])) return error.ReferenceToolRejectedOutput;
    var fixture_input: [65536]u8 = undefined;
    var compressed: [131072]u8 = undefined;
    var decoded: [65536]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &fixture_input);
    try steps.oracleFixture(r, lib.lz4Compress, &fixture_input, &compressed, &decoded);
    r.encoded[r.encoded_len - 1] ^= 0xff;
    try steps.reject(r, .{}, typed.verb.decode, r.encoded[0..r.encoded_len], r.output, abi.Status.integrity_failure);
}

fn hcParams(_: *Runner, out: *[steps.max_extra]steps.Option) usize {
    out[0] = steps.scalarOption(harness.param_family_lz4, harness.lz4_search_depth, 256);
    return 1;
}

fn runLz4Hc(r: *Runner) anyerror!void {
    setupContainer(r, harness.ids.lz4);
    try steps.roundtrip(&hcParams, r);
    if (!lib.lz4Valid(r.encoded[0..r.encoded_len])) return error.ReferenceToolRejectedOutput;
}

fn runZstdSeekable(r: *Runner) anyerror!void {
    setupContainer(r, harness.ids.zstd_seekable);
    try steps.roundtrip(&steps.tNoParams, r);
    if (!lib.zstdValid(r.encoded[0..r.encoded_len])) return error.ReferenceToolRejectedOutput;
    if ((r.encoded[r.encoded_len - 5] & 0x80) == 0) return error.SeekableChecksumsMissing;
    r.encoded[r.encoded_len - 1] ^= 0xff;
    try steps.reject(r, .{}, typed.verb.decode, r.encoded[0..r.encoded_len], r.output, abi.Status.invalid_data);
}

var zdict_sample_data: [8 * 2048]u8 = undefined;

fn runZdict(r: *Runner) anyerror!void {
    r.profile_id = harness.ids.zdict;
    const phrases = [_][]const u8{
        "the quick brown fox jumps over the lazy dog and runs through the forest. ",
        "pack my box with five dozen liquor jugs then seal the box with tape. ",
        "how vexingly quick daft zebras jump over the lazy dogs in the meadow. ",
    };
    for (&zdict_sample_data, 0..) |*byte, i| {
        const phrase = phrases[(i / 128) % phrases.len];
        byte.* = phrase[i % phrase.len];
    }
    const sample_size = 2048;
    const sample_options = [_]steps.Option{steps.scalarOption(harness.param_family_seekable, harness.zdict_sample_size, sample_size)};
    _ = steps.write(r, .{ .extra = &sample_options }, &zdict_sample_data, r.encoded);
    try harness.requireStatus(r, abi.Status.ok);
    const dictionary = r.encoded[0..@intCast(r.response.byte_length)];
    const dictionary_header_size = 28;
    if (dictionary.len <= dictionary_header_size or std.mem.readInt(u32, dictionary[0..4], .little) != 0xEC30A437) return error.DictionaryShapeInvalid;
    var content_out: [8 * 2048]u8 = undefined;
    _ = steps.read(r, .{}, dictionary, &content_out);
    try harness.requireStatus(r, abi.Status.ok);
    const content = content_out[0..r.response.byte_length];
    if (r.response.byte_length != dictionary.len - dictionary_header_size) return error.DictionaryShapeInvalid;
    var offset: usize = 0;
    while (offset + 50 <= content.len) : (offset += 50) {
        var found = false;
        var at: usize = 0;
        while (at + 50 <= zdict_sample_data.len) : (at += 1) {
            if (std.mem.eql(u8, content[offset..][0..50], zdict_sample_data[at..][0..50])) {
                found = true;
                break;
            }
        }
        if (!found) return error.DictionaryContentMismatch;
    }
    var second_training: [16 * 1024]u8 = undefined;
    const training_options = [_]steps.Option{
        steps.scalarOption(harness.param_family_seekable, harness.zdict_sample_size, sample_size),
        steps.scalarOption(harness.param_family_seekable, harness.zdict_dictionary_size, 512),
    };
    _ = steps.write(r, .{ .extra = &training_options }, &zdict_sample_data, &second_training);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != dictionary.len or !std.mem.eql(u8, second_training[0..r.response.byte_length], dictionary)) {
        return error.DictionaryTrainingNotDeterministic;
    }
    const input = zdict_sample_data[0..sample_size];

    if (harness.leafArmSkip(r, "the non-onprem leaf implementation cannot decode a preloaded zstd dictionary.")) return;

    var encoded_with_dict: [4096]u8 = undefined;
    const zstd_options = [_]steps.Option{
        steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 1 << 16),
        steps.bytesOption(harness.param_family_zstd, harness.zstd_dictionary, dictionary),
    };
    _ = steps.write(r, .{ .profile = harness.ids.zstd, .extra = &zstd_options }, input, &encoded_with_dict);
    try harness.requireStatus(r, abi.Status.ok);
    const encoded_len: usize = @intCast(r.response.byte_length);
    var decoded: [2048]u8 = undefined;
    const reference = lib.zstdDecompressUsingDict(encoded_with_dict[0..encoded_len], dictionary, &decoded);
    if (reference == null or reference.? != input.len or !std.mem.eql(u8, decoded[0..input.len], input)) {
        return error.ReferenceDecodeWithDictionaryMismatch;
    }

    var reference_encoded: [4096]u8 = undefined;
    const reference_len = lib.zstdCompressUsingDict(input, dictionary, &reference_encoded) orelse return error.ReferenceEncodeFailed;
    var ours_decoded: [2048]u8 = undefined;
    _ = steps.read(r, .{ .profile = harness.ids.zstd, .extra = &zstd_options }, reference_encoded[0..reference_len], &ours_decoded);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len or !std.mem.eql(u8, ours_decoded[0..input.len], input)) {
        return error.OurDecodeWithDictionaryMismatch;
    }
}

fn buildLz4OverfullFrame(out: []u8) !usize {
    if (out.len < 512) return error.Lz4FrameBufferTooSmall;
    std.mem.writeInt(u32, out[0..4], 0x184D2204, .little);
    const flags: u8 = 0x40 | 0x20 | 0x08;
    out[4] = flags;
    out[5] = 4 << 4;
    std.mem.writeInt(u64, out[6..14], 65536, .little);
    out[14] = @truncate(checksum.xxh32(out[4..14]) >> 8);
    var body: [300]u8 = undefined;
    var b: usize = 0;
    body[b] = (1 << 4) | 15;
    b += 1;
    body[b] = 'A';
    b += 1;
    std.mem.writeInt(u16, body[b..][0..2], 1, .little);
    b += 2;
    var rest: usize = 65536 - 19;
    while (rest >= 255) : (rest -= 255) {
        body[b] = 255;
        b += 1;
    }
    body[b] = @intCast(rest);
    b += 1;
    body[b] = 5 << 4;
    b += 1;
    @memset(body[b..][0..5], 'B');
    b += 5;
    var at: usize = 15;
    std.mem.writeInt(u32, out[at..][0..4], @intCast(b), .little);
    at += 4;
    @memcpy(out[at..][0..b], body[0..b]);
    at += b;
    std.mem.writeInt(u32, out[at..][0..4], 0, .little);
    at += 4;
    return at;
}

fn runLz4TooSmall(r: *Runner) anyerror!void {
    setupContainer(r, harness.ids.lz4);
    var frame: [512]u8 = undefined;
    const frame_len = try buildLz4OverfullFrame(&frame);
    var slice_out: [65536]u8 = undefined;
    @memset(&slice_out, 0xa5);
    const slice_status = steps.read(r, .{}, frame[0..frame_len], &slice_out);
    if (slice_status != abi.Status.invalid_data and slice_status != abi.Status.insufficient_capacity) return error.Lz4SliceCauseMismatch;
    if (!harness.allBytesEqual(&slice_out, 0xa5)) return error.Lz4SliceChangedOutput;
    var writer_out: [65536]u8 = undefined;
    @memset(&writer_out, 0xa5);
    var writer_source = typed.Source.span(frame[0..frame_len]);
    var writer_sink = typed.Sink.staged(r.gpa, &writer_out);
    defer writer_sink.deinit();
    const writer_status = steps.transfer(r, .{}, typed.verb.decode, &writer_source, &writer_sink);
    if (writer_status != slice_status) return error.Lz4WriterCauseMismatch;
    if (!harness.allBytesEqual(&writer_out, 0xa5)) return error.Lz4WriterChangedOutput;
}

pub const scenarios = harness.scenarios("containers", &.{
    .{ .label = "zlib roundtrip", .run = runZlib, .workspace_size = 8 * 1024 * 1024, .output_size = 65536, .encoded_size = 65536 },
    .{ .label = "lz4 roundtrip", .run = runLz4, .workspace_size = 16 * 1024 * 1024, .output_size = 65536, .encoded_size = 65536 },
    .{ .label = "lz4 hc roundtrip", .run = runLz4Hc, .workspace_size = 16 * 1024 * 1024, .output_size = 65536, .encoded_size = 65536 },
    .{ .label = "zstd seekable", .run = runZstdSeekable, .workspace_size = 16 * 1024 * 1024, .output_size = 65536, .encoded_size = 65536 },
    .{ .label = "zdict train", .run = runZdict, .workspace_size = 8 * 1024 * 1024, .output_size = 4096, .encoded_size = 24 * 1024 },
}, &.{
    .{ .name = "lz4 output-too-small cause", .run = runLz4TooSmall, .workspace_size = 16 * 1024 * 1024, .output_size = 65536, .encoded_size = 1024 },
});

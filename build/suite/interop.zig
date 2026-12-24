const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");
const steps = @import("steps.zig");

const ReferenceCodec = struct {
    encode: *const fn (input: []const u8, output: []u8) ?usize,
    decode: *const fn (input: []const u8, output: []u8) ?usize,
};

fn xzRefEncode(input: []const u8, output: []u8) ?usize {
    return lib.xzEncode(input, output, 1, null, null, 1 << 20);
}

fn zstdParams(_: *harness.Runner, out: *[steps.max_extra]steps.Option) usize {
    out[0] = steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 1 << 22);
    out[1] = steps.scalarOption(harness.param_family_zstd, harness.zstd_hash_bits, 17);
    out[2] = steps.scalarOption(harness.param_family_zstd, harness.zstd_double_hash, 1);
    return 3;
}

fn xzParams(r: *harness.Runner, out: *[steps.max_extra]steps.Option) usize {
    out[0] = steps.scalarOption(harness.param_family_xz, 4, r.lzma_dictionary);
    return 1;
}

fn checkBidirectional(
    profile: harness.Id,
    comptime params: steps.TypedParams,
    r: *harness.Runner,
    reference: ReferenceCodec,
) anyerror!void {
    r.profile_id = profile;
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    r.sink_accept = 3;
    r.write_exact = true;
    r.invalid_status = abi.Status.invalid_data;
    r.invalid = &.{0x06};

    steps.tQueryWrite(params, r) catch return error.OursQueryWrite;
    steps.tWriteSpan(params, r) catch return error.OursWrite;
    var decoded: [64]u8 = undefined;
    const decoded_len = reference.decode(r.encoded[0..r.encoded_len], &decoded) orelse return error.ReferenceRejectedOurs;
    if (decoded_len != r.input.len or !std.mem.eql(u8, decoded[0..decoded_len], r.input)) return error.ReferenceMismatchOurs;

    const encoded_len = reference.encode(r.input, r.encoded) orelse return error.ReferenceEncodeFailed;
    r.encoded_len = encoded_len;
    steps.tQueryRead(params, r) catch return error.OursQueryRead;
    steps.tReadSpan(params, r) catch return error.OursRead;
}

fn run(r: *harness.Runner) anyerror!void {
    try checkBidirectional(harness.ids.zstd, &zstdParams, r, .{ .encode = &lib.zstdCompress, .decode = &lib.zstdDecompress });
    try checkBidirectional(harness.ids.gzip, &steps.tNoParams, r, .{ .encode = &lib.gzipCompress, .decode = &lib.gzipDecompress });
    try checkBidirectional(harness.ids.bzip2, &steps.tNoParams, r, .{ .encode = &lib.bzip2Compress, .decode = &lib.bzip2Decompress });
    r.lzma_dictionary = 1 << 20;
    if (!harness.leafVendorSkip(r, "the xz interop leg decodes through the raw lzma leaf, which the vendor leaf implementation does not serve.")) {
        try checkBidirectional(harness.ids.xz, &xzParams, r, .{ .encode = &xzRefEncode, .decode = &lib.lzmaBufferDecode });
    }
}

pub const scenarios = harness.scenarios("interop", &.{
    .{ .label = "stream bidirectional", .run = run, .workspace_size = 256 * 1024 * 1024, .output_size = 64, .encoded_size = 256 },
}, &.{});

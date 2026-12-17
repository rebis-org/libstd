const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");
const steps = @import("steps.zig");

const Runner = harness.Runner;

fn baseParams(out: *[steps.max_extra]harness.Node) usize {
    out[0] = harness.paramScalar(harness.param_family_zstd, harness.zstd_window, harness.cmds, 1 << 22);
    out[1] = harness.paramScalar(harness.param_family_zstd, harness.zstd_hash_bits, harness.cmds, 17);
    return 2;
}

fn withScalar(comptime ordinal: u32, comptime value: u64) steps.Params {
    return struct {
        fn params(_: *Runner, out: *[steps.max_extra]harness.Node) usize {
            const count = baseParams(out);
            out[count] = harness.paramScalar(harness.param_family_zstd, ordinal, harness.cmds, value);
            return count + 1;
        }
    }.params;
}

fn largeParams(comptime ordinal: u32) steps.Params {
    return struct {
        fn params(_: *Runner, out: *[steps.max_extra]harness.Node) usize {
            out[0] = harness.paramScalar(harness.param_family_zstd, harness.zstd_window, harness.cmds, 1 << 20);
            out[1] = harness.paramScalar(harness.param_family_zstd, harness.zstd_hash_bits, harness.cmds, 17);
            out[2] = harness.paramScalar(harness.param_family_zstd, ordinal, harness.cmds, 1);
            return 3;
        }
    }.params;
}

fn setupProfile(r: *Runner) void {
    harness.setup(r, harness.ids.zstd, harness.mode_xz);
    r.sink_accept = 3;
    r.write_exact = false;
    r.invalid_status = abi.Status.invalid_data;
    r.invalid = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x00 };
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..32];
}

fn roundtrip(comptime params: steps.Params) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            setupProfile(r);
            try steps.roundtripTruncate(params, r);
            try steps.writeLimitReject(params, r);
        }
    }.run;
}

fn large(comptime params: steps.Params) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            var input: [(1 << 20) + (128 << 10)]u8 = undefined;
            corpus.fillTiled(r.corpus_index, &input);
            harness.setup(r, harness.ids.zstd, harness.mode_xz);
            r.input = &input;
            r.write_exact = false;
            try steps.queryWrite(params, r);
            try steps.writeSpan(params, r);
            try steps.queryRead(params, r);
            try steps.readSpan(params, r);
        }
    }.run;
}

fn strategyInterop(comptime params: steps.Params) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            var input: [1 << 16]u8 = undefined;
            corpus.fillTiled(r.corpus_index, &input);
            harness.setup(r, harness.ids.zstd, harness.mode_xz);
            r.input = &input;
            r.write_exact = false;
            try steps.queryWrite(params, r);
            try steps.writeSpan(params, r);
            if (!lib.zstdValid(r.encoded[0..r.encoded_len])) return error.ReferenceToolRejectedOutput;
            try steps.queryRead(params, r);
            try steps.readSpan(params, r);
        }
    }.run;
}

fn foreignEncode(r: *Runner) anyerror!void {
    harness.setup(r, harness.ids.zstd, harness.mode_xz);
    var input: [64 * 1024]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &input);
    const ref_size = lib.zstdCompress(&input, r.encoded) orelse return error.ZstdOracleRejectedInput;
    if (ref_size == 0 or ref_size >= r.encoded.len) return error.ZstdOracleOutputSize;
    r.encoded_len = ref_size;
    r.input = &input;
    try steps.queryRead(withScalar(harness.zstd_double_hash, 1), r);
    try steps.readSpan(withScalar(harness.zstd_double_hash, 1), r);
}

fn foreignValidate(comptime params: steps.Params) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            setupProfile(r);
            try steps.writeSpan(params, r);
            if (!lib.zstdValid(r.encoded[0..r.encoded_len])) return error.ZstdReferenceRejectedOutput;
        }
    }.run;
}

var row_input: [64 * 1024]u8 = undefined;
var row_reference: [64 * 1024 + 4096]u8 = undefined;

fn runRowEngages(r: *Runner) anyerror!void {
    if (harness.leafVendorSkip(r, "the vendor zstd vendor implementation has no row-match tier to exercise.")) return;
    setupProfile(r);
    r.write_exact = false;
    var state: u64 = 0x9E3779B97F4A7C15;
    for (&row_input) |*b| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        b.* = @truncate(state % 8);
    }
    r.input = &row_input;
    try steps.writeSpan(withScalar(harness.zstd_row_match, 1), r);
    const row_len = r.encoded_len;
    @memcpy(row_reference[0..row_len], r.encoded[0..row_len]);
    try steps.writeSpan(withScalar(harness.zstd_double_hash, 1), r);
    if (r.encoded_len == row_len and std.mem.eql(u8, r.encoded[0..r.encoded_len], row_reference[0..row_len])) return error.RowMatchNotEngaged;
    if (!lib.zstdValid(row_reference[0..row_len])) return error.ZstdReferenceRejectedOutput;
    r.encoded_len = row_len;
    @memcpy(r.encoded[0..row_len], row_reference[0..row_len]);
    try steps.readSpan(withScalar(harness.zstd_row_match, 1), r);
}

fn runCorrupt(r: *Runner) anyerror!void {
    setupProfile(r);
    try steps.writeSpan(withScalar(harness.zstd_double_hash, 1), r);
    try steps.corruptReject(withScalar(harness.zstd_double_hash, 1), r);
}

fn runInvalidWindow(r: *Runner) !void {
    const input = "invalid window";
    const nodes = steps.build(withScalar(harness.zstd_double_hash, 1), r, &.{
        harness.paramScalar(harness.param_family_zstd, harness.zstd_window, harness.cmds, 3),
        harness.sourceSpan(input),
        harness.sinkSpan(r.encoded),
    });
    _ = harness.call(r, harness.ids.write, nodes.items[0..nodes.len], .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.invalid_call);
}

fn windowRoundtripParams(_: *Runner, out: *[steps.max_extra]harness.Node) usize {
    out[0] = harness.paramScalar(harness.param_family_zstd, harness.zstd_window, harness.cmds, 100000);
    out[1] = harness.paramScalar(harness.param_family_zstd, harness.zstd_hash_bits, harness.cmds, 17);
    return 2;
}

fn runNonRepresentableWindow(r: *Runner) anyerror!void {
    var input: [70000]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &input);
    harness.setup(r, harness.ids.zstd, harness.mode_xz);
    r.input = &input;
    r.write_exact = false;
    try steps.queryWrite(windowRoundtripParams, r);
    try steps.writeSpan(windowRoundtripParams, r);
    var reference: [70000]u8 = undefined;
    const reference_len = lib.zstdDecompress(r.encoded[0..r.encoded_len], &reference) orelse return error.ReferenceToolRejectedOutput;
    if (reference_len != input.len or !std.mem.eql(u8, reference[0..reference_len], &input)) return error.ReferenceOutputMismatch;
    try steps.queryRead(windowRoundtripParams, r);
    try steps.readSpan(windowRoundtripParams, r);
}

const Variant = struct {
    label: []const u8,
    params: steps.Params,
    foreign_encode: bool,
};
const variants = [_]Variant{
    .{ .label = "zstd", .params = withScalar(harness.zstd_double_hash, 1), .foreign_encode = true },
    .{ .label = "zstd row", .params = withScalar(harness.zstd_row_match, 1), .foreign_encode = false },
};

pub const scenarios = harness.scenarios("zstd", blk: {
    var list: [7]harness.Plan = undefined;
    var index: usize = 0;
    for (variants) |variant| {
        list[index] = .{ .label = variant.label ++ " roundtrip", .run = roundtrip(variant.params), .workspace_size = 256 * 1024 * 1024, .output_size = 256, .encoded_size = 256 };
        index += 1;
        list[index] = .{ .label = variant.label ++ " large", .run = large(if (variant.foreign_encode) largeParams(harness.zstd_double_hash) else largeParams(harness.zstd_row_match)), .workspace_size = 256 * 1024 * 1024, .output_size = (1 << 20) + (128 << 10), .encoded_size = (1 << 20) + (128 << 10) + 65536 };
        index += 1;
        if (variant.foreign_encode) {
            list[index] = .{ .label = "zstd foreign encode", .run = &foreignEncode, .workspace_size = 256 * 1024 * 1024, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 };
            index += 1;
        }
        list[index] = .{ .label = variant.label ++ " foreign validate", .run = foreignValidate(variant.params), .workspace_size = 256 * 1024 * 1024, .output_size = 256, .encoded_size = 256 };
        index += 1;
    }
    break :blk &list;
}, &.{
    .{ .name = "zstd corrupt", .run = runCorrupt, .workspace_size = 256 * 1024 * 1024, .output_size = 256, .encoded_size = 256 },
    .{ .name = "zstd invalid window", .run = runInvalidWindow, .workspace_size = 256 * 1024 * 1024, .output_size = 256, .encoded_size = 256 },
    .{ .name = "zstd row engages", .run = runRowEngages, .workspace_size = 256 * 1024 * 1024, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
    .{ .name = "zstd greedy interop", .run = strategyInterop(withScalar(harness.zstd_strategy, 1)), .workspace_size = 256 * 1024 * 1024, .output_size = 1 << 20, .encoded_size = (1 << 20) + 65536, .suite = "zstd" },
    .{ .name = "zstd lazy2 interop", .run = strategyInterop(withScalar(harness.zstd_strategy, 2)), .workspace_size = 256 * 1024 * 1024, .output_size = 1 << 20, .encoded_size = (1 << 20) + 65536, .suite = "zstd" },
    .{ .name = "zstd dp interop", .run = strategyInterop(withScalar(harness.zstd_strategy, 3)), .workspace_size = 256 * 1024 * 1024, .output_size = 1 << 20, .encoded_size = (1 << 20) + 65536, .suite = "zstd" },
    .{ .name = "zstd entropy early-outs interop", .run = strategyInterop(withScalar(harness.zstd_entropy, 1)), .workspace_size = 256 * 1024 * 1024, .output_size = 1 << 20, .encoded_size = (1 << 20) + 65536, .suite = "zstd" },
    .{ .name = "zstd nonrepresentable window roundtrip", .run = runNonRepresentableWindow, .workspace_size = 256 * 1024 * 1024, .output_size = 70000, .encoded_size = 140000, .suite = "zstd" },
});

const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");
const steps = @import("steps.zig");
const typed = @import("typed.zig");

const Runner = harness.Runner;

fn baseParams(out: *[steps.max_extra]steps.Option) usize {
    out[0] = steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 1 << 22);
    out[1] = steps.scalarOption(harness.param_family_zstd, harness.zstd_hash_bits, 17);
    return 2;
}

fn withScalar(comptime ordinal: u32, comptime value: u64) steps.TypedParams {
    return struct {
        fn params(_: *Runner, out: *[steps.max_extra]steps.Option) usize {
            const count = baseParams(out);
            out[count] = steps.scalarOption(harness.param_family_zstd, ordinal, value);
            return count + 1;
        }
    }.params;
}

fn largeParams(comptime ordinal: u32) steps.TypedParams {
    return struct {
        fn params(_: *Runner, out: *[steps.max_extra]steps.Option) usize {
            out[0] = steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 1 << 20);
            out[1] = steps.scalarOption(harness.param_family_zstd, harness.zstd_hash_bits, 17);
            out[2] = steps.scalarOption(harness.param_family_zstd, ordinal, 1);
            return 3;
        }
    }.params;
}

fn setupProfile(r: *Runner) void {
    r.profile_id = harness.ids.zstd;
    r.sink_accept = 3;
    r.write_exact = false;
    r.invalid_status = abi.Status.invalid_data;
    r.invalid = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x00 };
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..32];
}

fn roundtrip(comptime params: steps.TypedParams) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            setupProfile(r);
            try steps.roundtripTruncate(params, r);
            try steps.writeLimitReject(params, r);
        }
    }.run;
}

fn large(comptime params: steps.TypedParams) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            var input: [(1 << 20) + (128 << 10)]u8 = undefined;
            corpus.fillTiled(r.corpus_index, &input);
            r.profile_id = harness.ids.zstd;
            r.input = &input;
            r.write_exact = false;
            try steps.tQueryWrite(params, r);
            try steps.tWriteSpan(params, r);
            try steps.tQueryRead(params, r);
            try steps.tReadSpan(params, r);
        }
    }.run;
}

fn strategyInterop(comptime params: steps.TypedParams) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            var input: [1 << 16]u8 = undefined;
            corpus.fillTiled(r.corpus_index, &input);
            r.profile_id = harness.ids.zstd;
            r.input = &input;
            r.write_exact = false;
            try steps.tQueryWrite(params, r);
            try steps.tWriteSpan(params, r);
            if (!lib.zstdValid(r.encoded[0..r.encoded_len])) return error.ReferenceToolRejectedOutput;
            try steps.tQueryRead(params, r);
            try steps.tReadSpan(params, r);
        }
    }.run;
}

fn foreignEncode(r: *Runner) anyerror!void {
    r.profile_id = harness.ids.zstd;
    var input: [64 * 1024]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &input);
    const ref_size = lib.zstdCompress(&input, r.encoded) orelse return error.ZstdOracleRejectedInput;
    if (ref_size == 0 or ref_size >= r.encoded.len) return error.ZstdOracleOutputSize;
    r.encoded_len = ref_size;
    r.input = &input;
    try steps.tQueryRead(withScalar(harness.zstd_double_hash, 1), r);
    try steps.tReadSpan(withScalar(harness.zstd_double_hash, 1), r);
}

fn foreignValidate(comptime params: steps.TypedParams) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            setupProfile(r);
            try steps.tWriteSpan(params, r);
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
    try steps.tWriteSpan(withScalar(harness.zstd_row_match, 1), r);
    const row_len = r.encoded_len;
    @memcpy(row_reference[0..row_len], r.encoded[0..row_len]);
    try steps.tWriteSpan(withScalar(harness.zstd_double_hash, 1), r);
    if (r.encoded_len == row_len and std.mem.eql(u8, r.encoded[0..r.encoded_len], row_reference[0..row_len])) return error.RowMatchNotEngaged;
    if (!lib.zstdValid(row_reference[0..row_len])) return error.ZstdReferenceRejectedOutput;
    r.encoded_len = row_len;
    @memcpy(r.encoded[0..row_len], row_reference[0..row_len]);
    try steps.tReadSpan(withScalar(harness.zstd_row_match, 1), r);
}

fn runCorrupt(r: *Runner) anyerror!void {
    setupProfile(r);
    try steps.tWriteSpan(withScalar(harness.zstd_double_hash, 1), r);
    try steps.corruptReject(withScalar(harness.zstd_double_hash, 1), r);
}

fn runInvalidWindow(r: *Runner) !void {
    const input = "invalid window";
    r.profile_id = harness.ids.zstd;
    const window_options = [_]steps.Option{steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 3)};
    _ = steps.write(r, .{ .params = withScalar(harness.zstd_double_hash, 1), .extra = &window_options }, input, r.encoded);
    try harness.requireStatus(r, abi.Status.invalid_call);
}

fn windowRoundtripParams(_: *Runner, out: *[steps.max_extra]steps.Option) usize {
    out[0] = steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 100000);
    out[1] = steps.scalarOption(harness.param_family_zstd, harness.zstd_hash_bits, 17);
    return 2;
}

fn runNonRepresentableWindow(r: *Runner) anyerror!void {
    var input: [70000]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &input);
    r.profile_id = harness.ids.zstd;
    r.input = &input;
    r.write_exact = false;
    try steps.tQueryWrite(windowRoundtripParams, r);
    try steps.tWriteSpan(windowRoundtripParams, r);
    var reference: [70000]u8 = undefined;
    const reference_len = lib.zstdDecompress(r.encoded[0..r.encoded_len], &reference) orelse return error.ReferenceToolRejectedOutput;
    if (reference_len != input.len or !std.mem.eql(u8, reference[0..reference_len], &input)) return error.ReferenceOutputMismatch;
    try steps.tQueryRead(windowRoundtripParams, r);
    try steps.tReadSpan(windowRoundtripParams, r);
}

fn defaultParams(_: *Runner, out: *[steps.max_extra]steps.Option) usize {
    return baseParams(out);
}

var block_end_input: [64]u8 = undefined;
const block_end_pattern = [8]u8{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67 };

fn runBlockEnd(r: *Runner) anyerror!void {
    setupProfile(r);
    r.write_exact = false;
    harness.xorshiftFill(&block_end_input, 0x51ed270b2c7a4f19);
    @memcpy(block_end_input[10..18], &block_end_pattern);
    @memcpy(block_end_input[48..56], &block_end_pattern);
    r.input = &block_end_input;
    try steps.tWriteSpan(defaultParams, r);
    if (!lib.zstdValid(r.encoded[0..r.encoded_len])) return error.ZstdReferenceRejectedOutput;
    try steps.tReadSpan(defaultParams, r);
}

const StackWorker = struct {
    runner: *Runner,
    ok: bool = false,
    status: u32 = 0,

    fn run(self: *StackWorker) void {
        const r = self.runner;
        _ = steps.write(r, .{ .params = &defaultParams }, r.input, r.encoded);
        self.status = r.status;
        self.ok = r.status == abi.Status.ok and r.response.byte_length != 0;
    }
};

fn runStackFrame(r: *Runner) anyerror!void {
    setupProfile(r);
    var worker = StackWorker{ .runner = r };
    const thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, StackWorker.run, .{&worker});
    thread.join();
    if (worker.status != abi.Status.ok) return error.ZstdStackFrameStatus;
    if (!worker.ok) return error.ZstdStackFrameOverflow;
}

var window_bound_input: [131073]u8 = undefined;
var window_bound_patched: [16384]u8 = undefined;

fn windowEncodeParams(_: *Runner, out: *[steps.max_extra]steps.Option) usize {
    out[0] = steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 131072);
    out[1] = steps.scalarOption(harness.param_family_zstd, harness.zstd_hash_bits, 17);
    return 2;
}

fn windowDecodeParams(_: *Runner, out: *[steps.max_extra]steps.Option) usize {
    out[0] = steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 1024);
    out[1] = steps.scalarOption(harness.param_family_zstd, harness.zstd_hash_bits, 17);
    return 2;
}

fn runWindowBound(r: *Runner) anyerror!void {
    harness.xorshiftFill(&window_bound_input, 0x8f3c2a19d7b64e05);
    for (3000..window_bound_input.len) |i| window_bound_input[i] = window_bound_input[i - 3000];
    r.profile_id = harness.ids.zstd;
    r.input = &window_bound_input;
    r.write_exact = false;
    try steps.tWriteSpan(windowEncodeParams, r);
    if (r.encoded_len < 16 or r.encoded_len > window_bound_patched.len) return error.WindowFrameHeaderShape;
    if ((r.encoded[4] & 0x20) != 0 or r.encoded[5] != 0x38) return error.WindowFrameHeaderShape;
    try steps.tQueryRead(windowEncodeParams, r);
    try steps.tReadSpan(windowEncodeParams, r);
    const reference_len = lib.zstdDecompress(r.encoded[0..r.encoded_len], r.output);
    if (reference_len == null or reference_len.? != window_bound_input.len) return error.ReferenceRejectedWindowFrame;
    @memcpy(window_bound_patched[0..r.encoded_len], r.encoded[0..r.encoded_len]);
    window_bound_patched[5] = 0;
    try steps.reject(r, .{ .params = &windowDecodeParams }, typed.verb.decode, window_bound_patched[0..r.encoded_len], r.output, abi.Status.invalid_data);
}

const Variant = struct {
    label: []const u8,
    params: steps.TypedParams,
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
    .{ .name = "zstd block end encode", .run = runBlockEnd, .workspace_size = 32 * 1024 * 1024, .output_size = 256, .encoded_size = 256, .suite = "zstd" },
    .{ .name = "zstd encoder stack frame", .run = runStackFrame, .workspace_size = 32 * 1024 * 1024, .output_size = 256, .encoded_size = 256, .suite = "zstd" },
    .{ .name = "zstd window distance bound", .run = runWindowBound, .workspace_size = 32 * 1024 * 1024, .output_size = 131073, .encoded_size = 16384, .suite = "zstd" },
});

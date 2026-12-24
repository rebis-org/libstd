const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const steps = @import("steps.zig");
const typed = @import("typed.zig");

const Runner = harness.Runner;

const Kind = enum { deflate, gzip, bzip2, lzma, lzma2, xz, zstd };

const Param = struct { family: u16, ordinal: u32, value: u64 };

const Case = struct {
    kind: Kind,
    params: []const Param = &.{},
    dictionary: ?[]const u8 = null,
};

fn param(family: u16, ordinal: u32, value: u64) Param {
    return .{ .family = family, .ordinal = ordinal, .value = value };
}

const deflate_high = [_]Param{
    param(harness.param_family_deflate, harness.deflate_good, 16),
    param(harness.param_family_deflate, harness.deflate_nice, 258),
    param(harness.param_family_deflate, harness.deflate_lazy, 48),
    param(harness.param_family_deflate, harness.deflate_chain, 256),
};
const bzip2_100k = [_]Param{param(harness.param_family_bzip2, harness.bzip2_block_size, 100000)};
const lzma_dict = [_]Param{
    param(harness.param_family_lzma, harness.lzma_dictionary, 1 << 23),
    param(harness.param_family_lzma, harness.lzma_match_finder_depth, 48),
};
const lzma_bt = [_]Param{
    param(harness.param_family_lzma, harness.lzma_dictionary, 1 << 23),
    param(harness.param_family_lzma, harness.lzma_match_finder, 1),
    param(harness.param_family_lzma, harness.lzma_match_finder_depth, 48),
};
const lzma_bt_lazy = [_]Param{
    param(harness.param_family_lzma, harness.lzma_dictionary, 1 << 23),
    param(harness.param_family_lzma, harness.lzma_match_finder, 1),
    param(harness.param_family_lzma, harness.lzma_lazy, 1),
    param(harness.param_family_lzma, harness.lzma_match_finder_depth, 48),
};
const zstd_window = [_]Param{
    param(harness.param_family_zstd, harness.zstd_window, 1 << 22),
    param(harness.param_family_zstd, harness.zstd_hash_bits, 17),
    param(harness.param_family_zstd, harness.zstd_double_hash, 1),
};
const zstd_lazy = [_]Param{
    param(harness.param_family_zstd, harness.zstd_window, 1 << 20),
    param(harness.param_family_zstd, harness.zstd_lazy, 1),
};
const zstd_fast = [_]Param{
    param(harness.param_family_zstd, harness.zstd_window, 1 << 20),
    param(harness.param_family_zstd, harness.zstd_skip_interior_insert, 1),
};
const zstd_dfast = [_]Param{
    param(harness.param_family_zstd, harness.zstd_window, 1 << 21),
    param(harness.param_family_zstd, harness.zstd_double_hash, 1),
};

const cases = [_]Case{
    .{ .kind = .deflate },
    .{ .kind = .deflate, .params = &deflate_high },
    .{ .kind = .gzip },
    .{ .kind = .gzip, .params = &deflate_high },
    .{ .kind = .bzip2 },
    .{ .kind = .bzip2, .params = &bzip2_100k },
    .{ .kind = .lzma, .params = &lzma_dict },
    .{ .kind = .lzma, .params = &lzma_bt },
    .{ .kind = .lzma, .params = &lzma_bt_lazy },
    .{ .kind = .lzma2, .params = &lzma_dict },
    .{ .kind = .xz, .params = &lzma_dict },
    .{ .kind = .xz, .params = &lzma_bt },
    .{ .kind = .zstd, .params = &zstd_window },
    .{ .kind = .zstd, .params = &zstd_lazy },
    .{ .kind = .zstd, .params = &zstd_fast },
    .{ .kind = .zstd, .params = &zstd_dfast },
};

fn profileId(kind: Kind) harness.Id {
    return switch (kind) {
        .deflate => harness.ids.deflate,
        .gzip => harness.ids.gzip,
        .bzip2 => harness.ids.bzip2,
        .lzma => harness.ids.lzma,
        .lzma2 => harness.ids.lzma2,
        .xz => harness.ids.xz,
        .zstd => harness.ids.zstd,
    };
}

fn setupCase(r: *Runner, case: Case) void {
    r.profile_id = profileId(case.kind);
}

fn remapCaseParam(kind: Kind, p: Param) steps.Option {
    if (kind == .xz) {
        if (p.family == harness.param_family_lzma) {
            const mapped: u32 = switch (p.ordinal) {
                1 => 4,
                2 => 6,
                3 => 7,
                4 => 8,
                5 => 9,
                else => p.ordinal,
            };
            return steps.scalarOption(harness.param_family_xz, mapped, p.value);
        }
        if (p.family == harness.param_family_filter and p.ordinal == 1) return steps.scalarOption(harness.param_family_xz, 5, p.value);
    }
    return steps.scalarOption(p.family, p.ordinal, p.value);
}

fn caseOptions(case: Case, storage: *[8]steps.Option) []const steps.Option {
    var count: usize = 0;
    for (case.params) |p| {
        storage[count] = remapCaseParam(case.kind, p);
        count += 1;
    }
    if (case.dictionary) |dict| {
        storage[count] = steps.bytesOption(harness.param_family_zstd, harness.zstd_dictionary, dict);
        count += 1;
    }
    return storage[0..count];
}

fn queryWriteSize(r: *Runner, case: Case, input: []const u8, bound: bool) !usize {
    var storage: [8]steps.Option = undefined;
    const options = caseOptions(case, &storage);
    _ = steps.query(r, .{ .extra = options, .bounded = bound }, typed.verb.encode, input);
    try harness.requireStatus(r, abi.Status.ok);
    return @intCast(r.response.byte_length);
}

fn writeSpan(r: *Runner, case: Case, input: []const u8, sink: []u8, bound: bool) !usize {
    var storage: [8]steps.Option = undefined;
    const options = caseOptions(case, &storage);
    _ = steps.write(r, .{ .extra = options, .bounded = bound }, input, sink);
    try harness.requireStatus(r, abi.Status.ok);
    return @intCast(r.response.byte_length);
}

fn readBack(r: *Runner, case: Case, encoded: []const u8, output: []u8, input: []const u8) !void {
    var storage: [8]steps.Option = undefined;
    const options = caseOptions(case, &storage);
    _ = steps.read(r, .{ .extra = options }, encoded, output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len or !std.mem.eql(u8, output[0..input.len], input)) return error.BoundReadMismatch;
}

var roundtrip_input: [64 * 1024]u8 = undefined;
var bound_sink: [384 * 1024]u8 = undefined;

fn runRoundtrip(r: *Runner) anyerror!void {
    corpus.fillTiled(r.corpus_index, &roundtrip_input);
    const input = roundtrip_input[0..];
    for (cases) |case| {
        if (case.kind == .xz and harness.leafVendorSkip(r, "xz decode binds the raw lzma leaf, which the vendor leaf implementation does not serve.")) continue;
        setupCase(r, case);
        const exact = try queryWriteSize(r, case, input, false);
        const replay_len = try writeSpan(r, case, input, r.encoded[0..exact], false);
        if (replay_len != exact) return error.ReplayExactMismatch;
        const bound = try queryWriteSize(r, case, input, true);
        if (bound < exact or bound > bound_sink.len) return error.BoundRange;
        const bound_len = try writeSpan(r, case, input, bound_sink[0..bound], true);
        if (bound_len != replay_len) return error.BoundLengthMismatch;
        if (!std.mem.eql(u8, bound_sink[0..bound_len], r.encoded[0..replay_len])) return error.BoundNotIdentical;
        try readBack(r, case, bound_sink[0..bound_len], r.output, input);
    }
}

fn runProducedLength(r: *Runner) anyerror!void {
    corpus.fillTiled(r.corpus_index, &roundtrip_input);
    const input = roundtrip_input[0..];
    const light_cases = [_]Case{
        .{ .kind = .deflate },
        .{ .kind = .gzip },
        .{ .kind = .bzip2 },
        .{ .kind = .lzma, .params = &lzma_dict },
        .{ .kind = .zstd, .params = &zstd_fast },
    };
    var saw_short = false;
    for (light_cases) |case| {
        if (case.kind == .xz and harness.leafVendorSkip(r, "xz decode binds the raw lzma leaf, which the vendor leaf implementation does not serve.")) continue;
        setupCase(r, case);
        const exact = try queryWriteSize(r, case, input, false);
        const bound = try queryWriteSize(r, case, input, true);
        if (bound < exact or bound > bound_sink.len) return error.BoundRange;
        if (bound > exact) saw_short = true;
        const replay_len = try writeSpan(r, case, input, r.encoded[0..exact], false);
        if (replay_len != exact) return error.MeasuredLengthMismatch;
        const produced = try writeSpan(r, case, input, bound_sink[0..bound], true);
        if (produced != replay_len) return error.PlannedLengthPublished;
        if (!std.mem.eql(u8, bound_sink[0..produced], r.encoded[0..replay_len])) return error.BoundNotIdentical;
        const slack_end = @min(bound + 64, bound_sink.len);
        const with_slack = try writeSpan(r, case, input, bound_sink[0..slack_end], true);
        if (with_slack != replay_len) return error.SlackPlannedLengthPublished;
    }
    if (!saw_short) return error.NoShortEncodingCase;
}

fn runCapacity(r: *Runner) anyerror!void {
    corpus.fillTiled(r.corpus_index, &roundtrip_input);
    const input = roundtrip_input[0..];
    for (cases) |case| {
        setupCase(r, case);
        const bound = try queryWriteSize(r, case, input, true);
        if (bound > r.encoded.len) return error.BoundRange;
        var storage: [8]steps.Option = undefined;
        const options = caseOptions(case, &storage);
        try steps.expectCapacity(r, .{ .extra = options, .bounded = true }, typed.verb.encode, input, r.encoded[0 .. bound - 1], bound);
        const produced = try writeSpan(r, case, input, r.encoded[0..bound], true);
        if (produced > bound) return error.BoundViolated;
    }
}

fn runLimitRejects(r: *Runner) anyerror!void {
    corpus.fillTiled(r.corpus_index, &roundtrip_input);
    const input = roundtrip_input[0..];
    for (cases) |case| {
        setupCase(r, case);
        const bound = try queryWriteSize(r, case, input, true);
        if (bound > r.encoded.len) return error.BoundRange;
        const produced = try writeSpan(r, case, input, r.encoded[0..bound], true);
        if (produced > bound) return error.BoundViolated;
        var storage: [8]steps.Option = undefined;
        const options = caseOptions(case, &storage);
        try steps.reject(r, .{ .extra = options, .limit = input.len / 2 }, typed.verb.decode, r.encoded[0..produced], r.output, abi.Status.resource_limit);
        if (produced > 1) {
            try steps.reject(r, .{ .extra = options, .limit = produced / 2 }, typed.verb.decode, r.encoded[0..produced], r.output, abi.Status.resource_limit);
        }
    }
}

var path_random: [1 << 20]u8 = undefined;
var path_same: [1 << 20]u8 = undefined;
var path_period: [1 << 20]u8 = undefined;
var path_mixed: [8 << 20]u8 = undefined;
var path_mixed_small: [(1 << 20) + 3 * 64 * 1024]u8 = undefined;
var zstd_dict: [64 * 1024]u8 = undefined;
var dict_text: [1 << 20]u8 = undefined;

fn fillRandom(buf: []u8, seed: u64) void {
    var state = seed | 1;
    for (buf) |*byte| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        byte.* = @truncate(state *% 0x2545F4914F6CDD1D >> 32);
    }
}

fn fillPeriod(buf: []u8, comptime period: usize, seed: u64) void {
    var pattern: [period]u8 = undefined;
    fillRandom(&pattern, seed);
    for (buf, 0..) |*byte, i| byte.* = pattern[i % period];
}

fn pathologicalInputs() [4][]const u8 {
    fillRandom(&path_random, 0x9e3779b97f4a7c15);
    @memset(&path_same, 0x55);
    fillPeriod(&path_period, 4, 0xd1b54a32d192ed03);
    fillRandom(path_mixed[0 .. 2 << 20], 0x94d049bb133111eb);
    @memset(path_mixed[2 << 20 .. 4 << 20], 0xa7);
    fillPeriod(path_mixed[4 << 20 .. 6 << 20], 4, 0x2545f4914f6cdd1d);
    corpus.fillTiled(1, path_mixed[6 << 20 .. 8 << 20]);
    corpus.fillTiled(1, path_mixed_small[0 .. 1 << 20]);
    @memcpy(path_mixed_small[1 << 20 ..][0 .. 64 * 1024], path_mixed[0 .. 64 * 1024]);
    @memset(path_mixed_small[(1 << 20) + 64 * 1024 ..][0 .. 64 * 1024], 0xa7);
    fillPeriod(path_mixed_small[(1 << 20) + 2 * 64 * 1024 ..][0 .. 64 * 1024], 4, 0x2545f4914f6cdd1d);
    return .{ &path_random, &path_same, &path_period, &path_mixed };
}

fn pathCap(kind: Kind) usize {
    return switch (kind) {
        .lzma, .lzma2, .xz => 64 * 1024,
        else => std.math.maxInt(usize),
    };
}

fn checkAtBound(r: *Runner, case: Case, input: []const u8) !void {
    setupCase(r, case);
    const bound = try queryWriteSize(r, case, input, true);
    if (bound > r.encoded.len) return error.BoundRange;
    const produced = try writeSpan(r, case, input, r.encoded[0..bound], true);
    if (produced > bound) return error.BoundViolated;
    if (input.len <= r.output.len) try readBack(r, case, r.encoded[0..produced], r.output, input);
}

fn runPathological(r: *Runner) anyerror!void {
    if (harness.leafArmSkip(r, "the non-onprem leaf implementation cannot serve the bounded pathological routes.")) return;
    const inputs = pathologicalInputs();
    for (inputs) |input| {
        for (cases) |case| {
            const sized_input = switch (case.kind) {
                .lzma, .lzma2, .xz => if (input.len == path_mixed.len) path_mixed_small[0..] else input[0..@min(input.len, pathCap(case.kind))],
                else => input,
            };
            try checkAtBound(r, case, sized_input);
        }
    }
    for ([_]usize{ 0, 1, 64 * 1024, 1 << 20 }) |size| {
        for (cases) |case| try checkAtBound(r, case, path_random[0..@min(size, pathCap(case.kind))]);
    }
    corpus.fillTiled(2, &zstd_dict);
    const dict_case = Case{ .kind = .zstd, .params = &zstd_window, .dictionary = &zstd_dict };
    for (inputs) |input| try checkAtBound(r, dict_case, input);
    corpus.fillTiled(3, &dict_text);
    try checkAtBound(r, dict_case, &dict_text);
}

var callback_direct: [384 * 1024]u8 = undefined;
var callback_sink_buffer: [384 * 1024]u8 = undefined;

fn runCallback(r: *Runner) anyerror!void {
    corpus.fillTiled(r.corpus_index, &roundtrip_input);
    const input = roundtrip_input[0..];
    for (cases) |case| {
        setupCase(r, case);
        const bound = try queryWriteSize(r, case, input, true);
        if (bound > callback_direct.len) return error.BoundRange;
        const direct_len = try writeSpan(r, case, input, callback_direct[0..bound], true);

        var storage: [8]steps.Option = undefined;
        const options = caseOptions(case, &storage);
        var callback_source = typed.Source.span(input);
        callback_source.max_chunk = 8192;
        var source_sink = typed.Sink.staged(r.gpa, bound_sink[0..bound]);
        defer source_sink.deinit();
        _ = steps.transfer(r, .{ .extra = options, .bounded = true }, typed.verb.encode, &callback_source, &source_sink);
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != direct_len or !std.mem.eql(u8, bound_sink[0..direct_len], callback_direct[0..direct_len])) return error.CallbackSourceMismatch;

        var sink_source = typed.Source.span(input);
        var callback_sink = typed.Sink.staged(r.gpa, &callback_sink_buffer);
        defer callback_sink.deinit();
        _ = steps.transfer(r, .{ .extra = options, .bounded = true }, typed.verb.encode, &sink_source, &callback_sink);
        try harness.requireStatus(r, abi.Status.ok);
        if (callback_sink.pos != direct_len or !std.mem.eql(u8, callback_sink_buffer[0..direct_len], callback_direct[0..direct_len])) return error.CallbackSinkMismatch;

        try steps.expectSinkFailure(r, .{ .extra = options, .bounded = true }, typed.verb.encode, input);
    }
}

fn runMisuse(r: *Runner) !void {
    const input = "sizing bound misuse";
    var sink: [256]u8 = undefined;
    r.profile_id = harness.ids.gzip;
    try steps.expect(r, .{ .bounded = true }, typed.verb.decode, input, &sink, abi.Status.unsupported);
    _ = steps.query(r, .{ .bounded = true }, typed.verb.decode, input);
    try harness.requireStatus(r, abi.Status.unsupported);
    try steps.expect(r, .{ .profile = harness.ids.tar, .bounded = true }, typed.verb.encode, input, &sink, abi.Status.unsupported);
    try steps.expect(r, .{ .profile = harness.ids.test_echo, .bounded = true }, typed.verb.encode, input, &sink, abi.Status.unsupported);
}

fn runGzipHeaders(r: *Runner) anyerror!void {
    corpus.fillTiled(r.corpus_index, &roundtrip_input);
    const input = roundtrip_input[0..];
    r.profile_id = harness.ids.gzip;
    const name = "payload.txt";
    const comment = "stdk gzip comment";
    const extra = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const headers = [_]steps.Option{
        steps.scalarOption(harness.param_family_gzip, harness.gzip_modification_time, 0x12345678),
        steps.scalarOption(harness.param_family_gzip, harness.gzip_extra_flags, 2),
        steps.scalarOption(harness.param_family_gzip, harness.gzip_operating_system, 3),
        steps.scalarOption(harness.param_family_gzip, harness.gzip_text, 1),
        steps.scalarOption(harness.param_family_gzip, harness.gzip_header_crc, 1),
        steps.bytesOption(harness.param_family_gzip, harness.gzip_name, name),
        steps.bytesOption(harness.param_family_gzip, harness.gzip_comment, comment),
        steps.bytesOption(harness.param_family_gzip, harness.gzip_extra, &extra),
    };
    _ = steps.query(r, .{ .extra = &headers, .bounded = true }, typed.verb.encode, input);
    try harness.requireStatus(r, abi.Status.ok);
    const bound: usize = @intCast(r.response.byte_length);
    if (bound > bound_sink.len) return error.BoundRange;

    _ = steps.write(r, .{ .extra = &headers }, input, r.encoded);
    try harness.requireStatus(r, abi.Status.ok);
    const replay_len: usize = @intCast(r.response.byte_length);
    if (bound < replay_len) return error.BoundRange;

    _ = steps.write(r, .{ .extra = &headers, .bounded = true }, input, bound_sink[0..bound]);
    try harness.requireStatus(r, abi.Status.ok);
    const bound_len: usize = @intCast(r.response.byte_length);
    if (bound_len != replay_len or !std.mem.eql(u8, bound_sink[0..bound_len], r.encoded[0..replay_len])) return error.BoundNotIdentical;

    _ = steps.read(r, .{}, bound_sink[0..bound_len], r.output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != input.len or !std.mem.eql(u8, r.output[0..input.len], input)) return error.BoundReadMismatch;
}

pub const scenarios = harness.scenarios("bound", &.{
    .{ .label = "bound roundtrip", .run = runRoundtrip, .workspace_size = 256 * 1024 * 1024, .output_size = 128 * 1024, .encoded_size = 384 * 1024 },
    .{ .label = "bound capacity", .run = runCapacity, .workspace_size = 256 * 1024 * 1024, .output_size = 1024, .encoded_size = 384 * 1024 },
    .{ .label = "bound limit rejects", .run = runLimitRejects, .workspace_size = 256 * 1024 * 1024, .output_size = 128 * 1024, .encoded_size = 384 * 1024 },
    .{ .label = "bound callback", .run = runCallback, .workspace_size = 256 * 1024 * 1024, .output_size = 1024, .encoded_size = 384 * 1024 },
    .{ .label = "bound gzip headers", .run = runGzipHeaders, .workspace_size = 2 * 1024 * 1024, .output_size = 128 * 1024, .encoded_size = 384 * 1024 },
    .{ .label = "bound produced length", .run = runProducedLength, .workspace_size = 256 * 1024 * 1024, .output_size = 128 * 1024, .encoded_size = 384 * 1024 },
}, &.{
    .{ .name = "bound pathological", .run = runPathological, .workspace_size = 320 * 1024 * 1024, .output_size = 9 * 1024 * 1024, .encoded_size = 28 * 1024 * 1024 },
    .{ .name = "bound misuse", .run = runMisuse, .workspace_size = 1024 * 1024, .output_size = 4096, .encoded_size = 65536 },
});

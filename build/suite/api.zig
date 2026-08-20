const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const steps = @import("steps.zig");

extern fn stdk_session_storage(component: [*:0]const u8, verb: [*:0]const u8, provider: u32) u64;
extern fn stdk_session_create(component: [*:0]const u8, verb: [*:0]const u8, storage: ?[*]u8, storage_len: u64, provider: u32) u32;
extern fn stdk_session_bounded(
    component: [*:0]const u8,
    verb: [*:0]const u8,
    storage: ?[*]u8,
    storage_len: u64,
    max_encoded: u64,
    max_decoded: u64,
    max_work: u64,
    max_entries: u64,
    provider: u32,
) u32;
extern fn stdk_session_step(
    session: ?*anyopaque,
    input: ?[*]const u8,
    input_len: u64,
    output: ?[*]u8,
    output_len: u64,
    end_of_input: c_int,
    counts_out: ?*[2]u64,
    state_out: ?*c_int,
) u32;
extern fn stdk_session_failure(session: ?*anyopaque, status_out: ?*u32, detail_out: ?*u64) u32;
extern fn stdk_session_catalog() [*:0]const u8;
extern fn stdk_session_destroy(session: ?*anyopaque) u32;

fn servedSessionProvider(component: [*:0]const u8, verb: [*:0]const u8) ?u32 {
    for (0..4) |raw| {
        const provider: u32 = @intCast(raw);
        if (stdk_session_storage(component, verb, provider) != 0) return provider;
    }
    return null;
}

fn assertSessionUnavailable(r: *harness.Runner, component: [*:0]const u8, verb: [*:0]const u8) !void {
    var counts: [2]u64 = undefined;
    var state: c_int = 0;
    for (0..4) |raw| {
        const candidate: u32 = @intCast(raw);
        if (stdk_session_storage(component, verb, candidate) != 0) return error.UnservedProviderStored;
        if (stdk_session_create(component, verb, r.workspace.ptr, r.workspace.len, candidate) != abi.Status.unsupported) return error.UnservedProviderAccepted;
        if (stdk_session_destroy(r.workspace.ptr) != abi.Status.ok) return error.UnservedProviderPoison;
        if (stdk_session_step(r.workspace.ptr, null, 0, null, 0, 1, &counts, &state) != abi.Status.invalid_call) return error.UnservedProviderStep;
    }
}

fn pumpDecode(r: *harness.Runner, storage: ?*anyopaque, encoded: []const u8, decoded: []u8) !void {
    var counts: [2]u64 = undefined;
    var state: c_int = 0;
    var pos: usize = 0;
    var out_pos: usize = 0;
    var guard: usize = 0;
    while (guard < 64) : (guard += 1) {
        const take = @min(65536, encoded.len - pos);
        const chunk = encoded[pos..][0..take];
        const end = pos + take == encoded.len;
        const status = stdk_session_step(storage, chunk.ptr, chunk.len, decoded[out_pos..].ptr, decoded.len - out_pos, @intFromBool(end), &counts, &state);
        if (status != abi.Status.ok) return error.SessionStepFailed;
        pos += @intCast(counts[0]);
        out_pos += @intCast(counts[1]);
        if (state == 1) break;
        if (state < 0) return error.SessionStepCorrupt;
    }
    if (out_pos != r.input.len or !std.mem.eql(u8, decoded[0..out_pos], r.input)) return error.SessionDecodeMismatch;
}

fn pumpDecodeBytewise(r: *harness.Runner, storage: ?*anyopaque, encoded: []const u8, decoded: []u8) !void {
    var counts: [2]u64 = undefined;
    var state: c_int = -1;
    var pos: usize = 0;
    var out_pos: usize = 0;
    var guard: usize = 0;
    while (guard < 512) : (guard += 1) {
        const empty_turn = guard % 2 == 0;
        const take: usize = if (empty_turn) 0 else @min(@as(usize, 1), encoded.len - pos);
        const chunk = encoded[pos..][0..take];
        const end = pos + take == encoded.len;
        const input_ptr: ?[*]const u8 = if (take == 0) null else chunk.ptr;
        const output_ptr: ?[*]u8 = if (out_pos == decoded.len) null else decoded[out_pos..].ptr;
        const status = stdk_session_step(storage, input_ptr, take, output_ptr, decoded.len - out_pos, @intFromBool(end), &counts, &state);
        if (status != abi.Status.ok) return error.SessionByteStepFailed;
        if (counts[0] > take) return error.SessionByteConsumedTooMuch;
        if (take == 0 and counts[0] != 0) return error.SessionEmptyConsumed;
        pos += @intCast(counts[0]);
        out_pos += @intCast(counts[1]);
        if (state == 1) break;
        if (state < 0) return error.SessionByteCorrupt;
    }
    if (state != 1 or pos != encoded.len or out_pos != r.input.len or !std.mem.eql(u8, decoded[0..out_pos], r.input)) return error.SessionByteMismatch;
}

fn tarEncodeBoundary(r: *harness.Runner) !void {
    const provider = servedSessionProvider("tar", "encode") orelse return;
    const storage_len = stdk_session_storage("tar", "encode", provider);
    if (storage_len == 0 or storage_len > r.workspace.len) return error.TarStorageSize;
    const storage = r.workspace.ptr;
    var input: [517]u8 = @splat(0);
    @memset(input[124..136], '0');
    input[134] = '1';
    input[135] = '2';
    @memset(input[512..517], 'x');
    var output: [1024]u8 = @splat(0xa5);
    var counts: [2]u64 = .{ 99, 99 };
    var state: c_int = 0;
    if (stdk_session_create("tar", "encode", storage, storage_len, provider) != abi.Status.ok) return error.TarCreateFailed;
    const status = stdk_session_step(storage, &input, input.len, &output, output.len, 1, &counts, &state);
    if (status != abi.Status.invalid_data) return error.TarTruncationStatus;
    if (state != -1) return error.TarTruncationState;
    if (counts[0] != 517 or counts[1] != 517) return error.TarFailureCounts;
    if (!std.mem.eql(u8, output[0..517], input[0..517])) return error.TarFailureOutputPrefix;
    var detail_status: u32 = 0;
    var detail: u64 = 0;
    if (stdk_session_failure(storage, &detail_status, &detail) != abi.Status.ok) return error.TarFailureReadback;
    if (detail_status != abi.Status.invalid_data) return error.TarFailureDetail;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.TarDestroyFailed;
}

fn run(r: *harness.Runner) anyerror!void {
    harness.setup(r, harness.ids.gzip, harness.mode_stream);
    const provider = servedSessionProvider("gzip", "decode") orelse {
        try assertSessionUnavailable(r, "gzip", "decode");
        const fallback_catalog = std.mem.span(stdk_session_catalog());
        if (!std.mem.startsWith(u8, fallback_catalog, "v13:") or std.mem.find(u8, fallback_catalog, "gzip/decode") == null) return error.CatalogMissingGzip;
        return;
    };
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    try steps.writeSpan(&steps.noParams, r);

    try steps.queryRead(&steps.noParams, r);
    try steps.readSpan(&steps.noParams, r);

    const storage_len = stdk_session_storage("gzip", "decode", provider);
    if (storage_len == 0 or storage_len > r.workspace.len) return error.StorageSize;
    if (stdk_session_storage("absent", "decode", provider) != 0) return error.AbsentStorage;
    if (stdk_session_storage("gzip", "absent", provider) != 0) return error.AbsentVerbStorage;

    const storage = r.workspace.ptr;
    if (stdk_session_create("gzip", "decode", storage, storage_len, provider) != abi.Status.ok) return error.CreateFailed;

    var decoded: [64]u8 = undefined;
    try pumpDecode(r, storage, r.encoded[0..r.encoded_len], &decoded);

    if (stdk_session_destroy(storage) != abi.Status.ok) return error.DestroyFailed;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.DestroyNotIdempotent;
    var counts: [2]u64 = undefined;
    var state: c_int = 0;
    if (stdk_session_step(storage, null, 0, null, 0, 1, &counts, &state) != abi.Status.invalid_call) return error.StepAfterDestroy;

    for ([_]u32{ 0, 1, 2, 3 }) |candidate| {
        if (candidate == provider) continue;
        if (stdk_session_storage("gzip", "decode", candidate) == 0) continue;
        if (stdk_session_create("gzip", "decode", storage, storage_len, candidate) != abi.Status.ok) return error.AlternateProviderCreate;
        try pumpDecode(r, storage, r.encoded[0..r.encoded_len], &decoded);
        if (stdk_session_destroy(storage) != abi.Status.ok) return error.AlternateProviderDestroy;
    }

    for ([_]u32{ 1, 2, 3 }) |candidate| {
        if (stdk_session_storage("lz4", "decode", candidate) != 0) return error.OnpremOnlyAvailability;
    }
    if (stdk_session_storage("gzip", "decode", 4) != 0) return error.InvalidProviderStorage;
    if (stdk_session_create("gzip", "decode", storage, storage_len, 4) != abi.Status.invalid_call) return error.InvalidProviderAccepted;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.InvalidProviderPoison;
    if (stdk_session_step(storage, null, 0, null, 0, 1, &counts, &state) != abi.Status.invalid_call) return error.InvalidProviderStep;

    var unserved: ?u32 = null;
    for ([_]u32{ 0, 1, 2, 3 }) |candidate| {
        if (stdk_session_storage("gzip", "decode", candidate) == 0) {
            unserved = candidate;
            break;
        }
    }
    if (unserved) |candidate| {
        if (candidate == provider) return error.ProbeAndProviderDisagree;
        if (stdk_session_create("gzip", "decode", storage, storage_len, candidate) != abi.Status.unsupported) return error.UnservedProviderAccepted;
        if (stdk_session_destroy(storage) != abi.Status.ok) return error.UnservedProviderPoison;
        if (stdk_session_step(storage, null, 0, null, 0, 1, &counts, &state) != abi.Status.invalid_call) return error.UnservedProviderStep;
    }

    const catalog = std.mem.span(stdk_session_catalog());
    if (!std.mem.startsWith(u8, catalog, "v13:")) return error.CatalogVersion;
    if (std.mem.find(u8, catalog, "gzip/decode") == null) return error.CatalogMissingGzip;
    if (std.mem.find(u8, catalog, "tar/write") != null) return error.CatalogRetiredPair;

    if (stdk_session_create("gzip", "decode", storage, storage_len, provider) != abi.Status.ok) return error.CreateFailed;
    var oversized: [132096]u8 = undefined;
    @memset(&oversized, 0);
    const over_status = stdk_session_step(storage, &oversized, oversized.len, null, 0, 0, &counts, &state);
    if (over_status != abi.Status.insufficient_capacity) return error.CapacityStatus;
    var detail_status: u32 = 0;
    var detail: u64 = 0;
    if (stdk_session_failure(storage, &detail_status, &detail) != abi.Status.ok) return error.FailureReadback;
    if (detail_status != abi.Status.insufficient_capacity or detail == 0) return error.CapacityDetail;
    var retry_counts: [2]u64 = .{ 9, 9 };
    var retry_state: c_int = 0;
    if (stdk_session_step(storage, null, 0, null, 0, 1, &retry_counts, &retry_state) != abi.Status.invalid_call) return error.FailedSessionRetryStatus;
    if (retry_state != -1) return error.FailedSessionRetryState;
    var kept_status: u32 = 0;
    var kept_detail: u64 = 0;
    if (stdk_session_failure(storage, &kept_status, &kept_detail) != abi.Status.ok) return error.FailureReadbackRetry;
    if (kept_status != detail_status or kept_detail != detail) return error.FailureDetailOverwritten;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.DestroyFailed;

    if (stdk_session_create("gzip", "decode", storage, storage_len, provider) != abi.Status.ok) return error.BytewiseCreateFailed;
    @memset(&decoded, 0);
    try pumpDecodeBytewise(r, storage, r.encoded[0..r.encoded_len], &decoded);
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.BytewiseDestroyFailed;

    if (stdk_session_create("gzip", "decode", storage, storage_len, provider) != abi.Status.ok) return error.TruncatedCreateFailed;
    @memset(&decoded, 0);
    const trunc_status = stdk_session_step(storage, r.encoded.ptr, r.encoded_len - 1, decoded[0..].ptr, decoded.len, 1, &counts, &state);
    if (trunc_status != abi.Status.invalid_data) return error.TruncatedSessionStatus;
    if (state != -1) return error.TruncatedSessionState;
    if (stdk_session_failure(storage, &detail_status, &detail) != abi.Status.ok) return error.TruncatedFailureReadback;
    if (detail_status != abi.Status.invalid_data) return error.TruncatedFailureDetail;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.TruncatedDestroyFailed;

    if (stdk_session_bounded(
        "gzip",
        "decode",
        storage,
        storage_len,
        std.math.maxInt(u64),
        8,
        std.math.maxInt(u64),
        std.math.maxInt(u64),
        provider,
    ) != abi.Status.ok) return error.BoundedCreateFailed;
    var bounded_failed = false;
    var pos: usize = 0;
    while (pos < r.encoded_len) {
        const take = @min(4096, r.encoded_len - pos);
        const chunk2 = r.encoded[pos..][0..take];
        const end2 = pos + take == r.encoded_len;
        const step_status = stdk_session_step(
            storage,
            chunk2.ptr,
            chunk2.len,
            decoded[0..].ptr,
            decoded.len,
            @intFromBool(end2),
            &counts,
            &state,
        );
        pos += @intCast(counts[0]);
        if (step_status == abi.Status.resource_limit) {
            bounded_failed = true;
            break;
        }
        if (step_status != abi.Status.ok) return error.BoundedStepFailed;
        if (state == 1) break;
        if (state < 0) return error.BoundedStepCorrupt;
    }
    if (!bounded_failed) return error.BudgetNotEnforced;
    if (stdk_session_failure(storage, &detail_status, &detail) != abi.Status.ok) return error.FailureReadback;
    if (detail_status != abi.Status.resource_limit) return error.BudgetDetail;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.DestroyFailed;

    if (stdk_session_bounded(
        "gzip",
        "decode",
        storage,
        storage_len,
        std.math.maxInt(u64),
        std.math.maxInt(u64),
        8,
        std.math.maxInt(u64),
        provider,
    ) != abi.Status.ok) return error.BoundedCreateFailed;
    var work_failed = false;
    pos = 0;
    while (pos < r.encoded_len) {
        const take = @min(4096, r.encoded_len - pos);
        const chunk3 = r.encoded[pos..][0..take];
        const end3 = pos + take == r.encoded_len;
        const step_status = stdk_session_step(
            storage,
            chunk3.ptr,
            chunk3.len,
            decoded[0..].ptr,
            decoded.len,
            @intFromBool(end3),
            &counts,
            &state,
        );
        pos += @intCast(counts[0]);
        if (step_status == abi.Status.resource_limit) {
            work_failed = true;
            break;
        }
        if (step_status != abi.Status.ok) return error.BoundedStepFailed;
        if (state == 1) break;
        if (state < 0) return error.BoundedStepCorrupt;
    }
    if (!work_failed) return error.WorkBudgetNotEnforced;
    if (stdk_session_failure(storage, &detail_status, &detail) != abi.Status.ok) return error.FailureReadback;
    if (detail_status != abi.Status.resource_limit) return error.WorkBudgetDetail;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.DestroyFailed;

    harness.setup(r, harness.ids.deflate, harness.mode_stream);
    r.input = r.corpus_buffer[0..];
    try steps.writeSpan(&steps.noParams, r);
    const deflate_storage_len = stdk_session_storage("deflate", "decode", provider);
    if (deflate_storage_len == 0 or deflate_storage_len > r.workspace.len) return error.DeflateStorageSize;
    const deflate_storage = r.workspace.ptr;
    if (stdk_session_create("deflate", "decode", deflate_storage, deflate_storage_len, provider) != abi.Status.ok) return error.DeflateCreateFailed;
    @memset(&decoded, 0);
    try pumpDecode(r, deflate_storage, r.encoded[0..r.encoded_len], &decoded);
    if (stdk_session_destroy(deflate_storage) != abi.Status.ok) return error.DestroyFailed;
    const catalog_check = std.mem.span(stdk_session_catalog());
    if (std.mem.find(u8, catalog_check, "deflate/decode") == null) return error.CatalogMissingDeflate;

    try runLifecycle(r, provider);
}

fn runExtended(r: *harness.Runner) anyerror!void {
    var counts: [2]u64 = undefined;
    var state: c_int = 0;

    harness.setup(r, harness.ids.zlib, harness.mode_stream);
    const provider = servedSessionProvider("zlib", "decode") orelse {
        try assertSessionUnavailable(r, "zlib", "decode");
        return;
    };
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    try steps.writeSpan(&steps.noParams, r);
    try steps.queryRead(&steps.noParams, r);
    try steps.readSpan(&steps.noParams, r);
    const zlib_storage_len = stdk_session_storage("zlib", "decode", provider);
    if (zlib_storage_len == 0 or zlib_storage_len > r.workspace.len) return error.ZlibStorageSize;
    const zlib_storage = r.workspace.ptr;
    if (stdk_session_create("zlib", "decode", zlib_storage, zlib_storage_len, provider) != abi.Status.ok) return error.ZlibCreateFailed;
    var decoded: [64]u8 = undefined;
    try pumpDecode(r, zlib_storage, r.encoded[0..r.encoded_len], &decoded);
    if (stdk_session_destroy(zlib_storage) != abi.Status.ok) return error.DestroyFailed;
    if (stdk_session_create("zlib", "decode", zlib_storage, zlib_storage_len, provider) != abi.Status.ok) return error.ZlibCreateFailed;
    r.encoded[r.encoded_len - 1] ^= 0xFF;
    const corrupt_status = stdk_session_step(zlib_storage, r.encoded.ptr, r.encoded_len, decoded[0..].ptr, decoded.len, 1, &counts, &state);
    r.encoded[r.encoded_len - 1] ^= 0xFF;
    if (corrupt_status != abi.Status.integrity_failure) return error.ZlibCorruptAccepted;
    if (stdk_session_destroy(zlib_storage) != abi.Status.ok) return error.DestroyFailed;

    const encode_cases = [_]struct { component: [*:0]const u8, profile: harness.Id }{
        .{ .component = "deflate", .profile = harness.ids.deflate },
        .{ .component = "gzip", .profile = harness.ids.gzip },
        .{ .component = "zlib", .profile = harness.ids.zlib },
        .{ .component = "lz4", .profile = harness.ids.lz4 },
    };
    for (encode_cases) |case| {
        const case_provider = servedSessionProvider(case.component, "encode") orelse {
            try assertSessionUnavailable(r, case.component, "encode");
            continue;
        };
        const storage_len = stdk_session_storage(case.component, "encode", case_provider);
        if (storage_len == 0 or storage_len > r.workspace.len) return error.EncodeStorageSize;
        const storage = r.workspace.ptr;
        if (stdk_session_create(case.component, "encode", storage, storage_len, case_provider) != abi.Status.ok) return error.EncodeCreateFailed;
        var produced: usize = 0;
        var pos: usize = 0;
        var guard: usize = 0;
        var failed = false;
        while (guard < 64) : (guard += 1) {
            const take = @min(4096, r.input.len - pos);
            const end = pos + take == r.input.len;
            const status = stdk_session_step(storage, r.input[pos..].ptr, take, r.encoded[produced..].ptr, r.encoded.len - produced, @intFromBool(end), &counts, &state);
            if (status != abi.Status.ok) {
                failed = true;
                break;
            }
            pos += @intCast(counts[0]);
            produced += @intCast(counts[1]);
            if (state == 1) break;
        }
        if (failed or state != 1) return error.EncodeSessionFailed;
        if (stdk_session_destroy(storage) != abi.Status.ok) return error.DestroyFailed;

        harness.setup(r, case.profile, harness.mode_stream);
        const frame = r.encoded[0..produced];
        try harness.spanProduce(r, harness.ids.read, &.{
            harness.sourceSpan(frame),
            harness.sinkSpan(decoded[0..]),
        });
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != r.input.len or !std.mem.eql(u8, decoded[0..r.input.len], r.input)) return error.EncodeRoundtripMismatch;
    }

    harness.setup(r, harness.ids.lz4, harness.mode_stream);
    r.input = r.corpus_buffer[0..];
    try steps.writeSpan(&steps.noParams, r);
    const lz4_provider = servedSessionProvider("lz4", "decode") orelse {
        try assertSessionUnavailable(r, "lz4", "decode");
        return;
    };
    const lz4_storage_len = stdk_session_storage("lz4", "decode", lz4_provider);
    if (lz4_storage_len == 0 or lz4_storage_len > r.workspace.len) return error.Lz4StorageSize;
    const lz4_storage = r.workspace.ptr;
    if (stdk_session_create("lz4", "decode", lz4_storage, lz4_storage_len, lz4_provider) != abi.Status.ok) return error.Lz4CreateFailed;
    @memset(&decoded, 0);
    try pumpDecode(r, lz4_storage, r.encoded[0..r.encoded_len], &decoded);
    if (stdk_session_destroy(lz4_storage) != abi.Status.ok) return error.DestroyFailed;
    if (stdk_session_create("lz4", "decode", lz4_storage, lz4_storage_len, lz4_provider) != abi.Status.ok) return error.Lz4CreateFailed;
    r.encoded[r.encoded_len - 1] ^= 0xFF;
    const lz4_corrupt = stdk_session_step(lz4_storage, r.encoded.ptr, r.encoded_len, decoded[0..].ptr, decoded.len, 1, &counts, &state);
    r.encoded[r.encoded_len - 1] ^= 0xFF;
    if (lz4_corrupt != abi.Status.integrity_failure) return error.Lz4CorruptAccepted;
    if (stdk_session_destroy(lz4_storage) != abi.Status.ok) return error.DestroyFailed;

    if (lz4_provider != 0) return error.Lz4ProviderNotOnprem;
    if (stdk_session_storage("lz4", "decode", 1) != 0) return error.OnpremOnlyAvailability;
    if (stdk_session_create("lz4", "decode", lz4_storage, lz4_storage_len, 1) != abi.Status.unsupported) return error.OnpremOnlyAccepted;
    if (stdk_session_destroy(lz4_storage) != abi.Status.ok) return error.OnpremOnlyPoison;
    if (stdk_session_step(lz4_storage, null, 0, null, 0, 1, &counts, &state) != abi.Status.invalid_call) return error.OnpremOnlyStep;

    const catalog = std.mem.span(stdk_session_catalog());
    for ([_][]const u8{ "zlib/decode", "deflate/encode", "gzip/encode", "zlib/encode", "lz4/decode", "lz4/encode" }) |pair| {
        if (std.mem.find(u8, catalog, pair) == null) return error.CatalogMissingPair;
    }
    try tarEncodeBoundary(r);
}

fn runSubmission(r: *harness.Runner) anyerror!void {
    harness.setup(r, harness.ids.gzip, harness.mode_stream);
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];

    var nodes: [6]harness.Node = undefined;
    nodes[0] = harness.paramProfile(r.profile_id);
    nodes[1] = harness.sourceSpan(r.input);
    nodes[2] = harness.sinkSpan(r.encoded);
    nodes[3] = harness.capabilityParam(r.caps_io);
    nodes[4] = harness.sizingModeParam(r.sizing);
    nodes[5] = harness.commitModeParam(r.commit_write);
    harness.linkNodes(&nodes);

    var envelope = abi.Call.init();
    envelope.operation = harness.ids.write;
    envelope.request = &nodes[0];
    envelope.response = &r.response;
    envelope.workspace = r.workspace.ptr;
    envelope.workspace_capacity = r.workspace.len;

    var completion = abi.Completion.init();
    if (abi.stdk_poll(&completion) != abi.Completion.pending) return error.PollFreshNotPending;
    if (abi.stdk_submit(&envelope, &completion) != abi.Status.ok) return error.SubmitFailed;
    if (completion.state != abi.Completion.done) return error.SubmitNotDone;
    if (abi.stdk_poll(&completion) != abi.Status.ok) return error.PollSubmitNotOk;
    if (abi.stdk_cancel(&completion) != abi.Status.ok) return error.CancelDoneNotOk;
    r.encoded_len = @intCast(r.response.byte_length);
    if (r.encoded_len == 0 or r.encoded_len > r.encoded.len) return error.EncodedLength;

    var bad = abi.Completion.init();
    bad.reserved = 1;
    if (abi.stdk_submit(&envelope, &bad) != abi.Status.invalid_call) return error.BadRecordAccepted;
    var abandoned = abi.Completion.init();
    if (abi.stdk_submit(null, &abandoned) != abi.Status.invalid_call) return error.NullSubmitAccepted;
    if (abandoned.state != abi.Completion.done or abandoned.status != abi.Status.invalid_call) return error.NullRecordNotCompleted;

    try steps.queryRead(&steps.noParams, r);
    try steps.readSpan(&steps.noParams, r);

    var second_frame: [4096]u8 = undefined;
    var nodes_b: [6]harness.Node = undefined;
    nodes_b[0] = harness.paramProfile(r.profile_id);
    nodes_b[1] = harness.sourceSpan(r.input);
    nodes_b[2] = harness.sinkSpan(&second_frame);
    nodes_b[3] = harness.capabilityParam(r.caps_io);
    nodes_b[4] = harness.sizingModeParam(r.sizing);
    nodes_b[5] = harness.commitModeParam(r.commit_write);
    harness.linkNodes(&nodes_b);
    var envelope_b = abi.Call.init();
    envelope_b.operation = harness.ids.write;
    envelope_b.request = &nodes_b[0];
    envelope_b.response = &r.response;
    envelope_b.workspace = r.workspace.ptr;
    envelope_b.workspace_capacity = r.workspace.len;

    var responses: [2]abi.Completion = .{ abi.Completion.init(), abi.Completion.init() };
    var submissions: [2]abi.Submission = .{
        .{ .call = &envelope, .completion = &responses[0] },
        .{ .call = &envelope_b, .completion = &responses[1] },
    };
    if (abi.stdk_group(&submissions, 2, null) != abi.Status.ok) return error.GroupSubmitFailed;
    if (responses[0].status != abi.Status.ok or responses[1].status != abi.Status.ok) return error.GroupCallFailed;
    if (r.response.byte_length == 0 or !std.mem.eql(u8, r.encoded[0..r.encoded_len], second_frame[0..r.encoded_len])) return error.GroupFramesDiffer;

    const test_vtable: abi.ExecutorVtable = .{ .run = oracleRunInline };
    const test_executor: abi.Executor = .{ .ptr = @constCast(&test_vtable), .vtable = &test_vtable };
    var responses2: [2]abi.Completion = .{ abi.Completion.init(), abi.Completion.init() };
    var submissions2: [2]abi.Submission = .{
        .{ .call = &envelope, .completion = &responses2[0] },
        .{ .call = &envelope_b, .completion = &responses2[1] },
    };
    if (abi.stdk_group(&submissions2, 2, &test_executor) != abi.Status.ok) return error.GroupExecutorFailed;
    if (responses2[0].status != abi.Status.ok or responses2[1].status != abi.Status.ok) return error.GroupExecutorCallFailed;

    var bad_record = abi.Completion.init();
    bad_record.reserved = 1;
    var mixed: [2]abi.Submission = .{
        .{ .call = &envelope, .completion = &responses[0] },
        .{ .call = &envelope, .completion = &bad_record },
    };
    if (abi.stdk_group(&mixed, 2, null) != abi.Status.invalid_call) return error.BadGroupAccepted;
    if (abi.stdk_group(null, 2, null) != abi.Status.invalid_call) return error.NullGroupAccepted;
    if (abi.stdk_group(&submissions, 0, null) != abi.Status.invalid_call) return error.EmptyGroupAccepted;
}

fn oracleRunInline(_: *anyopaque, task: abi.Task) callconv(.c) u32 {
    return task.invoke(task.context);
}

var deferred_task: ?abi.Task = null;

fn oracleRunDeferred(_: *anyopaque, task: abi.Task) callconv(.c) u32 {
    deferred_task = task;
    return abi.Status.ok;
}

var rejecting_task: ?abi.Task = null;

fn oracleRunRejectSecond(ctx: *anyopaque, task: abi.Task) callconv(.c) u32 {
    const count: *usize = @ptrCast(@alignCast(ctx));
    count.* += 1;
    if (count.* > 1) return abi.Status.resource_limit;
    rejecting_task = task;
    return abi.Status.ok;
}

fn oracleRunWithdrawing(_: *anyopaque, task: abi.Task) callconv(.c) u32 {
    const submission: *abi.Submission = @ptrCast(@alignCast(task.context));
    const completion = submission.completion orelse return abi.Status.invalid_call;
    if (@atomicLoad(u32, &completion.state, .seq_cst) == abi.Completion.cancelling) {
        completion.status = abi.Status.cancelled;
        @atomicStore(u32, &completion.state, abi.Completion.done, .seq_cst);
        return abi.Status.ok;
    }
    deferred_task = task;
    return abi.Status.ok;
}

fn runCancel(r: *harness.Runner) anyerror!void {
    harness.setup(r, harness.ids.gzip, harness.mode_stream);
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];

    var nodes: [6]harness.Node = undefined;
    nodes[0] = harness.paramProfile(r.profile_id);
    nodes[1] = harness.sourceSpan(r.input);
    nodes[2] = harness.sinkSpan(r.encoded);
    nodes[3] = harness.capabilityParam(r.caps_io);
    nodes[4] = harness.sizingModeParam(r.sizing);
    nodes[5] = harness.commitModeParam(r.commit_write);
    harness.linkNodes(&nodes);
    var envelope = abi.Call.init();
    envelope.operation = harness.ids.write;
    envelope.request = &nodes[0];
    envelope.response = &r.response;
    envelope.workspace = r.workspace.ptr;
    envelope.workspace_capacity = r.workspace.len;

    const deferred_vtable: abi.ExecutorVtable = .{ .run = oracleRunDeferred };
    const deferred_executor: abi.Executor = .{ .ptr = @constCast(&deferred_vtable), .vtable = &deferred_vtable };

    var plain_record = abi.Completion.init();
    var plain_sub: [1]abi.Submission = .{.{ .call = &envelope, .completion = &plain_record }};
    if (abi.stdk_group(&plain_sub, 1, &deferred_executor) != abi.Status.ok) return error.DeferredSubmitFailed;
    if (plain_record.state != abi.Completion.in_progress) return error.DeferredRanEarly;
    if (deferred_task) |task| _ = task.invoke(task.context) else return error.DeferredTaskLost;
    if (plain_record.state != abi.Completion.done or plain_record.status != abi.Status.ok) return error.DeferredNotCompleted;

    var pending_record = abi.Completion.init();
    var pending_sub: [1]abi.Submission = .{.{ .call = &envelope, .completion = &pending_record }};
    if (abi.stdk_group(&pending_sub, 1, &deferred_executor) != abi.Status.ok) return error.CancelSubmitFailed;
    if (abi.stdk_poll(&pending_record) != abi.Completion.pending) return error.CancelNotPending;
    if (abi.stdk_cancel(&pending_record) != abi.Status.ok) return error.CancelRequestFailed;
    if (abi.stdk_cancel(&pending_record) != abi.Status.ok) return error.CancelNotIdempotent;
    if (deferred_task) |task| _ = task.invoke(task.context) else return error.CancelTaskLost;
    if (pending_record.state != abi.Completion.done or pending_record.status != abi.Status.cancelled) return error.CancelNotHonored;

    const withdrawing_vtable: abi.ExecutorVtable = .{ .run = oracleRunDeferred };
    const withdrawing_executor: abi.Executor = .{ .ptr = @constCast(&withdrawing_vtable), .vtable = &withdrawing_vtable };
    var withdrawn_record = abi.Completion.init();
    var withdrawn_sub: [1]abi.Submission = .{.{ .call = &envelope, .completion = &withdrawn_record }};
    if (abi.stdk_group(&withdrawn_sub, 1, &withdrawing_executor) != abi.Status.ok) return error.WithdrawSubmitFailed;
    if (abi.stdk_cancel(&withdrawn_record) != abi.Status.ok) return error.WithdrawCancelFailed;
    const queued = deferred_task orelse return error.WithdrawTaskLost;
    if (oracleRunWithdrawing(@constCast(&withdrawing_vtable), queued) != abi.Status.ok) return error.WithdrawPumpFailed;
    if (withdrawn_record.state != abi.Completion.done or withdrawn_record.status != abi.Status.cancelled) return error.WithdrawNotFlipped;
    if (abi.stdk_poll(&withdrawn_record) != abi.Status.cancelled) return error.WithdrawPollMismatch;

    if (abi.stdk_cancel(&plain_record) != abi.Status.ok) return error.LateCancelRejected;

    var reject_count: usize = 0;
    const rejecting_vtable: abi.ExecutorVtable = .{ .run = oracleRunRejectSecond };
    const rejecting_executor: abi.Executor = .{ .ptr = &reject_count, .vtable = &rejecting_vtable };
    var rejected_records: [2]abi.Completion = .{ abi.Completion.init(), abi.Completion.init() };
    var rejected_subs: [2]abi.Submission = .{
        .{ .call = &envelope, .completion = &rejected_records[0] },
        .{ .call = &envelope, .completion = &rejected_records[1] },
    };
    rejecting_task = null;
    if (abi.stdk_group(&rejected_subs, 2, &rejecting_executor) != abi.Status.resource_limit) return error.GroupRejectStatus;
    if (rejected_records[0].state != abi.Completion.in_progress) return error.GroupRejectFirstState;
    if (rejected_records[1].state != abi.Completion.done or rejected_records[1].status != abi.Status.resource_limit) return error.GroupRejectSecondNotCompleted;
    if (abi.stdk_poll(&rejected_records[1]) != abi.Status.resource_limit) return error.GroupRejectPoll;
    const pending_task = rejecting_task orelse return error.GroupRejectTaskLost;
    if (pending_task.invoke(pending_task.context) != abi.Status.ok) return error.GroupRejectTaskFailed;
    if (rejected_records[0].state != abi.Completion.done or rejected_records[0].status != abi.Status.ok) return error.GroupRejectFirstNotCompleted;
    if (abi.stdk_poll(&rejected_records[0]) != abi.Status.ok) return error.GroupRejectFirstPoll;
}

fn runLifecycle(r: *harness.Runner, provider: u32) anyerror!void {
    harness.setup(r, harness.ids.gzip, harness.mode_stream);
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    try steps.writeSpan(&steps.noParams, r);

    var counts: [2]u64 = undefined;
    var state: c_int = 0;
    const storage_len = stdk_session_storage("gzip", "decode", provider);
    if (storage_len == 0 or storage_len > r.workspace.len) return error.StorageSize;
    const storage = r.workspace.ptr;

    if (stdk_session_create("gzip", "decode", storage, storage_len - 1, provider) != abi.Status.insufficient_capacity) return error.FailedCreateStatus;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.FailedCreateDestroy;
    if (stdk_session_step(storage, null, 0, null, 0, 1, &counts, &state) != abi.Status.invalid_call) return error.FailedCreateStep;

    if (stdk_session_create("gzip", "decode", storage, storage_len, provider) != abi.Status.ok) return error.CreateFailed;
    var decoded: [64]u8 = undefined;
    const first = @min(@as(usize, 16), r.encoded_len);
    const started = stdk_session_step(storage, r.encoded.ptr, first, decoded[0..].ptr, decoded.len, 0, &counts, &state);
    if (started != abi.Status.ok) return error.MidDecodeStep;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.MidDecodeDestroy;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.MidDecodeDestroyAgain;
    if (stdk_session_step(storage, null, 0, null, 0, 1, &counts, &state) != abi.Status.invalid_call) return error.MidDecodeStepAfterDestroy;

    if (stdk_session_create("gzip", "decode", storage, storage_len, provider) != abi.Status.ok) return error.RecreateFailed;
    try pumpDecode(r, storage, r.encoded[0..r.encoded_len], &decoded);
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.RecreateDestroy;

    const encode_provider = servedSessionProvider("gzip", "encode") orelse {
        try assertSessionUnavailable(r, "gzip", "encode");
        return;
    };
    const encode_len = stdk_session_storage("gzip", "encode", encode_provider);
    if (encode_len == 0 or encode_len > r.workspace.len) return error.EncodeStorageSize;
    if (stdk_session_create("gzip", "encode", storage, encode_len, encode_provider) != abi.Status.ok) return error.EncodeCreateFailed;
    const encoded = r.encoded;
    const mid = @min(@as(usize, 32), r.input.len);
    if (stdk_session_step(storage, r.input.ptr, mid, encoded.ptr, encoded.len, 0, &counts, &state) != abi.Status.ok) return error.MidEncodeStep;
    if (stdk_session_destroy(storage) != abi.Status.ok) return error.MidEncodeDestroy;
    if (stdk_session_step(storage, null, 0, null, 0, 1, &counts, &state) != abi.Status.invalid_call) return error.MidEncodeStepAfterDestroy;

    const pairs = [_]struct { component: [*:0]const u8, verb: [*:0]const u8 }{
        .{ .component = "gzip", .verb = "encode" },
        .{ .component = "zlib", .verb = "encode" },
        .{ .component = "deflate", .verb = "encode" },
        .{ .component = "gzip", .verb = "decode" },
        .{ .component = "zlib", .verb = "decode" },
        .{ .component = "deflate", .verb = "decode" },
    };
    for (pairs) |pair| {
        const pair_provider = servedSessionProvider(pair.component, pair.verb) orelse {
            try assertSessionUnavailable(r, pair.component, pair.verb);
            continue;
        };
        const pair_len = stdk_session_storage(pair.component, pair.verb, pair_provider);
        if (pair_len == 0 or pair_len > r.workspace.len) return error.CycleStorageSize;
        var cycle: usize = 0;
        while (cycle < 3) : (cycle += 1) {
            if (stdk_session_create(pair.component, pair.verb, storage, pair_len, pair_provider) != abi.Status.ok) return error.CycleCreate;
            if (stdk_session_step(storage, null, 0, null, 0, 0, &counts, &state) != abi.Status.ok) return error.CycleStep;
            if (stdk_session_destroy(storage) != abi.Status.ok) return error.CycleDestroy;
            if (stdk_session_destroy(storage) != abi.Status.ok) return error.CycleDestroyAgain;
        }
    }
}

pub const scenarios = harness.scenarios("api", &.{}, &.{
    .{
        .name = "submission cancellation boundary",
        .run = runCancel,
        .workspace_size = 1 << 20,
        .output_size = 64,
        .encoded_size = 4096,
    },
    .{
        .name = "submission api boundary",
        .run = runSubmission,
        .workspace_size = 1 << 20,
        .output_size = 64,
        .encoded_size = 4096,
    },
    .{
        .name = "session api boundary",
        .run = run,
        .workspace_size = 1 << 20,
        .output_size = 64,
        .encoded_size = 64,
    },
    .{
        .name = "session api extended boundary",
        .run = runExtended,
        .workspace_size = 16 << 20,
        .output_size = 64,
        .encoded_size = 4096,
    },
});

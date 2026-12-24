const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const steps = @import("steps.zig");

const Surface = abi.surface;

extern fn stdk_probe(plan: ?*align(1) const Surface.Plan, out: ?*align(1) Surface.Resolution, fault: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;
extern fn stdk_open(
    plan: ?*align(1) const Surface.Plan,
    storage: ?*anyopaque,
    storage_len: u64,
    alloc: ?*align(1) const Surface.Allocator,
    out: ?*align(1) ?*Surface.Handle,
    fault: ?*align(1) Surface.Fault,
) callconv(.c) Surface.Status;
extern fn stdk_advance(handle: ?*align(1) Surface.Handle, op: Surface.Op, out: ?*align(1) Surface.Progress) callconv(.c) Surface.Status;
extern fn stdk_control(handle: ?*align(1) Surface.Handle, op: Surface.Op) callconv(.c) Surface.Status;
extern fn stdk_failure(handle: ?*align(1) const Surface.Handle, out: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;
extern fn stdk_catalog(out: ?*align(1) Surface.Index, fault: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;

const MSource = struct {
    data: []const u8,
    pos: usize = 0,
    max_chunk: usize = 0,
    pending_every: usize = 0,
    calls: usize = 0,
};

const MSink = struct {
    data: []u8,
    pos: usize = 0,
    max_per_call: usize = 0,
    stall_every: usize = 0,
    calls: usize = 0,
    commits: usize = 0,
};

fn mRead(userdata: ?*anyopaque, out: ?*anyopaque, capacity: u64, length: *u64, state: *Surface.State, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const ctx: *MSource = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    ctx.calls += 1;
    if (ctx.pending_every != 0 and (ctx.calls % ctx.pending_every) == 0) {
        length.* = 0;
        state.* = Surface.state.pending;
        return Surface.status.ok;
    }
    if (ctx.pos >= ctx.data.len) {
        length.* = 0;
        state.* = Surface.state.end;
        return Surface.status.ok;
    }
    var take: usize = @intCast(@min(capacity, @as(u64, ctx.data.len - ctx.pos)));
    if (ctx.max_chunk != 0 and take > ctx.max_chunk) take = ctx.max_chunk;
    const dst: [*]u8 = @ptrCast(out.?);
    @memcpy(dst[0..take], ctx.data[ctx.pos..][0..take]);
    ctx.pos += take;
    length.* = take;
    state.* = if (ctx.pos == ctx.data.len) Surface.state.end else Surface.state.more;
    return Surface.status.ok;
}

fn mWrite(userdata: ?*anyopaque, input: ?*const anyopaque, length: u64, written: *u64, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const ctx: *MSink = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    ctx.calls += 1;
    if (ctx.stall_every != 0 and (ctx.calls % ctx.stall_every) == 0) {
        written.* = 0;
        return Surface.status.ok;
    }
    var take: usize = @intCast(@min(length, @as(u64, ctx.data.len - ctx.pos)));
    if (ctx.max_per_call != 0 and take > ctx.max_per_call) take = ctx.max_per_call;
    if (take > 0) {
        const src: [*]const u8 = @ptrCast(input.?);
        @memcpy(ctx.data[ctx.pos..][0..take], src[0..take]);
        ctx.pos += take;
    }
    written.* = take;
    return Surface.status.ok;
}

fn mCommit(userdata: ?*anyopaque, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const ctx: *MSink = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    ctx.commits += 1;
    return Surface.status.ok;
}

fn sourceStream(ctx: *MSource) Surface.Stream {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Stream), .kind = Surface.kind.stream },
        .flags = Surface.stream_flags.read,
        .userdata = ctx,
        .read = mRead,
        .write = null,
        .seek = null,
        .size = null,
        .commit = null,
    };
}

fn sinkStream(ctx: *MSink) Surface.Stream {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Stream), .kind = Surface.kind.stream },
        .flags = Surface.stream_flags.write,
        .userdata = ctx,
        .read = null,
        .write = mWrite,
        .seek = null,
        .size = null,
        .commit = null,
    };
}

fn componentFormat(component: []const u8) ?Surface.Format {
    if (std.mem.eql(u8, component, "deflate")) return 0;
    if (std.mem.eql(u8, component, "gzip")) return 1;
    if (std.mem.eql(u8, component, "zlib")) return 2;
    if (std.mem.eql(u8, component, "lz4")) return 11;
    if (std.mem.eql(u8, component, "brotli")) return 5;
    if (std.mem.eql(u8, component, "lz4-legacy")) return 12;
    if (std.mem.eql(u8, component, "tar")) return 19;
    return null;
}

const Limits = struct {
    encoded: u64 = 0,
    decoded: u64 = 0,
    work: u64 = 0,
    entries: u64 = 0,
};

fn machinePlan(component: []const u8, verb_name: []const u8, provider: u32, source: *const Surface.Stream, sink: *const Surface.Stream, limits: Limits) ?Surface.Plan {
    const format = componentFormat(component) orelse return null;
    const archive_family = std.mem.eql(u8, component, "tar");
    const verb: Surface.Verb = blk: {
        if (std.mem.eql(u8, verb_name, "encode")) break :blk if (archive_family) Surface.verb.write else Surface.verb.encode;
        if (std.mem.eql(u8, verb_name, "decode")) break :blk if (archive_family) Surface.verb.read else Surface.verb.decode;
        if (std.mem.eql(u8, verb_name, "write")) break :blk Surface.verb.write;
        if (std.mem.eql(u8, verb_name, "read")) break :blk Surface.verb.read;
        return null;
    };
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Plan), .kind = Surface.kind.plan },
        .family = if (archive_family) Surface.family.archive else Surface.family.transform,
        .verb = verb,
        .format = format,
        .provider = provider,
        .flags = 0,
        .options = null,
        .options_size = 0,
        .source = source,
        .sink = sink,
        .manifest = null,
        .manifest_count = 0,
        .prefix = null,
        .prefix_len = 0,
        .limits = .{
            .header = .{ .structure_size = @sizeOf(Surface.Limits), .kind = Surface.kind.limits },
            .encoded = limits.encoded,
            .decoded = limits.decoded,
            .work = limits.work,
            .entries = limits.entries,
            .step = 0,
        },
        .reserved = null,
        .reserved_size = 0,
    };
}

fn probeStorage(component: []const u8, verb: []const u8, provider: u32) ?u64 {
    var source_ctx = MSource{ .data = &.{} };
    var sink_buf: [1]u8 = undefined;
    var sink_ctx = MSink{ .data = &sink_buf };
    var source = sourceStream(&source_ctx);
    var sink = sinkStream(&sink_ctx);
    const plan = machinePlan(component, verb, provider, &source, &sink, .{}) orelse return null;
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_probe(&plan, &res, &fault) != Surface.status.ok) return null;
    if (res.storage_size == 0) return null;
    return res.storage_size;
}

fn servedProvider(component: []const u8, verb: []const u8) ?u32 {
    for (0..4) |raw| {
        const provider: u32 = @intCast(raw);
        if (probeStorage(component, verb, provider) != null) return provider;
    }
    return null;
}

fn probeFailsUnsupported(component: []const u8, verb: []const u8, provider: u32) bool {
    var source_ctx = MSource{ .data = &.{} };
    var sink_buf: [1]u8 = undefined;
    var sink_ctx = MSink{ .data = &sink_buf };
    var source = sourceStream(&source_ctx);
    var sink = sinkStream(&sink_ctx);
    const plan = machinePlan(component, verb, provider, &source, &sink, .{}) orelse return true;
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_probe(&plan, &res, &fault) == Surface.status.ok) return false;
    return fault.cause == Surface.cause.unsupported;
}

fn assertUnavailable(component: []const u8, verb: []const u8) !void {
    for (0..4) |raw| {
        const candidate: u32 = @intCast(raw);
        if (probeStorage(component, verb, candidate) != null) return error.UnservedProviderStored;
        if (!probeFailsUnsupported(component, verb, candidate)) return error.UnservedProviderAccepted;
    }
}

fn openMachine(
    r: *harness.Runner,
    component: []const u8,
    verb: []const u8,
    provider: u32,
    source: *const Surface.Stream,
    sink: *const Surface.Stream,
    limits: Limits,
) !?*Surface.Handle {
    const plan = machinePlan(component, verb, provider, source, sink, limits) orelse return error.UnknownComponent;
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_probe(&plan, &res, &fault) != Surface.status.ok) return error.ProbeFailed;
    if (res.storage_size == 0 or res.storage_size > r.workspace.len) return error.StorageSize;
    var handle: ?*Surface.Handle = null;
    if (stdk_open(&plan, @ptrCast(&r.workspace[0]), res.storage_size, null, &handle, &fault) != Surface.status.ok) {
        return error.OpenFailed;
    }
    return handle;
}

fn closeMachine(handle: ?*Surface.Handle) bool {
    return stdk_control(handle, Surface.op.close) == Surface.status.ok;
}

fn catalogHasFormat(format: u32) bool {
    var index = std.mem.zeroes(Surface.Index);
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_catalog(&index, &fault) != Surface.status.ok) return false;
    const descriptors = index.descriptors orelse return false;
    for (descriptors[0..@intCast(index.count)]) |descriptor| {
        _ = descriptor;
    }
    _ = format;
    return false;
}

fn catalogHasName(name: []const u8) bool {
    var index = std.mem.zeroes(Surface.Index);
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_catalog(&index, &fault) != Surface.status.ok) return false;
    const descriptors = index.descriptors orelse return false;
    for (descriptors[0..@intCast(index.count)]) |descriptor| {
        const text = std.mem.sliceTo(&descriptor.name, 0);
        if (std.mem.eql(u8, text, name)) return true;
    }
    return false;
}

fn pumpMachine(r: *harness.Runner, component: []const u8, verb: []const u8, provider: u32, source_ctx: *MSource, sink_ctx: *MSink, limits: Limits) !struct { consumed: u64, produced: u64 } {
    var source = sourceStream(source_ctx);
    var sink = sinkStream(sink_ctx);
    const handle = (try openMachine(r, component, verb, provider, &source, &sink, limits)) orelse return error.OpenFailed;
    defer _ = closeMachine(handle);
    var consumed: u64 = 0;
    var produced: u64 = 0;
    var guard: usize = 0;
    while (guard < 200000) : (guard += 1) {
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.StepFailed;
        consumed += progress.consumed;
        produced += progress.produced;
        if (progress.state == Surface.state.end) return .{ .consumed = consumed, .produced = produced };
        if (progress.state == Surface.state.pending and progress.consumed == 0 and progress.produced == 0) continue;
    }
    return error.StepLoop;
}

fn pumpDecode(r: *harness.Runner, component: []const u8, provider: u32, encoded: []const u8, decoded: []u8) !void {
    var source_ctx = MSource{ .data = encoded };
    var sink_ctx = MSink{ .data = decoded };
    const totals = try pumpMachine(r, component, "decode", provider, &source_ctx, &sink_ctx, .{});
    if (totals.produced != r.input.len or totals.consumed != encoded.len or !std.mem.eql(u8, decoded[0..totals.produced], r.input)) {
        return error.DecodeMismatch;
    }
}

fn tarEncodeBoundary(r: *harness.Runner) !void {
    const provider = servedProvider("tar", "encode") orelse return;
    var input: [517]u8 = @splat(0);
    @memset(input[124..136], '0');
    input[134] = '1';
    input[135] = '2';
    @memset(input[512..517], 'x');
    var output: [1024]u8 = @splat(0xa5);
    var source_ctx = MSource{ .data = &input };
    var sink_ctx = MSink{ .data = &output };
    var source = sourceStream(&source_ctx);
    var sink = sinkStream(&sink_ctx);
    const handle = (try openMachine(r, "tar", "encode", provider, &source, &sink, .{})) orelse return error.TarOpenFailed;
    var progress = std.mem.zeroes(Surface.Progress);
    const status = stdk_advance(handle, Surface.op.run, &progress);
    if (status != Surface.status.fail) return error.TarTruncationStatus;
    if (progress.cause != Surface.cause.data) return error.TarTruncationCause;
    if (progress.consumed != 517 or progress.produced != 517) return error.TarFailureCounts;
    if (!std.mem.eql(u8, output[0..517], &input)) return error.TarFailureOutputPrefix;
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_failure(handle, &fault) != Surface.status.ok) return error.TarFailureReadback;
    if (fault.cause != Surface.cause.data) return error.TarFailureDetail;
    if (!closeMachine(handle)) return error.TarDestroyFailed;
}

fn run(r: *harness.Runner) anyerror!void {
    r.profile_id = harness.ids.gzip;
    const provider = servedProvider("gzip", "decode") orelse {
        try assertUnavailable("gzip", "decode");
        if (!catalogHasName("gzip")) return error.CatalogMissingGzip;
        return;
    };
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    try steps.tWriteSpan(&steps.tNoParams, r);
    try steps.tQueryRead(&steps.tNoParams, r);
    try steps.tReadSpan(&steps.tNoParams, r);

    const storage_len = probeStorage("gzip", "decode", provider) orelse return error.StorageSize;
    if (storage_len > r.workspace.len) return error.StorageSize;
    if (probeStorage("absent", "decode", provider) != null) return error.AbsentStorage;
    if (probeStorage("gzip", "absent", provider) != null) return error.AbsentVerbStorage;

    var decoded: [64]u8 = undefined;
    try pumpDecode(r, "gzip", provider, r.encoded[0..r.encoded_len], &decoded);

    {
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len] };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, "gzip", "decode", provider, &source, &sink, .{})) orelse return error.CreateFailed;
        if (!closeMachine(handle)) return error.DestroyFailed;
        if (closeMachine(handle)) return error.DestroyNotIdempotent;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.StepAfterDestroy;
    }

    for ([_]u32{ 0, 1, 2, 3 }) |candidate| {
        if (candidate == provider) continue;
        if (probeStorage("gzip", "decode", candidate) == null) continue;
        try pumpDecode(r, "gzip", candidate, r.encoded[0..r.encoded_len], &decoded);
    }

    for ([_]u32{ 1, 2, 3 }) |candidate| {
        if (probeStorage("lz4", "decode", candidate) != null) return error.OnpremOnlyAvailability;
    }
    if (probeStorage("gzip", "decode", 4) != null) return error.InvalidProviderStorage;
    {
        var source_ctx = MSource{ .data = &.{} };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const plan = machinePlan("gzip", "decode", 4, &source, &sink, .{}) orelse return error.UnknownComponent;
        var handle: ?*Surface.Handle = null;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_open(&plan, @ptrCast(&r.workspace[0]), storage_len, null, &handle, &fault) != Surface.status.fail) return error.InvalidProviderAccepted;
        if (handle != null or fault.cause != Surface.cause.call) return error.InvalidProviderCause;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.InvalidProviderStep;
    }

    var unserved: ?u32 = null;
    for ([_]u32{ 0, 1, 2, 3 }) |candidate| {
        if (probeStorage("gzip", "decode", candidate) == null) {
            unserved = candidate;
            break;
        }
    }
    if (unserved) |candidate| {
        if (candidate == provider) return error.ProbeAndProviderDisagree;
        var source_ctx = MSource{ .data = &.{} };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const plan = machinePlan("gzip", "decode", candidate, &source, &sink, .{}) orelse return error.UnknownComponent;
        var handle: ?*Surface.Handle = null;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_open(&plan, @ptrCast(&r.workspace[0]), storage_len, null, &handle, &fault) != Surface.status.fail) return error.UnservedProviderAccepted;
        if (handle != null or fault.cause != Surface.cause.unsupported) return error.UnservedProviderCause;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.UnservedProviderStep;
    }

    if (!catalogHasName("gzip")) return error.CatalogMissingGzip;
    if (!catalogHasName("tar")) return error.CatalogMissingTar;

    {
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len] };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const plan = machinePlan("gzip", "decode", provider, &source, &sink, .{}) orelse return error.UnknownComponent;
        var handle: ?*Surface.Handle = null;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_open(&plan, @ptrCast(&r.workspace[0]), storage_len - 1, null, &handle, &fault) != Surface.status.fail) return error.CapacityStatus;
        if (handle != null or fault.cause != Surface.cause.capacity) return error.CapacityCause;
        if (fault.required != storage_len or fault.available != storage_len - 1) return error.CapacityDetail;
    }

    {
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len], .max_chunk = 1, .pending_every = 2 };
        var sink_ctx = MSink{ .data = &decoded, .max_per_call = 1, .stall_every = 3 };
        @memset(&decoded, 0);
        const totals = try pumpMachine(r, "gzip", "decode", provider, &source_ctx, &sink_ctx, .{});
        if (totals.produced != r.input.len or !std.mem.eql(u8, decoded[0..totals.produced], r.input)) return error.ByteMismatch;
    }

    {
        var source_ctx = MSource{ .data = r.encoded[0 .. r.encoded_len - 1] };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, "gzip", "decode", provider, &source, &sink, .{})) orelse return error.TruncatedCreateFailed;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.fail) return error.TruncatedSessionStatus;
        if (progress.cause != Surface.cause.data) return error.TruncatedCause;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_failure(handle, &fault) != Surface.status.ok) return error.TruncatedFailureReadback;
        if (fault.cause != Surface.cause.data) return error.TruncatedFailureDetail;
        var retry = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &retry) != Surface.status.fail or retry.cause != Surface.cause.data) return error.FailedSessionRetryStatus;
        var kept = std.mem.zeroes(Surface.Fault);
        if (stdk_failure(handle, &kept) != Surface.status.ok) return error.FailureReadbackRetry;
        if (kept.cause != fault.cause) return error.FailureDetailOverwritten;
        if (!closeMachine(handle)) return error.TruncatedDestroyFailed;
    }

    {
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len] };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, "gzip", "decode", provider, &source, &sink, .{ .decoded = 8 })) orelse return error.BoundedCreateFailed;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.fail or progress.cause != Surface.cause.resource) return error.BudgetNotEnforced;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_failure(handle, &fault) != Surface.status.ok or fault.cause != Surface.cause.resource) return error.BudgetDetail;
        if (!closeMachine(handle)) return error.DestroyFailed;
    }
    {
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len] };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, "gzip", "decode", provider, &source, &sink, .{ .work = 8 })) orelse return error.BoundedCreateFailed;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.fail or progress.cause != Surface.cause.resource) return error.WorkBudgetNotEnforced;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_failure(handle, &fault) != Surface.status.ok or fault.cause != Surface.cause.resource) return error.WorkBudgetDetail;
        if (!closeMachine(handle)) return error.DestroyFailed;
    }

    r.profile_id = harness.ids.deflate;
    r.input = r.corpus_buffer[0..];
    try steps.tWriteSpan(&steps.tNoParams, r);
    try pumpDecode(r, "deflate", provider, r.encoded[0..r.encoded_len], &decoded);
    if (!catalogHasName("deflate")) return error.CatalogMissingDeflate;

    try runLifecycle(r, provider);
}

fn runExtended(r: *harness.Runner) anyerror!void {
    r.profile_id = harness.ids.zlib;
    const provider = servedProvider("zlib", "decode") orelse {
        try assertUnavailable("zlib", "decode");
        return;
    };
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    try steps.tWriteSpan(&steps.tNoParams, r);
    try steps.tQueryRead(&steps.tNoParams, r);
    try steps.tReadSpan(&steps.tNoParams, r);
    var decoded: [64]u8 = undefined;
    try pumpDecode(r, "zlib", provider, r.encoded[0..r.encoded_len], &decoded);

    {
        r.encoded[r.encoded_len - 1] ^= 0xFF;
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len] };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, "zlib", "decode", provider, &source, &sink, .{})) orelse return error.ZlibCreateFailed;
        var progress = std.mem.zeroes(Surface.Progress);
        const status = stdk_advance(handle, Surface.op.run, &progress);
        r.encoded[r.encoded_len - 1] ^= 0xFF;
        if (status != Surface.status.fail or progress.cause != Surface.cause.integrity) return error.ZlibCorruptAccepted;
        if (!closeMachine(handle)) return error.DestroyFailed;
    }

    const encode_cases = [_]struct { component: []const u8, profile: harness.Id }{
        .{ .component = "deflate", .profile = harness.ids.deflate },
        .{ .component = "gzip", .profile = harness.ids.gzip },
        .{ .component = "zlib", .profile = harness.ids.zlib },
        .{ .component = "lz4", .profile = harness.ids.lz4 },
    };
    for (encode_cases) |case| {
        const case_provider = servedProvider(case.component, "encode") orelse {
            try assertUnavailable(case.component, "encode");
            continue;
        };
        var source_ctx = MSource{ .data = r.input };
        var sink_ctx = MSink{ .data = r.encoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, case.component, "encode", case_provider, &source, &sink, .{})) orelse return error.EncodeCreateFailed;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.EncodeSessionFailed;
        const produced: usize = @intCast(progress.produced);
        if (!closeMachine(handle)) return error.DestroyFailed;

        r.profile_id = case.profile;
        _ = steps.read(r, .{}, r.encoded[0..produced], decoded[0..]);
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != r.input.len or !std.mem.eql(u8, decoded[0..r.input.len], r.input)) return error.EncodeRoundtripMismatch;
        r.profile_id = harness.ids.zlib;
        r.input = r.corpus_buffer[0..];
    }

    r.profile_id = harness.ids.lz4;
    r.input = r.corpus_buffer[0..];
    try steps.tWriteSpan(&steps.tNoParams, r);
    const lz4_provider = servedProvider("lz4", "decode") orelse {
        try assertUnavailable("lz4", "decode");
        return;
    };
    try pumpDecode(r, "lz4", lz4_provider, r.encoded[0..r.encoded_len], &decoded);
    {
        r.encoded[r.encoded_len - 1] ^= 0xFF;
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len] };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, "lz4", "decode", lz4_provider, &source, &sink, .{})) orelse return error.Lz4CreateFailed;
        var progress = std.mem.zeroes(Surface.Progress);
        const status = stdk_advance(handle, Surface.op.run, &progress);
        r.encoded[r.encoded_len - 1] ^= 0xFF;
        if (status != Surface.status.fail or progress.cause != Surface.cause.integrity) return error.Lz4CorruptAccepted;
        if (!closeMachine(handle)) return error.DestroyFailed;
    }
    if (lz4_provider != 0) return error.Lz4ProviderNotOnprem;
    if (probeStorage("lz4", "decode", 1) != null) return error.OnpremOnlyAvailability;
    {
        var source_ctx = MSource{ .data = &.{} };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const plan = machinePlan("lz4", "decode", 1, &source, &sink, .{}) orelse return error.UnknownComponent;
        var handle: ?*Surface.Handle = null;
        var fault = std.mem.zeroes(Surface.Fault);
        const storage_len = probeStorage("lz4", "decode", lz4_provider) orelse return error.Lz4StorageSize;
        if (stdk_open(&plan, @ptrCast(&r.workspace[0]), storage_len, null, &handle, &fault) != Surface.status.fail) return error.OnpremOnlyAccepted;
        if (handle != null or fault.cause != Surface.cause.unsupported) return error.OnpremOnlyCause;
    }
    for ([_][]const u8{ "zlib", "deflate", "gzip", "lz4" }) |name| {
        if (!catalogHasName(name)) return error.CatalogMissingPair;
    }
    try tarEncodeBoundary(r);
}

fn machineEncode(r: *harness.Runner, data: []const u8, sink_data: []u8) !usize {
    const provider = servedProvider("gzip", "encode") orelse return error.EncodeUnavailable;
    var source_ctx = MSource{ .data = data };
    var sink_ctx = MSink{ .data = sink_data };
    var source = sourceStream(&source_ctx);
    var sink = sinkStream(&sink_ctx);
    const handle = (try openMachine(r, "gzip", "encode", provider, &source, &sink, .{})) orelse return error.EncodeOpenFailed;
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.EncodeFailed;
    const produced = sink_ctx.pos;
    if (!closeMachine(handle)) return error.EncodeCloseFailed;
    return produced;
}

fn runSequential(r: *harness.Runner) anyerror!void {
    r.profile_id = harness.ids.gzip;
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];

    r.encoded_len = try machineEncode(r, r.input, r.encoded);
    if (r.encoded_len == 0) return error.EncodedLength;

    {
        var source_ctx = MSource{ .data = &.{} };
        var sink_ctx = MSink{ .data = r.encoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const provider = servedProvider("gzip", "encode") orelse return error.EncodeUnavailable;
        const plan = machinePlan("gzip", "encode", provider, &source, &sink, .{}) orelse return error.UnknownComponent;
        var handle: ?*Surface.Handle = null;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_open(&plan, null, 0, null, &handle, &fault) != Surface.status.fail or handle != null) return error.NullOpenAccepted;
        if (fault.cause != Surface.cause.call) return error.NullOpenCause;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.NullAdvanceAccepted;
    }

    try steps.tQueryRead(&steps.tNoParams, r);
    try steps.tReadSpan(&steps.tNoParams, r);

    var second_frame: [4096]u8 = undefined;
    const second_len = try machineEncode(r, r.input, &second_frame);
    if (second_len != r.encoded_len or !std.mem.eql(u8, r.encoded[0..r.encoded_len], second_frame[0..second_len])) return error.GroupFramesDiffer;
}

const CancelGate = struct {
    entered: std.atomic.Value(u32) = .init(0),
    done: std.atomic.Value(u32) = .init(0),
    handle: ?*Surface.Handle = null,
    control_status: Surface.Status = Surface.status.fail,

    fn cancelThread(self: *CancelGate) void {
        while (self.entered.load(.acquire) == 0) std.atomic.spinLoopHint();
        if (self.handle) |handle| {
            self.control_status = stdk_control(handle, Surface.op.cancel);
        }
        self.done.store(1, .release);
    }
};

fn cancelRead(userdata: ?*anyopaque, _: ?*anyopaque, _: u64, length: *u64, state: *Surface.State, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const gate: *CancelGate = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    if (gate.entered.swap(1, .acq_rel) == 0) {
        while (gate.done.load(.acquire) == 0) std.atomic.spinLoopHint();
    }
    length.* = 0;
    state.* = Surface.state.pending;
    return Surface.status.ok;
}

fn runCancel(r: *harness.Runner) anyerror!void {
    r.profile_id = harness.ids.gzip;
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    try steps.tWriteSpan(&steps.tNoParams, r);
    const provider = servedProvider("gzip", "decode") orelse return error.CancelUnavailable;

    {
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len] };
        var sink_ctx = MSink{ .data = r.output };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, "gzip", "decode", provider, &source, &sink, .{})) orelse return error.CancelOpenFailed;
        if (stdk_control(handle, Surface.op.cancel) != Surface.status.ok) return error.CancelRequestFailed;
        if (stdk_control(handle, Surface.op.cancel) != Surface.status.ok) return error.CancelNotIdempotent;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.cancelled) return error.CancelNotHonored;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_failure(handle, &fault) != Surface.status.ok or fault.cause != Surface.cause.cancelled) return error.CancelFaultMismatch;
        if (!closeMachine(handle)) return error.CancelCloseFailed;
        if (stdk_control(handle, Surface.op.cancel) == Surface.status.ok) return error.LateCancelAccepted;
    }

    {
        var gate = CancelGate{};
        var sink_ctx = MSink{ .data = r.output };
        var sink = sinkStream(&sink_ctx);
        var cancel_stream = Surface.Stream{
            .header = .{ .structure_size = @sizeOf(Surface.Stream), .kind = Surface.kind.stream },
            .flags = Surface.stream_flags.read,
            .userdata = &gate,
            .read = cancelRead,
            .write = null,
            .seek = null,
            .size = null,
            .commit = null,
        };
        const handle = (try openMachine(r, "gzip", "decode", provider, &cancel_stream, &sink, .{})) orelse return error.CancelOpenFailed;
        gate.handle = handle;
        const thread = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, CancelGate.cancelThread, .{&gate});
        var progress = std.mem.zeroes(Surface.Progress);
        const status = stdk_advance(handle, Surface.op.step, &progress);
        if (gate.entered.load(.acquire) == 0) gate.entered.store(1, .release);
        thread.join();
        if (gate.control_status != Surface.status.ok) return error.CancelControlStatus;
        if (status != Surface.status.fail or progress.cause != Surface.cause.cancelled) return error.CancelThreadNotHonored;
        var retry = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &retry) != Surface.status.fail or retry.cause != Surface.cause.cancelled) return error.CancelSticky;
        if (!closeMachine(handle)) return error.ThreadCancelCloseFailed;
    }
}

fn runLifecycle(r: *harness.Runner, provider: u32) anyerror!void {
    r.profile_id = harness.ids.gzip;
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    try steps.tWriteSpan(&steps.tNoParams, r);

    const storage_len = probeStorage("gzip", "decode", provider) orelse return error.StorageSize;
    if (storage_len > r.workspace.len) return error.StorageSize;
    var decoded: [64]u8 = undefined;

    {
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len] };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const plan = machinePlan("gzip", "decode", provider, &source, &sink, .{}) orelse return error.UnknownComponent;
        var handle: ?*Surface.Handle = null;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_open(&plan, @ptrCast(&r.workspace[0]), storage_len - 1, null, &handle, &fault) != Surface.status.fail) return error.FailedCreateStatus;
        if (handle != null or fault.cause != Surface.cause.capacity) return error.FailedCreateCause;
        if (fault.required != storage_len or fault.available != storage_len - 1) return error.FailedCreateRequirement;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.FailedCreateStep;
    }

    {
        var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len] };
        var sink_ctx = MSink{ .data = &decoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, "gzip", "decode", provider, &source, &sink, .{})) orelse return error.CreateFailed;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.MidDecodeStep;
        if (!closeMachine(handle)) return error.MidDecodeDestroy;
        if (closeMachine(handle)) return error.MidDecodeDestroyAgain;
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.MidDecodeStepAfterDestroy;
    }
    try pumpDecode(r, "gzip", provider, r.encoded[0..r.encoded_len], &decoded);

    const encode_provider = servedProvider("gzip", "encode") orelse {
        try assertUnavailable("gzip", "encode");
        return;
    };
    {
        var source_ctx = MSource{ .data = r.input };
        var sink_ctx = MSink{ .data = r.encoded };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, "gzip", "encode", encode_provider, &source, &sink, .{})) orelse return error.EncodeCreateFailed;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.MidEncodeStep;
        if (!closeMachine(handle)) return error.MidEncodeDestroy;
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.MidEncodeStepAfterDestroy;
    }

    const pairs = [_]struct { component: []const u8, verb: []const u8 }{
        .{ .component = "gzip", .verb = "encode" },
        .{ .component = "zlib", .verb = "encode" },
        .{ .component = "deflate", .verb = "encode" },
        .{ .component = "gzip", .verb = "decode" },
        .{ .component = "zlib", .verb = "decode" },
        .{ .component = "deflate", .verb = "decode" },
    };
    for (pairs) |pair| {
        const pair_provider = servedProvider(pair.component, pair.verb) orelse {
            try assertUnavailable(pair.component, pair.verb);
            continue;
        };
        var cycle: usize = 0;
        while (cycle < 3) : (cycle += 1) {
            var source_ctx = MSource{ .data = &.{}, .pending_every = 1 };
            var sink_buf: [1]u8 = undefined;
            var sink_ctx = MSink{ .data = &sink_buf };
            var source = sourceStream(&source_ctx);
            var sink = sinkStream(&sink_ctx);
            const handle = (try openMachine(r, pair.component, pair.verb, pair_provider, &source, &sink, .{})) orelse return error.CycleCreate;
            var progress = std.mem.zeroes(Surface.Progress);
            const status = stdk_advance(handle, Surface.op.step, &progress);
            if (status != Surface.status.ok) return error.CycleStep;
            if (!closeMachine(handle)) return error.CycleDestroy;
            if (closeMachine(handle)) return error.CycleDestroyAgain;
        }
    }
}

const short_in_pattern = [_]usize{ 0, 1, 2, 5 };
const short_out_pattern = [_]usize{ 0, 1, 3 };

fn pumpShort(r: *harness.Runner, component: []const u8, verb: []const u8, provider: u32, input: []const u8, output: []u8) !usize {
    var source_ctx = MSource{ .data = input, .max_chunk = 1, .pending_every = 2 };
    var sink_ctx = MSink{ .data = output, .max_per_call = 1, .stall_every = 3 };
    var source = sourceStream(&source_ctx);
    var sink = sinkStream(&sink_ctx);
    const handle = (try openMachine(r, component, verb, provider, &source, &sink, .{})) orelse return error.ShortOpenFailed;
    defer _ = closeMachine(handle);
    var produced: usize = 0;
    var guard: usize = 0;
    while (guard < 200000) : (guard += 1) {
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.ShortStepFailed;
        produced += @intCast(progress.produced);
        if (progress.state == Surface.state.end) break;
    }
    if (guard == 200000) return error.ShortStepLoop;
    return produced;
}

fn runShortResume(r: *harness.Runner) anyerror!void {
    r.profile_id = harness.ids.gzip;
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    try steps.tWriteSpan(&steps.tNoParams, r);
    const decode_provider = servedProvider("gzip", "decode") orelse return error.ShortDecodeUnavailable;
    var decoded: [64]u8 = undefined;
    const produced = try pumpShort(r, "gzip", "decode", decode_provider, r.encoded[0..r.encoded_len], &decoded);
    if (produced != r.input.len or !std.mem.eql(u8, decoded[0..produced], r.input)) return error.ShortDecodeMismatch;

    const encode_cases = [_][]const u8{ "deflate", "gzip", "zlib", "lz4" };
    for (encode_cases) |component| {
        const encode_provider = servedProvider(component, "encode") orelse continue;
        const frame_len = try pumpShort(r, component, "encode", encode_provider, r.input, r.encoded[0..]);
        if (frame_len == 0 or frame_len > r.encoded.len) return error.ShortEncodeLength;
        const case_provider = servedProvider(component, "decode") orelse return error.ShortDecodeCaseUnavailable;
        @memset(&decoded, 0);
        const round = try pumpShort(r, component, "decode", case_provider, r.encoded[0..frame_len], &decoded);
        if (round != r.input.len or !std.mem.eql(u8, decoded[0..round], r.input)) return error.ShortEncodeDecodeMismatch;
    }
}

fn runPending(r: *harness.Runner) anyerror!void {
    const pairs = [_]struct { component: []const u8, verb: []const u8 }{
        .{ .component = "gzip", .verb = "decode" },
        .{ .component = "gzip", .verb = "encode" },
        .{ .component = "deflate", .verb = "decode" },
        .{ .component = "deflate", .verb = "encode" },
        .{ .component = "zlib", .verb = "decode" },
        .{ .component = "zlib", .verb = "encode" },
        .{ .component = "lz4", .verb = "decode" },
        .{ .component = "lz4", .verb = "encode" },
        .{ .component = "brotli", .verb = "decode" },
        .{ .component = "lz4-legacy", .verb = "decode" },
        .{ .component = "tar", .verb = "encode" },
    };
    for (pairs) |pair| {
        const provider = servedProvider(pair.component, pair.verb) orelse continue;
        var source_ctx = MSource{ .data = &.{}, .pending_every = 1 };
        var sink_buf: [1]u8 = undefined;
        var sink_ctx = MSink{ .data = &sink_buf };
        var source = sourceStream(&source_ctx);
        var sink = sinkStream(&sink_ctx);
        const handle = (try openMachine(r, pair.component, pair.verb, provider, &source, &sink, .{})) orelse return error.PendingCreate;
        for (0..3) |_| {
            var progress = std.mem.zeroes(Surface.Progress);
            if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.PendingStepStatus;
            if (progress.consumed != 0 or progress.produced != 0) return error.PendingStepProgress;
            if (progress.state != Surface.state.pending) return error.PendingStepState;
        }
        if (!closeMachine(handle)) return error.PendingDestroy;
    }

    r.profile_id = harness.ids.gzip;
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
    try steps.tWriteSpan(&steps.tNoParams, r);
    const provider = servedProvider("gzip", "decode") orelse return;
    var source_ctx = MSource{ .data = r.encoded[0..r.encoded_len], .pending_every = 1 };
    var decoded: [64]u8 = undefined;
    var sink_ctx = MSink{ .data = &decoded };
    var source = sourceStream(&source_ctx);
    var sink = sinkStream(&sink_ctx);
    const handle = (try openMachine(r, "gzip", "decode", provider, &source, &sink, .{})) orelse return error.PendingCreate;
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.PendingResumeStatus;
    if (progress.consumed != 0 or progress.produced != 0 or progress.state != Surface.state.pending) return error.PendingResumeState;
    source_ctx.pending_every = 0;
    var guard: usize = 0;
    while (guard < 10000) : (guard += 1) {
        progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.PendingResumeStep;
        if (progress.state == Surface.state.end) break;
    }
    if (guard == 10000) return error.PendingResumeLoop;
    if (!std.mem.eql(u8, decoded[0..r.input.len], r.input)) return error.PendingResumeMismatch;
    if (!closeMachine(handle)) return error.PendingResumeDestroy;
}

pub const scenarios = harness.scenarios("api", &.{}, &.{
    .{
        .name = "machine cancellation boundary",
        .run = runCancel,
        .workspace_size = 1 << 20,
        .output_size = 64,
        .encoded_size = 4096,
    },
    .{
        .name = "machine sequential boundary",
        .run = runSequential,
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
    .{
        .name = "session short resume boundary",
        .run = runShortResume,
        .workspace_size = 16 << 20,
        .output_size = 256,
        .encoded_size = 8192,
    },
    .{
        .name = "session pending boundary",
        .run = runPending,
        .workspace_size = 64 << 20,
        .output_size = 256,
        .encoded_size = 8192,
    },
});

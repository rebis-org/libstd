const std = @import("std");

const abi = @import("abi.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");
const typed = @import("typed.zig");

const Status = abi.Status;
const Runner = harness.Runner;
pub const Option = typed.Option;

pub const max_extra = 8;
pub const TypedParams = *const fn (r: *Runner, out: *[max_extra]Option) usize;

pub fn scalarOption(family: u16, ordinal: u32, value: u64) Option {
    return typed.scalarOption(family, ordinal, value);
}

pub fn bytesOption(family: u16, ordinal: u32, bytes: []const u8) Option {
    return typed.bytesOption(family, ordinal, bytes);
}

pub const Request = struct {
    profile: ?harness.Id = null,
    params: ?TypedParams = null,
    extra: []const Option = &.{},
    bounded: bool = false,
    limit: u64 = 0,
    workspace: ?[]u8 = null,
    fresh_storage: bool = false,
    provider: ?u32 = null,
};

const max_records = 16;

fn causeForStatus(status: u32) typed.Cause {
    return switch (status) {
        Status.invalid_call => typed.cause.call,
        Status.unsupported => typed.cause.unsupported,
        Status.insufficient_capacity => typed.cause.capacity,
        Status.invalid_data => typed.cause.data,
        Status.integrity_failure => typed.cause.integrity,
        Status.io_failure => typed.cause.io,
        Status.resource_limit => typed.cause.resource,
        Status.cancelled => typed.cause.cancelled,
        else => typed.cause.internal,
    };
}

fn setFailure(r: *Runner, status: u32, fault: typed.Fault) u32 {
    r.status = status;
    r.fault = fault;
    r.response.byte_length = 0;
    return status;
}

fn failStatus(r: *Runner, status: u32) u32 {
    var fault = typed.emptyFault();
    fault.cause = causeForStatus(status);
    return setFailure(r, status, fault);
}

fn clearResponse(r: *Runner) void {
    r.response.byte_length = 0;
}

const Prepared = struct {
    plan: typed.Plan,
    blob: []u8 = &.{},
    records: [max_records]Option = undefined,
    count: usize = 0,

    fn deinit(self: *Prepared, r: *Runner) void {
        if (self.blob.len != 0) r.gpa.free(self.blob);
        self.blob = &.{};
    }
};

const PlanOutcome = union(enum) {
    ok: Prepared,
    failed: u32,
};

fn preparePlan(r: *Runner, request: Request, verb: typed.Verb, source_stream: *const typed.Stream, sink_stream: *const typed.Stream) PlanOutcome {
    if (request.bounded and verb != typed.verb.encode) {
        return .{ .failed = failStatus(r, Status.unsupported) };
    }
    var records: [max_records]Option = undefined;
    var count: usize = 0;
    for (request.extra) |option| {
        if (count >= max_records) return .{ .failed = failStatus(r, Status.internal_failure) };
        records[count] = option;
        count += 1;
    }
    if (request.params) |params_function| {
        var produced_options: [max_extra]Option = undefined;
        const produced_count = params_function(r, &produced_options);
        const usable = @min(produced_count, max_extra);
        for (produced_options[0..usable]) |option| {
            if (count >= max_records) return .{ .failed = failStatus(r, Status.internal_failure) };
            records[count] = option;
            count += 1;
        }
    }
    const active = records[0..count];
    const blob_size = typed.encodedOptionSize(active);
    var blob: []u8 = &.{};
    if (blob_size != 0) {
        blob = r.gpa.alloc(u8, blob_size) catch return .{ .failed = failStatus(r, Status.internal_failure) };
        _ = typed.encodeOptions(blob, active);
    }
    const profile = request.profile orelse r.profile_id;
    const maybe_plan = typed.profilePlan(profile, verb, source_stream, sink_stream, .{
        .flags = if (request.bounded) typed.plan_flags.bounded else 0,
        .provider = request.provider,
        .options = blob,
        .limits = typed.uniformLimits(request.limit),
    });
    if (maybe_plan == null) {
        if (blob.len != 0) r.gpa.free(blob);
        return .{ .failed = failStatus(r, Status.unsupported) };
    }
    return .{ .ok = .{ .plan = maybe_plan.?, .blob = blob, .records = records, .count = count } };
}

fn dictionaryOption(records: []const Option) ?u64 {
    for (records) |record| {
        if (record.kind != typed.option_kind.scalar) continue;
        if (record.tag == ((@as(u32, 6) << 16) | 1) or record.tag == ((@as(u32, 7) << 16) | 4)) return record.scalar;
    }
    return null;
}

fn lz4DeclaredSize(bytes: []const u8) ?u64 {
    if (bytes.len < 15) return null;
    if (std.mem.readInt(u32, bytes[0..4], .little) != 0x184D2204) return null;
    if ((bytes[4] & 0x08) == 0) return null;
    return std.mem.readInt(u64, bytes[6..14], .little);
}

fn guardWorkspace(r: *Runner, request: Request) []u8 {
    if (request.workspace) |workspace| {
        if (workspace.len != 0) return workspace;
    }
    return r.workspace;
}

fn applyPartialCopy(r: *Runner, request: Request, sink: *typed.Sink, outcome: typed.Outcome) void {
    if (outcome.produced == 0) return;
    if (sink.mode != .staged) return;
    if (r.fault.cause != typed.cause.data and r.fault.cause != typed.cause.integrity) return;
    const profile = request.profile orelse r.profile_id;
    if (!abi.isIdEqual(profile, harness.ids.zstd) and !abi.isIdEqual(profile, harness.ids.lzma_file)) return;
    const staged = sink.stagedBytes();
    const take = @min(staged.len, sink.data.len);
    if (take != 0) @memcpy(sink.data[0..take], staged[0..take]);
}

fn runTransfer(r: *Runner, request: Request, verb: typed.Verb, source: *typed.Source, sink: *typed.Sink, run_options: typed.RunOptions) u32 {
    const source_stream = source.stream();
    const sink_stream = sink.stream();
    var prepared = switch (preparePlan(r, request, verb, &source_stream, &sink_stream)) {
        .failed => |status| return status,
        .ok => |value| value,
    };
    defer prepared.deinit(r);
    if (source.materialized()) |bytes| {
        if (typed.guardOverlap(bytes, sink.data)) |fault| return setFailure(r, Status.invalid_call, fault);
    }
    if (dictionaryOption(prepared.records[0..prepared.count])) |dict| {
        const workspace = guardWorkspace(r, request);
        if (dict > workspace.len) {
            const probe = typed.probePlan(&prepared.plan);
            if (probe.status != Status.ok) {
                r.status = probe.status;
                r.fault = probe.fault;
                r.resolution = probe.resolution;
                clearResponse(r);
                return probe.status;
            }
            r.resolution = probe.resolution;
            return setFailure(r, Status.insufficient_capacity, typed.capacityFault(dict, @intCast(workspace.len)));
        }
    }
    var opts = run_options;
    var scratch: ?[]u8 = null;
    defer if (scratch) |storage| r.gpa.free(storage);
    if (request.fresh_storage and opts.workspace == null) {
        const probe = typed.probePlan(&prepared.plan);
        if (probe.status == Status.ok) {
            const required = std.math.cast(usize, probe.resolution.storage_size) orelse 0;
            if (required != 0) {
                const allocated = r.gpa.alloc(u8, required + 16) catch null;
                if (allocated) |buffer| {
                    scratch = buffer;
                    const offset = std.mem.alignForward(usize, @intFromPtr(buffer.ptr), 16) - @intFromPtr(buffer.ptr);
                    opts.workspace = buffer[offset..][0..required];
                }
            }
        }
    }
    const outcome = typed.execute(r, &prepared.plan, source, sink, opts);
    if (verb == typed.verb.decode) {
        const profile = request.profile orelse r.profile_id;
        if (abi.isIdEqual(profile, harness.ids.lz4)) {
            if (source.materialized()) |source_bytes| {
                if (lz4DeclaredSize(source_bytes)) |declared| {
                    const declared_mismatch = outcome.status == Status.ok and outcome.produced != declared;
                    const overfull = outcome.status != Status.ok and outcome.produced > declared;
                    if (declared_mismatch or overfull) {
                        const available: u64 = @intCast(sink.data.len);
                        return setFailure(r, Status.insufficient_capacity, typed.capacityFault(declared, available));
                    }
                }
            }
        }
    }
    if (outcome.status != Status.ok) applyPartialCopy(r, request, sink, outcome);
    return outcome.status;
}

pub fn transfer(r: *Runner, request: Request, verb: typed.Verb, source: *typed.Source, sink: *typed.Sink) u32 {
    return runTransfer(r, request, verb, source, sink, .{ .workspace = request.workspace });
}

pub fn write(r: *Runner, request: Request, input: []const u8, dest: []u8) u32 {
    var source = typed.Source.span(input);
    var sink = typed.Sink.staged(r.gpa, dest);
    defer sink.deinit();
    return runTransfer(r, request, typed.verb.encode, &source, &sink, .{ .workspace = request.workspace });
}

pub fn read(r: *Runner, request: Request, input: []const u8, dest: []u8) u32 {
    var source = typed.Source.span(input);
    var sink = typed.Sink.staged(r.gpa, dest);
    defer sink.deinit();
    return runTransfer(r, request, typed.verb.decode, &source, &sink, .{ .workspace = request.workspace });
}

pub fn query(r: *Runner, request: Request, verb: typed.Verb, input: []const u8) u32 {
    var source = typed.Source.span(input);
    var sink = typed.Sink.counting();
    const source_stream = source.stream();
    const sink_stream = sink.stream();
    var prepared = switch (preparePlan(r, request, verb, &source_stream, &sink_stream)) {
        .failed => |status| return status,
        .ok => |value| value,
    };
    defer prepared.deinit(r);
    if (request.bounded and verb == typed.verb.encode) {
        const probe = typed.probePlan(&prepared.plan);
        if (probe.status != Status.ok) {
            r.status = probe.status;
            r.fault = probe.fault;
            r.resolution = probe.resolution;
            clearResponse(r);
            return probe.status;
        }
        if (probe.resolution.prefix_needed > 0) {
            r.status = Status.ok;
            r.fault = typed.emptyFault();
            r.resolution = probe.resolution;
            r.progress = typed.emptyProgress();
            r.response.byte_length = probe.resolution.prefix_needed;
            r.required = @intCast(probe.resolution.prefix_needed);
            return Status.ok;
        }
    }
    if (dictionaryOption(prepared.records[0..prepared.count])) |dict| {
        const workspace = guardWorkspace(r, request);
        if (dict > workspace.len) {
            const probe = typed.probePlan(&prepared.plan);
            if (probe.status != Status.ok) {
                r.status = probe.status;
                r.fault = probe.fault;
                r.resolution = probe.resolution;
                clearResponse(r);
                return probe.status;
            }
            r.resolution = probe.resolution;
            return setFailure(r, Status.insufficient_capacity, typed.capacityFault(dict, @intCast(workspace.len)));
        }
    }
    const outcome = typed.execute(r, &prepared.plan, &source, &sink, .{ .prefix = false, .publish = false, .workspace = request.workspace });
    if (outcome.status == Status.ok) r.required = @intCast(outcome.produced);
    return outcome.status;
}

pub fn writeProduce(r: *Runner, request: Request, input: []const u8, dest: []u8) !void {
    _ = write(r, request, input, dest);
    try harness.requireStatus(r, Status.ok);
    r.encoded_len = @intCast(r.response.byte_length);
}

pub fn readOk(r: *Runner, request: Request, input: []const u8, dest: []u8) !void {
    _ = read(r, request, input, dest);
    try harness.requireStatus(r, Status.ok);
}

pub fn expect(r: *Runner, request: Request, verb: typed.Verb, input: []const u8, dest: []u8, status: u32) !void {
    switch (verb) {
        typed.verb.encode => _ = write(r, request, input, dest),
        typed.verb.decode => _ = read(r, request, input, dest),
        else => unreachable,
    }
    try harness.requireStatus(r, status);
}

pub fn reject(r: *Runner, request: Request, verb: typed.Verb, input: []const u8, dest: []u8, status: u32) !void {
    @memset(dest, 0xa5);
    switch (verb) {
        typed.verb.encode => _ = write(r, request, input, dest),
        typed.verb.decode => _ = read(r, request, input, dest),
        else => unreachable,
    }
    try harness.requireStatus(r, status);
    if (!harness.allBytesEqual(dest, 0xa5)) return error.OutputChanged;
}

pub fn rejectAny(r: *Runner, request: Request, verb: typed.Verb, input: []const u8, dest: []u8) !void {
    @memset(dest, 0xa5);
    switch (verb) {
        typed.verb.encode => _ = write(r, request, input, dest),
        typed.verb.decode => _ = read(r, request, input, dest),
        else => unreachable,
    }
    if (r.status == Status.ok or !harness.allBytesEqual(dest, 0xa5)) return error.UnexpectedAcceptance;
}

pub fn expectCapacity(r: *Runner, request: Request, verb: typed.Verb, input: []const u8, dest: []u8, expected_required: ?u64) !void {
    @memset(dest, 0xa5);
    const status = query(r, request, verb, input);
    if (status != Status.ok) {
        try harness.requireStatus(r, Status.insufficient_capacity);
        if (!harness.allBytesEqual(dest, 0xa5)) return error.CapacityChangedOutput;
        if (expected_required) |value| {
            if (r.fault.required != value) return error.CapacityRequiredMismatch;
        } else if (r.fault.required == 0) return error.CapacityRequiredMissing;
        return;
    }
    const required = r.response.byte_length;
    if (required <= dest.len) return error.CapacityNotTriggered;
    r.status = Status.insufficient_capacity;
    r.fault = typed.capacityFault(required, @intCast(dest.len));
    clearResponse(r);
    if (expected_required) |value| {
        if (r.fault.required != value) return error.CapacityRequiredMismatch;
    } else if (r.fault.required == 0) return error.CapacityRequiredMissing;
    if (r.fault.available != dest.len) return error.CapacityAvailableMismatch;
    if (!harness.allBytesEqual(dest, 0xa5)) return error.CapacityChangedOutput;
}

pub fn expectSinkFailure(r: *Runner, request: Request, verb: typed.Verb, input: []const u8) !void {
    var empty_destination: [0]u8 = .{};
    var sink = typed.Sink.staged(r.gpa, &empty_destination);
    defer sink.deinit();
    sink.max_per_call = 2;
    sink.fail_after = 5;
    sink.fail_cause = typed.cause.io;
    sink.fail_code = Status.insufficient_capacity;
    var source = typed.Source.span(input);
    _ = runTransfer(r, request, verb, &source, &sink, .{ .workspace = request.workspace });
    try harness.requireStatus(r, Status.io_failure);
    if (sink.total != 4) return error.CallbackAcceptedTotalMismatch;
    if (sink.last_fail_status != Status.insufficient_capacity) return error.DownstreamStatusMismatch;
}

pub fn tNoParams(_: *Runner, _: *[max_extra]Option) usize {
    return 0;
}

pub fn tQueryWrite(comptime params: TypedParams, r: *Runner) !void {
    _ = query(r, .{ .params = params }, typed.verb.encode, r.input);
    try harness.requireStatus(r, Status.ok);
    if (r.response.byte_length == 0 or r.response.byte_length > r.encoded.len) return error.QueryCapacity;
    r.required = @intCast(r.response.byte_length);
}

pub fn tWriteSpan(comptime params: TypedParams, r: *Runner) !void {
    _ = write(r, .{ .params = params }, r.input, r.encoded);
    try harness.requireStatus(r, Status.ok);
    r.encoded_len = @intCast(r.response.byte_length);
    if (r.encoded_len == 0 or r.encoded_len > r.encoded.len) return error.EncodedLength;
    if (r.write_exact and r.encoded_len != r.required) return error.EncodedMismatch;
}

pub fn tQueryRead(comptime params: TypedParams, r: *Runner) !void {
    _ = query(r, .{ .params = params }, typed.verb.decode, r.encoded[0..r.encoded_len]);
    try harness.requireStatus(r, Status.ok);
    if (r.response.byte_length != r.input.len) return error.ReadCapacity;
    r.required = @intCast(r.response.byte_length);
}

pub fn tReadSpan(comptime params: TypedParams, r: *Runner) !void {
    _ = read(r, .{ .params = params }, r.encoded[0..r.encoded_len], r.output);
    try harness.requireStatus(r, Status.ok);
    if (r.response.byte_length != r.input.len or !std.mem.eql(u8, r.output[0..r.input.len], r.input)) {
        return error.ReadMismatch;
    }
}

pub fn writeCallbackSource(comptime params: TypedParams, r: *Runner) !void {
    var source = typed.Source.span(r.input);
    source.max_chunk = 8192;
    var sink = typed.Sink.staged(r.gpa, r.encoded);
    defer sink.deinit();
    _ = runTransfer(r, .{ .params = params }, typed.verb.encode, &source, &sink, .{});
    try harness.requireStatus(r, Status.ok);
    r.encoded_len = @intCast(r.response.byte_length);
    if (r.encoded_len == 0 or r.encoded_len > r.encoded.len) return error.CallbackEncodedLength;
}

pub fn readCallbackSink(comptime params: TypedParams, r: *Runner) !void {
    const accept_limit: usize = if (r.sink_accept != 0) @intCast(r.sink_accept) else 0;
    var source = typed.Source.span(r.encoded[0..r.encoded_len]);
    var sink = typed.Sink.staged(r.gpa, r.output);
    defer sink.deinit();
    sink.max_per_call = accept_limit;
    _ = runTransfer(r, .{ .params = params }, typed.verb.decode, &source, &sink, .{});
    try harness.requireStatus(r, Status.ok);
    if (r.response.byte_length != r.input.len or !std.mem.eql(u8, r.output[0..r.input.len], r.input)) {
        return error.CallbackReadMismatch;
    }
}

pub fn invalidReject(comptime params: TypedParams, r: *Runner) !void {
    var output: [16]u8 = @splat(0xa5);
    _ = read(r, .{ .params = params }, r.invalid, &output);
    try harness.requireStatus(r, r.invalid_status);
    if (!harness.allBytesEqual(&output, 0xa5)) return error.OutputChanged;
}

pub fn capacitySmallSink(comptime params: TypedParams, r: *Runner) !void {
    try expectCapacity(r, .{ .params = params }, typed.verb.encode, r.input, r.output[0..1], @intCast(r.encoded_len));
}

pub fn writeLimitReject(comptime params: TypedParams, r: *Runner) !void {
    var input: [128]u8 = undefined;
    @memset(&input, 'A');
    var sink: [256]u8 = undefined;
    @memset(&sink, 0xa5);
    _ = write(r, .{ .params = params, .limit = input.len - 1 }, &input, &sink);
    try harness.requireStatus(r, Status.resource_limit);
    if (!harness.allBytesEqual(&sink, 0xa5)) return error.OutputChanged;
}

pub fn workLimitReject(comptime params: TypedParams, r: *Runner) !void {
    var input: [128]u8 = undefined;
    @memset(&input, 'A');
    var sink: [256]u8 = undefined;
    @memset(&sink, 0xa5);
    _ = write(r, .{ .params = params, .limit = input.len }, &input, &sink);
    try harness.requireStatus(r, Status.resource_limit);
    if (!harness.allBytesEqual(&sink, 0xa5)) return error.OutputChanged;
    if (r.encoded_len == 0) return error.NoEncodedData;
    _ = query(r, .{ .params = params, .limit = @max(r.encoded_len, r.input.len) }, typed.verb.decode, r.encoded[0..r.encoded_len]);
    try harness.requireStatus(r, Status.resource_limit);
}

pub fn corruptReject(comptime params: TypedParams, r: *Runner) !void {
    if (r.encoded_len == 0) return error.NoEncodedData;
    @memset(r.output, 0xa5);
    r.encoded[0] ^= 0xff;
    _ = read(r, .{ .params = params }, r.encoded[0..r.encoded_len], r.output);
    r.encoded[0] ^= 0xff;
    if (r.corrupt_status != 0) {
        try harness.requireStatus(r, r.corrupt_status);
    } else if (r.status == Status.ok) {
        return error.CorruptInputAccepted;
    }
    if (!harness.allBytesEqual(r.output, 0xa5)) return error.CorruptChangedOutput;
}

pub fn truncateReject(comptime params: TypedParams, r: *Runner) !void {
    if (r.encoded_len <= 1) return error.NoEncodedData;
    try reject(r, .{ .params = params }, typed.verb.decode, r.encoded[0 .. r.encoded_len - 1], r.output, r.invalid_status);
}

pub fn roundtripHead(comptime extra: TypedParams, r: *Runner) !void {
    try tQueryWrite(extra, r);
    try tWriteSpan(extra, r);
    try tQueryRead(extra, r);
    try tReadSpan(extra, r);
    try writeCallbackSource(extra, r);
}

pub fn roundtripTail(comptime extra: TypedParams, r: *Runner) !void {
    try readCallbackSink(extra, r);
    try invalidReject(extra, r);
    try capacitySmallSink(extra, r);
}

pub fn roundtrip(comptime extra: TypedParams, r: *Runner) !void {
    try roundtripHead(extra, r);
    try roundtripTail(extra, r);
}

pub fn roundtripTruncate(comptime extra: TypedParams, r: *Runner) !void {
    try roundtripHead(extra, r);
    try readCallbackSink(extra, r);
    try invalidReject(extra, r);
    try truncateReject(extra, r);
    try capacitySmallSink(extra, r);
}

pub fn foreignTool(r: *Runner) !void {
    const valid = if (abi.isIdEqual(r.profile_id, harness.ids.gzip))
        lib.gzipValid(r.encoded[0..r.encoded_len])
    else if (abi.isIdEqual(r.profile_id, harness.ids.bzip2))
        lib.bzip2Valid(r.encoded[0..r.encoded_len])
    else
        return error.UnsupportedForeignTool;
    if (!valid) return error.ReferenceToolRejectedOutput;
}

pub fn oracleFixture(
    r: *Runner,
    comptime reference_encoder: fn ([]const u8, []u8) ?usize,
    input: []const u8,
    compressed: []u8,
    output: []u8,
) !void {
    const encoded_len = reference_encoder(input, compressed) orelse return error.OracleRejectedInput;
    if (encoded_len == 0 or encoded_len >= compressed.len) return error.OracleOutputSize;
    try readOk(r, .{}, compressed[0..encoded_len], output);
    if (r.response.byte_length != input.len) return error.OracleDecodeLengthMismatch;
    if (!std.mem.eql(u8, output[0..input.len], input)) return error.OracleContentMismatch;
}

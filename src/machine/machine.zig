const std = @import("std");

const catalog = @import("../abi/catalog.zig");
const abi = @import("../abi/types.zig");
const tar_seam = @import("../representation/tar/seam.zig");
const engine_mod = @import("../representation/transform.zig");
pub const archive_mod = @import("archive.zig");
const options_mod = @import("options.zig");
const transform_mod = @import("transform.zig");

pub const storage_align: u64 = 16;
pub const input_capacity: usize = 16 * 1024;
pub const output_capacity: usize = 64 * 1024;

const alive_cookie: u64 = 0x5354_444b_4d41_4348;
const dead_cookie: u64 = 0x5354_444b_4d41_dead;
const inverse_cookie: u64 = ~alive_cookie;

const default_encoded: u64 = 16 << 30;
const default_decoded: u64 = 16 << 30;
const default_work: u64 = 32 << 30;
const default_entries: u64 = 1 << 20;

const stream_flag_mask: u32 = abi.stream_flags.read |
    abi.stream_flags.write |
    abi.stream_flags.seek |
    abi.stream_flags.size |
    abi.stream_flags.rewind |
    abi.stream_flags.commit;

const plan_flag_mask: u32 = abi.plan_flags.bounded | abi.plan_flags.replay;

const metadata_flag_mask: u32 = abi.metadata_flags.name |
    abi.metadata_flags.link |
    abi.metadata_flags.size |
    abi.metadata_flags.mtime |
    abi.metadata_flags.mode |
    abi.metadata_flags.uid |
    abi.metadata_flags.gid |
    abi.metadata_flags.type |
    abi.metadata_flags.method |
    abi.metadata_flags.encrypted |
    abi.metadata_flags.encoding;

const RunState = enum(u8) { open, done, failed, closed };

pub const backend_stepped: u8 = 0;
pub const backend_buffered: u8 = 1;
pub const backend_archive: u8 = 2;

const Machine = struct {
    magic: u64,
    inverse: u64,
    plan: abi.Plan,
    stepped_storage: [*]u8,
    total_storage_addr: u64,
    total_storage_len: u64,
    state: RunState,
    cancelled: u32,
    has_fault: bool,
    commit_attempted: bool,
    stepped_done: bool,
    source_eof: bool,
    prefer_drain: bool,
    prev_full: bool = false,
    prefix_pending: bool,
    in_start: usize,
    in_len: usize,
    out_start: usize,
    out_len: usize,
    counted_encoded: u64,
    counted_decoded: u64,
    max_encoded: u64,
    max_decoded: u64,
    max_work: u64,
    step_limit: u64,
    entries: u64,
    fault: abi.Fault,
    in_buf: [input_capacity]u8,
    out_buf: [output_capacity]u8,
    owned: bool,
    free_context: ?*anyopaque,
    free_fn: ?*const fn (?*anyopaque, ?*anyopaque, u64, u64) callconv(.c) void,
    owned_len: u64,
    owned_align: u64,
    backend: u8 = backend_stepped,
    options_count: usize = 0,
    options_records: [options_mod.max_records]options_mod.Record = undefined,
    buf_in: [*]u8 = undefined,
    buf_in_len: usize = 0,
    spool_pos: usize = 0,
    spool_eof: bool = false,
    buf_out: [*]u8 = undefined,
    buf_out_region: usize = 0,
    produced_len: usize = 0,
    drain_pos: usize = 0,
    buf_scratch: [*]u8 = undefined,
    buf_scratch_region: usize = 0,
    buf_extra: [*]u8 = undefined,
    buf_extra_len: usize = 0,
    codec_ran: bool = false,
    pending_fail: ?Failure = null,
    arc: archive_mod.State = undefined,
    arc_parts_buf: [65][]const u8 = undefined,
    arc_spool_len: usize = 0,
    arc_ws_off: usize = 0,
    arc_planned: u64 = 0,
    arc_output_off: usize = 0,
    arc_extent_total: u64 = 0,
    arc_extent_count: usize = 0,
    arc_codec_ran: bool = false,
    arc_produced: usize = 0,
    arc_drain_pos: usize = 0,
    entry_begun: bool = false,
    entry_pos: usize = 0,
    entry_src: []const u8 = &.{},
    entry_sink: ?*const abi.Stream = null,
    entry_committed: bool = false,
};

const SteppedSession = struct {
    state: *anyopaque,
    ops: engine_mod.Stepped,

    fn step(self: *SteppedSession, input: []const u8, output: []u8, end_of_input: bool) engine_mod.StepResult {
        return self.ops.step(self.state, input, output, end_of_input);
    }

    fn destroy(self: *SteppedSession) void {
        self.ops.destroy(self.state);
    }
};

const storage_offset: usize = std.mem.alignForward(usize, @sizeOf(Machine), 16);
const stepped_header_size: usize = std.mem.alignForward(usize, @sizeOf(SteppedSession), 16);

comptime {
    if (storage_offset % 16 != 0) @compileError("the machine storage offset must preserve session alignment.");
    if (@alignOf(Machine) > storage_align) @compileError("the machine alignment exceeds the advertised storage alignment.");
    if (@sizeOf(usize) == 8 and (@sizeOf(abi.Plan) != 160 or @sizeOf(abi.Stream) != 64 or @sizeOf(abi.Limits) != 48)) {
        @compileError("the machine expects the pinned stdk layout.");
    }
}

const Failure = struct {
    cause: abi.Cause,
    detail: ?[*]const u8 = null,
    format: abi.Format = 0,
    ordinal: u64 = 0,
    required: u64 = 0,
    available: u64 = 0,
};

const Resolved = struct {
    stepped: ?engine_mod.Stepped = null,
    stepped_storage_size: u64 = 0,
    storage_size: u64 = 0,
    max_encoded: u64,
    max_decoded: u64,
    max_work: u64,
    max_entries: u64,
    step_limit: u64,
    backend: u8 = backend_stepped,
    records: [options_mod.max_records]options_mod.Record = undefined,
    records_count: usize = 0,
};

const Checked = union(enum) {
    ok: Resolved,
    fail: Failure,
};

fn detailOf(text: [*:0]const u8) ?[*]const u8 {
    return text;
}

fn callFailure(format: abi.Format, detail: [*:0]const u8) Failure {
    return .{ .cause = abi.cause.call, .detail = detailOf(detail), .format = format };
}

fn unsupportedFailure(format: abi.Format, detail: [*:0]const u8) Failure {
    return .{ .cause = abi.cause.unsupported, .detail = detailOf(detail), .format = format };
}

fn capacityFailure(format: abi.Format, required: u64, available: u64, detail: [*:0]const u8) Failure {
    return .{
        .cause = abi.cause.capacity,
        .detail = detailOf(detail),
        .format = format,
        .required = required,
        .available = available,
    };
}

fn resourceFailure(format: abi.Format, required: u64, available: u64, detail: [*:0]const u8) Failure {
    return .{
        .cause = abi.cause.resource,
        .detail = detailOf(detail),
        .format = format,
        .required = required,
        .available = available,
    };
}

fn memoryFailure(format: abi.Format, detail: [*:0]const u8) Failure {
    return .{ .cause = abi.cause.memory, .detail = detailOf(detail), .format = format };
}

fn emptyFault() abi.Fault {
    return .{
        .header = .{ .structure_size = @sizeOf(abi.Fault), .kind = abi.kind.fault },
        .cause = abi.cause.none,
        .format = 0,
        .ordinal = 0,
        .required = 0,
        .available = 0,
        .detail = null,
    };
}

fn faultPointer(raw: ?*align(1) abi.Fault, out: *?*abi.Fault) bool {
    out.* = null;
    const pointer = raw orelse return true;
    if (@intFromPtr(pointer) % @alignOf(abi.Fault) != 0) return false;
    out.* = @ptrFromInt(@intFromPtr(pointer));
    return true;
}

fn clearFault(fault: ?*abi.Fault) void {
    if (fault) |value| value.* = emptyFault();
}

fn failAt(fault: ?*abi.Fault, failure: Failure) abi.Status {
    if (fault) |value| {
        value.cause = failure.cause;
        value.format = failure.format;
        value.ordinal = failure.ordinal;
        value.required = failure.required;
        value.available = failure.available;
        value.detail = failure.detail;
    }
    return abi.status.fail;
}

fn aligned(comptime T: type, raw: ?*align(1) T) ?*T {
    const pointer = raw orelse return null;
    if (@intFromPtr(pointer) % @alignOf(T) != 0) return null;
    return @ptrFromInt(@intFromPtr(pointer));
}

fn alignedConst(comptime T: type, raw: ?*align(1) const T) ?*const T {
    const pointer = raw orelse return null;
    if (@intFromPtr(pointer) % @alignOf(T) != 0) return null;
    return @ptrFromInt(@intFromPtr(pointer));
}

fn addressesOverlap(a_addr: u64, a_len: u64, b_addr: u64, b_len: u64) bool {
    if (a_len == 0 or b_len == 0) return false;
    const a: u128 = a_addr;
    const b: u128 = b_addr;
    return a < b + b_len and b < a + a_len;
}

fn streamProblem(s: *const abi.Stream, format: abi.Format) ?Failure {
    if (@intFromPtr(s) % @alignOf(abi.Stream) != 0) return callFailure(format, "stdk: a stream pointer is misaligned");
    if (s.header.structure_size < @sizeOf(abi.Stream)) return callFailure(format, "stdk: stream structure_size is smaller than stdk_stream");
    if (s.header.kind != abi.kind.stream) return callFailure(format, "stdk: stream kind is not STDK_STREAM");
    if ((s.flags & ~stream_flag_mask) != 0) return callFailure(format, "stdk: stream flags carry unknown bits");
    if ((s.flags & abi.stream_flags.read) != 0 and s.read == null) return callFailure(format, "stdk: STDK_STREAM_READ requires a read callback");
    if ((s.flags & abi.stream_flags.write) != 0 and s.write == null) return callFailure(format, "stdk: STDK_STREAM_WRITE requires a write callback");
    if ((s.flags & abi.stream_flags.seek) != 0 and s.seek == null) return callFailure(format, "stdk: STDK_STREAM_SEEK requires a seek callback");
    if ((s.flags & abi.stream_flags.size) != 0 and s.size == null) return callFailure(format, "stdk: STDK_STREAM_SIZE requires a size callback");
    if ((s.flags & abi.stream_flags.rewind) != 0 and (s.flags & abi.stream_flags.read) == 0) return callFailure(format, "stdk: STDK_STREAM_REWIND requires STDK_STREAM_READ");
    if ((s.flags & abi.stream_flags.rewind) != 0 and s.seek == null) return callFailure(format, "stdk: STDK_STREAM_REWIND requires a seek callback");
    if ((s.flags & abi.stream_flags.commit) != 0 and s.commit == null) return callFailure(format, "stdk: STDK_STREAM_COMMIT requires a commit callback");
    return null;
}

fn validatePlanStreams(plan: *const abi.Plan, require_direction: bool) ?Failure {
    const format = plan.format;
    if (plan.source == null or plan.sink == null) {
        if (require_direction) return callFailure(format, "stdk: a source stream and a sink stream are required");
        if (plan.source) |source| {
            if (streamProblem(source, format)) |failure| return failure;
        }
        if (plan.sink) |sink| {
            if (streamProblem(sink, format)) |failure| return failure;
        }
        return null;
    }
    const source = plan.source.?;
    const sink = plan.sink.?;
    if (streamProblem(source, format)) |failure| return failure;
    if (streamProblem(sink, format)) |failure| return failure;
    if (require_direction) {
        if ((source.flags & abi.stream_flags.read) == 0) return callFailure(format, "stdk: the source stream lacks STDK_STREAM_READ");
        if ((sink.flags & abi.stream_flags.write) == 0) return callFailure(format, "stdk: the sink stream lacks STDK_STREAM_WRITE");
    }
    const source_addr = @intFromPtr(source);
    const sink_addr = @intFromPtr(sink);
    if (addressesOverlap(source_addr, @sizeOf(abi.Stream), sink_addr, @sizeOf(abi.Stream))) {
        return callFailure(format, "stdk: the source and sink stream records overlap");
    }
    const plan_addr = @intFromPtr(plan);
    if (addressesOverlap(source_addr, @sizeOf(abi.Stream), plan_addr, @sizeOf(abi.Plan)) or
        addressesOverlap(sink_addr, @sizeOf(abi.Stream), plan_addr, @sizeOf(abi.Plan)))
    {
        return callFailure(format, "stdk: a stream record overlaps the plan");
    }
    return null;
}

fn planStepper(plan: *const abi.Plan, encode: bool) ?engine_mod.Stepped {
    if (plan.family == abi.family.transform) return transform_mod.stepperFor(plan.format, encode);
    if (plan.family == abi.family.archive and encode and plan.format == archive_mod.fmt_tar) return tar_seam.passthrough;
    return null;
}

fn createSteppedSession(stepped: engine_mod.Stepped, storage: []u8, budgets: engine_mod.Budgets, provider: engine_mod.Provider) engine_mod.Exception!*SteppedSession {
    const state = try stepped.init(.{ .storage = storage[stepped_header_size..], .budgets = budgets, .provider = provider });
    const live: *SteppedSession = @ptrCast(@alignCast(storage.ptr));
    live.* = .{ .state = state, .ops = stepped };
    return live;
}

fn validatePlan(plan: *const abi.Plan) Checked {
    if (plan.header.structure_size < @sizeOf(abi.Plan)) {
        return .{ .fail = callFailure(0, "stdk: plan structure_size is smaller than stdk_plan") };
    }
    if (plan.header.kind != abi.kind.plan) {
        return .{ .fail = callFailure(0, "stdk: plan kind is not STDK_PLAN") };
    }
    const format = plan.format;
    if (plan.family == abi.family.primitive or plan.family == abi.family.protocol) {
        return .{ .fail = unsupportedFailure(format, "stdk: STDK_PRIMITIVE and STDK_PROTOCOL are reserved families") };
    }
    if (plan.family > abi.family.volume) return .{ .fail = callFailure(format, "stdk: unknown family value") };
    if (plan.verb == abi.verb.none) return .{ .fail = unsupportedFailure(format, "stdk: STDK_VERB_NONE is not served") };
    if (plan.verb != abi.verb.encode and plan.verb != abi.verb.decode and plan.verb != abi.verb.read and plan.verb != abi.verb.write) {
        return .{ .fail = callFailure(format, "stdk: unknown verb value") };
    }
    if (plan.format >= catalog.format_reserved) return .{ .fail = unsupportedFailure(format, "stdk: formats 100 and above are reserved") };
    if (plan.format > catalog.max_format) return .{ .fail = callFailure(format, "stdk: unknown format value") };
    if (plan.provider > abi.provider.system) return .{ .fail = callFailure(format, "stdk: unknown provider value") };
    if ((plan.flags & ~plan_flag_mask) != 0) return .{ .fail = callFailure(format, "stdk: plan flags carry unknown bits") };
    if ((plan.options == null) != (plan.options_size == 0)) {
        return .{ .fail = callFailure(format, "stdk: plan options pointer and size are not paired") };
    }
    if ((plan.manifest == null) != (plan.manifest_count == 0)) {
        return .{ .fail = callFailure(format, "stdk: plan manifest pointer and count are not paired") };
    }
    if (plan.manifest) |manifest_ptr| {
        if (@intFromPtr(manifest_ptr) % @alignOf(abi.Metadata) != 0) {
            return .{ .fail = callFailure(format, "stdk: plan manifest is misaligned") };
        }
    }
    if ((plan.prefix == null) != (plan.prefix_len == 0)) {
        return .{ .fail = callFailure(format, "stdk: plan prefix pointer and length are not paired") };
    }
    if (plan.reserved != null or plan.reserved_size != 0) {
        return .{ .fail = callFailure(format, "stdk: plan reserved fields must be zero") };
    }
    const limits = &plan.limits;
    if (limits.header.structure_size < @sizeOf(abi.Limits)) {
        return .{ .fail = callFailure(format, "stdk: limits structure_size is smaller than stdk_limits") };
    }
    if (limits.header.kind != abi.kind.limits) {
        return .{ .fail = callFailure(format, "stdk: limits kind is not STDK_LIMITS") };
    }
    const max_encoded = if (limits.encoded == 0) default_encoded else limits.encoded;
    const max_decoded = if (limits.decoded == 0) default_decoded else limits.decoded;
    const max_work = if (limits.work == 0) default_work else limits.work;
    const max_entries = if (limits.entries == 0) default_entries else limits.entries;
    const row = catalog.rowForFormat(format) orelse {
        return .{ .fail = unsupportedFailure(format, "stdk: the format has no active catalog row") };
    };
    if (row.family != plan.family) {
        return .{ .fail = unsupportedFailure(format, "stdk: the family does not match the catalog row") };
    }
    if ((row.verbs & plan.verb) == 0) {
        return .{ .fail = unsupportedFailure(format, "stdk: the verb is not served for the format") };
    }
    const encode = plan.verb == abi.verb.encode or plan.verb == abi.verb.write;
    if ((plan.flags & abi.plan_flags.bounded) != 0 and !(plan.family == abi.family.transform and (plan.verb == abi.verb.encode or plan.verb == abi.verb.decode))) {
        return .{ .fail = unsupportedFailure(format, "stdk: bounded sizing is only valid for transform encode and decode plans") };
    }
    var records: [options_mod.max_records]options_mod.Record = undefined;
    var records_count: usize = 0;
    if (plan.options_size > 0) {
        const raw: [*]const u8 = @ptrCast(plan.options.?);
        const options_len = std.math.cast(usize, plan.options_size) orelse {
            return .{ .fail = callFailure(format, "stdk: plan options size does not fit this address space") };
        };
        const buf = raw[0..options_len];
        const parsed = options_mod.parse(buf, &records) catch {
            return .{ .fail = optionsFailure(format) };
        };
        records_count = parsed.len;
        for (parsed) |record| {
            const expected_kind = catalog.optionKind(row.*, record.tag) orelse {
                return .{ .fail = callFailure(format, "stdk: plan options carry a tag the format does not advertise") };
            };
            const want: u32 = switch (expected_kind) {
                catalog.optionKindScalar => options_mod.kind_scalar,
                catalog.optionKindBytes => options_mod.kind_bytes,
                else => options_mod.kind_chain,
            };
            if (record.kind != want) {
                return .{ .fail = callFailure(format, "stdk: plan options record kind does not match the advertised parameter") };
            }
        }
    }
    const has_manifest = plan.manifest_count != 0;
    const provider_enum: engine_mod.Provider = @fromBackingInt(@intCast(plan.provider));
    const stepper = planStepper(plan, encode);
    var stepped_size: u64 = 0;
    if (stepper) |value| stepped_size = @intCast(stepped_header_size + value.storage());
    var backend: u8 = backend_stepped;
    var storage_size: u64 = 0;
    if (stepper != null and stepper.?.served(provider_enum) and plan.options_size == 0 and !has_manifest) {
        backend = backend_stepped;
        storage_size = std.math.add(u64, storage_offset, stepped_size) catch {
            return .{ .fail = unsupportedFailure(format, "stdk: the storage requirement does not fit in 64 bits") };
        };
        if (plan.prefix_len > input_capacity) {
            return .{ .fail = capacityFailure(format, plan.prefix_len, input_capacity, "stdk: plan prefix exceeds the machine input buffer") };
        }
    } else if (plan.family == abi.family.transform and transform_mod.isBufferedFormat(format) and (plan.verb == abi.verb.encode or plan.verb == abi.verb.decode)) {
        if (has_manifest) {
            return .{ .fail = unsupportedFailure(format, "stdk: plan manifests are not served for transform formats") };
        }
        const provider: transform_mod.Provider = @fromBackingInt(@intCast(@as(u8, @intCast(plan.provider))));
        if (!transform_mod.providerServed(format, encode, provider)) {
            return .{ .fail = unsupportedFailure(format, "stdk: the provider does not serve this format in this build") };
        }
        const active = records[0..records_count];
        if (transform_mod.missingRequired(format, encode, active)) {
            return .{ .fail = callFailure(format, "stdk: plan options are missing a required parameter for this format") };
        }
        transform_mod.checkOptions(format, encode, active, provider, max_work) catch |err| {
            return .{ .fail = exceptionFailure(format, err) };
        };
        backend = backend_buffered;
    } else if (plan.family == abi.family.archive or plan.family == abi.family.volume) {
        if (!encode and has_manifest) {
            return .{ .fail = callFailure(format, "stdk: a manifest is only valid on a write plan") };
        }
        if (archive_mod.credentialFormat(format)) {
            if (scalarTag(records[0..records_count], 1, 2)) |algorithm| {
                if (algorithm > 3) {
                    return .{ .fail = unsupportedFailure(format, "stdk: unsupported_algorithm") };
                }
            }
        }
        if (format == archive_mod.fmt_sevenzip or format == archive_mod.fmt_rar) {
            const fam: u32 = if (format == archive_mod.fmt_sevenzip) 14 else 15;
            if (scalarTag(records[0..records_count], fam, 1)) |header_encode| {
                if (header_encode > 2) {
                    return .{ .fail = callFailure(format, "stdk: header_encode is out of range") };
                }
            }
        }
        if (scalarTag(records[0..records_count], 2, 15)) |volume_size| {
            if (volume_size == 0) {
                return .{ .fail = callFailure(format, "stdk: archive_volume_size must be nonzero") };
            }
        }
        if ((row.provider_mask & (@as(u32, 1) << @intCast(plan.provider))) == 0) {
            return .{ .fail = unsupportedFailure(format, "stdk: the provider does not serve this format") };
        }
        backend = backend_archive;
    } else {
        return .{ .fail = unsupportedFailure(format, "stdk: the catalog row has no machine component") };
    }
    if (validatePlanStreams(plan, false)) |failure| return .{ .fail = failure };
    if ((plan.flags & abi.plan_flags.replay) != 0) {
        const source = plan.source orelse return .{ .fail = callFailure(format, "stdk: STDK_PLAN_REPLAY requires a source stream") };
        if ((source.flags & abi.stream_flags.read) == 0 or (source.flags & abi.stream_flags.rewind) == 0 or source.seek == null) {
            return .{ .fail = callFailure(format, "stdk: STDK_PLAN_REPLAY requires a source stream with STDK_STREAM_READ and STDK_STREAM_REWIND") };
        }
    }
    return .{ .ok = .{
        .stepped = stepper,
        .stepped_storage_size = stepped_size,
        .storage_size = storage_size,
        .max_encoded = max_encoded,
        .max_decoded = max_decoded,
        .max_work = max_work,
        .max_entries = max_entries,
        .step_limit = limits.step,
        .backend = backend,
        .records = records,
        .records_count = records_count,
    } };
}

fn scalarTag(records: []const options_mod.Record, family: u32, ordinal: u32) ?u64 {
    return options_mod.scalar(records, options_mod.tagOf(family, ordinal));
}

fn optionsFailure(format: abi.Format) Failure {
    return callFailure(format, "stdk: plan options are malformed");
}

fn exceptionFailure(format: abi.Format, err: transform_mod.Exception) Failure {
    const cause: abi.Cause = switch (err) {
        error.CallException => abi.cause.call,
        error.UnsupportedException => abi.cause.unsupported,
        error.CapacityException => abi.cause.capacity,
        error.DataException => abi.cause.data,
        error.IntegrityException => abi.cause.integrity,
        error.IoException => abi.cause.io,
        error.ResourceException => abi.cause.resource,
        else => abi.cause.internal,
    };
    const detail: [*:0]const u8 = switch (cause) {
        abi.cause.call => "stdk: the plan options are invalid for this format",
        abi.cause.unsupported => "stdk: the plan options name an unsupported value",
        abi.cause.capacity => "stdk: the plan options exceed the available capacity",
        abi.cause.data => "stdk: the plan options reject the data",
        abi.cause.integrity => "stdk: the plan options report an integrity failure",
        abi.cause.io => "stdk: the plan options report an I/O failure",
        abi.cause.resource => "stdk: the plan options exceed a resource ceiling",
        else => "stdk: the plan options failed",
    };
    return .{ .cause = cause, .detail = detailOf(detail), .format = format };
}

const Layout = struct {
    in_off: usize,
    out_off: usize,
    scratch_off: usize,
    extra_off: usize,
    total: usize,
};

fn layoutFor(input_len: usize, output_len: usize, workspace_len: usize, extra_len: usize) ?Layout {
    const align8 = std.mem.alignForward;
    const in_off = storage_offset;
    const out_off = align8(usize, in_off +| input_len, 8);
    if (out_off < in_off) return null;
    const scratch_off = align8(usize, out_off +| output_len, 8);
    if (scratch_off < out_off) return null;
    const extra_off = scratch_off +| align8(usize, workspace_len, 8);
    if (extra_off < scratch_off) return null;
    const total = extra_off +| align8(usize, extra_len, 8);
    if (total < extra_off) return null;
    return .{ .in_off = in_off, .out_off = out_off, .scratch_off = scratch_off, .extra_off = extra_off, .total = total };
}

const Sizes = struct {
    input_len: usize,
    output_len: usize,
    workspace_len: usize,
    extra_len: usize,
    layout: Layout,
    prefix_needed: u64,
};

const CheckedSizes = union(enum) {
    ok: Sizes,
    fail: Failure,
};

fn streamFaultFailure(format: abi.Format, fault: abi.Fault, detail: [*:0]const u8) Failure {
    return .{
        .cause = if (fault.cause != abi.cause.none) fault.cause else abi.cause.io,
        .detail = if (fault.detail) |value| value else detailOf(detail),
        .format = format,
        .ordinal = fault.ordinal,
        .required = fault.required,
        .available = fault.available,
    };
}

fn rewindPlanSource(plan: *const abi.Plan) ?Failure {
    if ((plan.flags & abi.plan_flags.replay) == 0) return null;
    const source = plan.source orelse return callFailure(plan.format, "stdk: STDK_PLAN_REPLAY requires a source stream");
    if ((source.flags & abi.stream_flags.rewind) == 0 or source.seek == null) {
        return callFailure(plan.format, "stdk: STDK_PLAN_REPLAY requires a rewindable source stream");
    }
    const target = std.math.cast(i64, plan.prefix_len) orelse return callFailure(plan.format, "stdk: the source rewind offset does not fit the stream seek range");
    var fault = emptyFault();
    var position: u64 = 0;
    const status = source.seek.?(source.userdata, target, 0, &position, &fault);
    if (status != abi.status.ok) return streamFaultFailure(plan.format, fault, "stdk: the source rewind failed");
    if (position != plan.prefix_len) return callFailure(plan.format, "stdk: the source rewind did not land at the input origin");
    return null;
}

const SourceReader = struct {
    source: *const abi.Stream,
    fault: abi.Fault = emptyFault(),
    state: abi.State = abi.state.more,
    interface: std.Io.Reader = undefined,
    buffer: [4096]u8 = undefined,

    fn stream(reader: *std.Io.Reader, writer: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *SourceReader = @ptrFromInt(@intFromPtr(reader) - @offsetOf(SourceReader, "interface"));
        const destination = limit.slice(try writer.writableSliceGreedy(1));
        var length: u64 = 0;
        self.fault = emptyFault();
        const status = self.source.read.?(self.source.userdata, @ptrCast(destination.ptr), destination.len, &length, &self.state, &self.fault);
        if (status != abi.status.ok or length > destination.len) return error.ReadFailed;
        if (length == 0) {
            if (self.state == abi.state.end) return error.EndOfStream;
            return error.ReadFailed;
        }
        writer.advance(@intCast(length));
        return @intCast(length);
    }

    const vtable: std.Io.Reader.VTable = .{
        .stream = stream,
    };
};

fn sourceDecodedSize(plan: *const abi.Plan, input_len: usize, work: u64) ?usize {
    if (plan.prefix_len != 0) return null;
    const source = plan.source orelse return null;
    if ((source.flags & abi.stream_flags.seek) == 0 or source.seek == null or source.read == null) return null;
    var fault = emptyFault();
    var position: u64 = 0;
    if (source.seek.?(source.userdata, 0, 1, &position, &fault) != abi.status.ok) return null;
    defer {
        var restore_fault = emptyFault();
        var restored: u64 = 0;
        _ = source.seek.?(source.userdata, @intCast(position), 0, &restored, &restore_fault);
    }
    var stream = SourceReader{ .source = source };
    stream.interface = .{
        .vtable = &SourceReader.vtable,
        .buffer = stream.buffer[0..],
        .seek = 0,
        .end = 0,
    };
    return transform_mod.decodedSizeOfReader(plan.format, &stream.interface, input_len, work);
}

fn peekSlice(plan: *const abi.Plan, buf: []u8, input_len: usize) []const u8 {
    if (plan.prefix_len > 0) {
        if (plan.prefix) |prefix| {
            const prefix_len = std.math.cast(usize, plan.prefix_len) orelse return &.{};
            if (prefix_len >= input_len) return prefix[0..input_len];
        }
    }
    return peekInto(plan, buf) orelse &.{};
}

fn peekInto(plan: *const abi.Plan, buf: []u8) ?[]u8 {
    const format = plan.format;
    _ = format;
    if (plan.prefix_len > 0) {
        const n = @min(buf.len, @as(usize, @intCast(plan.prefix_len)));
        @memcpy(buf[0..n], plan.prefix.?[0..n]);
        return buf[0..n];
    }
    const source = plan.source orelse return null;
    if ((source.flags & abi.stream_flags.seek) == 0) return null;
    const seek_fn = source.seek orelse return null;
    const read = source.read orelse return null;
    var fault = emptyFault();
    var position: u64 = 0;
    if (seek_fn(source.userdata, 0, 1, &position, &fault) != abi.status.ok) return null;
    const saved = position;
    var filled: usize = 0;
    var failed = false;
    while (filled < buf.len) {
        var length: u64 = 0;
        var state: abi.State = abi.state.more;
        fault = emptyFault();
        const status = read(source.userdata, @ptrCast(buf[filled..].ptr), buf.len - filled, &length, &state, &fault);
        if (status != abi.status.ok or length > buf.len - filled) {
            failed = true;
            break;
        }
        filled += @intCast(length);
        if (state != abi.state.more or length == 0) break;
    }
    var restore_pos: u64 = 0;
    fault = emptyFault();
    if (seek_fn(source.userdata, @intCast(saved), 0, &restore_pos, &fault) != abi.status.ok or restore_pos != saved) {
        failed = true;
    }
    if (failed) return null;
    return buf[0..filled];
}

fn bufferedSizes(plan: *const abi.Plan, resolved: *const Resolved) CheckedSizes {
    const format = plan.format;
    const source = plan.source orelse {
        return .{ .fail = unsupportedFailure(format, "stdk: buffered formats require a source stream") };
    };
    if ((source.flags & abi.stream_flags.size) == 0 or source.size == null) {
        return .{ .fail = unsupportedFailure(format, "stdk: buffered formats require a sized source (STDK_STREAM_SIZE)") };
    }
    var fault = emptyFault();
    var input_size: u64 = 0;
    const size_fn = source.size.?;
    if (size_fn(source.userdata, &input_size, &fault) != abi.status.ok) {
        return .{ .fail = streamFaultFailure(format, fault, "stdk: the source size callback failed") };
    }
    const input_len = std.math.cast(usize, input_size) orelse {
        return .{ .fail = resourceFailure(format, input_size, @intCast(std.math.maxInt(usize)), "stdk: the source size does not fit this address space") };
    };
    if (plan.prefix_len > input_size) {
        return .{ .fail = callFailure(format, "stdk: plan prefix is longer than the source") };
    }
    const records = resolved.records[0..resolved.records_count];
    const provider: transform_mod.Provider = @fromBackingInt(@intCast(@as(u8, @intCast(plan.provider))));
    const encode = plan.verb == abi.verb.encode;
    var prefix_needed: u64 = 0;
    var output_len: usize = 0;
    var workspace_len: usize = 0;
    var extra_len: usize = 0;
    if (encode) {
        const bound = transform_mod.encodedBound(format, input_len, records, provider) orelse {
            return .{ .fail = unsupportedFailure(format, "stdk: the format has no encoded size bound") };
        };
        output_len = bound;
        workspace_len = transform_mod.workspaceFor(format, true, &.{}, input_len, null, records, provider, resolved.max_work);
        extra_len = transform_mod.extraScratch(format, input_len, records, provider);
        if ((plan.flags & abi.plan_flags.bounded) != 0) {
            prefix_needed = @intCast(bound);
        }
    } else {
        var peek_buf: [65536]u8 = undefined;
        const peek = peekSlice(plan, &peek_buf, input_len);
        var lzma2_decoded: ?usize = null;
        if (format == transform_mod.format_lzma2) {
            if (peek.len > 0) {
                lzma2_decoded = transform_mod.decodedSizeOf(format, peek, &.{}, records, provider, resolved.max_work) catch null;
            }
            if (lzma2_decoded == null) lzma2_decoded = sourceDecodedSize(plan, input_len, resolved.max_work);
        }
        workspace_len = transform_mod.workspaceFor(format, false, peek, input_len, lzma2_decoded, records, provider, resolved.max_work);
        var determined: ?usize = lzma2_decoded;
        if (transform_mod.frameContentSize(format, peek, records, provider)) |declared| {
            determined = std.math.cast(usize, declared);
        }
        if (determined == null and (format == transform_mod.format_bcj or format == transform_mod.format_delta)) {
            determined = input_len;
        }
        if (determined == null and format == transform_mod.format_xz and peek.len > 0) {
            determined = transform_mod.decodedSizeOf(format, peek, &.{}, records, provider, resolved.max_work) catch null;
            if (determined != null and peek.len < input_len) {
                determined = null;
            }
        }
        if (determined == null and peek.len > 0 and workspace_len <= 256 * 1024) {
            var scratch_buf: [256 * 1024]u8 align(8) = undefined;
            determined = transform_mod.decodedSizeOf(format, peek, scratch_buf[0..workspace_len], records, provider, resolved.max_work) catch null;
        }
        if (determined) |value| {
            output_len = std.math.add(usize, value, transform_mod.decodeOutputSlack(format)) catch {
                return .{ .fail = resourceFailure(format, value, std.math.maxInt(usize), "stdk: the decoded size does not fit this address space") };
            };
        } else {
            prefix_needed = if (peek.len >= input_len) 0 else @intCast(input_len);
        }
    }
    const layout = layoutFor(input_len, output_len, workspace_len, extra_len) orelse {
        return .{ .fail = resourceFailure(format, std.math.maxInt(u64), resolved.max_encoded, "stdk: the storage requirement does not fit this address space") };
    };
    return .{ .ok = .{
        .input_len = input_len,
        .output_len = output_len,
        .workspace_len = workspace_len,
        .extra_len = extra_len,
        .layout = layout,
        .prefix_needed = prefix_needed,
    } };
}

const ArchiveSizes = struct {
    spool_len: usize,
    ws_len: usize,
    total: usize,
    parts_lens: [65]u64,
    parts_count: usize,
};

const CheckedArchiveSizes = union(enum) {
    ok: ArchiveSizes,
    fail: Failure,
};

fn archiveSizes(plan: *const abi.Plan, resolved: *const Resolved) CheckedArchiveSizes {
    const format = plan.format;
    const encode = plan.verb == abi.verb.write;
    const records = resolved.records[0..resolved.records_count];
    var parts_lens: [65]u64 = undefined;
    var parts_count: usize = 0;
    var spool_len: usize = 0;
    if (!encode) {
        if (options_mod.bytesOf(records, options_mod.tagOf(2, 14))) |blob| {
            if (blob.len % 8 != 0) {
                return .{ .fail = callFailure(format, "stdk: archive_volumes option is malformed") };
            }
            parts_count = blob.len / 8;
            if (parts_count > 64) {
                return .{ .fail = resourceFailure(format, parts_count, 64, "stdk: too many archive volumes") };
            }
            var total: u64 = 0;
            for (0..parts_count) |index| {
                const len = std.mem.readInt(u64, blob[index * 8 ..][0..8], .little);
                parts_lens[index] = len;
                total = std.math.add(u64, total, len) catch {
                    return .{ .fail = resourceFailure(format, std.math.maxInt(u64), resolved.max_encoded, "stdk: archive volumes overflow") };
                };
            }
            spool_len = std.math.cast(usize, total) orelse {
                return .{ .fail = resourceFailure(format, total, @intCast(std.math.maxInt(usize)), "stdk: archive size does not fit this address space") };
            };
            if (plan.source) |source| {
                if ((source.flags & abi.stream_flags.size) != 0 and source.size != null) {
                    var fault = emptyFault();
                    var declared: u64 = 0;
                    if (source.size.?(source.userdata, &declared, &fault) != abi.status.ok) {
                        return .{ .fail = streamFaultFailure(format, fault, "stdk: the source size callback failed") };
                    }
                    if (declared != total) {
                        return .{ .fail = callFailure(format, "stdk: archive volume lengths do not match the source size") };
                    }
                }
            }
        } else {
            const source = plan.source orelse {
                return .{ .fail = unsupportedFailure(format, "stdk: archive formats require a sized source (STDK_STREAM_SIZE)") };
            };
            if ((source.flags & abi.stream_flags.size) == 0 or source.size == null) {
                return .{ .fail = unsupportedFailure(format, "stdk: archive formats require a sized source (STDK_STREAM_SIZE)") };
            }
            var fault = emptyFault();
            var declared: u64 = 0;
            if (source.size.?(source.userdata, &declared, &fault) != abi.status.ok) {
                return .{ .fail = streamFaultFailure(format, fault, "stdk: the source size callback failed") };
            }
            spool_len = std.math.cast(usize, declared) orelse {
                return .{ .fail = resourceFailure(format, declared, @intCast(std.math.maxInt(usize)), "stdk: archive size does not fit this address space") };
            };
            parts_lens[0] = declared;
            parts_count = 1;
        }
        if (plan.prefix_len > spool_len) {
            return .{ .fail = callFailure(format, "stdk: plan prefix is longer than the source") };
        }
    } else {
        const manifest_count = std.math.cast(usize, plan.manifest_count) orelse {
            return .{ .fail = callFailure(format, "stdk: manifest count does not fit this address space") };
        };
        const manifest: []const abi.Metadata = if (manifest_count == 0) &.{} else blk: {
            const manifest_ptr: [*]const abi.Metadata = @ptrCast(plan.manifest.?);
            break :blk manifest_ptr[0..manifest_count];
        };
        const plan_addr: u64 = @intCast(@intFromPtr(plan));
        const manifest_addr: u64 = if (manifest_count == 0) 0 else @intCast(@intFromPtr(plan.manifest.?));
        const manifest_bytes: u64 = std.math.mul(u64, @intCast(manifest_count), @sizeOf(abi.Metadata)) catch {
            return .{ .fail = resourceFailure(format, @intCast(manifest_count), std.math.maxInt(u64), "stdk: manifest does not fit this address space") };
        };
        var total: u64 = 0;
        for (manifest) |meta_entry| {
            if (meta_entry.header.structure_size < @sizeOf(abi.Metadata)) {
                return .{ .fail = callFailure(format, "stdk: manifest metadata structure_size is smaller than stdk_metadata") };
            }
            if (meta_entry.header.kind != abi.kind.metadata) {
                return .{ .fail = callFailure(format, "stdk: manifest metadata kind is not STDK_METADATA") };
            }
            if ((meta_entry.flags & ~metadata_flag_mask) != 0) {
                return .{ .fail = callFailure(format, "stdk: manifest metadata flags carry unknown bits") };
            }
            if ((meta_entry.flags & abi.metadata_flags.name) != 0) {
                if (meta_entry.name == null or std.math.cast(usize, meta_entry.name_length) == null) {
                    return .{ .fail = callFailure(format, "stdk: manifest metadata name is missing or out of range") };
                }
                if (meta_entry.name_length > meta_entry.name_capacity) {
                    return .{ .fail = callFailure(format, "stdk: manifest metadata name length exceeds its capacity") };
                }
                const name_addr: u64 = @intCast(@intFromPtr(meta_entry.name.?));
                if (addressesOverlap(name_addr, meta_entry.name_capacity, plan_addr, @sizeOf(abi.Plan)) or
                    addressesOverlap(name_addr, meta_entry.name_capacity, manifest_addr, manifest_bytes))
                {
                    return .{ .fail = callFailure(format, "stdk: manifest metadata name overlaps the plan or manifest") };
                }
            }
            if ((meta_entry.flags & abi.metadata_flags.link) != 0) {
                if (meta_entry.link == null or std.math.cast(usize, meta_entry.link_length) == null) {
                    return .{ .fail = callFailure(format, "stdk: manifest metadata link is missing or out of range") };
                }
                if (meta_entry.link_length > meta_entry.link_capacity) {
                    return .{ .fail = callFailure(format, "stdk: manifest metadata link length exceeds its capacity") };
                }
                const link_addr: u64 = @intCast(@intFromPtr(meta_entry.link.?));
                if (addressesOverlap(link_addr, meta_entry.link_capacity, plan_addr, @sizeOf(abi.Plan)) or
                    addressesOverlap(link_addr, meta_entry.link_capacity, manifest_addr, manifest_bytes))
                {
                    return .{ .fail = callFailure(format, "stdk: manifest metadata link overlaps the plan or manifest") };
                }
            }
            if ((meta_entry.flags & abi.metadata_flags.size) == 0) {
                return .{ .fail = callFailure(format, "stdk: manifest entries require STDK_METADATA_SIZE on write plans") };
            }
            total = std.math.add(u64, total, meta_entry.size) catch {
                return .{ .fail = resourceFailure(format, std.math.maxInt(u64), resolved.max_decoded, "stdk: manifest data total overflows") };
            };
        }
        spool_len = std.math.cast(usize, total) orelse {
            return .{ .fail = resourceFailure(format, total, @intCast(std.math.maxInt(usize)), "stdk: manifest data does not fit this address space") };
        };
        if (plan.prefix_len > spool_len) {
            return .{ .fail = callFailure(format, "stdk: plan prefix is longer than the source") };
        }
        if (plan.source) |source| {
            if ((source.flags & abi.stream_flags.size) != 0 and source.size != null) {
                var fault = emptyFault();
                var declared: u64 = 0;
                if (source.size.?(source.userdata, &declared, &fault) != abi.status.ok) {
                    return .{ .fail = streamFaultFailure(format, fault, "stdk: the source size callback failed") };
                }
                if (declared != total) {
                    return .{ .fail = callFailure(format, "stdk: manifest data total does not match the source size") };
                }
            }
        }
    }
    var largest: usize = spool_len;
    if (!encode and parts_count > 0) {
        largest = 0;
        for (parts_lens[0..parts_count]) |len| {
            if (len > largest) largest = @intCast(len);
        }
    }
    const ws_len = archive_mod.probeWorkspace(format, spool_len, largest) catch {
        return .{ .fail = resourceFailure(format, @intCast(spool_len), @intCast(std.math.maxInt(usize)), "stdk: the storage requirement does not fit this address space") };
    };
    const spool_off = storage_offset;
    const spool_end = std.math.add(usize, spool_off, spool_len) catch {
        return .{ .fail = resourceFailure(format, @intCast(spool_len), @intCast(std.math.maxInt(usize)), "stdk: the storage requirement does not fit this address space") };
    };
    if (spool_end > std.math.maxInt(usize) - 7) {
        return .{ .fail = resourceFailure(format, @intCast(spool_len), @intCast(std.math.maxInt(usize)), "stdk: the storage requirement does not fit this address space") };
    }
    const ws_off = std.mem.alignForward(usize, spool_end, 8);
    const ws_end = std.math.add(usize, ws_off, ws_len) catch {
        return .{ .fail = resourceFailure(format, @intCast(ws_len), @intCast(std.math.maxInt(usize)), "stdk: the storage requirement does not fit this address space") };
    };
    if (ws_end > std.math.maxInt(usize) - 7) {
        return .{ .fail = resourceFailure(format, @intCast(ws_len), @intCast(std.math.maxInt(usize)), "stdk: the storage requirement does not fit this address space") };
    }
    const total = std.mem.alignForward(usize, ws_end, 8);
    return .{ .ok = .{ .spool_len = spool_len, .ws_len = ws_len, .total = total, .parts_lens = parts_lens, .parts_count = parts_count } };
}

fn arcFailure(machine: *Machine, err: archive_mod.Exception) Failure {
    var failure = codecFailure(machine.plan.format, err);
    switch (machine.arc.run.cause) {
        .wrong_password => failure.detail = detailOf("stdk: wrong_password"),
        .kdf_limit => failure.detail = detailOf("stdk: kdf_limit"),
        .password_lifetime => failure.detail = detailOf("stdk: password_lifetime"),
        .unsupported_algorithm => failure.detail = detailOf("stdk: unsupported_algorithm"),
        .none => {},
    }
    return failure;
}

fn setupArchiveRun(machine: *Machine, resolved: *const Resolved, ws_slice: []u8) ?Failure {
    const plan = &machine.plan;
    const state = &machine.arc;
    state.format = plan.format;
    state.tracker = 0;
    state.workspace_obj = .{ .bytes = ws_slice, .required_tracker = &state.tracker };
    const provider: archive_mod.Provider = @fromBackingInt(@intCast(@as(u8, @intCast(plan.provider))));
    state.run = .{
        .core = .{
            .workspace_state = &state.workspace_obj,
            .provider_value = provider,
            .limits_value = .{
                .encoded_bytes = resolved.max_encoded,
                .decoded_bytes = resolved.max_decoded,
                .entries = resolved.max_entries,
                .codec_work = resolved.max_work,
            },
        },
    };
    const records = resolved.records[0..resolved.records_count];
    if (archive_mod.credentialFormat(plan.format)) {
        if (options_mod.bytesOf(records, options_mod.tagOf(1, 1))) |password| {
            if (password.len == 0) {
                return callFailure(plan.format, "stdk: password option is empty");
            }
            var credentials: archive_mod.Credentials = .{ .password = password };
            if (scalarTag(records, 1, 2)) |algorithm| credentials.algorithm = @intCast(algorithm);
            if (scalarTag(records, 1, 3)) |kdf| credentials.kdf_rounds_limit = kdf;
            if (scalarTag(records, 1, 4)) |lifetime| credentials.password_lifetime = lifetime;
            state.run.credentials = credentials;
        }
    }
    if (options_mod.bytesOf(records, options_mod.tagOf(2, 8))) |comment| state.run.comment = comment;
    if (scalarTag(records, 1, 5)) |value| state.run.data_descriptor = value != 0;
    if (plan.format == archive_mod.fmt_sevenzip) {
        if (scalarTag(records, 14, 1)) |value| state.run.header_encode = value;
    }
    if (plan.format == archive_mod.fmt_rar) {
        if (scalarTag(records, 15, 1)) |value| state.run.header_encode = value;
        if (scalarTag(records, 15, 2)) |value| {
            state.run.recovery_percent = std.math.cast(u16, value) orelse {
                return callFailure(plan.format, "stdk: recovery_percent is out of range");
            };
        }
    }
    if (scalarTag(records, 2, 15)) |value| state.run.volume_size = value;
    if (plan.format == archive_mod.fmt_age) {
        if (options_mod.bytesOf(records, options_mod.tagOf(1, 5))) |value| state.run.age_identity = value;
        if (options_mod.bytesOf(records, options_mod.tagOf(1, 6))) |value| state.run.age_recipient = value;
        if (scalarTag(records, 1, 7)) |value| state.run.age_work_factor = value;
        if (scalarTag(records, 1, 8)) |value| state.run.age_armor = value != 0;
    }
    return null;
}

fn spoolArchive(machine: *Machine, dest: []u8) ?Failure {
    const plan = &machine.plan;
    if (rewindPlanSource(plan)) |failure| return failure;
    const source = plan.source orelse return callFailure(plan.format, "stdk_open: the source stream is missing");
    const read = source.read orelse return callFailure(plan.format, "stdk_open: the source read callback is missing");
    var pos: usize = 0;
    if (machine.prefix_pending) {
        machine.prefix_pending = false;
        const prefix_len = std.math.cast(usize, plan.prefix_len) orelse {
            return callFailure(plan.format, "stdk_open: the source prefix does not fit this address space");
        };
        if (prefix_len > dest.len) {
            return callFailure(plan.format, "stdk_open: the source prefix is longer than the declared input");
        }
        @memcpy(dest[0..prefix_len], plan.prefix.?[0..prefix_len]);
        pos = prefix_len;
    }
    var pending_streak: usize = 0;
    while (pos < dest.len) {
        if (isCancelled(machine)) return cancelFailure(plan.format);
        var fault = emptyFault();
        var length: u64 = 0;
        var state: abi.State = abi.state.more;
        const out_ptr: ?*anyopaque = @ptrCast(dest[pos..].ptr);
        const status = read(source.userdata, out_ptr, dest.len - pos, &length, &state, &fault);
        if (status != abi.status.ok) return streamFailure(machine, fault, "stdk_open: the source read failed");
        if (length > dest.len - pos) return callFailure(plan.format, "stdk_open: the source read reported more bytes than the capacity");
        if (state == abi.state.pending) {
            if (length != 0) return callFailure(plan.format, "stdk_open: the source read returned PENDING with bytes");
            pending_streak += 1;
            if (pending_streak > 128) {
                return .{ .cause = abi.cause.io, .detail = detailOf("stdk_open: the source is not ready during open"), .format = plan.format };
            }
            continue;
        }
        if (length != 0) pending_streak = 0;
        pos += @intCast(length);
        if (length > 0) {
            if (chargeConsumed(machine, length)) |failure| return failure;
        }
        if (state == abi.state.end and pos < dest.len) {
            return .{ .cause = abi.cause.data, .detail = detailOf("stdk_open: the source ended before the declared size"), .format = plan.format };
        }
        if (length == 0) {
            pending_streak += 1;
            if (pending_streak > 128) {
                return .{ .cause = abi.cause.io, .detail = detailOf("stdk_open: the source made no progress during open"), .format = plan.format };
            }
        }
    }
    return null;
}

fn initArchiveHeader(machine: *Machine, plan: *const abi.Plan, storage_addr: usize, storage_len: u64, resolved: *const Resolved) void {
    @memset(std.mem.asBytes(machine), 0);
    machine.plan = plan.*;
    machine.total_storage_addr = @intCast(storage_addr);
    machine.total_storage_len = storage_len;
    machine.state = .open;
    machine.max_encoded = resolved.max_encoded;
    machine.max_decoded = resolved.max_decoded;
    machine.max_work = resolved.max_work;
    machine.step_limit = resolved.step_limit;
    machine.magic = alive_cookie;
    machine.inverse = inverse_cookie;
    machine.prefix_pending = plan.prefix_len > 0;
    machine.backend = backend_archive;
    machine.options_count = resolved.records_count;
    for (resolved.records[0..resolved.records_count], 0..) |record, index| {
        machine.options_records[index] = record;
        if (record.kind == options_mod.kind_chain) {
            machine.options_records[index].chain = machine.options_records[index + 1 ..][0..record.chain.len];
        }
    }
}

const ArchiveInit = union(enum) {
    ok,
    capacity: u64,
    fail: Failure,
};

fn archiveInitCapacity(machine: *Machine) u64 {
    return @intCast(machine.arc_ws_off + machine.arc.tracker);
}

fn initArchivePhase(machine: *Machine, resolved: *const Resolved, sizes: *const ArchiveSizes, spool_slice: []u8, ws_slice: []u8, allocator_mode: bool) ArchiveInit {
    const plan = &machine.plan;
    const state = &machine.arc;
    const encode = plan.verb == abi.verb.write;
    if (setupArchiveRun(machine, resolved, ws_slice)) |failure| return .{ .fail = failure };
    if (!encode) {
        var offset: usize = 0;
        for (sizes.parts_lens[0..sizes.parts_count], 0..) |len64, index| {
            const len: usize = @intCast(len64);
            machine.arc_parts_buf[index] = spool_slice[offset..][0..len];
            offset += len;
        }
        state.parts = machine.arc_parts_buf[0..sizes.parts_count];
        state.archive = if (sizes.parts_count > 0) state.parts[0] else &.{};
        archive_mod.readInit(state) catch |err| {
            if (err == error.CapacityException) return .{ .capacity = archiveInitCapacity(machine) };
            return .{ .fail = arcFailure(machine, err) };
        };
        state.count = archive_mod.readCount(state) catch |err| {
            if (err == error.CapacityException) return .{ .capacity = archiveInitCapacity(machine) };
            return .{ .fail = arcFailure(machine, err) };
        };
        if (state.count > resolved.max_entries) {
            return .{ .fail = resourceFailure(plan.format, state.count, resolved.max_entries, "stdk_open: the archive entry count exceeds the entries ceiling") };
        }
        machine.entries = state.count;
        if (allocator_mode) {
            var widest: usize = 0;
            var ordinal: u64 = 0;
            while (ordinal < state.count) : (ordinal += 1) {
                state.run.core.workspace_state.cursor = state.cursor_mark;
                state.tracker = state.cursor_mark;
                const info = archive_mod.readLocate(state, ordinal) catch |err| {
                    return .{ .fail = arcFailure(machine, err) };
                };
                const size = std.math.cast(usize, info.size) orelse return .{ .fail = arcFailure(machine, error.ResourceException) };
                if (size > widest) widest = size;
            }
            state.run.core.workspace_state.cursor = state.cursor_mark;
            const needed = std.math.add(usize, state.cursor_mark, widest) catch {
                return .{ .fail = resourceFailure(plan.format, @intCast(widest), machine.total_storage_len, "stdk_open: the archive workspace does not fit this address space") };
            };
            if (needed > ws_slice.len) {
                const with_decode = std.math.add(usize, needed, sizes.ws_len) catch {
                    return .{ .fail = resourceFailure(plan.format, @intCast(needed), machine.total_storage_len, "stdk_open: the archive workspace does not fit this address space") };
                };
                const required = std.math.add(usize, machine.arc_ws_off, with_decode) catch {
                    return .{ .fail = resourceFailure(plan.format, @intCast(with_decode), machine.total_storage_len, "stdk_open: the archive workspace does not fit this address space") };
                };
                return .{ .capacity = @intCast(required) };
            }
        }
        return .ok;
    }
    const metas: []const abi.Metadata = if (plan.manifest_count == 0) &.{} else blk: {
        const manifest_ptr: [*]const abi.Metadata = @ptrCast(plan.manifest.?);
        break :blk manifest_ptr[0..@intCast(plan.manifest_count)];
    };
    state.manifest = metas;
    const records = resolved.records[0..resolved.records_count];
    const method = scalarTag(records, 2, 7);
    const filter = scalarTag(records, 2, 13);
    const manifests = state.run.core.workspace_state.take(archive_mod.entry_mod.Manifest, metas.len) catch |err| {
        if (err == error.CapacityException) return .{ .capacity = archiveInitCapacity(machine) };
        return .{ .fail = arcFailure(machine, err) };
    };
    var data_offset: usize = 0;
    for (metas, 0..) |*meta, index| {
        const len: usize = @intCast(meta.size);
        manifests[index] = archive_mod.manifestOf(meta, spool_slice[data_offset..][0..len], method, filter);
        data_offset += len;
    }
    archive_mod.buildEntries(state, manifests) catch |err| {
        if (err == error.CapacityException) return .{ .capacity = archiveInitCapacity(machine) };
        return .{ .fail = arcFailure(machine, err) };
    };
    archive_mod.writeInit(state) catch |err| {
        if (err == error.CapacityException) return .{ .capacity = archiveInitCapacity(machine) };
        return .{ .fail = arcFailure(machine, err) };
    };
    const volume_size = state.run.volume_size;
    var planned: u64 = 0;
    if (volume_size != 0) {
        if (!archive_mod.supportsSplit(plan.format)) {
            return .{ .fail = unsupportedFailure(plan.format, "stdk_open: volume splits are not served for this format") };
        }
        const extent = archive_mod.writeVolumePlan(state, volume_size) catch |err| {
            if (err == error.CapacityException) return .{ .capacity = archiveInitCapacity(machine) };
            return .{ .fail = arcFailure(machine, err) };
        };
        machine.arc_extent_total = extent.total;
        machine.arc_extent_count = extent.count;
        planned = extent.total;
    } else {
        planned = archive_mod.writeSize(state) catch |err| {
            if (err == error.CapacityException) return .{ .capacity = archiveInitCapacity(machine) };
            return .{ .fail = arcFailure(machine, err) };
        };
    }
    machine.arc_planned = planned;
    const planned_usize = std.math.cast(usize, planned) orelse {
        return .{ .fail = resourceFailure(plan.format, planned, @intCast(std.math.maxInt(usize)), "stdk_open: the archive output size does not fit this address space") };
    };
    const ws_used = @max(state.tracker, state.run.core.workspace_state.cursor);
    const storage_total: usize = @intCast(machine.total_storage_len);
    if (machine.arc_ws_off > storage_total or ws_used > storage_total - machine.arc_ws_off) {
        return .{ .fail = resourceFailure(plan.format, @intCast(ws_used), machine.total_storage_len, "stdk_open: the archive workspace exceeds the caller storage") };
    }
    if (planned_usize > storage_total - machine.arc_ws_off - ws_used) {
        const fixed_end = std.math.add(usize, machine.arc_ws_off, ws_used) catch {
            return .{ .fail = resourceFailure(plan.format, @intCast(planned_usize), machine.total_storage_len, "stdk_open: the archive output size does not fit this address space") };
        };
        const planned_end = std.math.add(usize, fixed_end, planned_usize) catch {
            return .{ .fail = resourceFailure(plan.format, @intCast(planned_usize), machine.total_storage_len, "stdk_open: the archive output size does not fit this address space") };
        };
        if (planned_end > std.math.maxInt(usize) - 7) {
            return .{ .fail = resourceFailure(plan.format, @intCast(planned_usize), machine.total_storage_len, "stdk_open: the archive output size does not fit this address space") };
        }
        const required = std.mem.alignForward(usize, planned_end, 8);
        return .{ .capacity = @intCast(required) };
    }
    const output_off = std.mem.alignBackward(usize, storage_total - planned_usize, 8);
    machine.arc_output_off = output_off;
    const base: [*]u8 = @ptrFromInt(@as(usize, @intCast(machine.total_storage_addr)));
    state.output = base[output_off..][0..planned_usize];
    state.run.core.workspace_state.bytes = state.run.core.workspace_state.bytes[0 .. output_off - machine.arc_ws_off];
    machine.entries = plan.manifest_count;
    return .ok;
}

fn openArchive(
    plan: *const abi.Plan,
    resolved: *const Resolved,
    storage: ?*anyopaque,
    storage_len: u64,
    raw_alloc: ?*align(1) const abi.Allocator,
    out: *?*abi.Handle,
    fault: ?*abi.Fault,
) abi.Status {
    const format = plan.format;
    const sizes = switch (archiveSizes(plan, resolved)) {
        .fail => |failure| return failAt(fault, failure),
        .ok => |value| value,
    };
    const ws_off = std.mem.alignForward(usize, storage_offset + sizes.spool_len, 8);
    if (raw_alloc != null) {
        if (storage != null) return failAt(fault, callFailure(format, "stdk_open: storage and allocator are mutually exclusive"));
        if (@intFromPtr(raw_alloc.?) % @alignOf(abi.Allocator) != 0) {
            return failAt(fault, callFailure(format, "stdk_open: the allocator is misaligned"));
        }
        const allocator: *const abi.Allocator = @ptrFromInt(@intFromPtr(raw_alloc.?));
        if (allocator.header.structure_size < @sizeOf(abi.Allocator)) {
            return failAt(fault, callFailure(format, "stdk_open: allocator structure_size is smaller than stdk_allocator"));
        }
        if (allocator.header.kind != abi.kind.allocator) {
            return failAt(fault, callFailure(format, "stdk_open: allocator kind is not STDK_ALLOCATOR"));
        }
        if (allocator.alloc == null or allocator.free == null) {
            return failAt(fault, callFailure(format, "stdk_open: the allocator needs alloc and free callbacks"));
        }
        if (validatePlanStreams(plan, true)) |failure| return failAt(fault, failure);
        const alloc_fn = allocator.alloc.?;
        const free_fn = allocator.free.?;
        var total: u64 = @intCast(sizes.total);
        var prev_total: u64 = total;
        var allocated: ?*anyopaque = null;
        var spooled = false;
        var attempt: usize = 0;
        while (attempt < 64) : (attempt += 1) {
            const ptr = alloc_fn(allocator.userdata, total, storage_align) orelse {
                return failAt(fault, memoryFailure(format, "stdk_open: the allocator returned null"));
            };
            const addr = @intFromPtr(ptr);
            if (addr % storage_align != 0) {
                free_fn(allocator.userdata, ptr, total, storage_align);
                return failAt(fault, callFailure(format, "stdk_open: the allocator did not honor the probed alignment"));
            }
            if (allocated) |previous| {
                const session_base: [*]u8 = @ptrCast(previous);
                const new_base: [*]u8 = @ptrCast(ptr);
                @memcpy(new_base[storage_offset..][0..sizes.spool_len], session_base[storage_offset..][0..sizes.spool_len]);
                free_fn(allocator.userdata, previous, prev_total, storage_align);
            }
            allocated = ptr;
            const machine: *Machine = @ptrFromInt(addr);
            initArchiveHeader(machine, plan, addr, total, resolved);
            machine.arc_ws_off = ws_off;
            machine.arc_spool_len = sizes.spool_len;
            const base: [*]u8 = @ptrCast(ptr);
            const spool_slice = base[storage_offset..][0..sizes.spool_len];
            const ws_slice = base[ws_off..@intCast(total)];
            if (!spooled) {
                if (spoolArchive(machine, spool_slice)) |failure| {
                    free_fn(allocator.userdata, ptr, total, storage_align);
                    return failAt(fault, failure);
                }
                spooled = true;
            }
            switch (initArchivePhase(machine, resolved, &sizes, spool_slice, ws_slice, true)) {
                .ok => {
                    machine.owned = true;
                    machine.free_context = allocator.userdata;
                    machine.free_fn = free_fn;
                    machine.owned_len = total;
                    machine.owned_align = storage_align;
                    machine.arc_spool_len = sizes.spool_len;
                    out.* = @ptrCast(machine);
                    return abi.status.ok;
                },
                .capacity => |required| {
                    if (required <= total or attempt == 63) {
                        free_fn(allocator.userdata, ptr, total, storage_align);
                        return failAt(fault, capacityFailure(format, required, total, "stdk_open: the archive workspace does not fit the probed storage"));
                    }
                    prev_total = total;
                    total = required;
                    continue;
                },
                .fail => |failure| {
                    free_fn(allocator.userdata, ptr, total, storage_align);
                    return failAt(fault, failure);
                },
            }
        }
        unreachable;
    }
    const raw_storage = storage orelse return failAt(fault, callFailure(format, "stdk_open: exactly one of storage and alloc is required"));
    if (validatePlanStreams(plan, true)) |failure| return failAt(fault, failure);
    const storage_addr = @intFromPtr(raw_storage);
    if (storage_addr % storage_align != 0) {
        return failAt(fault, callFailure(format, "stdk_open: storage does not meet the probed alignment"));
    }
    if (storage_len < sizes.total) {
        return failAt(fault, capacityFailure(format, @intCast(sizes.total), storage_len, "stdk_open: caller storage is smaller than the probed requirement"));
    }
    if (std.math.cast(usize, storage_len) == null) {
        return failAt(fault, callFailure(format, "stdk_open: caller storage length does not fit this address space"));
    }
    if (addressesOverlapAny(storage_addr, storage_len, plan, out, fault)) {
        return failAt(fault, callFailure(format, "stdk_open: storage overlaps another argument"));
    }
    if (plan.source) |source| {
        if (addressesOverlap(storage_addr, storage_len, @intFromPtr(source), @sizeOf(abi.Stream))) {
            return failAt(fault, callFailure(format, "stdk_open: storage overlaps the source stream"));
        }
    }
    if (plan.sink) |sink| {
        if (addressesOverlap(storage_addr, storage_len, @intFromPtr(sink), @sizeOf(abi.Stream))) {
            return failAt(fault, callFailure(format, "stdk_open: storage overlaps the sink stream"));
        }
    }
    if (manifestOverlapsStorage(plan, storage_addr, storage_len)) {
        return failAt(fault, callFailure(format, "stdk_open: storage overlaps the manifest"));
    }
    const machine: *Machine = @ptrFromInt(storage_addr);
    initArchiveHeader(machine, plan, storage_addr, storage_len, resolved);
    machine.arc_ws_off = ws_off;
    machine.arc_spool_len = sizes.spool_len;
    const base: [*]u8 = @ptrCast(raw_storage);
    const spool_slice = base[storage_offset..][0..sizes.spool_len];
    const ws_slice = base[ws_off..@intCast(storage_len)];
    if (spoolArchive(machine, spool_slice)) |failure| return failAt(fault, failure);
    switch (initArchivePhase(machine, resolved, &sizes, spool_slice, ws_slice, false)) {
        .ok => {
            out.* = @ptrCast(machine);
            return abi.status.ok;
        },
        .capacity => |required| {
            return failAt(fault, capacityFailure(format, required, storage_len, "stdk_open: the archive workspace does not fit the caller storage"));
        },
        .fail => |failure| return failAt(fault, failure),
    }
}

fn manifestOverlapsStorage(plan: *const abi.Plan, storage_addr: usize, storage_len: u64) bool {
    if (plan.manifest == null) return false;
    const count = std.math.cast(usize, plan.manifest_count) orelse return true;
    if (count == 0) return false;
    const manifest: []const abi.Metadata = blk: {
        const manifest_ptr: [*]const abi.Metadata = @ptrCast(plan.manifest.?);
        break :blk manifest_ptr[0..count];
    };
    const manifest_bytes = std.math.mul(u64, @intCast(count), @sizeOf(abi.Metadata)) catch return true;
    if (addressesOverlap(@intFromPtr(plan.manifest.?), manifest_bytes, storage_addr, storage_len)) return true;
    for (manifest) |meta_entry| {
        if (meta_entry.name) |pointer| {
            if (addressesOverlap(@intFromPtr(pointer), meta_entry.name_capacity, storage_addr, storage_len)) return true;
        }
        if (meta_entry.link) |pointer| {
            if (addressesOverlap(@intFromPtr(pointer), meta_entry.link_capacity, storage_addr, storage_len)) return true;
        }
    }
    return false;
}

fn addressesOverlapAny(storage_addr: usize, storage_len: u64, plan: *const abi.Plan, out: *?*abi.Handle, fault: ?*abi.Fault) bool {
    if (addressesOverlap(storage_addr, storage_len, @intFromPtr(plan), @sizeOf(abi.Plan))) return true;
    if (addressesOverlap(storage_addr, storage_len, @intFromPtr(out), @sizeOf(?*abi.Handle))) return true;
    if (fault) |value| {
        if (addressesOverlap(storage_addr, storage_len, @intFromPtr(value), @sizeOf(abi.Fault))) return true;
    }
    return false;
}

pub fn probe(raw_plan: ?*align(1) const abi.Plan, raw_out: ?*align(1) abi.Resolution, raw_fault: ?*align(1) abi.Fault) abi.Status {
    var fault: ?*abi.Fault = null;
    if (!faultPointer(raw_fault, &fault)) return abi.status.fail;
    if (fault) |value| {
        const fault_addr = @intFromPtr(value);
        if (raw_plan) |pointer| {
            if (addressesOverlap(@intFromPtr(pointer), @sizeOf(abi.Plan), fault_addr, @sizeOf(abi.Fault))) return abi.status.fail;
        }
        if (raw_out) |pointer| {
            if (addressesOverlap(@intFromPtr(pointer), @sizeOf(abi.Resolution), fault_addr, @sizeOf(abi.Fault))) return abi.status.fail;
        }
    }
    clearFault(fault);
    const plan = alignedConst(abi.Plan, raw_plan) orelse return failAt(fault, callFailure(0, "stdk_probe: plan is null or misaligned"));
    const out = aligned(abi.Resolution, raw_out) orelse return failAt(fault, callFailure(0, "stdk_probe: out is null or misaligned"));
    const plan_addr = @intFromPtr(plan);
    const out_addr = @intFromPtr(out);
    if (addressesOverlap(plan_addr, @sizeOf(abi.Plan), out_addr, @sizeOf(abi.Resolution))) {
        return failAt(fault, callFailure(0, "stdk_probe: out overlaps the plan"));
    }
    switch (validatePlan(plan)) {
        .fail => |failure| return failAt(fault, failure),
        .ok => |resolved| {
            var storage_size = resolved.storage_size;
            var prefix_needed: u64 = 0;
            if (resolved.backend == backend_archive) {
                switch (archiveSizes(plan, &resolved)) {
                    .fail => |failure| return failAt(fault, failure),
                    .ok => |sizes| {
                        storage_size = @intCast(sizes.total);
                    },
                }
            }
            if (resolved.backend == backend_buffered) {
                switch (bufferedSizes(plan, &resolved)) {
                    .fail => |failure| return failAt(fault, failure),
                    .ok => |sizes| {
                        storage_size = @intCast(sizes.layout.total);
                        prefix_needed = sizes.prefix_needed;
                    },
                }
            }
            out.* = .{
                .header = .{ .structure_size = @sizeOf(abi.Resolution), .kind = abi.kind.resolution },
                .family = plan.family,
                .verb = plan.verb,
                .format = plan.format,
                .storage_size = storage_size,
                .storage_align = storage_align,
                .prefix_needed = prefix_needed,
            };
            return abi.status.ok;
        },
    }
}

pub fn open(
    raw_plan: ?*align(1) const abi.Plan,
    storage: ?*anyopaque,
    storage_len: u64,
    raw_alloc: ?*align(1) const abi.Allocator,
    raw_out: ?*align(1) ?*abi.Handle,
    raw_fault: ?*align(1) abi.Fault,
) abi.Status {
    var fault: ?*abi.Fault = null;
    if (!faultPointer(raw_fault, &fault)) return abi.status.fail;
    if (fault) |value| {
        const fault_addr = @intFromPtr(value);
        if (raw_plan) |pointer| {
            if (addressesOverlap(@intFromPtr(pointer), @sizeOf(abi.Plan), fault_addr, @sizeOf(abi.Fault))) return abi.status.fail;
        }
        if (raw_out) |pointer| {
            if (addressesOverlap(@intFromPtr(pointer), @sizeOf(?*abi.Handle), fault_addr, @sizeOf(abi.Fault))) return abi.status.fail;
        }
        if (storage) |pointer| {
            if (addressesOverlap(@intFromPtr(pointer), storage_len, fault_addr, @sizeOf(abi.Fault))) return abi.status.fail;
        }
        if (raw_alloc) |pointer| {
            if (addressesOverlap(@intFromPtr(pointer), @sizeOf(abi.Allocator), fault_addr, @sizeOf(abi.Fault))) return abi.status.fail;
        }
    }
    clearFault(fault);
    const out = aligned(?*abi.Handle, raw_out) orelse return failAt(fault, callFailure(0, "stdk_open: out is null or misaligned"));
    const plan = alignedConst(abi.Plan, raw_plan) orelse return failAt(fault, callFailure(0, "stdk_open: plan is null or misaligned"));
    const plan_addr = @intFromPtr(plan);
    const out_addr = @intFromPtr(out);
    if (addressesOverlap(plan_addr, @sizeOf(abi.Plan), out_addr, @sizeOf(?*abi.Handle))) {
        return failAt(fault, callFailure(0, "stdk_open: out overlaps the plan"));
    }
    const resolved = switch (validatePlan(plan)) {
        .fail => |failure| return failAt(fault, failure),
        .ok => |value| value,
    };
    const format = plan.format;
    if (resolved.backend == backend_archive) {
        return openArchive(plan, &resolved, storage, storage_len, raw_alloc, out, fault);
    }
    var required_size: u64 = resolved.storage_size;
    var buffered_sizes: ?Sizes = null;
    if (resolved.backend == backend_buffered) {
        switch (bufferedSizes(plan, &resolved)) {
            .fail => |failure| return failAt(fault, failure),
            .ok => |sizes| {
                buffered_sizes = sizes;
                required_size = @intCast(sizes.layout.total);
            },
        }
    }
    if (raw_alloc != null) {
        if (storage != null) return failAt(fault, callFailure(format, "stdk_open: storage and allocator are mutually exclusive"));
        if (@intFromPtr(raw_alloc.?) % @alignOf(abi.Allocator) != 0) {
            return failAt(fault, callFailure(format, "stdk_open: the allocator is misaligned"));
        }
        const allocator: *const abi.Allocator = @ptrFromInt(@intFromPtr(raw_alloc.?));
        if (allocator.header.structure_size < @sizeOf(abi.Allocator)) {
            return failAt(fault, callFailure(format, "stdk_open: allocator structure_size is smaller than stdk_allocator"));
        }
        if (allocator.header.kind != abi.kind.allocator) {
            return failAt(fault, callFailure(format, "stdk_open: allocator kind is not STDK_ALLOCATOR"));
        }
        if (allocator.alloc == null or allocator.free == null) {
            return failAt(fault, callFailure(format, "stdk_open: the allocator needs alloc and free callbacks"));
        }
        if (validatePlanStreams(plan, true)) |failure| return failAt(fault, failure);
        if (std.math.cast(usize, required_size) == null) {
            return failAt(fault, capacityFailure(format, required_size, 0, "stdk_open: the probed storage does not fit this address space"));
        }
        const alloc_fn = allocator.alloc.?;
        const free_fn = allocator.free.?;
        const allocated = alloc_fn(allocator.userdata, required_size, storage_align) orelse {
            return failAt(fault, memoryFailure(format, "stdk_open: the allocator returned null"));
        };
        const allocated_addr = @intFromPtr(allocated);
        if (allocated_addr % storage_align != 0) {
            free_fn(allocator.userdata, allocated, required_size, storage_align);
            return failAt(fault, callFailure(format, "stdk_open: the allocator did not honor the probed alignment"));
        }
        if (rewindPlanSource(plan)) |failure| {
            free_fn(allocator.userdata, allocated, required_size, storage_align);
            return failAt(fault, failure);
        }
        const base: [*]u8 = @ptrCast(allocated);
        const machine: *Machine = @ptrFromInt(allocated_addr);
        if (resolved.backend == backend_buffered) {
            initBufferedMachine(machine, plan, allocated_addr, required_size, &resolved, buffered_sizes.?);
        } else {
            const stepped_base: [*]u8 = base + storage_offset;
            const stepped_len: usize = @intCast(resolved.stepped_storage_size);
            const provider: engine_mod.Provider = @fromBackingInt(@intCast(plan.provider));
            _ = createSteppedSession(resolved.stepped.?, stepped_base[0..stepped_len], .{
                .max_encoded = resolved.max_encoded,
                .max_decoded = resolved.max_decoded,
                .max_work = resolved.max_work,
            }, provider) catch |err| {
                free_fn(allocator.userdata, allocated, required_size, storage_align);
                var failure = codecFailure(format, err);
                if (failure.cause == abi.cause.capacity) failure.required = required_size;
                return failAt(fault, failure);
            };
            initializeMachine(machine, plan, allocated_addr, required_size, stepped_base, resolved);
        }
        machine.owned = true;
        machine.free_context = allocator.userdata;
        machine.free_fn = free_fn;
        machine.owned_len = required_size;
        machine.owned_align = storage_align;
        out.* = @ptrCast(machine);
        return abi.status.ok;
    }
    const raw_storage = storage orelse return failAt(fault, callFailure(format, "stdk_open: exactly one of storage and alloc is required"));
    if (validatePlanStreams(plan, true)) |failure| return failAt(fault, failure);
    const storage_addr = @intFromPtr(raw_storage);
    if (storage_addr % storage_align != 0) {
        return failAt(fault, callFailure(format, "stdk_open: storage does not meet the probed alignment"));
    }
    if (storage_len < required_size) {
        return failAt(fault, capacityFailure(format, required_size, storage_len, "stdk_open: caller storage is smaller than the probed requirement"));
    }
    if (std.math.cast(usize, storage_len) == null) {
        return failAt(fault, callFailure(format, "stdk_open: caller storage length does not fit this address space"));
    }
    if (addressesOverlap(storage_addr, storage_len, plan_addr, @sizeOf(abi.Plan))) {
        return failAt(fault, callFailure(format, "stdk_open: storage overlaps the plan"));
    }
    if (addressesOverlap(storage_addr, storage_len, out_addr, @sizeOf(?*abi.Handle))) {
        return failAt(fault, callFailure(format, "stdk_open: storage overlaps out"));
    }
    if (fault) |value| {
        if (addressesOverlap(storage_addr, storage_len, @intFromPtr(value), @sizeOf(abi.Fault))) {
            return failAt(fault, callFailure(format, "stdk_open: storage overlaps the fault"));
        }
    }
    if (plan.source) |source| {
        if (addressesOverlap(storage_addr, storage_len, @intFromPtr(source), @sizeOf(abi.Stream))) {
            return failAt(fault, callFailure(format, "stdk_open: storage overlaps the source stream"));
        }
    }
    if (plan.sink) |sink| {
        if (addressesOverlap(storage_addr, storage_len, @intFromPtr(sink), @sizeOf(abi.Stream))) {
            return failAt(fault, callFailure(format, "stdk_open: storage overlaps the sink stream"));
        }
    }
    if (std.math.cast(usize, required_size) == null) {
        return failAt(fault, capacityFailure(format, required_size, storage_len, "stdk_open: the probed storage does not fit this address space"));
    }
    if (rewindPlanSource(plan)) |failure| return failAt(fault, failure);
    const storage_addr_cast = storage_addr;
    const machine2: *Machine = @ptrFromInt(storage_addr_cast);
    if (resolved.backend == backend_buffered) {
        initBufferedMachine(machine2, plan, storage_addr_cast, storage_len, &resolved, buffered_sizes.?);
        out.* = @ptrCast(machine2);
        return abi.status.ok;
    }
    const base: [*]u8 = @ptrCast(raw_storage);
    const stepped_base: [*]u8 = base + storage_offset;
    const stepped_len: usize = @intCast(resolved.stepped_storage_size);
    const provider: engine_mod.Provider = @fromBackingInt(@intCast(plan.provider));
    _ = createSteppedSession(resolved.stepped.?, stepped_base[0..stepped_len], .{
        .max_encoded = resolved.max_encoded,
        .max_decoded = resolved.max_decoded,
        .max_work = resolved.max_work,
    }, provider) catch |err| {
        var failure = codecFailure(format, err);
        if (failure.cause == abi.cause.capacity) failure.required = required_size;
        return failAt(fault, failure);
    };
    const machine: *Machine = @ptrFromInt(storage_addr);
    initializeMachine(machine, plan, storage_addr, storage_len, stepped_base, resolved);
    out.* = @ptrCast(machine);
    return abi.status.ok;
}

fn initializeMachine(
    machine: *Machine,
    plan: *const abi.Plan,
    storage_addr: usize,
    storage_len: u64,
    stepped_base: [*]u8,
    resolved: Resolved,
) void {
    @memset(std.mem.asBytes(machine), 0);
    machine.plan = plan.*;
    machine.stepped_storage = stepped_base;
    machine.total_storage_addr = @intCast(storage_addr);
    machine.total_storage_len = storage_len;
    machine.state = .open;
    machine.max_encoded = resolved.max_encoded;
    machine.max_decoded = resolved.max_decoded;
    machine.max_work = resolved.max_work;
    machine.step_limit = resolved.step_limit;
    machine.magic = alive_cookie;
    machine.inverse = inverse_cookie;
    machine.prefix_pending = plan.prefix_len > 0;
}

fn initBufferedMachine(
    machine: *Machine,
    plan: *const abi.Plan,
    storage_addr: usize,
    storage_len: u64,
    resolved: *const Resolved,
    sizes: Sizes,
) void {
    @memset(std.mem.asBytes(machine), 0);
    machine.plan = plan.*;
    machine.total_storage_addr = @intCast(storage_addr);
    machine.total_storage_len = storage_len;
    machine.state = .open;
    machine.max_encoded = resolved.max_encoded;
    machine.max_decoded = resolved.max_decoded;
    machine.max_work = resolved.max_work;
    machine.step_limit = resolved.step_limit;
    machine.magic = alive_cookie;
    machine.inverse = inverse_cookie;
    machine.prefix_pending = plan.prefix_len > 0;
    machine.backend = backend_buffered;
    machine.options_count = resolved.records_count;
    for (resolved.records[0..resolved.records_count], 0..) |record, index| {
        machine.options_records[index] = record;
        if (record.kind == options_mod.kind_chain) {
            machine.options_records[index].chain = machine.options_records[index + 1 ..][0..record.chain.len];
        }
    }
    const base: [*]u8 = @ptrFromInt(storage_addr);
    machine.buf_in = base + sizes.layout.in_off;
    machine.buf_in_len = sizes.input_len;
    machine.buf_out = base + sizes.layout.out_off;
    const usable = std.mem.alignBackward(usize, @intCast(storage_len), 8);
    const tail = std.mem.alignForward(usize, sizes.workspace_len, 8) + std.mem.alignForward(usize, sizes.extra_len, 8);
    const scratch_off = usable - tail;
    machine.buf_out_region = scratch_off - sizes.layout.out_off;
    machine.buf_scratch = base + scratch_off;
    machine.buf_scratch_region = sizes.workspace_len;
    machine.buf_extra = base + scratch_off + std.mem.alignForward(usize, sizes.workspace_len, 8);
    machine.buf_extra_len = sizes.extra_len;
}

fn machineFromHandle(raw: ?*align(1) abi.Handle) ?*Machine {
    const pointer = raw orelse return null;
    if (@intFromPtr(pointer) % @alignOf(Machine) != 0) return null;
    const machine: *Machine = @ptrFromInt(@intFromPtr(pointer));
    if (machine.magic != alive_cookie or machine.inverse != inverse_cookie) return null;
    return machine;
}

fn machineFromConst(raw: ?*align(1) const abi.Handle) ?*const Machine {
    const pointer = raw orelse return null;
    if (@intFromPtr(pointer) % @alignOf(Machine) != 0) return null;
    const machine: *const Machine = @ptrFromInt(@intFromPtr(pointer));
    if (machine.magic != alive_cookie or machine.inverse != inverse_cookie) return null;
    return machine;
}

fn storeFailure(machine: *Machine, failure: Failure) void {
    machine.fault = .{
        .header = .{ .structure_size = @sizeOf(abi.Fault), .kind = abi.kind.fault },
        .cause = failure.cause,
        .format = failure.format,
        .ordinal = failure.ordinal,
        .required = failure.required,
        .available = failure.available,
        .detail = failure.detail,
    };
    machine.has_fault = true;
}

fn fillProgress(out: *abi.Progress, state: abi.State, cause: abi.Cause, consumed: u64, produced: u64, entries: u64) void {
    out.* = .{
        .header = .{ .structure_size = @sizeOf(abi.Progress), .kind = abi.kind.progress },
        .state = state,
        .cause = cause,
        .consumed = consumed,
        .produced = produced,
        .entries = entries,
    };
}

fn isCancelled(machine: *Machine) bool {
    return @atomicLoad(u32, &machine.cancelled, .acquire) != 0;
}

fn cancelFailure(format: abi.Format) Failure {
    return .{ .cause = abi.cause.cancelled, .detail = detailOf("stdk_advance: cancellation was requested"), .format = format };
}

fn stepFailure(format: abi.Format, work: u64, available: u64) Failure {
    return resourceFailure(format, work, available, "stdk_advance: the step work exceeds the plan step limit");
}

fn streamFailure(machine: *Machine, fault: abi.Fault, detail: [*:0]const u8) Failure {
    return .{
        .cause = if (fault.cause != abi.cause.none) fault.cause else abi.cause.io,
        .detail = if (fault.detail) |value| value else detailOf(detail),
        .format = machine.plan.format,
        .ordinal = fault.ordinal,
        .required = fault.required,
        .available = fault.available,
    };
}

fn failAdvance(machine: *Machine, out: *abi.Progress, failure: Failure, consumed: u64, produced: u64) abi.Status {
    storeFailure(machine, failure);
    machine.state = .failed;
    fillProgress(out, abi.state.more, failure.cause, consumed, produced, machine.entries);
    return abi.status.fail;
}

fn chargeEncoded(machine: *Machine, amount: u64) ?Failure {
    machine.counted_encoded = std.math.add(u64, machine.counted_encoded, amount) catch {
        return resourceFailure(machine.plan.format, std.math.maxInt(u64), machine.max_encoded, "stdk_advance: the encoded byte counter overflowed");
    };
    if (machine.counted_encoded > machine.max_encoded) {
        return resourceFailure(machine.plan.format, machine.counted_encoded, machine.max_encoded, "stdk_advance: the encoded byte ceiling was reached");
    }
    return checkWork(machine);
}

fn chargeDecoded(machine: *Machine, amount: u64) ?Failure {
    machine.counted_decoded = std.math.add(u64, machine.counted_decoded, amount) catch {
        return resourceFailure(machine.plan.format, std.math.maxInt(u64), machine.max_decoded, "stdk_advance: the decoded byte counter overflowed");
    };
    if (machine.counted_decoded > machine.max_decoded) {
        return resourceFailure(machine.plan.format, machine.counted_decoded, machine.max_decoded, "stdk_advance: the decoded byte ceiling was reached");
    }
    return checkWork(machine);
}

fn checkWork(machine: *Machine) ?Failure {
    const work = std.math.add(u64, machine.counted_encoded, machine.counted_decoded) catch {
        return resourceFailure(machine.plan.format, std.math.maxInt(u64), machine.max_work, "stdk_advance: the work counter overflowed");
    };
    if (work > machine.max_work) {
        return resourceFailure(machine.plan.format, work, machine.max_work, "stdk_advance: the work ceiling was reached");
    }
    return null;
}

fn isDecodeVerb(verb: abi.Verb) bool {
    return verb == abi.verb.decode or verb == abi.verb.read;
}

fn chargeConsumed(machine: *Machine, amount: u64) ?Failure {
    if (isDecodeVerb(machine.plan.verb)) return chargeEncoded(machine, amount);
    return chargeDecoded(machine, amount);
}

fn chargeProduced(machine: *Machine, amount: u64) ?Failure {
    if (isDecodeVerb(machine.plan.verb)) return chargeDecoded(machine, amount);
    return chargeEncoded(machine, amount);
}

fn flushOutput(machine: *Machine, produced: *u64) ?Failure {
    const sink = machine.plan.sink orelse return callFailure(machine.plan.format, "stdk_advance: the sink stream is missing");
    const write = sink.write orelse return callFailure(machine.plan.format, "stdk_advance: the sink write callback is missing");
    while (machine.out_start < machine.out_len) {
        const pending = machine.out_buf[machine.out_start..machine.out_len];
        var fault = emptyFault();
        var written: u64 = 0;
        const input_ptr: ?*const anyopaque = @ptrCast(pending.ptr);
        const status = write(sink.userdata, input_ptr, pending.len, &written, &fault);
        if (status != abi.status.ok) return streamFailure(machine, fault, "stdk_advance: the sink write failed");
        if (written > pending.len) return callFailure(machine.plan.format, "stdk_advance: the sink write reported more bytes than offered");
        if (written == 0) break;
        const written_usize: usize = @intCast(written);
        machine.out_start += written_usize;
        produced.* += written;
        if (chargeProduced(machine, written)) |failure| return failure;
        if (machine.out_start == machine.out_len) {
            machine.out_start = 0;
            machine.out_len = 0;
        }
    }
    return null;
}

fn commitSink(machine: *Machine) ?Failure {
    if (machine.state == .done) return null;
    const sink = machine.plan.sink orelse return callFailure(machine.plan.format, "stdk_advance: the sink stream is missing");
    if ((sink.flags & abi.stream_flags.commit) != 0) {
        if (machine.commit_attempted) return callFailure(machine.plan.format, "stdk_advance: sink commit was already attempted");
        machine.commit_attempted = true;
        const commit = sink.commit orelse return callFailure(machine.plan.format, "stdk_advance: the sink commit callback is missing");
        var fault = emptyFault();
        const status = commit(sink.userdata, &fault);
        if (status != abi.status.ok) return streamFailure(machine, fault, "stdk_advance: the sink commit failed");
    }
    machine.state = .done;
    return null;
}

const StepResult = struct {
    consumed: u64 = 0,
    produced: u64 = 0,
    state: abi.State = abi.state.more,
    failure: ?Failure = null,
};

fn readInput(machine: *Machine, consumed: *u64, result: *StepResult) ?Failure {
    const source = machine.plan.source orelse return callFailure(machine.plan.format, "stdk_advance: the source stream is missing");
    const read = source.read orelse return callFailure(machine.plan.format, "stdk_advance: the source read callback is missing");
    const prefix_len: usize = if (machine.prefix_pending) @intCast(machine.plan.prefix_len) else 0;
    machine.prefix_pending = false;
    if (prefix_len > 0) @memcpy(machine.in_buf[0..prefix_len], machine.plan.prefix.?[0..prefix_len]);
    const capacity = input_capacity - prefix_len;
    var fault = emptyFault();
    var length: u64 = 0;
    var state: abi.State = abi.state.more;
    if (capacity > 0) {
        const out_ptr: ?*anyopaque = @ptrCast(machine.in_buf[prefix_len..].ptr);
        const status = read(source.userdata, out_ptr, capacity, &length, &state, &fault);
        if (status != abi.status.ok) return streamFailure(machine, fault, "stdk_advance: the source read failed");
        if (length > capacity) return callFailure(machine.plan.format, "stdk_advance: the source read reported more bytes than the capacity");
        if (state != abi.state.more and state != abi.state.end and state != abi.state.pending) {
            return callFailure(machine.plan.format, "stdk_advance: the source read returned an unknown state");
        }
    }
    if (state == abi.state.pending) {
        if (length != 0) return callFailure(machine.plan.format, "stdk_advance: the source read returned PENDING with bytes");
        if (prefix_len > 0) {
            machine.in_start = 0;
            machine.in_len = prefix_len;
            return null;
        }
        result.state = if (result.produced > 0) abi.state.more else abi.state.pending;
        return null;
    }
    if (length == 0) {
        if (state == abi.state.end) {
            machine.source_eof = true;
        } else if (prefix_len == 0) {
            result.state = if (result.produced > 0) abi.state.more else abi.state.pending;
            return null;
        }
        if (prefix_len > 0) {
            machine.in_start = 0;
            machine.in_len = prefix_len;
        }
        return null;
    }
    machine.in_start = 0;
    machine.in_len = prefix_len + @as(usize, @intCast(length));
    machine.source_eof = state == abi.state.end;
    consumed.* += length;
    return chargeConsumed(machine, length);
}

fn stepUnit(machine: *Machine) StepResult {
    var result = StepResult{};
    if (machine.out_start < machine.out_len) {
        if (flushOutput(machine, &result.produced)) |failure| {
            result.failure = failure;
            return result;
        }
        if (machine.out_start < machine.out_len) {
            result.state = if (result.produced > 0) abi.state.more else abi.state.pending;
            return result;
        }
    }
    if (machine.stepped_done) {
        if (commitSink(machine)) |failure| {
            result.failure = failure;
            return result;
        }
        result.state = abi.state.end;
        return result;
    }
    var iterations: usize = 0;
    while (iterations < 8) : (iterations += 1) {
        var input: []const u8 = &.{};
        var end_of_input = false;
        var used_new_read = false;
        if (machine.in_start < machine.in_len) {
            input = machine.in_buf[machine.in_start..machine.in_len];
            end_of_input = machine.source_eof;
        } else if (machine.source_eof) {
            end_of_input = true;
        } else if (machine.prefer_drain) {
            end_of_input = false;
        } else {
            result.state = abi.state.more;
            if (readInput(machine, &result.consumed, &result)) |failure| {
                result.failure = failure;
                return result;
            }
            if (result.state == abi.state.pending) return result;
            if (machine.in_start < machine.in_len) {
                input = machine.in_buf[machine.in_start..machine.in_len];
                end_of_input = machine.source_eof;
                used_new_read = true;
            } else if (!machine.source_eof) {
                result.state = if (result.produced > 0) abi.state.more else abi.state.pending;
                return result;
            }
        }
        const effective_eoi = end_of_input and !machine.prev_full;
        const session: *SteppedSession = @ptrCast(@alignCast(machine.stepped_storage));
        const step_result = session.step(input, machine.out_buf[0..output_capacity], effective_eoi);
        if (step_result.consumed > input.len or step_result.produced > output_capacity) {
            result.failure = callFailure(machine.plan.format, "stdk_advance: the stepped session reported counts beyond the provided buffers");
            return result;
        }
        machine.in_start += step_result.consumed;
        if (machine.in_start == machine.in_len) {
            machine.in_start = 0;
            machine.in_len = 0;
        }
        machine.out_start = 0;
        machine.out_len = step_result.produced;
        machine.prefer_drain = step_result.produced == output_capacity;
        machine.prev_full = step_result.produced == output_capacity;
        if (step_result.status == .failed) {
            var failure = codecFailure(machine.plan.format, step_result.exception orelse error.InternalException);
            if (failure.cause == abi.cause.capacity and step_result.required_capacity > 0) {
                failure.required = step_result.required_capacity;
            }
            result.failure = failure;
            if (machine.out_len > 0) {
                if (flushOutput(machine, &result.produced)) |flush_failure| {
                    _ = flush_failure;
                }
            }
            return result;
        }
        if (step_result.status == .done) {
            machine.stepped_done = true;
        }
        if (machine.out_len > 0) {
            if (flushOutput(machine, &result.produced)) |failure| {
                result.failure = failure;
                return result;
            }
        }
        if (machine.out_start < machine.out_len) {
            result.state = if (result.produced > 0 or result.consumed > 0) abi.state.more else abi.state.pending;
            return result;
        }
        if (machine.stepped_done) {
            if (commitSink(machine)) |failure| {
                result.failure = failure;
                return result;
            }
            result.state = abi.state.end;
            return result;
        }
        if (result.consumed > 0 or result.produced > 0) {
            result.state = abi.state.more;
            return result;
        }
        if (!used_new_read and input.len == 0 and !end_of_input) {
            machine.prefer_drain = false;
            continue;
        }
        break;
    }
    result.state = if (result.consumed > 0 or result.produced > 0) abi.state.more else abi.state.pending;
    return result;
}

fn codecFailure(format: abi.Format, err: transform_mod.Exception) Failure {
    const cause: abi.Cause = switch (err) {
        error.CallException => abi.cause.call,
        error.UnsupportedException => abi.cause.unsupported,
        error.CapacityException => abi.cause.capacity,
        error.DataException => abi.cause.data,
        error.IntegrityException => abi.cause.integrity,
        error.IoException => abi.cause.io,
        error.ResourceException => abi.cause.resource,
        else => abi.cause.internal,
    };
    const detail: [*:0]const u8 = switch (cause) {
        abi.cause.call => "stdk_advance: the codec rejected the call",
        abi.cause.unsupported => "stdk_advance: the codec does not serve the request",
        abi.cause.capacity => "stdk_advance: the codec reported a capacity shortfall",
        abi.cause.data => "stdk_advance: the codec rejected the data",
        abi.cause.integrity => "stdk_advance: the codec reported an integrity failure",
        abi.cause.io => "stdk_advance: the codec reported an I/O failure",
        abi.cause.resource => "stdk_advance: the codec reached a resource ceiling",
        else => "stdk_advance: the codec failed",
    };
    return .{ .cause = cause, .detail = detailOf(detail), .format = format };
}

fn bufferedRequiredTotal(machine: *const Machine, input_len: usize, output_len: usize, workspace_len: usize, extra_len: usize) u64 {
    _ = machine;
    const layout = layoutFor(input_len, output_len, workspace_len, extra_len) orelse return std.math.maxInt(u64);
    return @intCast(layout.total);
}

fn spoolBuffered(machine: *Machine, result: *StepResult) ?Failure {
    const source = machine.plan.source orelse return callFailure(machine.plan.format, "stdk_advance: the source stream is missing");
    const read = source.read orelse return callFailure(machine.plan.format, "stdk_advance: the source read callback is missing");
    if (machine.prefix_pending) {
        machine.prefix_pending = false;
        const prefix_len: usize = @intCast(machine.plan.prefix_len);
        @memcpy(machine.buf_in[0..prefix_len], machine.plan.prefix.?[0..prefix_len]);
        machine.spool_pos = prefix_len;
    }
    const capacity = machine.buf_in_len - machine.spool_pos;
    if (capacity == 0) {
        var probe_byte: [1]u8 = undefined;
        var fault = emptyFault();
        var length: u64 = 0;
        var state: abi.State = abi.state.more;
        const status = read(source.userdata, @ptrCast(&probe_byte), 1, &length, &state, &fault);
        if (status != abi.status.ok) return streamFailure(machine, fault, "stdk_advance: the source read failed");
        if (length > 1) return callFailure(machine.plan.format, "stdk_advance: the source read reported more than the offered capacity");
        if (state == abi.state.pending and length == 0) {
            result.state = abi.state.pending;
            return null;
        }
        if (length == 0 and state == abi.state.end) {
            machine.spool_eof = true;
            return null;
        }
        if (length > 0) {
            return callFailure(machine.plan.format, "stdk_advance: the source exceeds its declared size");
        }
        result.state = abi.state.pending;
        return null;
    }
    var fault = emptyFault();
    var length: u64 = 0;
    var state: abi.State = abi.state.more;
    const out_ptr: ?*anyopaque = @ptrCast((machine.buf_in + machine.spool_pos)[0..capacity].ptr);
    const status = read(source.userdata, out_ptr, capacity, &length, &state, &fault);
    if (status != abi.status.ok) return streamFailure(machine, fault, "stdk_advance: the source read failed");
    if (length > capacity) return callFailure(machine.plan.format, "stdk_advance: the source read reported more bytes than the capacity");
    if (state != abi.state.more and state != abi.state.end and state != abi.state.pending) {
        return callFailure(machine.plan.format, "stdk_advance: the source read returned an unknown state");
    }
    if (state == abi.state.pending) {
        if (length != 0) return callFailure(machine.plan.format, "stdk_advance: the source read returned PENDING with bytes");
        result.state = abi.state.pending;
        return null;
    }
    machine.spool_pos += @intCast(length);
    result.consumed += length;
    if (state == abi.state.end) machine.spool_eof = true;
    if (length == 0 and !machine.spool_eof and result.consumed == 0) {
        result.state = abi.state.pending;
        return null;
    }
    if (chargeConsumed(machine, length)) |failure| return failure;
    return null;
}

fn drainBuffered(machine: *Machine, produced: *u64) ?Failure {
    const sink = machine.plan.sink orelse return callFailure(machine.plan.format, "stdk_advance: the sink stream is missing");
    const write = sink.write orelse return callFailure(machine.plan.format, "stdk_advance: the sink write callback is missing");
    while (machine.drain_pos < machine.produced_len) {
        const pending = machine.buf_out[machine.drain_pos..machine.produced_len];
        var fault = emptyFault();
        var written: u64 = 0;
        const input_ptr: ?*const anyopaque = @ptrCast(pending.ptr);
        const status = write(sink.userdata, input_ptr, pending.len, &written, &fault);
        if (status != abi.status.ok) return streamFailure(machine, fault, "stdk_advance: the sink write failed");
        if (written > pending.len) return callFailure(machine.plan.format, "stdk_advance: the sink write reported more bytes than offered");
        if (written == 0) break;
        machine.drain_pos += @intCast(written);
        produced.* += written;
        if (chargeProduced(machine, written)) |failure| return failure;
    }
    return null;
}

fn runBufferedCodec(machine: *Machine, result: *StepResult) void {
    const format = machine.plan.format;
    const encode = machine.plan.verb == abi.verb.encode;
    const records = machine.options_records[0..machine.options_count];
    const provider: transform_mod.Provider = @fromBackingInt(@intCast(@as(u8, @intCast(machine.plan.provider))));
    const input = machine.buf_in[0..machine.spool_pos];
    const scratch_region = machine.buf_scratch[0..machine.buf_scratch_region];
    const extra_region = machine.buf_extra[0..machine.buf_extra_len];
    const output_region = machine.buf_out[0..machine.buf_out_region];
    machine.codec_ran = true;
    if (encode) {
        const output_needed = transform_mod.encodedBound(format, input.len, records, provider) orelse 0;
        const workspace_needed = transform_mod.workspaceFor(format, true, input, input.len, null, records, provider, machine.max_work);
        const extra_needed = transform_mod.extraScratch(format, input.len, records, provider);
        if (machine.buf_out_region < output_needed or machine.buf_scratch_region < workspace_needed or machine.buf_extra_len < extra_needed) {
            result.failure = capacityFailure(format, bufferedRequiredTotal(machine, input.len, output_needed, workspace_needed, extra_needed), machine.total_storage_len, "stdk_advance: the buffered encode does not fit the storage");
            return;
        }
        const produced = transform_mod.encodeRun(format, input, output_region, scratch_region, extra_region, records, provider, machine.max_work) catch |err| {
            result.failure = codecFailure(format, err);
            return;
        };
        machine.produced_len = produced;
        return;
    }
    const workspace_needed = transform_mod.workspaceFor(format, false, input, input.len, null, records, provider, machine.max_work);
    var declared: ?usize = null;
    if (transform_mod.frameContentSize(format, input, records, provider)) |value| {
        declared = std.math.cast(usize, value);
    }
    if (machine.buf_scratch_region < workspace_needed) {
        result.failure = capacityFailure(format, bufferedRequiredTotal(machine, input.len, declared orelse 0, workspace_needed, 0), machine.total_storage_len, "stdk_advance: the buffered decode workspace does not fit the storage");
        return;
    }
    if (declared == null and format != transform_mod.format_lzma_file and machine.buf_out_region > 0) {
        if (transform_mod.decodeRun(format, input, output_region, scratch_region, records, provider, machine.max_work)) |produced| {
            machine.produced_len = produced;
            return;
        } else |err| {
            if (err != error.CapacityException) {
                result.failure = codecFailure(format, err);
                return;
            }
        }
    }
    const output_needed = declared orelse blk: {
        const size = transform_mod.decodedSizeOf(format, input, scratch_region, records, provider, machine.max_work) catch |err| {
            result.failure = codecFailure(format, err);
            return;
        };
        break :blk size;
    };
    const output_allocation = std.math.add(usize, output_needed, transform_mod.decodeOutputSlack(format)) catch {
        result.failure = resourceFailure(format, output_needed, std.math.maxInt(usize), "stdk_advance: the buffered decode output does not fit this address space");
        return;
    };
    if (machine.buf_out_region < output_allocation) {
        result.failure = capacityFailure(format, bufferedRequiredTotal(machine, input.len, output_allocation, workspace_needed, 0), machine.total_storage_len, "stdk_advance: the buffered decode output does not fit the storage");
        return;
    }
    if (format == transform_mod.format_lzma_file) {
        const outcome = transform_mod.decodePrefix(format, input, output_region, scratch_region, records, provider, machine.max_work);
        machine.produced_len = outcome.produced;
        if (outcome.failure) |err| {
            machine.pending_fail = codecFailure(format, err);
        }
        return;
    }
    const produced = transform_mod.decodeRun(format, input, output_region, scratch_region, records, provider, machine.max_work) catch |err| {
        if (format == transform_mod.format_zstd and err == error.IntegrityException) {
            if (declared) |n| {
                if (n <= machine.buf_out_region) {
                    @memset(machine.buf_out[0..n], 0);
                    machine.produced_len = n;
                    machine.pending_fail = codecFailure(format, err);
                    return;
                }
            }
        }
        result.failure = codecFailure(format, err);
        return;
    };
    machine.produced_len = produced;
}

fn stepBufferedUnit(machine: *Machine) StepResult {
    var result = StepResult{};
    if (machine.pending_fail != null) {
        if (drainBuffered(machine, &result.produced)) |failure| {
            result.failure = failure;
            return result;
        }
        if (machine.drain_pos < machine.produced_len) {
            result.state = if (result.produced > 0) abi.state.more else abi.state.pending;
            return result;
        }
        result.failure = machine.pending_fail;
        machine.pending_fail = null;
        return result;
    }
    if (!machine.codec_ran) {
        if (!machine.spool_eof) {
            if (spoolBuffered(machine, &result)) |failure| {
                result.failure = failure;
                return result;
            }
            if (result.state == abi.state.pending) return result;
            if (!machine.spool_eof) {
                result.state = if (result.consumed > 0 or result.produced > 0) abi.state.more else abi.state.pending;
                return result;
            }
        }
        runBufferedCodec(machine, &result);
        if (result.failure != null) return result;
    }
    if (drainBuffered(machine, &result.produced)) |failure| {
        result.failure = failure;
        return result;
    }
    if (machine.drain_pos < machine.produced_len) {
        result.state = if (result.produced > 0) abi.state.more else abi.state.pending;
        return result;
    }
    if (machine.pending_fail != null) {
        result.failure = machine.pending_fail;
        machine.pending_fail = null;
        return result;
    }
    if (commitSink(machine)) |failure| {
        result.failure = failure;
        return result;
    }
    result.state = abi.state.end;
    return result;
}

fn stepAny(machine: *Machine) StepResult {
    if (machine.backend == backend_buffered) return stepBufferedUnit(machine);
    if (machine.backend == backend_archive) return stepArchiveUnit(machine);
    return stepUnit(machine);
}

fn drainToSink(machine: *Machine, sink: *const abi.Stream, src: []const u8, pos: *usize, produced: *u64) ?Failure {
    const write = sink.write orelse return callFailure(machine.plan.format, "stdk_advance: the sink write callback is missing");
    while (pos.* < src.len) {
        const pending = src[pos.*..];
        var fault = emptyFault();
        var written: u64 = 0;
        const input_ptr: ?*const anyopaque = @ptrCast(pending.ptr);
        const status = write(sink.userdata, input_ptr, pending.len, &written, &fault);
        if (status != abi.status.ok) return streamFailure(machine, fault, "stdk_advance: the sink write failed");
        if (written > pending.len) return callFailure(machine.plan.format, "stdk_advance: the sink write reported more bytes than offered");
        if (written == 0) break;
        pos.* += @intCast(written);
        produced.* += written;
        if (chargeProduced(machine, written)) |failure| return failure;
    }
    return null;
}

fn commitStream(machine: *Machine, sink: *const abi.Stream) ?Failure {
    if ((sink.flags & abi.stream_flags.commit) == 0) return null;
    const commit = sink.commit orelse return callFailure(machine.plan.format, "stdk_advance: the sink commit callback is missing");
    var fault = emptyFault();
    const status = commit(sink.userdata, &fault);
    if (status != abi.status.ok) return streamFailure(machine, fault, "stdk_advance: the sink commit failed");
    return null;
}

fn arcAdvanceCapacity(machine: *Machine) u64 {
    const ws_cap = machine.arc_output_off - machine.arc_ws_off;
    const deficit = machine.arc.tracker -| ws_cap;
    return machine.total_storage_len + deficit;
}

fn stepArchiveUnit(machine: *Machine) StepResult {
    var result = StepResult{};
    const state = &machine.arc;
    if (machine.plan.verb == abi.verb.read) {
        if (!machine.entry_begun) {
            result.failure = callFailure(machine.plan.format, "stdk_advance: an archive read requires BEGIN before advance");
            return result;
        }
        const sink = machine.entry_sink orelse machine.plan.sink orelse {
            result.failure = callFailure(machine.plan.format, "stdk_advance: the sink stream is missing");
            return result;
        };
        if (drainToSink(machine, sink, machine.entry_src, &machine.entry_pos, &result.produced)) |failure| {
            result.failure = failure;
            return result;
        }
        if (machine.entry_pos < machine.entry_src.len) {
            result.state = if (result.produced > 0) abi.state.more else abi.state.pending;
            return result;
        }
        if (!machine.entry_committed) {
            machine.entry_committed = true;
            if (commitStream(machine, sink)) |failure| {
                result.failure = failure;
                return result;
            }
        }
        machine.entry_begun = false;
        result.state = abi.state.end;
        return result;
    }
    if (!machine.arc_codec_ran) {
        machine.arc_codec_ran = true;
        const output = state.output;
        if (state.run.volume_size != 0) {
            const extent: archive_mod.Extent = .{ .total = machine.arc_extent_total, .count = machine.arc_extent_count };
            const parts = archive_mod.writeVolumeEmit(state, output, state.run.volume_size, extent) catch |err| {
                if (err == error.CapacityException) {
                    result.failure = capacityFailure(machine.plan.format, arcAdvanceCapacity(machine), machine.total_storage_len, "stdk_advance: the split encode does not fit the storage");
                } else {
                    result.failure = arcFailure(machine, err);
                }
                return result;
            };
            state.parts_out = parts;
            machine.arc_produced = @intCast(extent.total);
        } else {
            const produced = archive_mod.writeEncode(state, output, machine.arc_planned) catch |err| {
                if (err == error.CapacityException) {
                    result.failure = capacityFailure(machine.plan.format, arcAdvanceCapacity(machine), machine.total_storage_len, "stdk_advance: the archive encode does not fit the storage");
                } else {
                    result.failure = arcFailure(machine, err);
                }
                return result;
            };
            machine.arc_produced = produced;
        }
    }
    const sink = machine.plan.sink orelse {
        result.failure = callFailure(machine.plan.format, "stdk_advance: the sink stream is missing");
        return result;
    };
    if (drainToSink(machine, sink, state.output[0..machine.arc_produced], &machine.arc_drain_pos, &result.produced)) |failure| {
        result.failure = failure;
        return result;
    }
    if (machine.arc_drain_pos < machine.arc_produced) {
        result.state = if (result.produced > 0) abi.state.more else abi.state.pending;
        return result;
    }
    if (commitSink(machine)) |failure| {
        result.failure = failure;
        return result;
    }
    result.state = abi.state.end;
    return result;
}

pub fn advance(raw_handle: ?*align(1) abi.Handle, op: abi.Op, raw_out: ?*align(1) abi.Progress) abi.Status {
    const out = aligned(abi.Progress, raw_out) orelse return abi.status.fail;
    const machine = machineFromHandle(raw_handle) orelse {
        fillProgress(out, abi.state.more, abi.cause.call, 0, 0, 0);
        return abi.status.fail;
    };
    if (addressesOverlap(@intFromPtr(out), @sizeOf(abi.Progress), machine.total_storage_addr, machine.total_storage_len)) {
        return abi.status.fail;
    }
    if (op != abi.op.step and op != abi.op.run) {
        storeFailure(machine, callFailure(machine.plan.format, "stdk_advance: op is not STDK_OP_STEP or STDK_OP_RUN"));
        fillProgress(out, abi.state.more, abi.cause.call, 0, 0, machine.entries);
        return abi.status.fail;
    }
    if (machine.state == .done) {
        fillProgress(out, abi.state.end, abi.cause.none, 0, 0, machine.entries);
        return abi.status.ok;
    }
    if (machine.state == .failed) {
        fillProgress(out, abi.state.more, machine.fault.cause, 0, 0, machine.entries);
        return abi.status.fail;
    }
    if (isCancelled(machine)) {
        return failAdvance(machine, out, cancelFailure(machine.plan.format), 0, 0);
    }
    if (op == abi.op.step) {
        const result = stepAny(machine);
        if (result.failure) |failure| return failAdvance(machine, out, failure, result.consumed, result.produced);
        if (machine.state != .done and isCancelled(machine)) {
            return failAdvance(machine, out, cancelFailure(machine.plan.format), result.consumed, result.produced);
        }
        if (machine.step_limit != 0) {
            const work = std.math.add(u64, result.consumed, result.produced) catch std.math.maxInt(u64);
            if (work > machine.step_limit) return failAdvance(machine, out, stepFailure(machine.plan.format, work, machine.step_limit), result.consumed, result.produced);
        }
        fillProgress(out, result.state, abi.cause.none, result.consumed, result.produced, machine.entries);
        return abi.status.ok;
    }
    var consumed: u64 = 0;
    var produced: u64 = 0;
    var final_state: abi.State = abi.state.more;
    while (true) {
        if (machine.state == .done) {
            final_state = abi.state.end;
            break;
        }
        if (isCancelled(machine)) return failAdvance(machine, out, cancelFailure(machine.plan.format), consumed, produced);
        const unit = stepAny(machine);
        consumed = std.math.add(u64, consumed, unit.consumed) catch std.math.maxInt(u64);
        produced = std.math.add(u64, produced, unit.produced) catch std.math.maxInt(u64);
        if (unit.failure) |failure| return failAdvance(machine, out, failure, consumed, produced);
        if (machine.state != .done and isCancelled(machine)) {
            return failAdvance(machine, out, cancelFailure(machine.plan.format), consumed, produced);
        }
        if (machine.step_limit != 0) {
            const work = std.math.add(u64, unit.consumed, unit.produced) catch std.math.maxInt(u64);
            if (work > machine.step_limit) return failAdvance(machine, out, stepFailure(machine.plan.format, work, machine.step_limit), consumed, produced);
        }
        if (unit.state == abi.state.end) {
            final_state = abi.state.end;
            break;
        }
        if (unit.state == abi.state.pending) {
            final_state = abi.state.pending;
            break;
        }
    }
    fillProgress(out, final_state, abi.cause.none, consumed, produced, machine.entries);
    return abi.status.ok;
}

pub fn control(raw_handle: ?*align(1) abi.Handle, op: abi.Op) abi.Status {
    const machine = machineFromHandle(raw_handle) orelse return abi.status.fail;
    switch (op) {
        abi.op.cancel => {
            @atomicStore(u32, &machine.cancelled, 1, .release);
            return abi.status.ok;
        },
        abi.op.close => {
            const owned = machine.owned;
            const free_context = machine.free_context;
            const free_fn = machine.free_fn;
            const owned_len = machine.owned_len;
            const owned_align = machine.owned_align;
            if (machine.backend == backend_stepped) {
                const session: *SteppedSession = @ptrCast(@alignCast(machine.stepped_storage));
                session.destroy();
            }
            machine.state = .closed;
            machine.magic = dead_cookie;
            machine.inverse = ~dead_cookie;
            if (owned) {
                if (free_fn) |release| release(free_context, @ptrCast(machine), owned_len, owned_align);
            }
            return abi.status.ok;
        },
        else => {
            storeFailure(machine, callFailure(machine.plan.format, "stdk_control: op is not STDK_OP_CANCEL or STDK_OP_CLOSE"));
            return abi.status.fail;
        },
    }
}

pub fn lastFailure(raw_handle: ?*align(1) const abi.Handle, raw_out: ?*align(1) abi.Fault) abi.Status {
    const out = aligned(abi.Fault, raw_out) orelse return abi.status.fail;
    if (machineFromConst(raw_handle)) |machine| {
        if (addressesOverlap(@intFromPtr(out), @sizeOf(abi.Fault), machine.total_storage_addr, machine.total_storage_len)) {
            return abi.status.fail;
        }
        out.* = emptyFault();
        if (!machine.has_fault) return abi.status.fail;
        out.* = machine.fault;
        return abi.status.ok;
    }
    out.* = emptyFault();
    out.cause = abi.cause.call;
    out.detail = detailOf("stdk_failure: handle is null, misaligned, or closed");
    return abi.status.fail;
}

pub fn entryStaging(staging: []u8, produced: usize, size: usize) ?[]u8 {
    if (produced != size) return null;
    return staging[0..produced];
}

pub fn entry(raw_handle: ?*align(1) abi.Handle, op: abi.Op, raw_metadata: ?*align(1) abi.Metadata) abi.Status {
    const machine = machineFromHandle(raw_handle) orelse return abi.status.fail;
    if (op != abi.op.count and op != abi.op.info and op != abi.op.begin and op != abi.op.part) {
        storeFailure(machine, callFailure(machine.plan.format, "stdk_entry: op is not COUNT, INFO, BEGIN, or PART"));
        return abi.status.fail;
    }
    const metadata = aligned(abi.Metadata, raw_metadata) orelse {
        storeFailure(machine, callFailure(machine.plan.format, "stdk_entry: metadata is null or misaligned"));
        return abi.status.fail;
    };
    if (metadata.header.structure_size < @sizeOf(abi.Metadata)) {
        storeFailure(machine, callFailure(machine.plan.format, "stdk_entry: metadata structure_size is smaller than stdk_metadata"));
        return abi.status.fail;
    }
    if (metadata.header.kind != abi.kind.metadata) {
        storeFailure(machine, callFailure(machine.plan.format, "stdk_entry: metadata kind is not STDK_METADATA"));
        return abi.status.fail;
    }
    if (metadataOverlapsStorage(machine, metadata)) {
        storeFailure(machine, callFailure(machine.plan.format, "stdk_entry: metadata overlaps the handle storage"));
        return abi.status.fail;
    }
    if (machine.backend == backend_archive) {
        return archiveEntry(machine, op, metadata);
    }
    storeFailure(machine, unsupportedFailure(machine.plan.format, "stdk_entry: the transform machine has no entries"));
    return abi.status.fail;
}

fn entryFail(machine: *Machine, failure: Failure) abi.Status {
    storeFailure(machine, failure);
    return abi.status.fail;
}

fn metadataOverlapsStorage(machine: *const Machine, metadata: *const abi.Metadata) bool {
    if (addressesOverlap(@intFromPtr(metadata), @sizeOf(abi.Metadata), machine.total_storage_addr, machine.total_storage_len)) return true;
    if (metadata.name) |pointer| {
        if (addressesOverlap(@intFromPtr(pointer), metadata.name_capacity, machine.total_storage_addr, machine.total_storage_len)) return true;
    }
    if (metadata.link) |pointer| {
        if (addressesOverlap(@intFromPtr(pointer), metadata.link_capacity, machine.total_storage_addr, machine.total_storage_len)) return true;
    }
    if (metadata.sink) |sink| {
        if (addressesOverlap(@intFromPtr(sink), @sizeOf(abi.Stream), machine.total_storage_addr, machine.total_storage_len)) return true;
    }
    return false;
}

fn fillInfoName(machine: *Machine, metadata: *abi.Metadata, text: []const u8, dest: ?[*]u8, capacity: u64, length_field: *u64, flag: u32) ?Failure {
    if (dest == null or capacity < text.len) {
        length_field.* = text.len;
        return capacityFailure(machine.plan.format, text.len, capacity, "stdk_entry: the metadata buffer is too small");
    }
    @memcpy(dest.?[0..text.len], text);
    length_field.* = text.len;
    metadata.flags |= flag;
    return null;
}

fn archiveEntry(machine: *Machine, op: abi.Op, metadata: *abi.Metadata) abi.Status {
    const state = &machine.arc;
    const format = machine.plan.format;
    const write_side = machine.plan.verb == abi.verb.write;
    switch (op) {
        abi.op.count => {
            metadata.count = if (write_side) machine.plan.manifest_count else state.count;
            return abi.status.ok;
        },
        abi.op.info => {
            if (write_side) {
                if (metadata.ordinal >= machine.plan.manifest_count) {
                    return entryFail(machine, callFailure(format, "stdk_entry: ordinal is out of range"));
                }
                metadata.flags = 0;
                metadata.name_length = 0;
                metadata.link_length = 0;
                const src = &state.manifest[@intCast(metadata.ordinal)];
                metadata.size = src.size;
                if ((src.flags & abi.metadata_flags.size) != 0) metadata.flags |= abi.metadata_flags.size;
                if ((src.flags & abi.metadata_flags.mtime) != 0) {
                    metadata.mtime = src.mtime;
                    metadata.flags |= abi.metadata_flags.mtime;
                }
                if ((src.flags & abi.metadata_flags.mode) != 0) {
                    metadata.mode = src.mode;
                    metadata.flags |= abi.metadata_flags.mode;
                }
                if ((src.flags & abi.metadata_flags.uid) != 0) {
                    metadata.uid = src.uid;
                    metadata.flags |= abi.metadata_flags.uid;
                }
                if ((src.flags & abi.metadata_flags.gid) != 0) {
                    metadata.gid = src.gid;
                    metadata.flags |= abi.metadata_flags.gid;
                }
                if ((src.flags & abi.metadata_flags.type) != 0) {
                    metadata.type = src.type;
                    metadata.flags |= abi.metadata_flags.type;
                }
                if ((src.flags & abi.metadata_flags.name) != 0 and src.name != null) {
                    if (fillInfoName(machine, metadata, src.name.?[0..@intCast(src.name_length)], metadata.name, metadata.name_capacity, &metadata.name_length, abi.metadata_flags.name)) |failure| {
                        return entryFail(machine, failure);
                    }
                }
                if ((src.flags & abi.metadata_flags.link) != 0 and src.link != null) {
                    if (fillInfoName(machine, metadata, src.link.?[0..@intCast(src.link_length)], metadata.link, metadata.link_capacity, &metadata.link_length, abi.metadata_flags.link)) |failure| {
                        return entryFail(machine, failure);
                    }
                }
                if ((src.flags & abi.metadata_flags.method) != 0) {
                    metadata.method = src.method;
                    metadata.flags |= abi.metadata_flags.method;
                }
                if ((src.flags & abi.metadata_flags.encrypted) != 0) {
                    metadata.encrypted = src.encrypted;
                    metadata.flags |= abi.metadata_flags.encrypted;
                }
                if ((src.flags & abi.metadata_flags.encoding) != 0) {
                    metadata.encoding = src.encoding;
                    metadata.flags |= abi.metadata_flags.encoding;
                }
                return abi.status.ok;
            }
            if (metadata.ordinal >= state.count) {
                return entryFail(machine, callFailure(format, "stdk_entry: ordinal is out of range"));
            }
            state.run.core.workspace_state.cursor = state.cursor_mark;
            state.tracker = state.cursor_mark;
            const info = archive_mod.readLocate(state, metadata.ordinal) catch |err| {
                if (err == error.CapacityException) {
                    return entryFail(machine, capacityFailure(format, archiveInitCapacity(machine), machine.total_storage_len, "stdk_entry: the entry locate does not fit the storage"));
                }
                return entryFail(machine, arcFailure(machine, err));
            };
            metadata.flags = 0;
            metadata.name_length = 0;
            metadata.link_length = 0;
            metadata.size = info.size;
            metadata.flags |= abi.metadata_flags.size;
            if (info.name) |name| {
                if (name.len > 0) {
                    if (fillInfoName(machine, metadata, name, metadata.name, metadata.name_capacity, &metadata.name_length, abi.metadata_flags.name)) |failure| {
                        return entryFail(machine, failure);
                    }
                }
            }
            if (info.link_name) |link| {
                if (link.len > 0) {
                    if (fillInfoName(machine, metadata, link, metadata.link, metadata.link_capacity, &metadata.link_length, abi.metadata_flags.link)) |failure| {
                        return entryFail(machine, failure);
                    }
                }
            }
            if (info.mtime) |value| {
                metadata.mtime = value;
                metadata.flags |= abi.metadata_flags.mtime;
            }
            if (info.uid) |value| {
                metadata.uid = value;
                metadata.flags |= abi.metadata_flags.uid;
            }
            if (info.typeflag) |value| {
                metadata.type = @intCast(value);
                metadata.flags |= abi.metadata_flags.type;
            }
            if (info.method) |value| {
                metadata.method = archive_mod.methodCode(value);
                metadata.flags |= abi.metadata_flags.method;
            }
            if (info.encrypted) |value| {
                metadata.encrypted = if (value) 1 else 0;
                metadata.flags |= abi.metadata_flags.encrypted;
            }
            if (info.encoding) |value| {
                metadata.encoding = archive_mod.encodingCode(value);
                metadata.flags |= abi.metadata_flags.encoding;
            }
            return abi.status.ok;
        },
        abi.op.begin => {
            if (write_side) {
                return entryFail(machine, callFailure(format, "stdk_entry: BEGIN is not valid on a write handle"));
            }
            if (metadata.ordinal >= state.count) {
                return entryFail(machine, callFailure(format, "stdk_entry: ordinal is out of range"));
            }
            const sink = metadata.sink orelse machine.plan.sink orelse {
                return entryFail(machine, callFailure(format, "stdk_entry: BEGIN needs a sink stream"));
            };
            if (streamProblem(sink, format)) |failure| return entryFail(machine, failure);
            if ((sink.flags & abi.stream_flags.write) == 0) {
                return entryFail(machine, callFailure(format, "stdk_entry: the BEGIN sink lacks STDK_STREAM_WRITE"));
            }
            state.run.core.workspace_state.cursor = state.cursor_mark;
            state.tracker = state.cursor_mark;
            const info = archive_mod.readLocate(state, metadata.ordinal) catch |err| {
                if (err == error.CapacityException) {
                    return entryFail(machine, capacityFailure(format, archiveInitCapacity(machine), machine.total_storage_len, "stdk_entry: the entry locate does not fit the storage"));
                }
                return entryFail(machine, arcFailure(machine, err));
            };
            state.run.core.workspace_state.cursor = state.cursor_mark;
            state.tracker = state.cursor_mark;
            const size = std.math.cast(usize, info.size) orelse {
                return entryFail(machine, resourceFailure(format, info.size, @intCast(std.math.maxInt(usize)), "stdk_entry: the entry size does not fit this address space"));
            };
            if (info.size > machine.max_decoded) {
                return entryFail(machine, resourceFailure(format, info.size, machine.max_decoded, "stdk_entry: the entry size exceeds the decoded ceiling"));
            }
            if (info.ready) |span| {
                const joined = state.parts;
                var joined_len: usize = 0;
                for (joined) |part| joined_len = std.math.add(usize, joined_len, part.len) catch {
                    return entryFail(machine, resourceFailure(format, @intCast(joined_len), machine.total_storage_len, "stdk_entry: the ready span is out of range"));
                };
                const off = std.math.cast(usize, span.offset) orelse {
                    return entryFail(machine, callFailure(format, "stdk_entry: the ready span is out of range"));
                };
                const len = std.math.cast(usize, span.len) orelse {
                    return entryFail(machine, callFailure(format, "stdk_entry: the ready span is out of range"));
                };
                const end = std.math.add(usize, off, len) catch {
                    return entryFail(machine, callFailure(format, "stdk_entry: the ready span is out of range"));
                };
                if (state.parts.len != 1 or end > joined_len) {
                    return entryFail(machine, callFailure(format, "stdk_entry: the ready span is out of range"));
                }
                machine.entry_src = state.archive[off..][0..len];
            } else {
                const staging = state.run.core.workspace_state.take(u8, size) catch |err| {
                    if (err == error.CapacityException) {
                        return entryFail(machine, capacityFailure(format, archiveInitCapacity(machine), machine.total_storage_len, "stdk_entry: the entry staging does not fit the storage"));
                    }
                    return entryFail(machine, arcFailure(machine, err));
                };
                const produced = archive_mod.readDecode(state, metadata.ordinal, staging) catch |err| {
                    if (err == error.CapacityException) {
                        return entryFail(machine, capacityFailure(format, archiveInitCapacity(machine), machine.total_storage_len, "stdk_entry: the entry decode does not fit the storage"));
                    }
                    return entryFail(machine, arcFailure(machine, err));
                };
                machine.entry_src = entryStaging(staging, produced, size) orelse {
                    return entryFail(machine, .{ .cause = abi.cause.internal, .detail = detailOf("stdk_entry: the decoder produced a different count than the located size"), .format = format });
                };
            }
            machine.entry_begun = true;
            machine.entry_pos = 0;
            machine.entry_committed = false;
            machine.entry_sink = sink;
            metadata.flags = 0;
            metadata.name_length = 0;
            metadata.link_length = 0;
            metadata.count = state.count;
            metadata.size = info.size;
            metadata.flags |= abi.metadata_flags.size;
            return abi.status.ok;
        },
        abi.op.part => {
            if (!write_side) {
                return entryFail(machine, unsupportedFailure(format, "stdk_entry: PART is only valid on a write handle"));
            }
            if (!machine.arc_codec_ran) {
                return entryFail(machine, callFailure(format, "stdk_entry: parts are available after the encode completes"));
            }
            if (state.run.volume_size == 0) {
                if (metadata.part_index != 0) {
                    return entryFail(machine, callFailure(format, "stdk_entry: part index is out of range"));
                }
                metadata.part_count = 1;
                metadata.part_index = 0;
                metadata.part_offset = 0;
                metadata.part_size = machine.arc_produced;
                return abi.status.ok;
            }
            if (metadata.part_index >= state.parts_out.len) {
                return entryFail(machine, callFailure(format, "stdk_entry: part index is out of range"));
            }
            const part = state.parts_out[@intCast(metadata.part_index)];
            metadata.part_count = state.parts_out.len;
            metadata.part_offset = @intCast(@intFromPtr(part.ptr) - @intFromPtr(state.output.ptr));
            metadata.part_size = part.len;
            return abi.status.ok;
        },
        else => unreachable,
    }
}

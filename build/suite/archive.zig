const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const fixtures = @import("fixtures.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");

const Runner = harness.Runner;
const typed = harness.typed;

const max_entries = 240;

const ArcEntry = struct {
    name: ?[]const u8 = null,
    data: []const u8 = &.{},
    link: ?[]const u8 = null,
    typeflag: ?u64 = null,
    uid: ?u64 = null,
    mtime: ?u64 = null,
    mode: ?u64 = null,
    method: ?u64 = null,
    filter: ?u64 = null,
    data_descriptor: bool = false,
};

fn arcEntry(name: []const u8, data: []const u8) ArcEntry {
    return .{ .name = name, .data = data };
}

fn arcEntryMethod(name: []const u8, data: []const u8, method: u64) ArcEntry {
    return .{ .name = name, .data = data, .method = method };
}

const PlanConfig = struct {
    provider: ?u32 = null,
    limits: typed.LimitsSpec = .{},
};

const OptionList = struct {
    items: [32]typed.Option = undefined,
    count: usize = 0,

    fn push(self: *OptionList, item: typed.Option) void {
        self.items[self.count] = item;
        self.count += 1;
    }

    fn appendEntries(self: *OptionList, entries: []const ArcEntry) void {
        var uniform_method: ?u64 = null;
        var method_varies = false;
        var uniform_filter: ?u64 = null;
        var filter_varies = false;
        var any_descriptor = false;
        for (entries) |entry| {
            if (entry.method) |value| {
                if (uniform_method == null) {
                    uniform_method = value;
                } else if (uniform_method.? != value) {
                    method_varies = true;
                }
            } else {
                method_varies = true;
            }
            if (entry.filter) |value| {
                if (uniform_filter == null) {
                    uniform_filter = value;
                } else if (uniform_filter.? != value) {
                    filter_varies = true;
                }
            } else {
                filter_varies = true;
            }
            if (entry.data_descriptor) any_descriptor = true;
        }
        if (!method_varies and entries.len > 0) {
            if (uniform_method) |value| self.push(typed.scalarOption(2, 7, value));
        }
        if (!filter_varies and entries.len > 0) {
            if (uniform_filter) |value| self.push(typed.scalarOption(2, 13, value));
        }
        if (any_descriptor) self.push(typed.scalarOption(1, 5, 1));
    }

    fn encode(self: *OptionList, storage: []u8) []u8 {
        return typed.encodeOptions(storage, self.items[0..self.count]);
    }
};

fn buildManifest(storage: []typed.Metadata, entries: []const ArcEntry) []typed.Metadata {
    std.debug.assert(entries.len <= storage.len);
    for (entries, 0..) |item, index| {
        storage[index] = typed.metadataFor(.{
            .name = item.name,
            .link = item.link,
            .data = item.data,
            .typeflag = item.typeflag,
            .uid = item.uid,
            .mtime = item.mtime,
            .mode = item.mode,
        }, index);
    }
    return storage[0..entries.len];
}

fn entryParts(storage: [][]const u8, entries: []const ArcEntry) []const []const u8 {
    std.debug.assert(entries.len <= storage.len);
    for (entries, 0..) |item, index| storage[index] = item.data;
    return storage[0..entries.len];
}

fn encodeWriteOptions(storage: []u8, extra: []const typed.Option, entries: []const ArcEntry) []u8 {
    var list = OptionList{};
    for (extra) |item| list.push(item);
    list.appendEntries(entries);
    return list.encode(storage);
}

fn queryWrite(r: *Runner, profile: harness.Id, entries: []const ArcEntry, extra: []const typed.Option, config: PlanConfig) typed.Outcome {
    var metas: [max_entries]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, entries);
    var parts_storage: [max_entries][]const u8 = undefined;
    const parts = entryParts(&parts_storage, entries);
    var source = typed.Source.concat(parts);
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = encodeWriteOptions(&option_storage, extra, entries);
    var plan = typed.profilePlan(profile, typed.verb.write, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .manifest = manifest,
        .limits = config.limits,
    }).?;
    return typed.execute(r, &plan, &source, &sink, .{});
}

fn writeArchiveRun(r: *Runner, profile: harness.Id, entries: []const ArcEntry, extra: []const typed.Option, destination: []u8, config: PlanConfig, run_opts: typed.RunOptions) typed.Outcome {
    var metas: [max_entries]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, entries);
    var parts_storage: [max_entries][]const u8 = undefined;
    const parts = entryParts(&parts_storage, entries);
    var source = typed.Source.concat(parts);
    var sink = typed.Sink.staged(r.gpa, destination);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = encodeWriteOptions(&option_storage, extra, entries);
    var plan = typed.profilePlan(profile, typed.verb.write, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .manifest = manifest,
        .limits = config.limits,
    }).?;
    return typed.execute(r, &plan, &source, &sink, run_opts);
}

fn writeArchive(r: *Runner, profile: harness.Id, entries: []const ArcEntry, extra: []const typed.Option, destination: []u8, config: PlanConfig) typed.Outcome {
    return writeArchiveRun(r, profile, entries, extra, destination, config, .{});
}

fn executeRead(r: *Runner, plan: *typed.Plan, source: *typed.Source, sink: *typed.Sink, ordinal: u64, retry_rar_data: bool) typed.Outcome {
    var storage_len: usize = @intCast(typed.probePlan(plan).resolution.storage_size);
    var attempts: usize = 0;
    while (attempts < 64) : (attempts += 1) {
        const storage = r.gpa.alloc(u8, storage_len) catch {
            var failed = typed.Outcome{ .status = typed.Status.internal_failure, .fault = typed.emptyFault() };
            failed.fault.cause = typed.cause.memory;
            r.status = failed.status;
            r.fault = failed.fault;
            r.response.byte_length = 0;
            return failed;
        };
        defer r.gpa.free(storage);
        const outcome = typed.execute(r, plan, source, sink, .{ .workspace = storage, .begin_ordinal = ordinal });
        if (outcome.status == typed.Status.ok) return outcome;
        if (outcome.status == typed.Status.insufficient_capacity and outcome.fault.cause == typed.cause.capacity and attempts < 63) {
            const required = std.math.cast(usize, outcome.fault.required) orelse 0;
            if (required > storage_len) {
                storage_len = required;
                continue;
            }
        }
        if (retry_rar_data and outcome.status == typed.Status.invalid_data and outcome.fault.cause == typed.cause.data and outcome.produced == 0 and attempts < 8 and storage_len < (192 << 20)) {
            const doubled = @min(storage_len * 2, 192 << 20);
            if (doubled > storage_len) {
                storage_len = doubled;
                continue;
            }
        }
        return outcome;
    }
    var failed = typed.Outcome{ .status = typed.Status.insufficient_capacity, .fault = typed.emptyFault() };
    failed.fault.cause = typed.cause.capacity;
    r.status = failed.status;
    r.fault = failed.fault;
    r.response.byte_length = 0;
    return failed;
}

fn readOrdinal(r: *Runner, profile: harness.Id, archive: []const u8, ordinal: u64, destination: []u8, extra: []const typed.Option, config: PlanConfig) typed.Outcome {
    var source = typed.Source.span(archive);
    var sink = typed.Sink.staged(r.gpa, destination);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = typed.encodeOptions(&option_storage, extra);
    var plan = typed.profilePlan(profile, typed.verb.read, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .limits = config.limits,
    }).?;
    return executeRead(r, &plan, &source, &sink, ordinal, harness.isIdEqual(profile, harness.ids.rar));
}

fn volumeLens(parts: []const []const u8, storage: []u8) []u8 {
    std.debug.assert(parts.len * 8 <= storage.len);
    for (parts, 0..) |part, index| std.mem.writeInt(u64, storage[index * 8 ..][0..8], part.len, .little);
    return storage[0 .. parts.len * 8];
}

fn readParts(r: *Runner, profile: harness.Id, parts: []const []const u8, ordinal: u64, destination: []u8) typed.Outcome {
    var source = typed.Source.concat(parts);
    var sink = typed.Sink.staged(r.gpa, destination);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var lens_storage: [65 * 8]u8 = undefined;
    const volume_option = [_]typed.Option{typed.bytesOption(2, 14, volumeLens(parts, &lens_storage))};
    var option_storage: [256]u8 = undefined;
    const option_bytes = typed.encodeOptions(&option_storage, &volume_option);
    var plan = typed.profilePlan(profile, typed.verb.read, &source_stream, &sink_stream, .{ .options = option_bytes }).?;
    return executeRead(r, &plan, &source, &sink, ordinal, harness.isIdEqual(profile, harness.ids.rar));
}

const CountOutcome = struct {
    status: u32 = typed.Status.ok,
    fault: typed.Fault = undefined,
    count: u64 = 0,
};

fn readCount(r: *Runner, profile: harness.Id, archive: []const u8, extra: []const typed.Option, config: PlanConfig) CountOutcome {
    var out = CountOutcome{ .fault = typed.emptyFault() };
    var source = typed.Source.span(archive);
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = typed.encodeOptions(&option_storage, extra);
    var plan = typed.profilePlan(profile, typed.verb.read, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .limits = config.limits,
    }).?;
    var session = typed.Session.init(&plan);
    var storage: ?[]u8 = null;
    defer if (storage) |slice| r.gpa.free(slice);
    out.status = session.probe();
    if (out.status == typed.Status.ok) out.status = typed.openReadSession(r, &session, &source, &storage);
    if (out.status == typed.Status.ok) {
        var meta = typed.emptyMetadata();
        out.status = session.entry(typed.op.count, &meta);
        if (out.status == typed.Status.ok) out.count = meta.count;
        _ = session.close();
    }
    out.fault = if (out.status == typed.Status.ok) typed.emptyFault() else session.fault;
    r.status = out.status;
    r.fault = out.fault;
    r.resolution = session.resolution;
    r.response.byte_length = if (out.status == typed.Status.ok) out.count else 0;
    return out;
}

fn readInfo(r: *Runner, profile: harness.Id, archive: []const u8, ordinal: u64, name_buf: []u8, extra: []const typed.Option, config: PlanConfig) typed.InfoOutcome {
    return typed.readInfo(r, profile, archive, ordinal, name_buf, extra, .{ .provider = config.provider, .limits = config.limits });
}

const ManifestSlot = struct {
    meta: typed.Metadata = undefined,
    name: []u8 = &.{},
    link_storage: [256]u8 = undefined,
};

const ManifestOutcome = struct {
    status: u32 = typed.Status.ok,
    fault: typed.Fault = undefined,
    total: u64 = 0,
};

fn readManifest(r: *Runner, profile: harness.Id, archive: []const u8, slots: []ManifestSlot, extra: []const typed.Option, config: PlanConfig) ManifestOutcome {
    var out = ManifestOutcome{ .fault = typed.emptyFault() };
    var source = typed.Source.span(archive);
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = typed.encodeOptions(&option_storage, extra);
    var plan = typed.profilePlan(profile, typed.verb.read, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .limits = config.limits,
    }).?;
    var session = typed.Session.init(&plan);
    var storage: ?[]u8 = null;
    defer if (storage) |slice| r.gpa.free(slice);
    out.status = session.probe();
    if (out.status == typed.Status.ok) out.status = typed.openReadSession(r, &session, &source, &storage);
    if (out.status == typed.Status.ok) {
        var count_meta = typed.emptyMetadata();
        out.status = session.entry(typed.op.count, &count_meta);
        if (out.status == typed.Status.ok) {
            out.total = count_meta.count;
            if (out.total > slots.len) {
                out.status = typed.Status.insufficient_capacity;
                out.fault = typed.capacityFault(out.total, @intCast(slots.len));
                _ = session.close();
            } else {
                var index: u64 = 0;
                while (index < out.total) : (index += 1) {
                    var meta = typed.emptyMetadata();
                    meta.ordinal = index;
                    const slot = &slots[@intCast(index)];
                    if (slot.name.len != 0) meta.name = slot.name.ptr;
                    meta.name_capacity = slot.name.len;
                    meta.link = &slot.link_storage;
                    meta.link_capacity = slot.link_storage.len;
                    out.status = session.entry(typed.op.info, &meta);
                    if (out.status != typed.Status.ok) break;
                    slot.meta = meta;
                }
                _ = session.close();
                if (out.status != typed.Status.ok) out.fault = session.fault;
            }
        } else {
            out.fault = session.fault;
        }
    } else {
        out.fault = session.fault;
    }
    r.status = out.status;
    r.fault = out.fault;
    r.resolution = session.resolution;
    r.response.byte_length = if (out.status == typed.Status.ok) out.total else 0;
    return out;
}

fn expectPolicyResult(r: *Runner, status_value: u32, unchanged: []u8) !void {
    @memset(unchanged, 0xa5);
    r.status = status_value;
    r.fault = typed.emptyFault();
    r.fault.cause = if (status_value == abi.Status.unsupported) typed.cause.unsupported else typed.cause.call;
    r.response.byte_length = 0;
    try harness.requireStatus(r, status_value);
    if (!harness.allBytesEqual(unchanged, 0xa5)) return error.PolicyChangedOutput;
}

fn expectReadStatus(r: *Runner, profile: harness.Id, archive: []const u8, ordinal: u64, destination: []u8, extra: []const typed.Option, expected: u32, config: PlanConfig) !void {
    @memset(destination, 0xa5);
    _ = readOrdinal(r, profile, archive, ordinal, destination, extra, config);
    try harness.requireStatus(r, expected);
    if (!harness.allBytesEqual(destination, 0xa5)) return error.OutputChanged;
}

fn expectReadRejected(r: *Runner, profile: harness.Id, archive: []const u8, ordinal: u64, destination: []u8, extra: []const typed.Option, config: PlanConfig) !void {
    @memset(destination, 0xa5);
    _ = readOrdinal(r, profile, archive, ordinal, destination, extra, config);
    if (r.status == abi.Status.ok or !harness.allBytesEqual(destination, 0xa5)) return error.UnexpectedAcceptance;
}

fn expectWriteStatus(r: *Runner, profile: harness.Id, entries: []const ArcEntry, extra: []const typed.Option, destination: []u8, expected: u32, config: PlanConfig) !void {
    @memset(destination, 0xa5);
    _ = writeArchive(r, profile, entries, extra, destination, config);
    try harness.requireStatus(r, expected);
    if (!harness.allBytesEqual(destination, 0xa5)) return error.OutputChanged;
}

const SplitTails = struct {
    count: u64 = 0,
    tails: usize = 0,
    tail_bytes: usize = 0,
};

fn executeSplitWrite(r: *Runner, plan: *typed.Plan, source: *typed.Source, sink: *typed.Sink, storage_out: *[]u8) typed.Outcome {
    var storage_len: usize = @intCast(typed.probePlan(plan).resolution.storage_size);
    var attempts: usize = 0;
    while (attempts < 64) : (attempts += 1) {
        const storage = r.gpa.alloc(u8, storage_len) catch {
            var failed = typed.Outcome{ .status = typed.Status.internal_failure, .fault = typed.emptyFault() };
            failed.fault.cause = typed.cause.memory;
            r.status = failed.status;
            r.fault = failed.fault;
            r.response.byte_length = 0;
            return failed;
        };
        const outcome = typed.execute(r, plan, source, sink, .{ .workspace = storage, .close = false });
        if (outcome.status == typed.Status.ok) {
            storage_out.* = storage;
            return outcome;
        }
        r.gpa.free(storage);
        if (outcome.status == typed.Status.insufficient_capacity and outcome.fault.cause == typed.cause.capacity and attempts < 63) {
            const required = std.math.cast(usize, outcome.fault.required) orelse 0;
            if (required > storage_len) {
                storage_len = required;
                continue;
            }
        }
        return outcome;
    }
    var failed = typed.Outcome{ .status = typed.Status.insufficient_capacity, .fault = typed.emptyFault() };
    failed.fault.cause = typed.cause.capacity;
    r.status = failed.status;
    r.fault = failed.fault;
    r.response.byte_length = 0;
    return failed;
}

fn collectSplitTails(handle: *typed.Handle, bytes: []const u8, tail_storage: [][]u8) !SplitTails {
    var info = SplitTails{};
    var meta = typed.emptyMetadata();
    meta.part_index = 0;
    if (typed.entry(handle, typed.op.part, &meta) != typed.machine_status.ok) return info;
    info.count = meta.part_count;
    if (meta.part_count <= 1) return info;
    var index: u64 = 1;
    while (index < meta.part_count) : (index += 1) {
        var part_meta = typed.emptyMetadata();
        part_meta.part_index = index;
        if (typed.entry(handle, typed.op.part, &part_meta) != typed.machine_status.ok) break;
        if (index - 1 >= tail_storage.len) return error.SplitTailsOverflow;
        const size = std.math.cast(usize, part_meta.part_size) orelse return error.SplitTailsOverflow;
        const offset = std.math.cast(usize, part_meta.part_offset) orelse return error.SplitTailsOverflow;
        if (tail_storage[index - 1].len < size or offset > bytes.len or offset + size > bytes.len) return error.SplitTailCapacity;
        @memcpy(tail_storage[index - 1][0..size], bytes[offset..][0..size]);
        tail_storage[index - 1] = tail_storage[index - 1][0..size];
        info.tails += 1;
        info.tail_bytes += size;
    }
    return info;
}

fn splitWrite(r: *Runner, profile: harness.Id, entries: []const ArcEntry, extra: []const typed.Option, destination: []u8, tail_slices: [][]u8) !SplitTails {
    var metas: [max_entries]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, entries);
    var parts_storage: [max_entries][]const u8 = undefined;
    const parts = entryParts(&parts_storage, entries);
    var source = typed.Source.concat(parts);
    var sink = typed.Sink.staged(r.gpa, destination);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = encodeWriteOptions(&option_storage, extra, entries);
    var plan = typed.profilePlan(profile, typed.verb.write, &source_stream, &sink_stream, .{
        .options = option_bytes,
        .manifest = manifest,
    }).?;
    var storage: []u8 = &.{};
    defer if (storage.len != 0) r.gpa.free(storage);
    const outcome = executeSplitWrite(r, &plan, &source, &sink, &storage);
    if (r.status != abi.Status.ok) return error.SplitWriteFailed;
    if (outcome.produced != destination.len) return error.SplitWriteLengthMismatch;
    const handle = outcome.handle orelse return error.SplitWriteHandleMissing;
    const split = try collectSplitTails(handle, sink.stagedBytes(), tail_slices);
    _ = typed.control(handle, typed.op.close);
    return split;
}

fn isSplitArchiveProfile(profile: harness.Id) bool {
    return harness.isIdEqual(profile, harness.ids.tar) or harness.isIdEqual(profile, harness.ids.zip) or
        harness.isIdEqual(profile, harness.ids.sevenzip) or harness.isIdEqual(profile, harness.ids.rar) or
        harness.isIdEqual(profile, harness.ids.wim);
}

fn volumeSizePolicy(verb: typed.Verb, profile: harness.Id) u32 {
    return if (verb == typed.verb.write and isSplitArchiveProfile(profile)) abi.Status.ok else abi.Status.unsupported;
}

fn volumeTailsPolicy(verb: typed.Verb, profile: harness.Id) u32 {
    return if (verb == typed.verb.write and isSplitArchiveProfile(profile)) abi.Status.ok else abi.Status.unsupported;
}

fn ageBytesOption(ordinal: u32, value: []const u8) typed.Option {
    return typed.bytesOption(1, ordinal, value);
}

fn ageWordOption(ordinal: u32, value: u64) typed.Option {
    return typed.scalarOption(1, ordinal, value);
}

const ArcFixture = struct {
    archive: [65536]u8,
    corrupt_offset: usize = 0,
    archive_size: usize = 0,
    data1: [32]u8,
    data2: [445]u8,
};

var arc_state: ArcFixture = .{
    .archive = undefined,
    .data1 = undefined,
    .data2 = undefined,
};

fn arcBuildEntries(index: usize) void {
    corpus.fillTiled(index, &arc_state.data1);
    corpus.fillTiled(index, &arc_state.data2);
}

fn arcDefaultEntries(storage: *[2]ArcEntry) []ArcEntry {
    storage[0] = arcEntry("m1.txt", &arc_state.data1);
    storage[1] = arcEntry("m2.txt", &arc_state.data2);
    return storage[0..2];
}

fn setupArchive(r: *Runner, profile_id: harness.Id) void {
    r.profile_id = profile_id;
    arcBuildEntries(r.corpus_index);
}

fn arcQueryWrite(r: *Runner, entries: []const ArcEntry) !void {
    const outcome = queryWrite(r, r.profile_id, entries, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.produced == 0 or outcome.produced > arc_state.archive.len) return error.ArchiveQueryCapacity;
    arc_state.archive_size = @intCast(outcome.produced);
    r.required = arc_state.archive_size;
}

fn arcWrite(r: *Runner, entries: []const ArcEntry) !void {
    const outcome = writeArchive(r, r.profile_id, entries, &.{}, arc_state.archive[0..arc_state.archive_size], .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.produced != arc_state.archive_size) return error.ArchiveWriteLengthMismatch;
}

fn arcQueryRead(r: *Runner) !void {
    const outcome = readCount(r, r.profile_id, arc_state.archive[0..arc_state.archive_size], &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.count != 2) return error.ArchiveEntryCountMismatch;
}

fn arcReadOrdinal(r: *Runner, ordinal: u64, expected: []const u8) !void {
    const outcome = readOrdinal(r, r.profile_id, arc_state.archive[0..arc_state.archive_size], ordinal, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.produced != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) {
        return error.ArchiveOrdinalMismatch;
    }
}

fn arcReadCallback0(r: *Runner) !void {
    const outcome = readOrdinal(r, r.profile_id, arc_state.archive[0..arc_state.archive_size], 0, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.produced != arc_state.data1.len or !std.mem.eql(u8, r.output[0..arc_state.data1.len], &arc_state.data1)) {
        return error.ArchiveCallbackOrdinalMismatch;
    }
}

fn arcWriteCallbackSource(r: *Runner, entries: []const ArcEntry) !void {
    const outcome = writeArchive(r, r.profile_id, entries, &.{}, arc_state.archive[0..arc_state.archive_size], .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.produced != arc_state.archive_size) return error.ArchiveCallbackSourceWriteLengthMismatch;
}

fn arcReadCallbackSink(r: *Runner) !void {
    const outcome = readOrdinal(r, r.profile_id, arc_state.archive[0..arc_state.archive_size], 0, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.produced != arc_state.data1.len or !std.mem.eql(u8, r.output[0..arc_state.data1.len], &arc_state.data1)) {
        return error.ArchiveCallbackSinkMismatch;
    }
}

fn arcCapacity(r: *Runner, entries: []const ArcEntry) !void {
    @memset(r.output[0..1], 0xa5);
    const outcome = writeArchive(r, r.profile_id, entries, &.{}, r.output[0..1], .{});
    try harness.requireStatus(r, abi.Status.insufficient_capacity);
    if (outcome.fault.required != arc_state.archive_size) return error.CapacityRequiredMismatch;
    if (outcome.fault.available != 1) return error.CapacityAvailableMismatch;
    if (!harness.allBytesEqual(r.output[0..1], 0xa5)) return error.CapacityChangedOutput;
}

fn arcCorrupt(r: *Runner) !void {
    arc_state.archive[arc_state.corrupt_offset] ^= 0xff;
    @memset(r.output, 0xa5);
    _ = readOrdinal(r, r.profile_id, arc_state.archive[0..arc_state.archive_size], 0, r.output, &.{}, .{});
    arc_state.archive[arc_state.corrupt_offset] ^= 0xff;
    if (r.status == abi.Status.ok or !harness.allBytesEqual(r.output, 0xa5)) return error.CorruptArchiveChangedOutput;
}

fn arcLimit(r: *Runner) !void {
    try expectReadStatus(r, r.profile_id, arc_state.archive[0..arc_state.archive_size], 0, r.output, &.{}, abi.Status.resource_limit, .{ .limits = typed.uniformLimits(arc_state.archive_size - 1) });
}

fn arcForeign(r: *Runner) !void {
    _ = r;
    const expected = [_]lib.ExpectedEntry{
        .{ .name = "m1.txt", .data = &arc_state.data1 },
        .{ .name = "m2.txt", .data = &arc_state.data2 },
    };
    const result = lib.archiveReadMatches(arc_state.archive[0..arc_state.archive_size], &expected);
    if (result == .mismatch) return error.ReferenceToolRejectedOutput;
}

fn runArchiveChecked(r: *Runner, profile_id: harness.Id, check_foreign: bool) anyerror!void {
    setupArchive(r, profile_id);
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    try arcQueryWrite(r, entries);
    try arcWrite(r, entries);
    try arcQueryRead(r);
    try arcReadOrdinal(r, 0, &arc_state.data1);
    try arcReadOrdinal(r, 1, &arc_state.data2);
    try arcReadCallback0(r);
    try arcWriteCallbackSource(r, entries);
    try arcReadCallbackSink(r);
    try arcCapacity(r, entries);
    try arcCorrupt(r);
    try arcLimit(r);
    if (check_foreign) try arcForeign(r);
}

fn runArchive(r: *Runner, profile_id: harness.Id) anyerror!void {
    return runArchiveChecked(r, profile_id, true);
}

inline fn isOffpremUnsupported() bool {
    return harness.grammar_offprem_default;
}

fn requireTool(path: []const u8) error{ReferenceToolUnavailable}!void {
    std.Io.Dir.cwd().access(harness.oracle_io, path, .{}) catch return error.ReferenceToolUnavailable;
}

pub fn runTar(r: *Runner) anyerror!void {
    try runArchive(r, harness.ids.tar);
}

pub fn runZip(r: *Runner) anyerror!void {
    if (harness.leafVendorSkip(r, "the zip format's vendor grammar implementation does not serve this operation.")) return;
    try runArchive(r, harness.ids.zip);
}

pub fn runCpio(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    try runArchive(r, harness.ids.cpio);
}

pub fn runInspectMetadata(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    inline for (.{ .{ harness.ids.xar, false, "m1.txt" }, .{ harness.ids.tar, true, "m1.txt" }, .{ harness.ids.squashfs, false, "sub/m1.txt" }, .{ harness.ids.dwarfs, false, "sub/m1.txt" } }) |pair| {
        const profile_id = pair[0];
        const is_tar = pair[1];
        const expected_name = pair[2];
        setupArchive(r, profile_id);
        var entry_storage: [2]ArcEntry = undefined;
        entry_storage[0] = arcEntry(if (pair[2].len != 6) "sub/m1.txt" else "m1.txt", &arc_state.data1);
        if (is_tar) {
            entry_storage[0].typeflag = '0';
            entry_storage[0].mtime = 1000000000;
        }
        entry_storage[1] = arcEntry("m2.txt", &arc_state.data2);
        const entries = entry_storage[0..2];
        try arcQueryWrite(r, entries);
        try arcWrite(r, entries);
        const archive = arc_state.archive[0..arc_state.archive_size];

        var name_buffer: [64]u8 = undefined;
        const query_ordinal: u64 = if (expected_name.len != 6) 1 else 0;
        const info = readInfo(r, profile_id, archive, query_ordinal, &name_buffer, &.{}, .{});
        if (info.status != abi.Status.ok) {
            std.debug.print("metadata status {d}, tar={}.\n", .{ info.status, is_tar });
            return error.MetadataQueryFailed;
        }
        if (r.response.byte_length != arc_state.data1.len or info.meta.size != arc_state.data1.len) {
            std.debug.print("size mismatch: name={s}, byte length={d}, node={d}, expected={d}.\n", .{ expected_name, r.response.byte_length, info.meta.size, arc_state.data1.len });
            return error.MetadataSizeMismatch;
        }
        if (info.meta.name_length != expected_name.len or !std.mem.eql(u8, name_buffer[0..expected_name.len], expected_name)) return error.MetadataNameMismatch;
        if (is_tar) {
            if (info.meta.type != '0' or info.meta.mtime != 1000000000) return error.MetadataTarMismatch;
        } else {
            if (info.meta.uid != 0 or info.meta.mtime != 0) return error.MetadataScalarMismatch;
        }
        const facts = typed.metadata_flags.method | typed.metadata_flags.encrypted | typed.metadata_flags.encoding;
        if ((info.meta.flags & facts) != facts) return error.MetadataFactsAbsent;
        if (info.meta.method != typed.method.store or info.meta.encrypted != 0 or info.meta.encoding != typed.encoding.utf8) return error.MetadataFactsMismatch;

        var tiny: [2]u8 = undefined;
        const cramped = readInfo(r, profile_id, archive, query_ordinal, &tiny, &.{}, .{});
        if (cramped.status != abi.Status.insufficient_capacity) return error.MetadataCapacityAccepted;
    }
}

const archive_volumes: u32 = 14;
const archive_volume_size: u32 = 15;

pub fn runTarVolumeSet(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.tar);
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    const volume_size: u64 = 1024;
    const gran = [_]typed.Option{typed.scalarOption(2, 15, volume_size)};

    const query = queryWrite(r, harness.ids.tar, entries, &gran, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(query.produced);
    if (total == 0 or total > arc_state.archive.len) return error.ArchiveQueryCapacity;
    r.required = total;

    var tail_buffers: [8][4096]u8 = undefined;
    var tail_slices: [8][]u8 = undefined;
    for (&tail_buffers, 0..) |*buffer, index| tail_slices[index] = buffer;
    const split = try splitWrite(r, harness.ids.tar, entries, &gran, arc_state.archive[0..total], &tail_slices);

    var parts: [9][]const u8 = undefined;
    var tail_bytes: usize = 0;
    for (0..split.tails) |index| {
        parts[1 + index] = tail_slices[index];
        tail_bytes += tail_slices[index].len;
    }
    if (split.tails == 0 or total <= tail_bytes) return error.VolumeShapeMismatch;
    parts[0] = arc_state.archive[0 .. total - tail_bytes];

    const read_outcome = readParts(r, harness.ids.tar, parts[0 .. 1 + split.tails], 0, r.output);
    try harness.requireStatus(r, abi.Status.ok);
    if (read_outcome.produced != arc_state.data1.len or !std.mem.eql(u8, r.output[0..arc_state.data1.len], &arc_state.data1)) {
        return error.VolumeReadMismatch;
    }

    var rejected: [64]u8 = undefined;
    try expectPolicyResult(r, volumeSizePolicy(typed.verb.read, harness.ids.tar), &rejected);
    var rejected_write: [64]u8 = undefined;
    try expectPolicyResult(r, volumeTailsPolicy(typed.verb.write, harness.ids.tar), &rejected_write);
}

pub fn runXar(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    try runArchive(r, harness.ids.xar);
}

const XipFixture = struct {
    archive: [1400 * 1024]u8,
};

var xip_fixture: XipFixture = .{ .archive = undefined };

fn xipReadDirect(r: *Runner, archive_size: usize, ordinal: u64, expected: []const u8) !void {
    const outcome = readOrdinal(r, harness.ids.xip, xip_fixture.archive[0..archive_size], ordinal, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.produced != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) {
        return error.XipWholeArchiveMismatch;
    }
}

fn runXip(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.xip);
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    const query = queryWrite(r, harness.ids.xip, entries, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const archive_size: usize = @intCast(query.produced);
    if (archive_size == 0 or archive_size > xip_fixture.archive.len) return error.ArchiveQueryCapacity;
    const write = writeArchive(r, harness.ids.xip, entries, &.{}, xip_fixture.archive[0..archive_size], .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (write.produced != archive_size) return error.ArchiveWriteLengthMismatch;

    try xipReadDirect(r, archive_size, 0, &arc_state.data1);
    try xipReadDirect(r, archive_size, 1, &arc_state.data2);

    for ([_]struct { ordinal: u64, expected: []const u8 }{
        .{ .ordinal = 0, .expected = &arc_state.data1 },
        .{ .ordinal = 1, .expected = &arc_state.data2 },
    }) |want| {
        const outcome = readOrdinal(r, harness.ids.xip, xip_fixture.archive[0..archive_size], want.ordinal, r.output, &.{}, .{});
        try harness.requireStatus(r, abi.Status.ok);
        if (outcome.produced != want.expected.len or !std.mem.eql(u8, r.output[0..want.expected.len], want.expected)) {
            return error.XipWindowMismatch;
        }
    }

    const count_outcome = readCount(r, harness.ids.xip, xip_fixture.archive[0..archive_size], &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (count_outcome.count != 2) return error.ArchiveEntryCountMismatch;

    const seek_outcome = readOrdinal(r, harness.ids.xip, xip_fixture.archive[0..archive_size], 1, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (seek_outcome.produced != arc_state.data2.len or !std.mem.eql(u8, r.output[0..arc_state.data2.len], &arc_state.data2)) {
        return error.XipWindowMismatch;
    }
}

pub fn runWim(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    try runArchive(r, harness.ids.wim);
}

const wimlib_path = "zig-out/benchmark/bin/wimlib-imagex";

fn runWimForeignCodec(r: *Runner, comptime tag: []const u8, comptime codec: []const u8) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.wim);
    try requireTool(wimlib_path);
    const dir_path = try r.gpa.print("zig-out/oracles/wim-src-{s}-{d}", .{ tag, r.corpus_index });
    defer r.gpa.free(dir_path);
    const wim_path = try r.gpa.print("zig-out/oracles/wim-{s}-{d}.wim", .{ codec, r.corpus_index });
    defer r.gpa.free(wim_path);
    const foreign = try captureImage(r, dir_path, wim_path, &.{ wimlib_path, "capture", dir_path, wim_path, "--compress=" ++ codec });
    defer r.gpa.free(foreign);
    const read_expected = [_]lib.ExpectedEntry{
        .{ .name = "m1.txt", .data = &arc_state.data1 },
        .{ .name = "m2.txt", .data = &arc_state.data2 },
    };
    try arcReadForeign(r, foreign, &read_expected);
    cleanupCapture(dir_path, wim_path);
}

fn runWimForeignLzx(r: *Runner) anyerror!void {
    return runWimForeignCodec(r, "l", "lzx");
}

fn runWimForeignLzms(r: *Runner) anyerror!void {
    return runWimForeignCodec(r, "ms", "lzms");
}

fn runWimForeignXpress(r: *Runner) anyerror!void {
    return runWimForeignCodec(r, "x", "xpress");
}

fn runWimForeign(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.wim);
    try requireTool(wimlib_path);
    const dir_path = try r.gpa.print("zig-out/oracles/wim-src-{d}", .{r.corpus_index});
    defer r.gpa.free(dir_path);
    const wim_path = try r.gpa.print("zig-out/oracles/wim-foreign-{d}.wim", .{r.corpus_index});
    defer r.gpa.free(wim_path);
    const foreign = try captureImage(r, dir_path, wim_path, &.{ wimlib_path, "capture", dir_path, wim_path, "--compress=none" });
    defer r.gpa.free(foreign);
    const read_expected = [_]lib.ExpectedEntry{
        .{ .name = "m1.txt", .data = &arc_state.data1 },
        .{ .name = "m2.txt", .data = &arc_state.data2 },
    };
    try arcReadForeign(r, foreign, &read_expected);
    cleanupCapture(dir_path, wim_path);
}

const squashfs_bin_dir = "zig-out/benchmark/bin";

fn runIsoTree(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.iso);
    const entries = [_]ArcEntry{ arcEntry("m1.txt", &arc_state.data1), arcEntry("sub/m2.txt", &arc_state.data2) };
    try arcQueryWrite(r, &entries);
    try arcWrite(r, &entries);
    const count_outcome = readCount(r, harness.ids.iso, arc_state.archive[0..arc_state.archive_size], &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (count_outcome.count != 3) return error.IsoTreeCountMismatch;
    try arcReadOrdinal(r, 0, &arc_state.data1);
    var tree_name: [64]u8 = undefined;
    const dir_info = readInfo(r, harness.ids.iso, arc_state.archive[0..arc_state.archive_size], 1, &tree_name, &.{}, .{});
    if (dir_info.status != abi.Status.ok) return error.IsoTreeDirInfoStatus;
    if (dir_info.meta.name_length != 3 or !std.mem.eql(u8, tree_name[0..3], "sub")) return error.IsoTreeDirName;
    if ((dir_info.meta.flags & typed.metadata_flags.type) == 0 or dir_info.meta.type != '5') return error.IsoTreeDirType;
    if (dir_info.meta.size != 0) return error.IsoTreeDirSize;
    const iso_facts = typed.metadata_flags.method | typed.metadata_flags.encrypted | typed.metadata_flags.encoding;
    if ((dir_info.meta.flags & iso_facts) != iso_facts) return error.IsoTreeFactsAbsent;
    if (dir_info.meta.method != typed.method.store or dir_info.meta.encrypted != 0 or dir_info.meta.encoding != typed.encoding.utf8) return error.IsoTreeFactsMismatch;
    try arcReadOrdinal(r, 2, &arc_state.data2);
    const bin = "/usr/bin/bsdtar";
    try requireTool(bin);
    const image_path = try r.gpa.print("zig-out/oracles/iso-tree-{d}.iso", .{r.corpus_index});
    defer r.gpa.free(image_path);
    const out_path = try r.gpa.print("zig-out/oracles/iso-tree-out-{d}", .{r.corpus_index});
    defer r.gpa.free(out_path);
    const checks = [_]ExpectedFile{.{ .suffix = "sub/m2.txt", .data = &arc_state.data2 }};
    try extractAndCheck(r, image_path, out_path, &.{ bin, "-xf", image_path, "-C", out_path }, &checks, .clean_create, error.IsoExtractMismatch);
}

fn runApfs(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.apfs);
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    try arcQueryWrite(r, entries);
    try arcWrite(r, entries);
    try arcQueryRead(r);
    try arcReadOrdinal(r, 0, &arc_state.data1);
    try arcReadOrdinal(r, 1, &arc_state.data2);
    const bin = squashfs_bin_dir ++ "/7zz";
    try requireTool(bin);
    const oracle_io = harness.oracle_io;
    const image_path = try r.gpa.print("zig-out/oracles/apfs-ours-{d}.img", .{r.corpus_index});
    defer r.gpa.free(image_path);
    std.Io.Dir.cwd().createDirPath(oracle_io, "zig-out/oracles") catch {};
    const out_path = try r.gpa.print("zig-out/oracles/apfs-out-{d}", .{r.corpus_index});
    defer r.gpa.free(out_path);
    const out_arg = try r.gpa.print("-o{s}", .{out_path});
    defer r.gpa.free(out_arg);
    const checks = [_]ExpectedFile{
        .{ .suffix = "m1.txt", .data = &arc_state.data1 },
        .{ .suffix = "m2.txt", .data = &arc_state.data2 },
    };
    try extractAndCheck(r, image_path, out_path, &.{ bin, "x", "-y", out_arg, image_path }, &checks, .clean_create, error.ApfsExtractMismatch);
}

const age_identity = "AGE-SECRET-KEY-1EGTZVFFV20835NWYV6270LXYVK2VKNX2MMDKWYKLMGR48UAWX40Q2P2LM0";
const age_recipient = "age1xmwwc06ly3ee5rytxm9mflaz2u56jjj36s0mypdrwsvlul66mv4q47ryef";
const age_password = "test-password";

fn runAge(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    r.profile_id = harness.ids.age;
    var payload: [4096]u8 = undefined;
    corpus.fillTiled(r.corpus_index, payload[0..445]);
    const entries = [_]ArcEntry{arcEntry("m1.txt", payload[0..445])};

    const x25519_params = [_]typed.Option{
        ageBytesOption(6, age_recipient),
        ageWordOption(8, 1),
    };
    const x_size = try ageWrite(r, &entries, &x25519_params);
    const identity_params = [_]typed.Option{ageBytesOption(5, age_identity)};
    try ageReadBack(r, x_size, payload[0..445], &identity_params);
    var age_name: [16]u8 = undefined;
    const age_info = readInfo(r, harness.ids.age, arc_state.archive[0..x_size], 0, &age_name, &identity_params, .{});
    if (age_info.status != abi.Status.ok) return error.AgeInfoStatus;
    const age_facts = typed.metadata_flags.method | typed.metadata_flags.encrypted;
    if ((age_info.meta.flags & age_facts) != age_facts) return error.AgeFactsAbsent;
    if (age_info.meta.method != typed.method.store or age_info.meta.encrypted != 1) return error.AgeFactsMismatch;
    if ((age_info.meta.flags & (typed.metadata_flags.name | typed.metadata_flags.encoding)) != 0) return error.AgeFactsNamed;

    const scrypt_params = [_]typed.Option{
        typed.bytesOption(1, 1, age_password),
        ageWordOption(7, 10),
    };
    const s_size = try ageWrite(r, &entries, &scrypt_params);
    try ageReadBack(r, s_size, payload[0..445], &scrypt_params);

    const wrong_params = [_]typed.Option{
        typed.bytesOption(1, 1, "wrong"),
        ageWordOption(7, 10),
    };
    _ = readOrdinal(r, harness.ids.age, r.output[0..0], 0, r.output, &wrong_params, .{});
    if (r.status != abi.Status.invalid_data) return error.AgeWrongPasswordStatus;
}

fn ageWrite(r: *Runner, entries: []const ArcEntry, extra: []const typed.Option) !usize {
    const query = queryWrite(r, harness.ids.age, entries, extra, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (query.produced == 0 or query.produced > arc_state.archive.len) return error.AgeQueryCapacity;
    const size: usize = @intCast(query.produced);
    _ = writeArchive(r, harness.ids.age, entries, extra, arc_state.archive[0..size], .{});
    try harness.requireStatus(r, abi.Status.ok);
    return size;
}

fn ageReadBack(r: *Runner, size: usize, expected: []const u8, extra: []const typed.Option) !void {
    _ = readOrdinal(r, harness.ids.age, arc_state.archive[0..size], 0, r.output[0..expected.len], extra, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) {
        return error.AgeRoundtripMismatch;
    }
}

fn runAgeInterop(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    const oracle_io = harness.oracle_io;
    try requireTool("/tmp/age_ref");
    r.profile_id = harness.ids.age;
    var payload: [445]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    const entries = [_]ArcEntry{arcEntry("m1.txt", &payload)};

    const key_path = "zig-out/oracles/age-interop-key.txt";
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = key_path, .data = age_identity ++ "\n" });
    defer std.Io.Dir.cwd().deleteFile(oracle_io, key_path) catch {};

    const x_params = [_]typed.Option{ageBytesOption(6, age_recipient)};
    const ours_size = try ageWrite(r, &entries, &x_params);
    const ours_path = try r.gpa.print("zig-out/oracles/age-ours-{d}.age", .{r.corpus_index});
    defer r.gpa.free(ours_path);
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = ours_path, .data = arc_state.archive[0..ours_size] });
    defer std.Io.Dir.cwd().deleteFile(oracle_io, ours_path) catch {};
    const ref_out = try r.gpa.print("zig-out/oracles/age-ref-out-{d}", .{r.corpus_index});
    defer r.gpa.free(ref_out);
    defer std.Io.Dir.cwd().deleteFile(oracle_io, ref_out) catch {};
    var child = try std.process.spawn(oracle_io, .{ .argv = &.{ "/tmp/age_ref", "-d", "-i", key_path, "-o", ref_out, ours_path } });
    const term = try child.wait(oracle_io);
    if (term != .exited or term.exited != 0) return error.ReferenceToolDecryptFailed;
    const ref_plain = try std.Io.Dir.cwd().readFileAlloc(oracle_io, ref_out, r.gpa, .limited(1 << 20));
    defer r.gpa.free(ref_plain);
    if (!std.mem.eql(u8, ref_plain, &payload)) return error.AgeInteropMismatch;

    const plain_path = try r.gpa.print("zig-out/oracles/age-plain-{d}", .{r.corpus_index});
    defer r.gpa.free(plain_path);
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = plain_path, .data = &payload });
    defer std.Io.Dir.cwd().deleteFile(oracle_io, plain_path) catch {};
    const ref_path = try r.gpa.print("zig-out/oracles/age-ref-{d}.age", .{r.corpus_index});
    defer r.gpa.free(ref_path);
    defer std.Io.Dir.cwd().deleteFile(oracle_io, ref_path) catch {};
    child = try std.process.spawn(oracle_io, .{ .argv = &.{ "/tmp/age_ref", "-a", "-r", age_recipient, "-o", ref_path, plain_path } });
    const term2 = try child.wait(oracle_io);
    if (term2 != .exited or term2.exited != 0) return error.ReferenceToolEncryptFailed;
    const foreign = try std.Io.Dir.cwd().readFileAlloc(oracle_io, ref_path, r.gpa, .limited(1 << 20));
    defer r.gpa.free(foreign);
    @memcpy(arc_state.archive[0..foreign.len], foreign);
    try ageReadBack(r, foreign.len, &payload, &[_]typed.Option{ageBytesOption(5, age_identity)});
}

pub fn runIso(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    arc_state.corrupt_offset = 16 * 2048;
    try runArchiveChecked(r, harness.ids.iso, false);
    arc_state.corrupt_offset = 0;
    var iso_name: [64]u8 = undefined;
    const iso_first = try volumeMetadata(r, harness.ids.iso, arc_state.archive[0..arc_state.archive_size], 0, &iso_name);
    if (iso_first.name_len != "m1.txt".len or !std.mem.eql(u8, iso_name[0..iso_first.name_len], "m1.txt")) return error.IsoInfoNameMismatch;
    const iso_second = try volumeMetadata(r, harness.ids.iso, arc_state.archive[0..arc_state.archive_size], 1, &iso_name);
    if (iso_second.name_len != "m2.txt".len or !std.mem.eql(u8, iso_name[0..iso_second.name_len], "m2.txt")) return error.IsoInfoNameMismatch;
    const bin = "/usr/bin/bsdtar";
    try requireTool(bin);
    const oracle_io = harness.oracle_io;
    const image_path = try r.gpa.print("zig-out/oracles/iso-ours-{d}.iso", .{r.corpus_index});
    defer r.gpa.free(image_path);
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = image_path, .data = arc_state.archive[0..arc_state.archive_size] });
    const out_path = try r.gpa.print("zig-out/oracles/iso-out-{d}", .{r.corpus_index});
    defer r.gpa.free(out_path);
    try std.Io.Dir.cwd().createDirPath(oracle_io, out_path);
    var child = try std.process.spawn(oracle_io, .{ .argv = &.{ bin, "-xf", image_path, "-C", out_path } });
    const term = try child.wait(oracle_io);
    if (term != .exited or term.exited != 0) return error.ReferenceToolExtractFailed;
    const got_path1 = try r.gpa.print("{s}/m1.txt", .{out_path});
    defer r.gpa.free(got_path1);
    const got1 = try std.Io.Dir.cwd().readFileAlloc(oracle_io, got_path1, r.gpa, .limited(1 << 20));
    defer r.gpa.free(got1);
    if (!std.mem.eql(u8, got1, &arc_state.data1)) return error.IsoExtractMismatch;
    const got_path2 = try r.gpa.print("{s}/m2.txt", .{out_path});
    defer r.gpa.free(got_path2);
    const got2 = try std.Io.Dir.cwd().readFileAlloc(oracle_io, got_path2, r.gpa, .limited(1 << 20));
    defer r.gpa.free(got2);
    if (!std.mem.eql(u8, got2, &arc_state.data2)) return error.IsoExtractMismatch;
    _ = std.Io.Dir.cwd().deleteTree(oracle_io, out_path) catch {};
    _ = std.Io.Dir.cwd().deleteFile(oracle_io, image_path) catch {};
}

pub fn runDwarfs(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    try runArchive(r, harness.ids.dwarfs);
    const oracle_io = harness.oracle_io;
    const ck = squashfs_bin_dir ++ "/dwarfsck";
    try requireTool(ck);
    const image_path = try r.gpa.print("zig-out/oracles/dwarfs-ours-{d}.dwarfs", .{r.corpus_index});
    defer r.gpa.free(image_path);
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = image_path, .data = arc_state.archive[0..arc_state.archive_size] });
    var child = try std.process.spawn(oracle_io, .{ .argv = &.{ ck, image_path } });
    const term = try child.wait(oracle_io);
    if (term != .exited or term.exited != 0) return error.ReferenceToolCheckFailed;
    const ex = squashfs_bin_dir ++ "/dwarfsextract";
    try requireTool(ex);
    const out_path = try r.gpa.print("zig-out/oracles/dwarfs-out-{d}", .{r.corpus_index});
    defer r.gpa.free(out_path);
    const checks = [_]ExpectedFile{
        .{ .suffix = "m1.txt", .data = &arc_state.data1 },
        .{ .suffix = "m2.txt", .data = &arc_state.data2 },
    };
    try extractAndCheck(r, image_path, out_path, &.{ ex, "-i", image_path, "-o", out_path }, &checks, .create, error.DwarfsExtractMismatch);
}

fn runDwarfsTree(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.dwarfs);
    const entries = [_]ArcEntry{ arcEntry("m1.txt", &arc_state.data1), arcEntry("sub/m2.txt", &arc_state.data2) };
    try arcQueryWrite(r, &entries);
    try arcWrite(r, &entries);
    try arcQueryRead(r);
    try arcReadOrdinal(r, 0, &arc_state.data1);
    try arcReadOrdinal(r, 1, &arc_state.data2);
    const oracle_io = harness.oracle_io;
    const ck = squashfs_bin_dir ++ "/dwarfsck";
    try requireTool(ck);
    const image_path = try r.gpa.print("zig-out/oracles/dwarfs-tree-{d}.dwarfs", .{r.corpus_index});
    defer r.gpa.free(image_path);
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = image_path, .data = arc_state.archive[0..arc_state.archive_size] });
    var child = try std.process.spawn(oracle_io, .{ .argv = &.{ ck, image_path } });
    const term = try child.wait(oracle_io);
    if (term != .exited or term.exited != 0) return error.ReferenceToolCheckFailed;
    const ex = squashfs_bin_dir ++ "/dwarfsextract";
    try requireTool(ex);
    const out_path = try r.gpa.print("zig-out/oracles/dwarfs-tree-out-{d}", .{r.corpus_index});
    defer r.gpa.free(out_path);
    const checks = [_]ExpectedFile{.{ .suffix = "sub/m2.txt", .data = &arc_state.data2 }};
    try extractAndCheck(r, image_path, out_path, &.{ ex, "-i", image_path, "-o", out_path }, &checks, .clean_create, error.DwarfsExtractMismatch);
}

fn runDwarfsForeign(r: *Runner) anyerror!void {
    return runDwarfsForeignWith(r, false);
}

fn runDwarfsForeignLz4(r: *Runner) anyerror!void {
    return runDwarfsForeignWith(r, true);
}

fn runDwarfsForeignWith(r: *Runner, comptime lz4: bool) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.dwarfs);
    const bin = squashfs_bin_dir ++ "/mkdwarfs";
    try requireTool(bin);
    const dir_path = try r.gpa.print("zig-out/oracles/dwarfs-src-{d}", .{r.corpus_index});
    defer r.gpa.free(dir_path);
    const image_path = try r.gpa.print("zig-out/oracles/dwarfs-foreign-{d}.dwarfs", .{r.corpus_index});
    defer r.gpa.free(image_path);
    const argv: []const []const u8 = if (lz4)
        &.{ bin, "-i", dir_path, "-o", image_path, "--force", "--no-progress", "-C", "lz4", "--schema-compression", "lz4", "--metadata-compression", "lz4" }
    else
        &.{ bin, "-i", dir_path, "-o", image_path, "--force", "--no-progress" };
    const foreign = try captureImage(r, dir_path, image_path, argv);
    defer r.gpa.free(foreign);
    const read_expected = [_]lib.ExpectedEntry{
        .{ .name = "m1.txt", .data = &arc_state.data1 },
        .{ .name = "m2.txt", .data = &arc_state.data2 },
    };
    try arcReadForeign(r, foreign, &read_expected);
    cleanupCapture(dir_path, image_path);
}

fn runIsoForeign(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.iso);
    const dir_path = try r.gpa.print("zig-out/oracles/iso-src-{d}", .{r.corpus_index});
    defer r.gpa.free(dir_path);
    const image_path = try r.gpa.print("zig-out/oracles/iso-foreign-{d}.iso", .{r.corpus_index});
    defer r.gpa.free(image_path);
    const foreign = try captureImage(r, dir_path, image_path, &.{ "hdiutil", "makehybrid", "-iso", "-o", image_path, dir_path });
    defer r.gpa.free(foreign);
    const read_expected = [_]lib.ExpectedEntry{
        .{ .name = "m1.txt", .data = &arc_state.data1 },
        .{ .name = "m2.txt", .data = &arc_state.data2 },
    };
    try arcReadForeign(r, foreign, &read_expected);
    cleanupCapture(dir_path, image_path);
}

fn runSquashfsTree(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.squashfs);
    const entries = [_]ArcEntry{ arcEntry("m1.txt", &arc_state.data1), arcEntry("sub/m2.txt", &arc_state.data2) };
    try arcQueryWrite(r, &entries);
    try arcWrite(r, &entries);
    try arcQueryRead(r);
    try arcReadOrdinal(r, 0, &arc_state.data1);
    try arcReadOrdinal(r, 1, &arc_state.data2);
    const bin = squashfs_bin_dir ++ "/unsquashfs";
    try requireTool(bin);
    const image_path = try r.gpa.print("zig-out/oracles/squashfs-tree-{d}.sqfs", .{r.corpus_index});
    defer r.gpa.free(image_path);
    const out_path = try r.gpa.print("zig-out/oracles/squashfs-tree-out-{d}", .{r.corpus_index});
    defer r.gpa.free(out_path);
    const checks = [_]ExpectedFile{.{ .suffix = "sub/m2.txt", .data = &arc_state.data2 }};
    try extractAndCheck(r, image_path, out_path, &.{ bin, "-d", out_path, image_path }, &checks, .clean, error.SquashfsExtractMismatch);
}

pub fn runSquashfs(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    try runArchive(r, harness.ids.squashfs);
    const bin = squashfs_bin_dir ++ "/unsquashfs";
    try requireTool(bin);
    const image_path = try r.gpa.print("zig-out/oracles/squashfs-ours-{d}.sqfs", .{r.corpus_index});
    defer r.gpa.free(image_path);
    const out_path = try r.gpa.print("zig-out/oracles/squashfs-out-{d}", .{r.corpus_index});
    defer r.gpa.free(out_path);
    const checks = [_]ExpectedFile{
        .{ .suffix = "m1.txt", .data = &arc_state.data1 },
        .{ .suffix = "m2.txt", .data = &arc_state.data2 },
    };
    try extractAndCheck(r, image_path, out_path, &.{ bin, "-d", out_path, image_path }, &checks, .none, error.SquashfsExtractMismatch);
}

fn runSquashfsForeignComp(comptime compressor: []const u8, comptime extra_args: []const []const u8) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            if (std.mem.eql(u8, compressor, "xz") or std.mem.eql(u8, compressor, "lzma")) {
                if (harness.leafVendorSkip(r, "squashfs xz/lzma blocks decode through the raw lzma leaf, which the vendor leaf implementation does not serve.")) return;
            }
            try runSquashfsForeignWith(r, compressor, extra_args);
        }
    }.run;
}

fn runSquashfsForeign(r: *Runner) anyerror!void {
    return runSquashfsForeignWith(r, "gzip", &.{});
}

fn runSquashfsForeignWith(r: *Runner, compressor: []const u8, extra_args: []const []const u8) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.squashfs);
    const bin = squashfs_bin_dir ++ "/mksquashfs";
    try requireTool(bin);
    const dir_path = try r.gpa.print("zig-out/oracles/squashfs-src-{d}", .{r.corpus_index});
    defer r.gpa.free(dir_path);
    const image_path = try r.gpa.print("zig-out/oracles/squashfs-foreign-{d}.sqfs", .{r.corpus_index});
    defer r.gpa.free(image_path);
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(r.gpa);
    try argv.append(r.gpa, bin);
    try argv.append(r.gpa, dir_path);
    try argv.append(r.gpa, image_path);
    try argv.append(r.gpa, "-noappend");
    try argv.append(r.gpa, "-comp");
    try argv.append(r.gpa, compressor);
    for (extra_args) |arg| try argv.append(r.gpa, arg);
    const foreign = try captureImage(r, dir_path, image_path, argv.items);
    defer r.gpa.free(foreign);
    if (harness.grammar_vendor_only and std.mem.eql(u8, compressor, "lzma")) {
        var poisoned: [64]u8 = undefined;
        try expectReadStatus(r, harness.ids.squashfs, foreign, 0, &poisoned, &.{}, abi.Status.unsupported, .{});
        cleanupCapture(dir_path, image_path);
        return;
    }
    if (harness.grammar_vendor_only) {
        const count_outcome = readCount(r, harness.ids.squashfs, foreign, &.{}, .{});
        try harness.requireStatus(r, abi.Status.ok);
        if (count_outcome.count != 2) return error.ArchiveEntryCountMismatch;
        var name_buffer: [64]u8 = undefined;
        const info = readInfo(r, harness.ids.squashfs, foreign, 0, &name_buffer, &.{}, .{});
        if (info.status != abi.Status.ok) return error.ArchiveForeignMetadataStatus;
        if (info.meta.name_length != "m1.txt".len or !std.mem.eql(u8, name_buffer[0.."m1.txt".len], "m1.txt")) return error.ArchiveForeignNameMismatch;
        if (info.meta.size != arc_state.data1.len) return error.ArchiveForeignSizeMismatch;
    }
    const read_expected = [_]lib.ExpectedEntry{
        .{ .name = "m1.txt", .data = &arc_state.data1 },
        .{ .name = "m2.txt", .data = &arc_state.data2 },
    };
    try arcReadForeign(r, foreign, &read_expected);
    cleanupCapture(dir_path, image_path);
}

fn runLibarchiveForeign(comptime format: lib.ArchiveFormat, comptime profile: enum { xar, cpio }) fn (*Runner) anyerror!void {
    return struct {
        fn run(r: *Runner) anyerror!void {
            if (isOffpremUnsupported()) return;
            setupArchive(r, switch (profile) {
                .xar => harness.ids.xar,
                .cpio => harness.ids.cpio,
            });
            const expected = [_]lib.WriteEntry{
                .{ .name = "m1.txt", .data = &arc_state.data1, .filetype = 0o100000 },
                .{ .name = "m2.txt", .data = &arc_state.data2, .filetype = 0o100000 },
            };
            const foreign = lib.archiveWrite(format, &expected) orelse return error.ReferenceToolUnavailable;
            const read_expected = [_]lib.ExpectedEntry{
                .{ .name = "m1.txt", .data = &arc_state.data1 },
                .{ .name = "m2.txt", .data = &arc_state.data2 },
            };
            try arcReadForeign(r, foreign, &read_expected);
        }
    }.run;
}

fn captureImage(r: *Runner, dir_path: []const u8, image_path: []const u8, argv: []const []const u8) ![]const u8 {
    const oracle_io = harness.oracle_io;
    try std.Io.Dir.cwd().createDirPath(oracle_io, dir_path);
    const file1 = try r.gpa.print("{s}/m1.txt", .{dir_path});
    defer r.gpa.free(file1);
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = file1, .data = &arc_state.data1 });
    const file2 = try r.gpa.print("{s}/m2.txt", .{dir_path});
    defer r.gpa.free(file2);
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = file2, .data = &arc_state.data2 });
    var child = try std.process.spawn(oracle_io, .{ .argv = argv });
    const term = try child.wait(oracle_io);
    if (term != .exited or term.exited != 0) return error.ReferenceToolCaptureFailed;
    return std.Io.Dir.cwd().readFileAlloc(oracle_io, image_path, r.gpa, .limited(8 << 20));
}

fn cleanupCapture(dir_path: []const u8, image_path: []const u8) void {
    const oracle_io = harness.oracle_io;
    _ = std.Io.Dir.cwd().deleteTree(oracle_io, dir_path) catch {};
    _ = std.Io.Dir.cwd().deleteFile(oracle_io, image_path) catch {};
}

const ExpectedFile = struct { suffix: []const u8, data: []const u8 };

fn extractAndCheck(r: *Runner, image_path: []const u8, out_path: []const u8, argv: []const []const u8, checks: []const ExpectedFile, prepare: enum { none, clean, create, clean_create }, mismatch: anyerror) !void {
    const oracle_io = harness.oracle_io;
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = image_path, .data = arc_state.archive[0..arc_state.archive_size] });
    switch (prepare) {
        .none => {},
        .clean => _ = std.Io.Dir.cwd().deleteTree(oracle_io, out_path) catch {},
        .create => try std.Io.Dir.cwd().createDirPath(oracle_io, out_path),
        .clean_create => {
            _ = std.Io.Dir.cwd().deleteTree(oracle_io, out_path) catch {};
            try std.Io.Dir.cwd().createDirPath(oracle_io, out_path);
        },
    }
    var child = try std.process.spawn(oracle_io, .{ .argv = argv });
    const term = try child.wait(oracle_io);
    if (term != .exited or term.exited != 0) return error.ReferenceToolExtractFailed;
    for (checks) |check| {
        const got_path = try r.gpa.print("{s}/{s}", .{ out_path, check.suffix });
        defer r.gpa.free(got_path);
        const got = try std.Io.Dir.cwd().readFileAlloc(oracle_io, got_path, r.gpa, .limited(1 << 20));
        defer r.gpa.free(got);
        if (!std.mem.eql(u8, got, check.data)) return mismatch;
    }
    _ = std.Io.Dir.cwd().deleteTree(oracle_io, out_path) catch {};
    _ = std.Io.Dir.cwd().deleteFile(oracle_io, image_path) catch {};
}

fn arcReadForeign(r: *Runner, archive: []const u8, entries: []const lib.ExpectedEntry) !void {
    for (entries, 0..) |expected, ordinal| {
        const outcome = readOrdinal(r, r.profile_id, archive, @intCast(ordinal), r.output, &.{}, .{});
        try harness.requireStatus(r, abi.Status.ok);
        const data = expected.data orelse continue;
        if (outcome.produced != data.len or !std.mem.eql(u8, r.output[0..data.len], data)) {
            return error.ArchiveForeignOrdinalMismatch;
        }
    }
}

const rar_fixture = [_]u8{
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00, 0x33, 0x92, 0xb5, 0xe5, 0x0a, 0x01, 0x05, 0x06, 0x00, 0x05, 0x01,
    0x01, 0x80, 0x80, 0x00, 0x98, 0x1b, 0x21, 0x04, 0x26, 0x02, 0x03, 0x0b, 0x91, 0x00, 0x04, 0x91, 0x00, 0xa4, 0x83,
    0x02, 0x2e, 0xcc, 0x7c, 0x2c, 0x80, 0x00, 0x01, 0x08, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x0a, 0x03,
    0x13, 0xc8, 0x7d, 0x70, 0x6a, 0x1f, 0xde, 0xa9, 0x37, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x72, 0x61, 0x72, 0x35,
    0x20, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x64, 0x1d, 0x77, 0x56, 0x51, 0x03, 0x05, 0x04, 0x00,
};

const rar_fixture_encryption = [_]u8{ 0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00, 0x78, 0xc8, 0xa9, 0x98, 0x02, 0x04, 0x00 };

const rar_fixture_service = [_]u8{
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00, 0xc5, 0x1a, 0x33, 0x32, 0x03, 0x01, 0x00,
    0x00, 0x55, 0xb1, 0x5e, 0xd3, 0x08, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

const rar_fixture_multi_volume = [_]u8{
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00, 0xc5, 0x1a, 0x33, 0x32, 0x03, 0x01, 0x00, 0x00, 0x23,
    0x80, 0x6d, 0xe3, 0x15, 0x02, 0x02, 0x11, 0x04, 0x11, 0x00, 0x2e, 0xcc, 0x7c, 0x2c, 0x00, 0x00, 0x08,
    0x74, 0x65, 0x73, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x72, 0x61, 0x72,
    0x35, 0x20, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x64, 0x8f, 0x82, 0x3d, 0x42, 0x03, 0x05, 0x00, 0x01,
};

const rar_fixture_unknown = [_]u8{
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00, 0xc5, 0x1a, 0x33, 0x32,
    0x03, 0x01, 0x00, 0x00, 0xfa, 0xaa, 0x9f, 0xaa, 0x02, 0x06, 0x00,
};

const rar_expected = "hello rar5 stored";

fn rarCheckOutput(r: *Runner, committed: ?usize) !void {
    if (r.response.byte_length != rar_expected.len) return error.RarOutputMismatch;
    if (committed) |offset| {
        if (offset != rar_expected.len) return error.RarOutputMismatch;
    }
    if (!std.mem.eql(u8, r.output[0..rar_expected.len], rar_expected)) return error.RarOutputMismatch;
}

fn setupRar(r: *Runner) void {
    r.profile_id = harness.ids.rar;
}

fn rarReadExpected(r: *Runner, data: []const u8) !void {
    _ = readOrdinal(r, harness.ids.rar, data, 0, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    try rarCheckOutput(r, null);
}

fn rarExpectUnsupported(r: *Runner, data: []const u8) !void {
    var output: [64]u8 = @splat(0xa5);
    try expectReadStatus(r, harness.ids.rar, data, 0, &output, &.{}, abi.Status.unsupported, .{});
}

const rar5_p_fixture = [_]u8{
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00, 0x33, 0x92, 0xb5, 0xe5, 0x0a, 0x01, 0x05, 0x06,
    0x00, 0x05, 0x01, 0x01, 0x80, 0x80, 0x00, 0xd4, 0x86, 0x25, 0x69, 0x57, 0x02, 0x03, 0x3c, 0xd0,
    0x00, 0x04, 0xbd, 0x00, 0xa4, 0x83, 0x02, 0xde, 0x6f, 0x48, 0xc8, 0x80, 0x03, 0x01, 0x08, 0x74,
    0x65, 0x73, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x30, 0x01, 0x00, 0x03, 0x0f, 0x19, 0xc7, 0x2c, 0xe0,
    0x29, 0x11, 0xce, 0x34, 0x2f, 0xfc, 0x96, 0x28, 0x2c, 0x1c, 0x31, 0x6a, 0x0e, 0x1e, 0x69, 0x0c,
    0xe3, 0x1b, 0x91, 0xc9, 0xdc, 0x35, 0x2d, 0xa4, 0x08, 0x79, 0x1c, 0x61, 0xb7, 0x5c, 0x2f, 0x2a,
    0x68, 0x19, 0x57, 0x0e, 0x97, 0x37, 0x67, 0x36, 0x0a, 0x03, 0x13, 0x9f, 0xd9, 0xc1, 0x6a, 0x57,
    0xb4, 0xf9, 0x03, 0xf1, 0x72, 0x3a, 0xb8, 0x2e, 0x12, 0x48, 0x43, 0xaa, 0x9d, 0x05, 0x65, 0xaf,
    0x7f, 0x8b, 0xaf, 0x81, 0x3b, 0xfa, 0x1b, 0x93, 0x03, 0xde, 0x8d, 0x0e, 0x86, 0x66, 0xd0, 0x1b,
    0xe5, 0xc8, 0x22, 0x8d, 0x88, 0xeb, 0x6f, 0x6c, 0xa8, 0xb8, 0xd6, 0xe7, 0xf7, 0xe2, 0x22, 0xf5,
    0x50, 0x69, 0x66, 0xee, 0x07, 0xc5, 0xfd, 0x58, 0x5d, 0x09, 0x7c, 0x66, 0x8e, 0xa7, 0x68, 0x87,
    0x45, 0xe3, 0xf6, 0xf0, 0x9a, 0x2a, 0xf0, 0x76, 0x74, 0x05, 0xde, 0x00, 0xd9, 0x19, 0x6c, 0xbf,
    0x06, 0x38, 0x69, 0x1d, 0x77, 0x56, 0x51, 0x03, 0x05, 0x04, 0x00,
};

const rar5_hp_fixture = [_]u8{
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00, 0xb5, 0xd4, 0xc4, 0x20, 0x21, 0x04, 0x00, 0x00,
    0x01, 0x0f, 0x26, 0x95, 0x68, 0x25, 0xf0, 0x3e, 0x15, 0xa1, 0x92, 0xf9, 0x2e, 0xcc, 0xc5, 0xd2,
    0x6a, 0xe1, 0xcb, 0x3a, 0xe5, 0x35, 0x22, 0x16, 0x9a, 0x90, 0x93, 0xf7, 0x38, 0x0e, 0x0f, 0x66,
    0x2c, 0xb2, 0x1a, 0x80, 0x23, 0x6f, 0x8e, 0x8e, 0xcd, 0xcf, 0x8d, 0xee, 0xbc, 0x22, 0xff, 0x9d,
    0x94, 0x45, 0xcb, 0x1c, 0x1f, 0xd4, 0x91, 0x3f, 0xae, 0x46, 0x99, 0x99, 0x07, 0xcd, 0x08, 0x9c,
    0x1e, 0x31, 0x92, 0x63, 0x27, 0x81, 0x2b, 0xc8, 0x1c, 0x6c, 0x58, 0x1c, 0x3d, 0x05, 0xa0, 0xc4,
    0x87, 0xb7, 0xfd, 0x7c, 0x0c, 0xa7, 0xb3, 0x3b, 0x83, 0x13, 0xca, 0x04, 0x97, 0x94, 0x8f, 0x67,
    0x6e, 0xf3, 0xbc, 0x60, 0xb4, 0xd5, 0x2b, 0x33, 0x3d, 0x5d, 0x3b, 0x43, 0x09, 0x8b, 0x7c, 0xc3,
    0x2c, 0x55, 0xea, 0xb8, 0xab, 0x50, 0x47, 0xf4, 0x1a, 0x02, 0xa5, 0xa2, 0x13, 0xb6, 0xb7, 0x7e,
    0x44, 0x86, 0x24, 0x1d, 0x3c, 0x0e, 0x4c, 0xcf, 0x97, 0x36, 0xb8, 0x2b, 0x95, 0x4a, 0x83, 0x0b,
    0x83, 0x33, 0xe5, 0xef, 0xf1, 0x38, 0x3a, 0x78, 0x0d, 0x8e, 0x3a, 0x1b, 0x5f, 0x6c, 0xa8, 0x9d,
    0xff, 0x69, 0xf8, 0x58, 0x7e, 0xf3, 0x0a, 0x4a, 0x84, 0x08, 0xcc, 0x99, 0xfb, 0xd9, 0xc3, 0x77,
    0xe7, 0xba, 0x80, 0x67, 0x8a, 0xb3, 0x45, 0x8d, 0x9b, 0x35, 0x11, 0x50, 0xd8, 0x36, 0x1a, 0xb3,
    0xcd, 0x69, 0x2f, 0x89, 0x7a, 0xae, 0xd2, 0x13, 0x20, 0x6f, 0x8a, 0xab, 0x73, 0x9d, 0x05, 0xc3,
    0xf6, 0x18, 0xf8, 0xda, 0x49, 0x1f, 0xd7, 0xfd, 0x1e, 0x42, 0xb3, 0x76, 0xa5, 0xd3, 0x90, 0x5f,
    0xa0, 0x92, 0xb9, 0x45, 0x28, 0x92, 0xbf, 0x52, 0x2d, 0x90, 0x11, 0xb0, 0x7a, 0xd5, 0xcd, 0x72,
    0x61, 0xe0, 0xb2, 0x67, 0x7a, 0xcd, 0xd8, 0xf2, 0x1c, 0x15, 0xc6, 0xb9, 0x29, 0xc1, 0x37, 0xd7,
    0xd8, 0x12, 0x26, 0xf2, 0xa2, 0x14, 0xad, 0x27, 0x4f, 0x4b, 0x9a, 0x4f, 0x1c, 0x18, 0x64, 0xe6,
    0xdb, 0x9c, 0xc7, 0x4c, 0xae, 0x66, 0x60, 0x4f, 0x48, 0x1e, 0xb9, 0x8d, 0x88, 0x08,
};

const rar4_p_fixture = [_]u8{
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00, 0xcf, 0x90, 0x73, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xb2, 0xed, 0x74, 0x04, 0x84, 0x30, 0x00, 0x40, 0x00, 0x00, 0x00, 0x3d,
    0x00, 0x00, 0x00, 0x03, 0x5e, 0xa4, 0x11, 0x68, 0x00, 0x00, 0x00, 0x60, 0x1d, 0x30, 0x08, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x11, 0x22, 0x33, 0x44,
    0x55, 0x66, 0x77, 0x88, 0xf2, 0x0c, 0x07, 0xa7, 0x89, 0xa4, 0x20, 0xb7, 0x60, 0x98, 0xfd, 0x32,
    0x65, 0x49, 0x5e, 0x43, 0xc2, 0x9f, 0xf1, 0x25, 0xe8, 0x92, 0x4f, 0xe3, 0x90, 0xb6, 0x1e, 0xc7,
    0x5b, 0xf0, 0x59, 0x64, 0xa4, 0xb0, 0xad, 0x2c, 0x0d, 0x92, 0x47, 0x51, 0x75, 0x53, 0x51, 0x1f,
    0xec, 0xa1, 0x76, 0x21, 0x68, 0x17, 0x1b, 0x61, 0x0d, 0xcb, 0x3d, 0x19, 0xd2, 0xba, 0xb1, 0xb0,
    0x4e, 0x0c, 0x2a, 0xcd,
};

const rar4_hp_fixture = [_]u8{
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00, 0xce, 0x99, 0x73, 0x80, 0x00, 0x0d, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0, 0x01, 0x02, 0x51, 0xd3, 0xb5, 0x46,
    0xf7, 0x62, 0xac, 0x34, 0x7b, 0xbf, 0x88, 0xb8, 0x55, 0x91, 0x67, 0x4b, 0xcd, 0x85, 0xa0, 0xb6,
    0x18, 0x8a, 0x7a, 0x9b, 0x02, 0x35, 0x44, 0x65, 0x9d, 0xad, 0xdb, 0xdd, 0x12, 0xe3, 0x65, 0x33,
    0x6c, 0xc1, 0x80, 0x43, 0x23, 0x51, 0x91, 0xfe, 0x7b, 0x97, 0xe4, 0xa2, 0xf2, 0x0c, 0x07, 0xa7,
    0x89, 0xa4, 0x20, 0xb7, 0x60, 0x98, 0xfd, 0x32, 0x65, 0x49, 0x5e, 0x43, 0xc2, 0x9f, 0xf1, 0x25,
    0xe8, 0x92, 0x4f, 0xe3, 0x90, 0xb6, 0x1e, 0xc7, 0x5b, 0xf0, 0x59, 0x64, 0xa4, 0xb0, 0xad, 0x2c,
    0x0d, 0x92, 0x47, 0x51, 0x75, 0x53, 0x51, 0x1f, 0xec, 0xa1, 0x76, 0x21, 0x68, 0x17, 0x1b, 0x61,
    0x0d, 0xcb, 0x3d, 0x19, 0xd2, 0xba, 0xb1, 0xb0, 0x4e, 0x0c, 0x2a, 0xcd,
};

const rar_encrypted_expected = "hello rar encrypted world. this entry is password protected.\n";

fn runRarEncryptedProvider(r: *Runner) anyerror!void {
    if (!harness.offprem_servable) return;
    setupRar(r);
    const encrypted_fixtures = [_]struct { bytes: []const u8, header_password: bool }{
        .{ .bytes = &rar5_p_fixture, .header_password = false },
        .{ .bytes = &rar5_hp_fixture, .header_password = true },
        .{ .bytes = &rar4_p_fixture, .header_password = false },
        .{ .bytes = &rar4_hp_fixture, .header_password = true },
    };
    for (encrypted_fixtures) |fixture| {
        const password_options = [_]typed.Option{typed.bytesOption(1, 1, "PASS")};
        const outcome = readOrdinal(r, harness.ids.rar, fixture.bytes, 0, r.output, &password_options, .{ .provider = 1 });
        try harness.requireStatus(r, abi.Status.ok);
        const produced = outcome.produced;
        if (produced != rar_encrypted_expected.len) return error.RarEncryptedSizeMismatch;
        if (!std.mem.eql(u8, r.output[0..produced], rar_encrypted_expected)) return error.RarEncryptedMismatch;
    }
}

fn runRarEncrypted(r: *Runner) anyerror!void {
    setupRar(r);
    const encrypted_fixtures = [_]struct { bytes: []const u8, header_password: bool }{
        .{ .bytes = &rar5_p_fixture, .header_password = false },
        .{ .bytes = &rar5_hp_fixture, .header_password = true },
        .{ .bytes = &rar4_p_fixture, .header_password = false },
        .{ .bytes = &rar4_hp_fixture, .header_password = true },
    };
    for (encrypted_fixtures) |fixture| {
        const password_options = [_]typed.Option{typed.bytesOption(1, 1, "PASS")};
        const ok_outcome = readOrdinal(r, harness.ids.rar, fixture.bytes, 0, r.output, &password_options, .{});
        try harness.requireStatus(r, abi.Status.ok);
        const produced = ok_outcome.produced;
        if (produced != rar_encrypted_expected.len) return error.RarEncryptedSizeMismatch;
        if (!std.mem.eql(u8, r.output[0..produced], rar_encrypted_expected)) return error.RarEncryptedMismatch;
        const wrong_options = [_]typed.Option{typed.bytesOption(1, 1, "WRONG")};
        _ = readOrdinal(r, harness.ids.rar, fixture.bytes, 0, r.output, &wrong_options, .{});
        if (r.status == abi.Status.ok) return error.WrongPasswordAccepted;
        if (fixture.header_password) {
            try expectReadStatus(r, harness.ids.rar, fixture.bytes, 0, r.output, &.{}, abi.Status.unsupported, .{});
        }
    }
}

fn rarToolOracle(r: *Runner) !void {
    const expected = [_]lib.ExpectedEntry{
        .{ .name = "test.txt", .data = rar_expected },
    };
    const result = lib.archiveReadMatches(&rar_fixture, &expected);
    if (result == .mismatch) return error.RarOracleMismatch;
    if (result == .unsupported) {
        harness.unverified(r, "libarchive cannot read this rar fixture.");
    }
}

pub fn runRar(r: *Runner) anyerror!void {
    setupRar(r);
    const count_outcome = readCount(r, harness.ids.rar, &rar_fixture, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (count_outcome.count != 1) return error.RarEntryCountMismatch;
    try rarReadExpected(r, &rar_fixture);
    var prefixed: [2048]u8 = undefined;
    const prefix = "#!/bin/sh\nexec unrar\n";
    @memcpy(prefixed[0..prefix.len], prefix);
    @memcpy(prefixed[prefix.len .. prefix.len + rar_fixture.len], &rar_fixture);
    try rarReadExpected(r, prefixed[0 .. prefix.len + rar_fixture.len]);
    var corrupted: [rar_fixture.len]u8 = undefined;
    @memcpy(&corrupted, &rar_fixture);
    corrupted[8] ^= 0xff;
    try expectReadStatus(r, harness.ids.rar, &corrupted, 0, r.output, &.{}, abi.Status.integrity_failure, .{});
    @memcpy(&corrupted, &rar_fixture);
    corrupted[corrupted.len - 5] ^= 0xff;
    try expectReadStatus(r, harness.ids.rar, &corrupted, 0, r.output, &.{}, abi.Status.integrity_failure, .{});
    try expectReadRejected(r, harness.ids.rar, rar_fixture[0 .. rar_fixture.len - 5], 0, r.output, &.{}, .{});
    _ = readOrdinal(r, harness.ids.rar, &rar_fixture, 0, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    try rarCheckOutput(r, null);
    _ = readOrdinal(r, harness.ids.rar, &rar_fixture, 0, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    try rarCheckOutput(r, null);
    var short_input: [4]u8 = @splat(0);
    try expectReadRejected(r, harness.ids.rar, &short_input, 0, r.output, &.{}, .{});
    var overlap: [128]u8 = @splat(0xa5);
    try expectReadStatus(r, harness.ids.rar, overlap[0..rar_fixture.len], 0, &overlap, &.{}, abi.Status.invalid_call, .{});
    try expectReadRejected(r, harness.ids.rar, &rar_fixture_encryption, 0, r.output, &.{}, .{});
    try rarExpectUnsupported(r, &rar_fixture_multi_volume);
    const service_count = readCount(r, harness.ids.rar, &rar_fixture_service, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (service_count.count != 0) return error.RarServiceEntryCountMismatch;
    try expectReadStatus(r, harness.ids.rar, &rar_fixture_service, 0, r.output, &.{}, abi.Status.invalid_data, .{});
    const unknown_count = readCount(r, harness.ids.rar, &rar_fixture_unknown, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (unknown_count.count != 0) return error.RarUnknownEntryCountMismatch;
    try expectReadStatus(r, harness.ids.rar, &rar_fixture_unknown, 0, r.output, &.{}, abi.Status.invalid_data, .{});
    _ = readCount(r, harness.ids.rar, &rar_fixture, &.{}, .{ .limits = typed.uniformLimits(rar_fixture.len - 1) });
    try harness.requireStatus(r, abi.Status.resource_limit);
    var small_output: [1]u8 = @splat(0xa5);
    try expectReadStatus(r, harness.ids.rar, &rar_fixture, 0, &small_output, &.{}, abi.Status.insufficient_capacity, .{});
    var out: [64]u8 = @splat(0xa5);
    try expectReadStatus(r, harness.ids.rar, &rar_fixture, 0, &out, &.{}, abi.Status.resource_limit, .{ .limits = typed.uniformLimits(rar_expected.len - 1) });
    try rarToolOracle(r);
}

fn runRarArchive(r: *Runner) anyerror!void {
    try runArchive(r, harness.ids.rar);
}

const RarOfficial = struct {
    data: []const u8,
    sizes: []const usize,
};

const rar_official = [_]RarOfficial{
    .{ .data = &fixtures.rar5_store_fixture, .sizes = &.{17} },
    .{ .data = &fixtures.rar5_comp_fixture, .sizes = &.{ 17, 900 } },
    .{ .data = &fixtures.rar5_solid_fixture, .sizes = &.{ 900, 17 } },
    .{ .data = &fixtures.rar5_blake_fixture, .sizes = &.{17} },
    .{ .data = &fixtures.rar4_store_fixture, .sizes = &.{17} },
    .{ .data = &fixtures.rar4_comp_fixture, .sizes = &.{ 17, 900 } },
    .{ .data = &fixtures.rar4_solid_fixture, .sizes = &.{ 900, 17 } },
    .{ .data = &fixtures.rar5_x86_filter_fixture, .sizes = &.{44056} },
    .{ .data = &fixtures.rar4_x86_filter_fixture, .sizes = &.{44056} },
    .{ .data = &fixtures.rar2_v20_m3_fixture, .sizes = &.{ 8192, 4096, 15, 33, 7212, 7212, 7212 } },
};

pub fn runRarOfficial(r: *Runner) anyerror!void {
    r.profile_id = harness.ids.rar;
    for (rar_official) |fix| {
        const count_outcome = readCount(r, harness.ids.rar, fix.data, &.{}, .{});
        try harness.requireStatus(r, abi.Status.ok);
        if (count_outcome.count != fix.sizes.len) return error.RarOfficialEntryCountMismatch;
        for (fix.sizes, 0..) |expected_size, ordinal| {
            const outcome = readOrdinal(r, harness.ids.rar, fix.data, @intCast(ordinal), r.output, &.{}, .{});
            try harness.requireStatus(r, abi.Status.ok);
            if (outcome.produced != expected_size) return error.RarOfficialSizeMismatch;
        }
    }
}
var rarw_payload: [445]u8 = undefined;
var rarw_archive: [16384]u8 = undefined;
var rarvs_archive: [24576]u8 = undefined;
const rarw_password = "PASS";

fn rarwWrite(r: *Runner, entry: ArcEntry, archive: []u8, extra: []const typed.Option) !usize {
    const entries = [_]ArcEntry{entry};
    const query = queryWrite(r, harness.ids.rar, &entries, extra, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const size: usize = @intCast(query.produced);
    _ = writeArchive(r, harness.ids.rar, &entries, extra, archive[0..size], .{});
    try harness.requireStatus(r, abi.Status.ok);
    return size;
}

fn rarwReadBack(r: *Runner, archive: []const u8, expected: []const u8, crypto: []const typed.Option) !void {
    @memset(r.output, 0xa5);
    _ = readOrdinal(r, harness.ids.rar, archive, 0, r.output, crypto, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) return error.RarWriteEncryptedMismatch;
}

fn runRarWriteEncrypted(r: *Runner) anyerror!void {
    setupRar(r);
    corpus.fillTiled(r.corpus_index, &rarw_payload);
    const entry = arcEntryMethod("enc.txt", &rarw_payload, 3);
    const entries = [_]ArcEntry{entry};
    const crypto = [_]typed.Option{typed.bytesOption(1, 1, rarw_password)};

    const p_size = try rarwWrite(r, entry, &rarw_archive, &crypto);
    try rarwReadBack(r, rarw_archive[0..p_size], &rarw_payload, &crypto);

    const hp_extra = [_]typed.Option{ typed.bytesOption(1, 1, rarw_password), typed.scalarOption(15, 1, 2) };
    const hp_size = try rarwWrite(r, entry, &rarw_archive, &hp_extra);
    try rarwReadBack(r, rarw_archive[0..hp_size], &rarw_payload, &crypto);

    _ = readCount(r, harness.ids.rar, rarw_archive[0..hp_size], &.{}, .{});
    try harness.requireStatus(r, abi.Status.unsupported);

    var out2: [rarw_payload.len]u8 = undefined;
    @memset(&out2, 0xa5);
    const wrong_options = [_]typed.Option{typed.bytesOption(1, 1, "wrong")};
    _ = readOrdinal(r, harness.ids.rar, rarw_archive[0..hp_size], 0, &out2, &wrong_options, .{});
    try harness.requireStatus(r, abi.Status.integrity_failure);
    if (std.mem.find(u8, typed.detailText(&r.fault), "wrong_password") == null) return error.RarWriteWrongPasswordMismatch;
    if (!harness.allBytesEqual(&out2, 0xa5)) return error.RarWriteWrongPasswordWroteSink;
    _ = entries;
}

fn runRarWriteRecovery(r: *Runner) anyerror!void {
    setupRar(r);
    corpus.fillTiled(r.corpus_index, &rarw_payload);
    const entry = arcEntryMethod("rr.txt", &rarw_payload, 3);
    const entries = [_]ArcEntry{entry};

    const plain_size = try rarwWrite(r, entry, &rarw_archive, &.{});
    const rr_extra = [_]typed.Option{typed.scalarOption(15, 2, 3)};
    const rr_size = try rarwWrite(r, entry, &rarw_archive, &rr_extra);
    if (rr_size <= plain_size) return error.RarRecoveryRecordMissing;
    try rarwReadBack(r, rarw_archive[0..rr_size], &rarw_payload, &.{});

    const too_much = [_]typed.Option{typed.scalarOption(15, 2, 1001)};
    try expectWriteStatus(r, harness.ids.rar, &entries, &too_much, r.output, abi.Status.invalid_call, .{});
}

pub fn runRarVolumeSet(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupRar(r);
    var stored: [16384]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &stored);
    const granularity: u64 = 4096;
    const entry = arcEntryMethod("split.bin", &stored, 0);
    const entries = [_]ArcEntry{entry};
    const gran = [_]typed.Option{typed.scalarOption(2, 15, granularity)};

    const query = queryWrite(r, harness.ids.rar, &entries, &gran, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(query.produced);
    if (total <= granularity or total > rarvs_archive.len) return error.ArchiveQueryCapacity;

    const tight = r.workspace[0 .. 64 * 1024];
    @memset(rarvs_archive[0..total], 0xa5);
    const blocked = writeArchiveRun(r, harness.ids.rar, &entries, &gran, rarvs_archive[0..total], .{}, .{ .workspace = tight });
    if (blocked.status != abi.Status.insufficient_capacity) return error.VolumeWorkspaceAccepted;
    if (blocked.fault.required == 0) return error.VolumeWorkspaceRequiredMissing;
    if (blocked.fault.available != tight.len) return error.VolumeWorkspaceAvailableMismatch;
    if (!harness.allBytesEqual(rarvs_archive[0..total], 0xa5)) return error.VolumeWorkspaceChangedOutput;

    var tail_buffers: [8][4096]u8 = undefined;
    var tail_slices: [8][]u8 = undefined;
    for (&tail_buffers, 0..) |*buffer, index| tail_slices[index] = buffer;
    const split = try splitWrite(r, harness.ids.rar, &entries, &gran, rarvs_archive[0..total], &tail_slices);

    var parts: [9][]const u8 = undefined;
    var tail_bytes: usize = 0;
    for (0..split.tails) |index| {
        parts[1 + index] = tail_slices[index];
        tail_bytes += tail_slices[index].len;
    }
    if (split.tails == 0 or total <= tail_bytes) return error.VolumeShapeMismatch;
    parts[0] = rarvs_archive[0 .. total - tail_bytes];

    const read_outcome = readParts(r, harness.ids.rar, parts[0 .. 1 + split.tails], 0, r.output);
    try harness.requireStatus(r, abi.Status.ok);
    if (read_outcome.produced != stored.len or !std.mem.eql(u8, r.output[0..stored.len], &stored)) {
        return error.VolumeReadMismatch;
    }
}

var wimvs_names: [240][40]u8 = undefined;
var wimvs_name_slices: [240][]const u8 = undefined;
var wimvs_payloads: [240][1024]u8 = undefined;
var wimvs_entries: [240]ArcEntry = undefined;
var wimvs_archive: [512 * 1024]u8 = undefined;

pub fn runWimVolumeSet(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    r.profile_id = harness.ids.wim;
    const granularity: u64 = 65536;
    for (&wimvs_payloads, 0..) |*payload, i| {
        for (payload, 0..) |*b, j| b.* = @truncate(i * 31 + j);
    }
    for (&wimvs_names, 0..) |*name, i| {
        wimvs_name_slices[i] = std.mem.print(name, "file{d:0>3}-payload-image-entry.bin", .{i}) catch unreachable;
    }
    const entry_count: usize = 240;
    for (0..entry_count) |i| {
        wimvs_entries[i] = arcEntryMethod(wimvs_name_slices[i], &wimvs_payloads[i], 0);
    }
    const entries = wimvs_entries[0..entry_count];
    const gran = [_]typed.Option{typed.scalarOption(2, 15, granularity)};

    const query = queryWrite(r, harness.ids.wim, entries, &gran, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(query.produced);
    if (total <= granularity or total > wimvs_archive.len) return error.ArchiveQueryCapacity;

    const tight = r.workspace[0 .. 320 * 1024];
    @memset(wimvs_archive[0..total], 0xa5);
    const blocked = writeArchiveRun(r, harness.ids.wim, entries, &gran, wimvs_archive[0..total], .{}, .{ .workspace = tight });
    if (blocked.status != abi.Status.insufficient_capacity) return error.VolumeWorkspaceAccepted;
    if (blocked.fault.required == 0) return error.VolumeWorkspaceRequiredMissing;
    if (blocked.fault.available != tight.len) return error.VolumeWorkspaceAvailableMismatch;
    if (!harness.allBytesEqual(wimvs_archive[0..total], 0xa5)) return error.VolumeWorkspaceChangedOutput;

    var tail_buffers: [8][65536]u8 = undefined;
    var tail_slices: [8][]u8 = undefined;
    for (&tail_buffers, 0..) |*buffer, index| tail_slices[index] = buffer;
    const split = try splitWrite(r, harness.ids.wim, entries, &gran, wimvs_archive[0..total], &tail_slices);

    var parts: [9][]const u8 = undefined;
    var tail_bytes: usize = 0;
    for (0..split.tails) |index| {
        parts[1 + index] = tail_slices[index];
        tail_bytes += tail_slices[index].len;
    }
    if (split.tails == 0 or total <= tail_bytes) return error.VolumeShapeMismatch;
    parts[0] = wimvs_archive[0 .. total - tail_bytes];

    const read_outcome = readParts(r, harness.ids.wim, parts[0 .. 1 + split.tails], 0, r.output);
    try harness.requireStatus(r, abi.Status.ok);
    if (read_outcome.produced != wimvs_payloads[0].len or !std.mem.eql(u8, r.output[0..wimvs_payloads[0].len], &wimvs_payloads[0])) {
        return error.VolumeReadMismatch;
    }
}
var xipm_names: [240][40]u8 = undefined;
var xipm_name_slices: [240][]const u8 = undefined;
var xipm_payloads: [240][64]u8 = undefined;
var xipm_entries: [240]ArcEntry = undefined;
var xipm_archive: [2 * 1024 * 1024]u8 = undefined;

pub fn runXipManifest(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    r.profile_id = harness.ids.xip;
    for (&xipm_payloads, 0..) |*payload, i| {
        for (payload, 0..) |*b, j| b.* = @truncate(i * 13 + j);
    }
    for (&xipm_names, 0..) |*name, i| {
        xipm_name_slices[i] = std.mem.print(name, "file{d:0>3}-manifest-entry.bin", .{i}) catch unreachable;
    }
    for (0..240) |i| {
        xipm_entries[i] = arcEntryMethod(xipm_name_slices[i], &xipm_payloads[i], 0);
    }
    const entries = xipm_entries[0..240];

    const write = writeArchive(r, harness.ids.xip, entries, &.{}, xipm_archive[0..], .{});
    if (write.status != abi.Status.ok) {
        std.debug.print("manifest write status {d}.\n", .{write.status});
        return error.ManifestWriteFailed;
    }
    const archive = xipm_archive[0..@intCast(write.produced)];

    const count_outcome = readCount(r, harness.ids.xip, archive, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (count_outcome.count != 240) return error.ManifestBareCountMismatch;

    var name_bufs: [240][64]u8 = undefined;
    var slots: [240]ManifestSlot = undefined;
    for (0..240) |i| slots[i].name = name_bufs[i][0..];
    const manifest = readManifest(r, harness.ids.xip, archive, &slots, &.{}, .{});
    if (manifest.status != abi.Status.ok) return error.ManifestQueryFailed;
    if (manifest.total != 240 or r.response.byte_length != 240) return error.ManifestCountMismatch;
    for (0..240) |i| {
        const want = xipm_name_slices[i];
        const meta = slots[i].meta;
        if (meta.name_length != want.len or !std.mem.eql(u8, name_bufs[i][0..want.len], want)) return error.ManifestNameMismatch;
        if (meta.size != xipm_payloads[i].len) return error.ManifestSizeMismatch;
        if (meta.uid != 0 or meta.mtime != 0) return error.ManifestScalarMismatch;
    }

    const short = readManifest(r, harness.ids.xip, archive, slots[0..10], &.{}, .{});
    if (short.status != abi.Status.insufficient_capacity) return error.ManifestShortfallAccepted;
    if (short.fault.required != 240 or short.fault.available != 10) return error.ManifestShortfallPair;
}

pub const scenarios = harness.scenarios("archive", &.{
    .{ .label = "archive rar write recovery", .run = runRarWriteRecovery, .workspace_size = 48 * 1024 * 1024, .output_size = 1024, .encoded_size = 16384 },
    .{ .label = "archive rar volume set", .run = runRarVolumeSet, .workspace_size = 16 * 1024 * 1024, .output_size = 20480, .encoded_size = 65536 },
    .{ .label = "archive rar write encrypted", .run = runRarWriteEncrypted, .workspace_size = 48 * 1024 * 1024, .output_size = 1024, .encoded_size = 16384 },
    .{ .label = "archive tar", .run = runTar, .workspace_size = 65536, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive cpio", .run = runCpio, .workspace_size = 65536, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive cpio foreign newc", .run = runLibarchiveForeign(.cpio_newc, .cpio), .workspace_size = 65536, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive cpio foreign odc", .run = runLibarchiveForeign(.cpio_odc, .cpio), .workspace_size = 65536, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive inspect metadata", .run = runInspectMetadata, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive tar volume set", .run = runTarVolumeSet, .workspace_size = 65536, .output_size = 512, .encoded_size = 8192 },
    .{ .label = "archive xar", .run = runXar, .workspace_size = 3 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive xar foreign", .run = runLibarchiveForeign(.xar, .xar), .workspace_size = 3 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive xip", .run = runXip, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 4 * 1024 * 1024 },
    .{ .label = "archive xip manifest", .run = runXipManifest, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 4 * 1024 * 1024 },
    .{ .label = "archive wim", .run = runWim, .workspace_size = 128 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive wim volume set", .run = runWimVolumeSet, .workspace_size = 8 * 1024 * 1024, .output_size = 2048, .encoded_size = 1024 * 1024 },
    .{ .label = "archive wim foreign", .run = runWimForeign, .workspace_size = 128 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive wim foreign xpress", .run = runWimForeignXpress, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive wim foreign lzx", .run = runWimForeignLzx, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive wim foreign lzms", .run = runWimForeignLzms, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive iso", .run = runIso, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .label = "archive iso tree", .run = runIsoTree, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .label = "archive iso foreign", .run = runIsoForeign, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .label = "archive apfs", .run = runApfs, .workspace_size = 4 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .label = "archive age", .run = runAge, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 16384 },
    .{ .label = "archive age interop", .run = runAgeInterop, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 16384 },
    .{ .label = "archive dwarfs", .run = runDwarfs, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .label = "archive dwarfs tree", .run = runDwarfsTree, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .label = "archive dwarfs foreign", .run = runDwarfsForeign, .workspace_size = 4 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .label = "archive dwarfs foreign lz4", .run = runDwarfsForeignLz4, .workspace_size = 4 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .label = "archive squashfs", .run = runSquashfs, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive squashfs tree", .run = runSquashfsTree, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive squashfs foreign", .run = runSquashfsForeign, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive squashfs foreign xz", .run = runSquashfsForeignComp("xz", &.{}), .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive squashfs foreign lzma", .run = runSquashfsForeignComp("lzma", &.{}), .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive squashfs foreign lzo", .run = runSquashfsForeignComp("lzo", &.{}), .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive squashfs foreign lz4", .run = runSquashfsForeignComp("lz4", &.{}), .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive squashfs foreign zstd", .run = runSquashfsForeignComp("zstd", &.{}), .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive zip", .run = runZip, .workspace_size = 65536 + 4096, .output_size = 512, .encoded_size = 4096 },
    .{ .label = "archive rar", .run = runRarArchive, .workspace_size = 12 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
}, &.{
    .{ .name = "rar", .suite = "rar", .run = runRar, .workspace_size = 65536, .output_size = 64, .encoded_size = 4096 },
    .{ .name = "rar official", .suite = "rar", .run = runRarOfficial, .workspace_size = 12 * 1024 * 1024, .output_size = 48 * 1024, .encoded_size = 1024 },
    .{ .name = "rar encrypted", .suite = "rar", .run = runRarEncrypted, .workspace_size = 32 * 1024 * 1024, .output_size = 1024, .encoded_size = 1024 },
    .{ .name = "rar encrypted provider", .suite = "rar", .run = runRarEncryptedProvider, .workspace_size = 32 * 1024 * 1024, .output_size = 1024, .encoded_size = 1024 },
    .{ .name = "rar ppm", .suite = "rar", .run = runRarPpm, .workspace_size = 176 * 1024 * 1024, .output_size = 2048, .encoded_size = 2048 },
    .{ .name = "archive apfs large omap", .run = apfsLargeOmap, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 6 * 1024 * 1024 },
    .{ .name = "archive apfs reserved kind", .run = apfsReservedKind, .workspace_size = 4 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .name = "archive dwarfs zstd payload", .run = dwarfsZstdPayload, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 8192 },
    .{ .name = "archive iso alias expansion", .run = isoAliasExpansion, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 262144 },
    .{ .name = "archive volumes depth boundary", .run = volumeDepthBoundary, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 262144 },
    .{ .name = "archive volumes depth overflow", .run = volumeDepthOverflow, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .name = "archive dwarfs consecutive reads", .run = dwarfsConsecutiveReads, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .name = "archive iso directory cycle", .run = isoDirectoryCycle, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .name = "archive volume write tree", .run = volumeTreeMatches, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .name = "archive xar malformed names", .run = xarMalformedNames, .workspace_size = 3 * 1024 * 1024, .output_size = 512, .encoded_size = 8192 },
    .{ .name = "archive xar checksum tamper", .run = xarChecksumTamper, .workspace_size = 3 * 1024 * 1024, .output_size = 512, .encoded_size = 8192 },
    .{ .name = "archive xip small callback", .run = xipSmallCallback, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 2 * 1024 * 1024 },
    .{ .name = "archive wim wrapped metadata", .run = wimWrappedMetadata, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 8192 },
    .{ .name = "archive wim blob tamper", .run = wimBlobTamper, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 8192 },
    .{ .name = "archive cpio checksum before publish", .run = cpioChecksumBeforePublish, .workspace_size = 65536, .output_size = 512, .encoded_size = 4096 },
    .{ .name = "archive xar extracted checksum before publish", .run = xarExtractedChecksumBeforePublish, .workspace_size = 3 * 1024 * 1024, .output_size = 512, .encoded_size = 8192 },
    .{ .name = "archive age count header mac", .run = ageCountHeaderMac, .workspace_size = 8 * 1024 * 1024, .output_size = 512, .encoded_size = 16384 },
    .{ .name = "archive split empty part list", .run = splitEmptyPartList, .workspace_size = 65536, .output_size = 512, .encoded_size = 4096 },
    .{ .name = "archive pkg gzip", .run = pkgGzip, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .name = "archive pkg stored", .run = pkgStored, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .name = "archive pkg xz", .run = pkgXz, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .name = "archive rar ordinal", .run = archiveRarOrdinal, .workspace_size = 16 * 1024 * 1024, .output_size = 2048, .encoded_size = 4096 },
    .{ .name = "archive zip ordinal", .run = archiveZipOrdinal, .workspace_size = 65536 + 4096, .output_size = 512, .encoded_size = 4096 },
    .{ .name = "archive read produced", .run = archiveReadProduced, .workspace_size = 4096, .output_size = 512, .encoded_size = 4096 },
    .{ .name = "archive located ordinal mismatch", .run = archiveLocatedOrdinalMismatch, .workspace_size = 4096, .output_size = 512, .encoded_size = 4096 },
});

pub fn runRarPpm(r: *Runner) anyerror!void {
    r.profile_id = harness.ids.rar;
    const count_outcome = readCount(r, harness.ids.rar, &fixtures.rar4_ppm_fixture, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (count_outcome.count != 1) return error.RarPpmEntryCountMismatch;
    const outcome = readOrdinal(r, harness.ids.rar, &fixtures.rar4_ppm_fixture, 0, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.produced != 1590) return error.RarPpmSizeMismatch;
}

const dwarfs_zstd_frame = [_]u8{
    0x28, 0xb5, 0x2f, 0xfd, 0x64, 0x00, 0x00, 0x01, 0x08, 0x00, 0x03, 0x0a,
    0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49, 0x50, 0x57, 0x5e,
    0x65, 0x6c, 0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d, 0xa4, 0xab, 0xb2,
    0xb9, 0xc0, 0xc7, 0xce, 0xd5, 0xdc, 0xe3, 0xea, 0xf1, 0xf8, 0x04, 0x0b,
    0x12, 0x19, 0x20, 0x27, 0x2e, 0x35, 0x3c, 0x43, 0x4a, 0x51, 0x58, 0x5f,
    0x66, 0x6d, 0x74, 0x7b, 0x82, 0x89, 0x90, 0x97, 0x9e, 0xa5, 0xac, 0xb3,
    0xba, 0xc1, 0xc8, 0xcf, 0xd6, 0xdd, 0xe4, 0xeb, 0xf2, 0xf9, 0x05, 0x0c,
    0x13, 0x1a, 0x21, 0x28, 0x2f, 0x36, 0x3d, 0x44, 0x4b, 0x52, 0x59, 0x60,
    0x67, 0x6e, 0x75, 0x7c, 0x83, 0x8a, 0x91, 0x98, 0x9f, 0xa6, 0xad, 0xb4,
    0xbb, 0xc2, 0xc9, 0xd0, 0xd7, 0xde, 0xe5, 0xec, 0xf3, 0xfa, 0x06, 0x0d,
    0x14, 0x1b, 0x22, 0x29, 0x30, 0x37, 0x3e, 0x45, 0x4c, 0x53, 0x5a, 0x61,
    0x68, 0x6f, 0x76, 0x7d, 0x84, 0x8b, 0x92, 0x99, 0xa0, 0xa7, 0xae, 0xb5,
    0xbc, 0xc3, 0xca, 0xd1, 0xd8, 0xdf, 0xe6, 0xed, 0xf4, 0x00, 0x07, 0x0e,
    0x15, 0x1c, 0x23, 0x2a, 0x31, 0x38, 0x3f, 0x46, 0x4d, 0x54, 0x5b, 0x62,
    0x69, 0x70, 0x77, 0x7e, 0x85, 0x8c, 0x93, 0x9a, 0xa1, 0xa8, 0xaf, 0xb6,
    0xbd, 0xc4, 0xcb, 0xd2, 0xd9, 0xe0, 0xe7, 0xee, 0xf5, 0x01, 0x08, 0x0f,
    0x16, 0x1d, 0x24, 0x2b, 0x32, 0x39, 0x40, 0x47, 0x4e, 0x55, 0x5c, 0x63,
    0x6a, 0x71, 0x78, 0x7f, 0x86, 0x8d, 0x94, 0x9b, 0xa2, 0xa9, 0xb0, 0xb7,
    0xbe, 0xc5, 0xcc, 0xd3, 0xda, 0xe1, 0xe8, 0xef, 0xf6, 0x02, 0x09, 0x10,
    0x17, 0x1e, 0x25, 0x2c, 0x33, 0x3a, 0x41, 0x48, 0x4f, 0x56, 0x5d, 0x64,
    0x6b, 0x72, 0x79, 0x80, 0x87, 0x8e, 0x95, 0x9c, 0xa3, 0xaa, 0xb1, 0xb8,
    0xbf, 0xc6, 0xcd, 0xd4, 0xdb, 0xe2, 0xe9, 0xf0, 0xf7, 0x03, 0x0a, 0x11,
    0x18, 0x1f, 0x4a, 0x15, 0x4c, 0x02,
};

fn volumeWriteArchive(r: *Runner, entries: []const ArcEntry) ![]u8 {
    const query = queryWrite(r, r.profile_id, entries, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(query.produced);
    if (total == 0 or total > r.encoded.len) return error.ArchiveQueryCapacity;
    const write = writeArchive(r, r.profile_id, entries, &.{}, r.encoded[0..total], .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (write.produced != total) return error.ArchiveWriteLengthMismatch;
    return r.encoded[0..total];
}

fn volumeQueryWrite(r: *Runner, entries: []const ArcEntry) !void {
    _ = queryWrite(r, r.profile_id, entries, &.{}, .{});
}

fn volumeCount(r: *Runner, archive: []const u8) !u64 {
    const outcome = readCount(r, r.profile_id, archive, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    return outcome.count;
}

fn volumeReadOrdinal(r: *Runner, archive: []const u8, ordinal: u64, expected: []const u8) !void {
    const outcome = readOrdinal(r, r.profile_id, archive, ordinal, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.produced != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) {
        return error.VolumeOrdinalMismatch;
    }
}

const VolumeMeta = struct { name_len: usize, size: u64 };

fn volumeMetadata(r: *Runner, profile: harness.Id, archive: []const u8, ordinal: u64, name_buf: []u8) !VolumeMeta {
    const info = readInfo(r, profile, archive, ordinal, name_buf, &.{}, .{});
    if (info.status != abi.Status.ok) return error.VolumeMetadataStatus;
    return .{ .name_len = @intCast(info.meta.name_length), .size = info.meta.size };
}

fn dwarfsConsecutiveReads(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.dwarfs);
    const entries = [_]ArcEntry{ arcEntry("sub/m1.txt", &arc_state.data1), arcEntry("sub/m2.txt", &arc_state.data2) };
    const archive = try volumeWriteArchive(r, &entries);
    if (try volumeCount(r, archive) != 2) return error.DwarfsConsecutiveCount;
    var name_buffer: [64]u8 = undefined;
    for (0..2) |_| {
        const meta = try volumeMetadata(r, harness.ids.dwarfs, archive, 0, &name_buffer);
        if (meta.name_len != "sub/m1.txt".len or !std.mem.eql(u8, name_buffer[0..meta.name_len], "sub/m1.txt")) return error.DwarfsConsecutiveName;
        if (meta.size != arc_state.data1.len) return error.DwarfsConsecutiveSize;
        try volumeReadOrdinal(r, archive, 0, &arc_state.data1);
    }
    const second_meta = try volumeMetadata(r, harness.ids.dwarfs, archive, 1, &name_buffer);
    if (second_meta.name_len != "sub/m2.txt".len or !std.mem.eql(u8, name_buffer[0..second_meta.name_len], "sub/m2.txt")) return error.DwarfsConsecutiveSecondName;
    try volumeReadOrdinal(r, archive, 1, &arc_state.data2);
}

fn isoReadBoth32(raw: []const u8) !u32 {
    const little = std.mem.readInt(u32, raw[0..4], .little);
    const big = std.mem.readInt(u32, raw[4..8], .big);
    if (little != big) return error.IsoCycleFixtureShape;
    return little;
}

fn isoWriteBoth32(raw: []u8, value: u32) void {
    std.mem.writeInt(u32, raw[0..4], value, .little);
    std.mem.writeInt(u32, raw[4..8], value, .big);
}

fn isoDirectoryCycle(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    r.profile_id = harness.ids.iso;
    const entry = arcEntry("sub/m1.txt", &arc_state.data1);
    const entries = [_]ArcEntry{entry};
    const archive = try volumeWriteArchive(r, &entries);
    if (archive.len < 32 * 2048) return error.IsoCycleFixtureShape;
    const pvd = archive[16 * 2048 ..][0..2048];
    if (!std.mem.eql(u8, pvd[1..6], "CD001") or pvd[0] != 1) return error.IsoCycleFixtureShape;
    const root_record = pvd[156..190];
    if (root_record[0] != 34) return error.IsoCycleFixtureShape;
    const root_extent = try isoReadBoth32(root_record[2..10]);
    const root_size = try isoReadBoth32(root_record[10..18]);
    const root_at = @as(usize, root_extent) * 2048;
    if (root_at + root_size > archive.len) return error.IsoCycleFixtureShape;
    const root_dir = archive[root_at..][0..root_size];
    var position: usize = 0;
    var patched = false;
    while (position + 34 <= root_dir.len) {
        const length: usize = root_dir[position];
        if (length == 0) break;
        if (position + length > root_dir.len) return error.IsoCycleFixtureShape;
        const record = root_dir[position..][0..length];
        const name_len: usize = record[32];
        if (name_len == "sub".len and 33 + name_len <= length and std.mem.eql(u8, record[33..][0..name_len], "sub")) {
            isoWriteBoth32(record[2..10], root_extent);
            isoWriteBoth32(record[10..18], root_size);
            patched = true;
            break;
        }
        position += length;
    }
    if (!patched) return error.IsoCycleRecordMissing;
    @memset(r.output, 0xa5);
    _ = readCount(r, harness.ids.iso, archive, &.{}, .{});
    try harness.requireStatus(r, abi.Status.invalid_data);
    if (!harness.allBytesEqual(r.output, 0xa5)) return error.IsoCycleOutputChanged;
}
fn volumeTreeMatches(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    const names = [_][]const u8{ "b/x.txt", "a/z.txt", "b/y.txt", "a.txt" };
    const payloads = [_][]const u8{ &arc_state.data1, &arc_state.data2, &arc_state.data1, &arc_state.data2 };
    const wim_names = [_][]const u8{ "a", "a/z.txt", "a.txt", "b", "b/x.txt", "b/y.txt" };
    const squashfs_names = [_][]const u8{ "a/z.txt", "a.txt", "b/x.txt", "b/y.txt" };
    var entries: [4]ArcEntry = undefined;
    for (0..4) |index| entries[index] = arcEntry(names[index], payloads[index]);
    var name_buffer: [64]u8 = undefined;

    setupArchive(r, harness.ids.wim);
    const wim_archive = try volumeWriteArchive(r, &entries);
    if (try volumeCount(r, wim_archive) != wim_names.len) return error.WimTreeCountMismatch;
    for (wim_names, 0..) |expected, ordinal| {
        const meta = try volumeMetadata(r, harness.ids.wim, wim_archive, ordinal, &name_buffer);
        if (meta.name_len != expected.len or !std.mem.eql(u8, name_buffer[0..meta.name_len], expected)) return error.WimTreeOrderMismatch;
    }

    setupArchive(r, harness.ids.squashfs);
    const squashfs_archive = try volumeWriteArchive(r, &entries);
    if (try volumeCount(r, squashfs_archive) != squashfs_names.len) return error.SquashfsTreeCountMismatch;
    for (squashfs_names, 0..) |expected, ordinal| {
        const meta = try volumeMetadata(r, harness.ids.squashfs, squashfs_archive, ordinal, &name_buffer);
        if (meta.name_len != expected.len or !std.mem.eql(u8, name_buffer[0..meta.name_len], expected)) return error.SquashfsTreeOrderMismatch;
    }
}
fn volumeDepthName(buffer: []u8, directories: usize) []const u8 {
    var position: usize = 0;
    for (0..directories) |_| {
        if (position != 0) {
            buffer[position] = '/';
            position += 1;
        }
        buffer[position] = 'a';
        position += 1;
    }
    if (position != 0) {
        buffer[position] = '/';
        position += 1;
    }
    buffer[position] = 'x';
    return buffer[0 .. position + 1];
}

fn volumeDepthBoundary(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    var name_buffer: [256]u8 = undefined;
    const deep = volumeDepthName(&name_buffer, 64);
    const data = [_]u8{'x'};
    for ([_]harness.Id{ harness.ids.apfs, harness.ids.dwarfs, harness.ids.iso, harness.ids.squashfs }) |profile| {
        r.profile_id = profile;
        const entries = [_]ArcEntry{arcEntry(deep, &data)};
        const archive = try volumeWriteArchive(r, &entries);
        const expected_count: u64 = if (harness.isIdEqual(profile, harness.ids.iso)) 65 else 1;
        if (try volumeCount(r, archive) != expected_count) return error.VolumeDepthCountMismatch;
        const file_ordinal: u64 = if (harness.isIdEqual(profile, harness.ids.iso)) 64 else 0;
        try volumeReadOrdinal(r, archive, file_ordinal, &data);
    }
}
fn volumeDepthOverflow(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    var name_buffer: [256]u8 = undefined;
    const deep = volumeDepthName(&name_buffer, 65);
    const data = [_]u8{'x'};
    for ([_]harness.Id{ harness.ids.apfs, harness.ids.dwarfs, harness.ids.iso, harness.ids.squashfs }) |profile| {
        r.profile_id = profile;
        const entries = [_]ArcEntry{arcEntry(deep, &data)};
        try volumeQueryWrite(r, &entries);
        if (r.status != abi.Status.unsupported) return error.VolumeDepthOverflowAccepted;
    }
}
fn apfsLargeOmap(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    const count: usize = 110;
    const levels: usize = 10;
    const name_len: usize = levels * 256 + 4;
    r.profile_id = harness.ids.apfs;
    const names = try r.gpa.alloc([name_len]u8, count);
    defer r.gpa.free(names);
    const entries = try r.gpa.alloc(ArcEntry, count);
    defer r.gpa.free(entries);
    const payload = [_]u8{0x5a};
    for (0..count) |index| {
        const buffer = &names[index];
        var position: usize = 0;
        for (0..levels) |level| {
            if (position != 0) {
                buffer[position] = '/';
                position += 1;
            }
            const part = buffer[position..][0..255];
            @memset(part, 'x');
            part[0] = @intCast('a' + (index % 26));
            part[1] = @intCast('a' + ((index / 26) % 26));
            part[2] = @intCast('0' + (level % 10));
            part[3] = @intCast('0' + ((index + level) % 10));
            position += 255;
        }
        buffer[position] = '/';
        position += 1;
        @memcpy(buffer[position..][0..4], "leaf");
        position += 4;
        entries[index] = arcEntry(buffer[0..position], &payload);
    }
    const archive = try volumeWriteArchive(r, entries);
    if (try volumeCount(r, archive) != count) return error.ApfsLargeCountMismatch;
    try volumeReadOrdinal(r, archive, 0, &payload);
    try volumeReadOrdinal(r, archive, count - 1, &payload);
}
fn apfsReservedKind(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    r.profile_id = harness.ids.apfs;
    const payload = [_]u8{'p'};
    const entry = arcEntry("f", &payload);
    const entries = [_]ArcEntry{entry};
    const archive = try volumeWriteArchive(r, &entries);
    if (archive.len < 4 * 4096 + 32) return error.ApfsFixtureShape;
    const kind_at = 3 * 4096 + 24;
    const saved = std.mem.readInt(u32, archive[kind_at..][0..4], .little);
    std.mem.writeInt(u32, archive[kind_at..][0..4], saved | 0x00010000, .little);
    defer std.mem.writeInt(u32, archive[kind_at..][0..4], saved, .little);
    _ = readCount(r, harness.ids.apfs, archive, &.{}, .{});
    if (r.status != abi.Status.invalid_data) return error.ApfsReservedKindAccepted;
}
fn dwarfsZstdFixture(source: []const u8, out: []u8, trailing: bool) ![]const u8 {
    if (source.len < 128) return error.DwarfsFixtureSource;
    const old_data_len: usize = @intCast(std.mem.readInt(u64, source[56..64], .little));
    const rest_at = std.math.add(usize, 64, old_data_len) catch return error.DwarfsFixtureSource;
    if (rest_at > source.len) return error.DwarfsFixtureSource;
    const extra: usize = if (trailing) 4 else 0;
    const data_len = dwarfs_zstd_frame.len + extra;
    const rest_len = source.len - rest_at;
    if (64 + data_len + rest_len > out.len) return error.DwarfsFixtureCapacity;
    @memcpy(out[0..64], source[0..64]);
    std.mem.writeInt(u16, out[54..56], 2, .little);
    std.mem.writeInt(u64, out[56..64], @intCast(data_len), .little);
    @memcpy(out[64..][0..dwarfs_zstd_frame.len], &dwarfs_zstd_frame);
    if (trailing) @memset(out[64 + dwarfs_zstd_frame.len ..][0..4], 0);
    const payload_at = out[64..][0..data_len];
    var xxh = std.hash.XxHash3.init(0);
    xxh.update(out[48..64]);
    xxh.update(payload_at);
    std.mem.writeInt(u64, out[40..48], xxh.final(), .little);
    var sha = std.crypto.hash.sha2.Sha512_256.init(.{});
    sha.update(out[40..64]);
    sha.update(payload_at);
    var digest: [32]u8 = undefined;
    sha.final(&digest);
    @memcpy(out[8..40], &digest);
    @memcpy(out[64 + data_len ..][0..rest_len], source[rest_at..][0..rest_len]);
    return out[0 .. 64 + data_len + rest_len];
}

fn dwarfsZstdPayload(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    r.profile_id = harness.ids.dwarfs;
    var payload: [256]u8 = undefined;
    for (&payload, 0..) |*slot, index| slot.* = @intCast((index * 7 + 3) % 251);
    const entry = arcEntry("p.bin", &payload);
    const entries = [_]ArcEntry{entry};
    const source = try volumeWriteArchive(r, &entries);
    var valid_storage: [4096]u8 = undefined;
    const valid = try dwarfsZstdFixture(source, &valid_storage, false);
    if (try volumeCount(r, valid) != 1) return error.DwarfsZstdCountMismatch;
    try volumeReadOrdinal(r, valid, 0, &payload);
    var trailing_storage: [4096]u8 = undefined;
    const trailing = try dwarfsZstdFixture(source, &trailing_storage, true);
    try expectReadStatus(r, harness.ids.dwarfs, trailing, 0, r.output, &.{}, abi.Status.invalid_data, .{});
}
fn isoAliasExpansion(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    r.profile_id = harness.ids.iso;
    var name_storage: [18][64]u8 = undefined;
    var entries: [18]ArcEntry = undefined;
    const payload = [_]u8{'x'};
    for (0..18) |index| {
        var length: usize = 0;
        if (index == 0) {
            @memcpy(name_storage[0][0..4], "file");
            length = 4;
        } else {
            const level = index - 1;
            for (0..level + 1) |slot| {
                name_storage[index][length] = @intCast('a' + slot);
                length += 1;
                if (slot != level) {
                    name_storage[index][length] = '/';
                    length += 1;
                }
            }
            name_storage[index][length] = '/';
            length += 1;
            @memcpy(name_storage[index][length..][0..4], "file");
            length += 4;
        }
        entries[index] = arcEntry(name_storage[index][0..length], &payload);
    }
    const archive = try volumeWriteArchive(r, &entries);
    if (archive.len < 38 * 2048) return error.IsoAliasFixtureShape;
    for (0..17) |level| {
        const sector_at = (20 + level) * 2048;
        const sector = archive[sector_at..][0..2048];
        var position: usize = 0;
        var found = false;
        while (position + 34 <= sector.len) {
            const record_len: usize = sector[position];
            if (record_len == 0) break;
            if (position + record_len > sector.len) break;
            const name_len: usize = sector[position + 32];
            if (position + 33 + name_len <= sector.len) {
                const stored_name = sector[position + 33 ..][0..name_len];
                if (std.mem.startsWith(u8, stored_name, "file")) {
                    const target: u32 = @intCast(21 + level);
                    sector[position + 25] |= 1 << 1;
                    std.mem.writeInt(u32, sector[position + 2 ..][0..4], target, .little);
                    std.mem.writeInt(u32, sector[position + 6 ..][0..4], target, .big);
                    std.mem.writeInt(u32, sector[position + 10 ..][0..4], 2048, .little);
                    std.mem.writeInt(u32, sector[position + 14 ..][0..4], 2048, .big);
                    found = true;
                    break;
                }
            }
            position += record_len;
        }
        if (!found) return error.IsoAliasRecordMissing;
    }
    _ = readCount(r, harness.ids.iso, archive, &.{}, .{});
    if (r.status != abi.Status.invalid_data) return error.IsoAliasExpansionAccepted;
}
const pkg_stored_fixture = [_]u8{
    0x78, 0x61, 0x72, 0x21, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x5d,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x52, 0x00, 0x00, 0x00, 0x01, 0x78, 0x01, 0x01, 0x52,
    0x02, 0xad, 0xfd, 0x3c, 0x3f, 0x78, 0x6d, 0x6c, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e,
    0x3d, 0x22, 0x31, 0x2e, 0x30, 0x22, 0x20, 0x65, 0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x3d,
    0x22, 0x55, 0x54, 0x46, 0x2d, 0x38, 0x22, 0x3f, 0x3e, 0x0a, 0x3c, 0x78, 0x61, 0x72, 0x3e, 0x0a,
    0x20, 0x3c, 0x74, 0x6f, 0x63, 0x3e, 0x0a, 0x20, 0x20, 0x3c, 0x63, 0x68, 0x65, 0x63, 0x6b, 0x73,
    0x75, 0x6d, 0x20, 0x73, 0x74, 0x79, 0x6c, 0x65, 0x3d, 0x22, 0x73, 0x68, 0x61, 0x31, 0x22, 0x3e,
    0x0a, 0x20, 0x20, 0x20, 0x3c, 0x6f, 0x66, 0x66, 0x73, 0x65, 0x74, 0x3e, 0x30, 0x3c, 0x2f, 0x6f,
    0x66, 0x66, 0x73, 0x65, 0x74, 0x3e, 0x0a, 0x20, 0x20, 0x20, 0x3c, 0x73, 0x69, 0x7a, 0x65, 0x3e,
    0x32, 0x30, 0x3c, 0x2f, 0x73, 0x69, 0x7a, 0x65, 0x3e, 0x0a, 0x20, 0x20, 0x3c, 0x2f, 0x63, 0x68,
    0x65, 0x63, 0x6b, 0x73, 0x75, 0x6d, 0x3e, 0x0a, 0x3c, 0x66, 0x69, 0x6c, 0x65, 0x20, 0x69, 0x64,
    0x3d, 0x22, 0x31, 0x22, 0x3e, 0x0a, 0x3c, 0x6e, 0x61, 0x6d, 0x65, 0x3e, 0x50, 0x61, 0x79, 0x6c,
    0x6f, 0x61, 0x64, 0x3c, 0x2f, 0x6e, 0x61, 0x6d, 0x65, 0x3e, 0x0a, 0x3c, 0x74, 0x79, 0x70, 0x65,
    0x3e, 0x66, 0x69, 0x6c, 0x65, 0x3c, 0x2f, 0x74, 0x79, 0x70, 0x65, 0x3e, 0x0a, 0x3c, 0x6d, 0x6f,
    0x64, 0x65, 0x3e, 0x36, 0x34, 0x34, 0x3c, 0x2f, 0x6d, 0x6f, 0x64, 0x65, 0x3e, 0x0a, 0x3c, 0x75,
    0x69, 0x64, 0x3e, 0x30, 0x3c, 0x2f, 0x75, 0x69, 0x64, 0x3e, 0x0a, 0x3c, 0x67, 0x69, 0x64, 0x3e,
    0x30, 0x3c, 0x2f, 0x67, 0x69, 0x64, 0x3e, 0x0a, 0x3c, 0x6d, 0x74, 0x69, 0x6d, 0x65, 0x3e, 0x31,
    0x39, 0x37, 0x30, 0x2d, 0x30, 0x31, 0x2d, 0x30, 0x31, 0x54, 0x30, 0x30, 0x3a, 0x30, 0x30, 0x3a,
    0x30, 0x30, 0x5a, 0x3c, 0x2f, 0x6d, 0x74, 0x69, 0x6d, 0x65, 0x3e, 0x0a, 0x3c, 0x64, 0x61, 0x74,
    0x61, 0x3e, 0x0a, 0x3c, 0x65, 0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x20, 0x73, 0x74, 0x79,
    0x6c, 0x65, 0x3d, 0x22, 0x61, 0x70, 0x70, 0x6c, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f,
    0x6f, 0x63, 0x74, 0x65, 0x74, 0x2d, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x22, 0x2f, 0x3e, 0x0a,
    0x3c, 0x6f, 0x66, 0x66, 0x73, 0x65, 0x74, 0x3e, 0x32, 0x30, 0x3c, 0x2f, 0x6f, 0x66, 0x66, 0x73,
    0x65, 0x74, 0x3e, 0x0a, 0x3c, 0x6c, 0x65, 0x6e, 0x67, 0x74, 0x68, 0x3e, 0x35, 0x31, 0x32, 0x3c,
    0x2f, 0x6c, 0x65, 0x6e, 0x67, 0x74, 0x68, 0x3e, 0x0a, 0x3c, 0x73, 0x69, 0x7a, 0x65, 0x3e, 0x35,
    0x31, 0x32, 0x3c, 0x2f, 0x73, 0x69, 0x7a, 0x65, 0x3e, 0x0a, 0x3c, 0x61, 0x72, 0x63, 0x68, 0x69,
    0x76, 0x65, 0x64, 0x2d, 0x63, 0x68, 0x65, 0x63, 0x6b, 0x73, 0x75, 0x6d, 0x20, 0x73, 0x74, 0x79,
    0x6c, 0x65, 0x3d, 0x22, 0x73, 0x68, 0x61, 0x31, 0x22, 0x3e, 0x33, 0x63, 0x66, 0x37, 0x65, 0x62,
    0x37, 0x32, 0x39, 0x38, 0x31, 0x39, 0x61, 0x35, 0x37, 0x66, 0x38, 0x31, 0x32, 0x35, 0x33, 0x63,
    0x30, 0x38, 0x31, 0x38, 0x35, 0x39, 0x30, 0x34, 0x39, 0x66, 0x34, 0x63, 0x38, 0x32, 0x65, 0x65,
    0x34, 0x32, 0x3c, 0x2f, 0x61, 0x72, 0x63, 0x68, 0x69, 0x76, 0x65, 0x64, 0x2d, 0x63, 0x68, 0x65,
    0x63, 0x6b, 0x73, 0x75, 0x6d, 0x3e, 0x0a, 0x3c, 0x65, 0x78, 0x74, 0x72, 0x61, 0x63, 0x74, 0x65,
    0x64, 0x2d, 0x63, 0x68, 0x65, 0x63, 0x6b, 0x73, 0x75, 0x6d, 0x20, 0x73, 0x74, 0x79, 0x6c, 0x65,
    0x3d, 0x22, 0x73, 0x68, 0x61, 0x31, 0x22, 0x3e, 0x33, 0x63, 0x66, 0x37, 0x65, 0x62, 0x37, 0x32,
    0x39, 0x38, 0x31, 0x39, 0x61, 0x35, 0x37, 0x66, 0x38, 0x31, 0x32, 0x35, 0x33, 0x63, 0x30, 0x38,
    0x31, 0x38, 0x35, 0x39, 0x30, 0x34, 0x39, 0x66, 0x34, 0x63, 0x38, 0x32, 0x65, 0x65, 0x34, 0x32,
    0x3c, 0x2f, 0x65, 0x78, 0x74, 0x72, 0x61, 0x63, 0x74, 0x65, 0x64, 0x2d, 0x63, 0x68, 0x65, 0x63,
    0x6b, 0x73, 0x75, 0x6d, 0x3e, 0x0a, 0x3c, 0x2f, 0x64, 0x61, 0x74, 0x61, 0x3e, 0x0a, 0x3c, 0x2f,
    0x66, 0x69, 0x6c, 0x65, 0x3e, 0x0a, 0x20, 0x3c, 0x2f, 0x74, 0x6f, 0x63, 0x3e, 0x0a, 0x3c, 0x2f,
    0x78, 0x61, 0x72, 0x3e, 0x0a, 0xfb, 0x48, 0xb9, 0x44, 0x02, 0x0b, 0xf9, 0x2c, 0xfa, 0x13, 0x66,
    0x3b, 0x5d, 0x2a, 0x6a, 0x49, 0x86, 0x53, 0x97, 0x07, 0x21, 0x05, 0xc3, 0x5c, 0x30, 0x37, 0x30,
    0x37, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x38,
    0x31, 0x61, 0x34, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x6d, 0x31, 0x2e, 0x74, 0x78,
    0x74, 0x00, 0x00, 0x00, 0x00, 0x01, 0x06, 0x0b, 0x10, 0x15, 0x1a, 0x1f, 0x24, 0x29, 0x2e, 0x33,
    0x38, 0x3d, 0x42, 0x47, 0x4c, 0x51, 0x56, 0x5b, 0x60, 0x65, 0x6a, 0x6f, 0x74, 0x79, 0x7e, 0x83,
    0x88, 0x8d, 0x92, 0x97, 0x9c, 0x30, 0x37, 0x30, 0x37, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x32, 0x30, 0x30, 0x30, 0x30, 0x38, 0x31, 0x61, 0x34, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x6d, 0x32, 0x2e, 0x74, 0x78, 0x74, 0x00, 0x00, 0x00, 0x00, 0x07, 0x12, 0x1d,
    0x28, 0x33, 0x3e, 0x49, 0x54, 0x5f, 0x6a, 0x75, 0x80, 0x8b, 0x96, 0xa1, 0xac, 0x30, 0x37, 0x30,
    0x37, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x62, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x54, 0x52, 0x41, 0x49, 0x4c,
    0x45, 0x52, 0x21, 0x21, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

const pkg_xz_fixture = [_]u8{
    0x78, 0x61, 0x72, 0x21, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x5d,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x52, 0x00, 0x00, 0x00, 0x01, 0x78, 0x01, 0x01, 0x52,
    0x02, 0xad, 0xfd, 0x3c, 0x3f, 0x78, 0x6d, 0x6c, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e,
    0x3d, 0x22, 0x31, 0x2e, 0x30, 0x22, 0x20, 0x65, 0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x3d,
    0x22, 0x55, 0x54, 0x46, 0x2d, 0x38, 0x22, 0x3f, 0x3e, 0x0a, 0x3c, 0x78, 0x61, 0x72, 0x3e, 0x0a,
    0x20, 0x3c, 0x74, 0x6f, 0x63, 0x3e, 0x0a, 0x20, 0x20, 0x3c, 0x63, 0x68, 0x65, 0x63, 0x6b, 0x73,
    0x75, 0x6d, 0x20, 0x73, 0x74, 0x79, 0x6c, 0x65, 0x3d, 0x22, 0x73, 0x68, 0x61, 0x31, 0x22, 0x3e,
    0x0a, 0x20, 0x20, 0x20, 0x3c, 0x6f, 0x66, 0x66, 0x73, 0x65, 0x74, 0x3e, 0x30, 0x3c, 0x2f, 0x6f,
    0x66, 0x66, 0x73, 0x65, 0x74, 0x3e, 0x0a, 0x20, 0x20, 0x20, 0x3c, 0x73, 0x69, 0x7a, 0x65, 0x3e,
    0x32, 0x30, 0x3c, 0x2f, 0x73, 0x69, 0x7a, 0x65, 0x3e, 0x0a, 0x20, 0x20, 0x3c, 0x2f, 0x63, 0x68,
    0x65, 0x63, 0x6b, 0x73, 0x75, 0x6d, 0x3e, 0x0a, 0x3c, 0x66, 0x69, 0x6c, 0x65, 0x20, 0x69, 0x64,
    0x3d, 0x22, 0x31, 0x22, 0x3e, 0x0a, 0x3c, 0x6e, 0x61, 0x6d, 0x65, 0x3e, 0x50, 0x61, 0x79, 0x6c,
    0x6f, 0x61, 0x64, 0x3c, 0x2f, 0x6e, 0x61, 0x6d, 0x65, 0x3e, 0x0a, 0x3c, 0x74, 0x79, 0x70, 0x65,
    0x3e, 0x66, 0x69, 0x6c, 0x65, 0x3c, 0x2f, 0x74, 0x79, 0x70, 0x65, 0x3e, 0x0a, 0x3c, 0x6d, 0x6f,
    0x64, 0x65, 0x3e, 0x36, 0x34, 0x34, 0x3c, 0x2f, 0x6d, 0x6f, 0x64, 0x65, 0x3e, 0x0a, 0x3c, 0x75,
    0x69, 0x64, 0x3e, 0x30, 0x3c, 0x2f, 0x75, 0x69, 0x64, 0x3e, 0x0a, 0x3c, 0x67, 0x69, 0x64, 0x3e,
    0x30, 0x3c, 0x2f, 0x67, 0x69, 0x64, 0x3e, 0x0a, 0x3c, 0x6d, 0x74, 0x69, 0x6d, 0x65, 0x3e, 0x31,
    0x39, 0x37, 0x30, 0x2d, 0x30, 0x31, 0x2d, 0x30, 0x31, 0x54, 0x30, 0x30, 0x3a, 0x30, 0x30, 0x3a,
    0x30, 0x30, 0x5a, 0x3c, 0x2f, 0x6d, 0x74, 0x69, 0x6d, 0x65, 0x3e, 0x0a, 0x3c, 0x64, 0x61, 0x74,
    0x61, 0x3e, 0x0a, 0x3c, 0x65, 0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x20, 0x73, 0x74, 0x79,
    0x6c, 0x65, 0x3d, 0x22, 0x61, 0x70, 0x70, 0x6c, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f,
    0x6f, 0x63, 0x74, 0x65, 0x74, 0x2d, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x22, 0x2f, 0x3e, 0x0a,
    0x3c, 0x6f, 0x66, 0x66, 0x73, 0x65, 0x74, 0x3e, 0x32, 0x30, 0x3c, 0x2f, 0x6f, 0x66, 0x66, 0x73,
    0x65, 0x74, 0x3e, 0x0a, 0x3c, 0x6c, 0x65, 0x6e, 0x67, 0x74, 0x68, 0x3e, 0x31, 0x38, 0x30, 0x3c,
    0x2f, 0x6c, 0x65, 0x6e, 0x67, 0x74, 0x68, 0x3e, 0x0a, 0x3c, 0x73, 0x69, 0x7a, 0x65, 0x3e, 0x31,
    0x38, 0x30, 0x3c, 0x2f, 0x73, 0x69, 0x7a, 0x65, 0x3e, 0x0a, 0x3c, 0x61, 0x72, 0x63, 0x68, 0x69,
    0x76, 0x65, 0x64, 0x2d, 0x63, 0x68, 0x65, 0x63, 0x6b, 0x73, 0x75, 0x6d, 0x20, 0x73, 0x74, 0x79,
    0x6c, 0x65, 0x3d, 0x22, 0x73, 0x68, 0x61, 0x31, 0x22, 0x3e, 0x31, 0x61, 0x30, 0x30, 0x61, 0x31,
    0x61, 0x30, 0x31, 0x30, 0x62, 0x32, 0x32, 0x39, 0x38, 0x62, 0x64, 0x39, 0x37, 0x63, 0x61, 0x37,
    0x63, 0x34, 0x35, 0x34, 0x64, 0x36, 0x33, 0x39, 0x61, 0x37, 0x32, 0x30, 0x37, 0x62, 0x33, 0x30,
    0x35, 0x61, 0x3c, 0x2f, 0x61, 0x72, 0x63, 0x68, 0x69, 0x76, 0x65, 0x64, 0x2d, 0x63, 0x68, 0x65,
    0x63, 0x6b, 0x73, 0x75, 0x6d, 0x3e, 0x0a, 0x3c, 0x65, 0x78, 0x74, 0x72, 0x61, 0x63, 0x74, 0x65,
    0x64, 0x2d, 0x63, 0x68, 0x65, 0x63, 0x6b, 0x73, 0x75, 0x6d, 0x20, 0x73, 0x74, 0x79, 0x6c, 0x65,
    0x3d, 0x22, 0x73, 0x68, 0x61, 0x31, 0x22, 0x3e, 0x31, 0x61, 0x30, 0x30, 0x61, 0x31, 0x61, 0x30,
    0x31, 0x30, 0x62, 0x32, 0x32, 0x39, 0x38, 0x62, 0x64, 0x39, 0x37, 0x63, 0x61, 0x37, 0x63, 0x34,
    0x35, 0x34, 0x64, 0x36, 0x33, 0x39, 0x61, 0x37, 0x32, 0x30, 0x37, 0x62, 0x33, 0x30, 0x35, 0x61,
    0x3c, 0x2f, 0x65, 0x78, 0x74, 0x72, 0x61, 0x63, 0x74, 0x65, 0x64, 0x2d, 0x63, 0x68, 0x65, 0x63,
    0x6b, 0x73, 0x75, 0x6d, 0x3e, 0x0a, 0x3c, 0x2f, 0x64, 0x61, 0x74, 0x61, 0x3e, 0x0a, 0x3c, 0x2f,
    0x66, 0x69, 0x6c, 0x65, 0x3e, 0x0a, 0x20, 0x3c, 0x2f, 0x74, 0x6f, 0x63, 0x3e, 0x0a, 0x3c, 0x2f,
    0x78, 0x61, 0x72, 0x3e, 0x0a, 0x1a, 0xee, 0xb9, 0x92, 0x60, 0xb1, 0x3c, 0x97, 0xd0, 0xa1, 0xac,
    0xd5, 0x23, 0x25, 0x53, 0xa0, 0xa8, 0x64, 0x9a, 0xba, 0x4a, 0xcd, 0x9c, 0xaf, 0xfd, 0x37, 0x7a,
    0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46, 0x02, 0x80, 0x80, 0x04, 0x21, 0x01, 0x10,
    0x00, 0xc3, 0x30, 0xaf, 0x17, 0xe0, 0x01, 0xff, 0x00, 0x74, 0x5d, 0x00, 0x18, 0x0d, 0xdd, 0x04,
    0x63, 0x9c, 0x72, 0x1b, 0x76, 0xa1, 0xc0, 0x28, 0xf1, 0x74, 0x6e, 0xb8, 0x25, 0xb2, 0x73, 0xe9,
    0x3e, 0x18, 0x8d, 0x31, 0xa5, 0x65, 0x87, 0xc0, 0xa8, 0xe8, 0x33, 0x19, 0xd6, 0x5b, 0x87, 0x63,
    0xab, 0x19, 0x65, 0x4f, 0xae, 0xec, 0xc2, 0x86, 0xcc, 0xb8, 0x0d, 0xce, 0x18, 0x6f, 0x4e, 0x8e,
    0x59, 0xaf, 0x30, 0x7b, 0xcb, 0xc1, 0x01, 0x84, 0x8e, 0x47, 0xd0, 0xfe, 0xb5, 0xcb, 0xc0, 0x25,
    0x15, 0xa3, 0x02, 0x18, 0xff, 0xde, 0xab, 0xec, 0xec, 0xba, 0xaa, 0xc3, 0xcf, 0xdf, 0x1f, 0x31,
    0x81, 0x98, 0xd0, 0x9d, 0x37, 0x66, 0x74, 0x59, 0xf6, 0x21, 0x49, 0x5d, 0x07, 0xa5, 0x79, 0x02,
    0x6a, 0xb2, 0xac, 0x92, 0x3d, 0xa7, 0x49, 0x0a, 0x9d, 0xd5, 0xc3, 0x15, 0x9e, 0x4a, 0xdb, 0xcc,
    0x00, 0xbd, 0x05, 0x11, 0xbc, 0x4e, 0xe4, 0x13, 0x18, 0x00, 0x01, 0x90, 0x01, 0x80, 0x04, 0x00,
    0x00, 0xc9, 0xf5, 0x03, 0x09, 0xb1, 0xc4, 0x67, 0xfb, 0x02, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59,
    0x5a,
};

fn pkgFixtureRead(r: *Runner, fixture: []const u8) !void {
    var payload1: [32]u8 = undefined;
    for (&payload1, 0..) |*byte, index| byte.* = @intCast((index * 5 + 1) % 251);
    var payload2: [16]u8 = undefined;
    for (&payload2, 0..) |*byte, index| byte.* = @intCast((index * 11 + 7) % 251);
    setupArchive(r, pkgProfile());
    if (try volumeCount(r, fixture) != 2) return error.PkgFixtureCountMismatch;
    try volumeReadOrdinal(r, fixture, 0, &payload1);
    try volumeReadOrdinal(r, fixture, 1, &payload2);
}

fn pkgStored(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    try pkgFixtureRead(r, &pkg_stored_fixture);
}

fn pkgXz(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    try pkgFixtureRead(r, &pkg_xz_fixture);
}

fn pkgProfile() harness.Id {
    return harness.ids.pkg;
}

fn xarAdler32(bytes: []const u8) u32 {
    var a: u32 = 1;
    var b: u32 = 0;
    for (bytes) |byte| {
        a = (a + byte) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}

fn xarRefreshToc(archive: []u8) !void {
    if (archive.len < 28) return error.XarFixtureShape;
    const toc_compressed: usize = @intCast(std.mem.readInt(u64, archive[8..16], .big));
    const xml_len: usize = @intCast(std.mem.readInt(u64, archive[16..24], .big));
    if (28 + toc_compressed + 20 > archive.len) return error.XarFixtureShape;
    const toc = archive[28..][0..toc_compressed];
    const xml_at = std.mem.find(u8, toc, "<?xml") orelse return error.XarFixtureToc;
    if (xml_at + xml_len + 4 != toc_compressed) return error.XarFixtureTocShape;
    const adler = xarAdler32(toc[xml_at..][0..xml_len]);
    std.mem.writeInt(u32, toc[toc_compressed - 4 ..][0..4], adler, .big);
    var digest: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(toc, &digest, .{});
    @memcpy(archive[28 + toc_compressed ..][0..20], &digest);
}

fn xarMalformedNames(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.xar);
    const mutations = [_][]const u8{ "m\n.txt", "m\xff.txt", "m&#9;t" };
    for (mutations) |replacement| {
        var entry_storage: [2]ArcEntry = undefined;
        const entries = arcDefaultEntries(&entry_storage);
        const archive = try volumeWriteArchive(r, entries);
        const name_at = std.mem.find(u8, archive, "m1.txt") orelse return error.XarFixtureName;
        if (name_at + replacement.len > archive.len) return error.XarFixtureName;
        @memcpy(archive[name_at..][0..replacement.len], replacement);
        try xarRefreshToc(archive);
        _ = readCount(r, harness.ids.xar, archive, &.{}, .{});
        if (r.status != abi.Status.invalid_data) return error.XarMalformedNameAccepted;
        try expectReadStatus(r, harness.ids.xar, archive, 0, r.output, &.{}, abi.Status.invalid_data, .{});
    }
}

fn xarChecksumTamper(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.xar);
    const payload = [_]u8{ 0x9b, 0x27, 0xe1, 0x44, 0x5c, 0x83, 0x10, 0xf2, 0x6d, 0xa8, 0x3e, 0x71, 0xc5, 0x0b, 0x96, 0x52, 0x38, 0xdf, 0x67, 0x1c, 0xb4, 0x7a, 0x05, 0xe9, 0x43, 0x8f, 0x2a, 0xd6, 0x7c, 0x11, 0x58, 0xfe };
    const entry = arcEntry("m1.txt", &payload);
    const entries = [_]ArcEntry{entry};
    const archive = try volumeWriteArchive(r, &entries);
    const payload_at = std.mem.find(u8, archive, &payload) orelse return error.XarFixturePayload;
    archive[payload_at + 5] ^= 0x5a;
    if (try volumeCount(r, archive) != 1) return error.XarTamperCountMismatch;
    try expectReadStatus(r, harness.ids.xar, archive, 0, r.output, &.{}, abi.Status.integrity_failure, .{});
}

fn putHex32(dst: []u8, value: u32) void {
    const digits = "0123456789abcdef";
    var rest = value;
    var index = dst.len;
    while (index > 0) {
        index -= 1;
        dst[index] = digits[@intCast(rest & 0xf)];
        rest >>= 4;
    }
}

fn sha1Hex40(dst: *[40]u8, data: []const u8) void {
    var digest: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(data, &digest, .{});
    const digits = "0123456789abcdef";
    for (digest, 0..) |byte, index| {
        dst[index * 2] = digits[byte >> 4];
        dst[index * 2 + 1] = digits[byte & 0xf];
    }
}

fn cpioChecksumBeforePublish(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.cpio);
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    const archive = try volumeWriteArchive(r, entries);
    const payload_at = std.mem.find(u8, archive, &arc_state.data1) orelse return error.CpioFixturePayload;
    @memcpy(archive[0..6], "070702");
    var sum: u32 = 0;
    for (arc_state.data1) |byte| sum +%= byte;
    putHex32(archive[102..110], sum);
    try volumeReadOrdinal(r, archive, 0, &arc_state.data1);
    archive[payload_at + 5] ^= 0x5a;
    try expectReadStatus(r, harness.ids.cpio, archive, 0, r.output, &.{}, abi.Status.integrity_failure, .{});
}

fn xarExtractedChecksumBeforePublish(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.xar);
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    const archive = try volumeWriteArchive(r, entries);
    const payload_at = std.mem.find(u8, archive, &arc_state.data1) orelse return error.XarFixturePayload;
    archive[payload_at + 3] ^= 0x55;
    var digest_hex: [40]u8 = undefined;
    sha1Hex40(&digest_hex, archive[payload_at..][0..arc_state.data1.len]);
    const marker = "<archived-checksum style=\"sha1\">";
    const marker_at = std.mem.find(u8, archive, marker) orelse return error.XarFixtureChecksum;
    const digest_at = marker_at + marker.len;
    if (digest_at + digest_hex.len > archive.len) return error.XarFixtureChecksum;
    @memcpy(archive[digest_at..][0..digest_hex.len], &digest_hex);
    try xarRefreshToc(archive);
    try expectReadStatus(r, harness.ids.xar, archive, 0, r.output, &.{}, abi.Status.integrity_failure, .{});
}

fn wimBlobTamper(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.wim);
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    const archive = try volumeWriteArchive(r, entries);
    const payload_at = std.mem.find(u8, archive, &arc_state.data1) orelse return error.WimFixturePayload;
    archive[payload_at + 2] ^= 0x5a;
    try expectReadStatus(r, harness.ids.wim, archive, 0, r.output, &.{}, abi.Status.integrity_failure, .{});
}

fn ageCountHeaderMac(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    r.profile_id = harness.ids.age;
    const entries = [_]ArcEntry{arcEntry("m1.txt", &arc_state.data2)};
    const recipient_options = [_]typed.Option{ageBytesOption(6, age_recipient)};
    const size = try ageWrite(r, &entries, &recipient_options);
    const archive = arc_state.archive[0..size];
    const identity_options = [_]typed.Option{ageBytesOption(5, age_identity)};
    const count_outcome = readCount(r, harness.ids.age, archive, &identity_options, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (count_outcome.count != 1) return error.AgeCountMismatch;
    const mac_at = std.mem.find(u8, archive, "--- ") orelse return error.AgeFixtureMac;
    const mac_end = std.mem.findScalarPos(u8, archive, mac_at, '\n') orelse return error.AgeFixtureMac;
    if (mac_at + 4 >= mac_end) return error.AgeFixtureMac;
    archive[mac_at + 4] = if (archive[mac_at + 4] == 'A') 'B' else 'A';
    @memset(r.output, 0xa5);
    _ = readCount(r, harness.ids.age, archive, &identity_options, .{});
    try harness.requireStatus(r, abi.Status.integrity_failure);
    if (!harness.allBytesEqual(r.output, 0xa5)) return error.AgeCountHeaderMacChangedOutput;
}

fn splitEmptyPartList(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.tar);
    const volume_size: u64 = 1024;
    const gran = [_]typed.Option{typed.scalarOption(2, 15, volume_size)};
    const entries: []const ArcEntry = &.{};
    const query = queryWrite(r, harness.ids.tar, entries, &gran, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(query.produced);
    if (total != 1024 or total > arc_state.archive.len) return error.SplitEmptyPlanTotal;

    var tail_buffers: [2][64]u8 = undefined;
    var tail_slices: [2][]u8 = undefined;
    for (&tail_buffers, 0..) |*buffer, index| tail_slices[index] = buffer;
    const split = try splitWrite(r, harness.ids.tar, entries, &gran, arc_state.archive[0..total], &tail_slices);
    if (split.tails != 0) return error.SplitEmptyTailPublished;
}

fn buildSmallXip(source: []const u8, out: []u8) ![]const u8 {
    if (source.len < 28) return error.XipFixtureShape;
    const header_len: usize = std.mem.readInt(u16, source[4..6], .big);
    const toc_compressed: usize = @intCast(std.mem.readInt(u64, source[8..16], .big));
    const heap_at = std.math.add(usize, header_len, toc_compressed) catch return error.XipFixtureShape;
    if (heap_at + 20 + 28 > source.len) return error.XipFixtureShape;
    const pbzx_at = heap_at + 20;
    if (!std.mem.eql(u8, source[pbzx_at..][0..4], "pbzx")) return error.XipFixtureShape;
    const small_block: usize = 2048;
    const content_at = pbzx_at + 28;
    if (content_at + small_block > source.len) return error.XipFixtureShape;
    const pbzx_total = 12 + 16 + small_block;
    var xml_buffer: [1024]u8 = undefined;
    const xml = std.mem.print(&xml_buffer, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xar>\n <toc>\n  <checksum style=\"sha1\">\n   <offset>0</offset>\n   <size>20</size>\n  </checksum>\n  <file id=\"1\">\n   <name>Content</name>\n   <type>file</type>\n   <mode>0755</mode>\n   <data>\n    <length>{d}</length>\n    <offset>20</offset>\n    <size>{d}</size>\n    <encoding style=\"application/octet-stream\"/>\n   </data>\n  </file>\n </toc>\n</xar>\n", .{ pbzx_total, pbzx_total }) catch return error.XipFixtureTemplate;
    if (xml.len > 65535) return error.XipFixtureTemplate;
    const toc_len = 2 + 5 + xml.len + 4;
    const total = 28 + toc_len + 20 + pbzx_total;
    if (total > out.len) return error.XipFixtureCapacity;
    @memset(out[0..total], 0);
    @memcpy(out[0..4], "xar!");
    std.mem.writeInt(u16, out[4..6], 28, .big);
    std.mem.writeInt(u16, out[6..8], 1, .big);
    std.mem.writeInt(u64, out[8..16], @intCast(toc_len), .big);
    std.mem.writeInt(u64, out[16..24], @intCast(xml.len), .big);
    std.mem.writeInt(u32, out[24..28], 1, .big);
    const toc = out[28..][0..toc_len];
    toc[0] = 0x78;
    toc[1] = 0x01;
    toc[2] = 0x01;
    const len16: u16 = @intCast(xml.len);
    std.mem.writeInt(u16, toc[3..5], len16, .little);
    std.mem.writeInt(u16, toc[5..7], ~len16, .little);
    @memcpy(toc[7..][0..xml.len], xml);
    const adler = xarAdler32(xml);
    std.mem.writeInt(u32, toc[7 + xml.len ..][0..4], adler, .big);
    var digest: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(toc, &digest, .{});
    @memcpy(out[28 + toc_len ..][0..20], &digest);
    const pbzx = out[28 + toc_len + 20 ..][0..pbzx_total];
    @memcpy(pbzx[0..4], "pbzx");
    std.mem.writeInt(u64, pbzx[4..12], small_block, .big);
    std.mem.writeInt(u64, pbzx[12..20], small_block, .big);
    std.mem.writeInt(u64, pbzx[20..28], small_block, .big);
    @memcpy(pbzx[28..][0..small_block], source[content_at..][0..small_block]);
    return out[0..total];
}

fn xipSmallCallback(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.xip);
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    const source = try volumeWriteArchive(r, entries);
    var small_storage: [8192]u8 = undefined;
    const small = try buildSmallXip(source, &small_storage);
    if (small.len >= 65536) return error.XipSmallFixtureTooLarge;
    if (try volumeCount(r, small) != 2) return error.XipSmallCountMismatch;
    try volumeReadOrdinal(r, small, 0, &arc_state.data1);
    try volumeReadOrdinal(r, small, 1, &arc_state.data2);
    for ([_]struct { ordinal: u64, expected: []const u8 }{
        .{ .ordinal = 0, .expected = &arc_state.data1 },
        .{ .ordinal = 1, .expected = &arc_state.data2 },
    }) |want| {
        const outcome = readOrdinal(r, harness.ids.xip, small, want.ordinal, r.output, &.{}, .{});
        try harness.requireStatus(r, abi.Status.ok);
        if (outcome.produced != want.expected.len or !std.mem.eql(u8, r.output[0..want.expected.len], want.expected)) {
            return error.XipSmallCallbackMismatch;
        }
    }
    const count_outcome = readCount(r, harness.ids.xip, small, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (count_outcome.count != 2) return error.XipSmallCallbackCountMismatch;
}

fn wimWrappedFixture(r: *Runner, stream: bool) ![]const u8 {
    setupArchive(r, harness.ids.wim);
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    const archive = try volumeWriteArchive(r, entries);
    const metadata_at: usize = 208;
    if (archive.len < metadata_at + 8 + 104) return error.WimFixtureShape;
    const root_subdir = std.mem.readInt(u64, archive[metadata_at + 8 + 16 ..][0..8], .little);
    const root_list = metadata_at + (std.math.cast(usize, root_subdir) orelse return error.WimFixtureShape);
    if (archive.len < root_list + 8) return error.WimFixtureShape;
    if (stream) {
        const child_len: usize = @intCast(std.mem.readInt(u64, archive[root_list..][0..8], .little));
        if (child_len < 104) return error.WimFixtureShape;
        const next_at = root_list + child_len;
        if (archive.len < next_at + 8) return error.WimFixtureShape;
        archive[root_list + 96] = 1;
        archive[root_list + 97] = 0;
        std.mem.writeInt(u64, archive[next_at..][0..8], std.math.maxInt(u64), .little);
    } else {
        std.mem.writeInt(u64, archive[root_list..][0..8], std.math.maxInt(u64), .little);
    }
    return archive;
}

fn wimWrappedMetadata(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    for ([_]bool{ false, true }) |stream| {
        const archive = try wimWrappedFixture(r, stream);
        _ = readCount(r, harness.ids.wim, archive, &.{}, .{});
        if (r.status != abi.Status.invalid_data) return error.WimWrappedLengthAccepted;
        try expectReadStatus(r, harness.ids.wim, archive, 0, r.output, &.{}, abi.Status.invalid_data, .{});
    }
}

fn ordinalSessionCheck(r: *Runner, profile: harness.Id, archive: []const u8, expected: []const u8, out_of_range: u64) !void {
    var source = typed.Source.span(archive);
    var sink = typed.Sink.span(r.output);
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var plan = typed.profilePlan(profile, typed.verb.read, &source_stream, &sink_stream, .{}).?;
    var session = typed.Session.init(&plan);
    var storage: ?[]u8 = null;
    defer if (storage) |slice| r.gpa.free(slice);
    var status = session.probe();
    if (status != typed.Status.ok) return error.OrdinalProbeStatus;
    status = typed.openReadSession(r, &session, &source, &storage);
    if (status != typed.Status.ok) return error.OrdinalOpenStatus;
    var meta = typed.emptyMetadata();
    status = session.entry(typed.op.count, &meta);
    if (status != typed.Status.ok or meta.count != 2) return error.OrdinalCount;
    var name_storage: [256]u8 = undefined;
    var link_storage: [256]u8 = undefined;
    meta = typed.emptyMetadata();
    meta.ordinal = 0;
    meta.name = &name_storage;
    meta.name_capacity = name_storage.len;
    meta.link = &link_storage;
    meta.link_capacity = link_storage.len;
    status = session.entry(typed.op.info, &meta);
    if (status != typed.Status.ok) return error.OrdinalInfoZero;
    @memset(r.output, 0xa5);
    meta = typed.emptyMetadata();
    meta.ordinal = 1;
    status = session.entry(typed.op.begin, &meta);
    if (status != typed.Status.ok) return error.OrdinalBeginOne;
    status = session.runToEnd();
    if (status != typed.Status.ok) return error.OrdinalReadOne;
    if (session.produced != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) return error.OrdinalReadMismatch;
    meta = typed.emptyMetadata();
    meta.ordinal = out_of_range;
    meta.name = &name_storage;
    meta.name_capacity = name_storage.len;
    meta.link = &link_storage;
    meta.link_capacity = link_storage.len;
    status = session.entry(typed.op.info, &meta);
    if (status != typed.Status.invalid_call) return error.OrdinalInfoOutOfRange;
    meta = typed.emptyMetadata();
    meta.ordinal = out_of_range;
    status = session.entry(typed.op.begin, &meta);
    if (status != typed.Status.invalid_call) return error.OrdinalBeginOutOfRange;
    if (session.close() != typed.Status.ok) return error.OrdinalClose;
}

fn archiveRarOrdinal(r: *Runner) anyerror!void {
    r.profile_id = harness.ids.rar;
    var expected: [1024]u8 = undefined;
    const outcome = readOrdinal(r, harness.ids.rar, &fixtures.rar5_comp_fixture, 1, &expected, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const length: usize = @intCast(outcome.produced);
    if (length == 0 or length > expected.len) return error.RarOrdinalExpectedLength;
    try ordinalSessionCheck(r, harness.ids.rar, &fixtures.rar5_comp_fixture, expected[0..length], 2);
    try ordinalSessionCheck(r, harness.ids.rar, &fixtures.rar5_comp_fixture, expected[0..length], std.math.maxInt(u64));
}

fn archiveZipOrdinal(r: *Runner) anyerror!void {
    r.profile_id = harness.ids.zip;
    const entries = [_]ArcEntry{
        .{ .name = "ordinal0.txt", .data = "first entry payload" },
        .{ .name = "ordinal1.txt", .data = "second entry payload" },
    };
    var archive: [4096]u8 = undefined;
    const write = writeArchive(r, harness.ids.zip, &entries, &.{}, &archive, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const length: usize = @intCast(write.produced);
    if (length == 0 or length > archive.len) return error.ZipOrdinalArchiveLength;
    try ordinalSessionCheck(r, harness.ids.zip, archive[0..length], "second entry payload", 2);
    try ordinalSessionCheck(r, harness.ids.zip, archive[0..length], "second entry payload", std.math.maxInt(u64));
}

fn archiveReadProduced(r: *Runner) anyerror!void {
    _ = r;
    var staging = [_]u8{ '0', '1', '2', '3', '4', '5', '6', '7' };
    const exact = typed.machine.entryStaging(&staging, 8, 8) orelse return error.ArchiveReadProducedExactRejected;
    if (!std.mem.eql(u8, exact, &staging)) return error.ArchiveReadProducedExactBytes;
    if (typed.machine.entryStaging(&staging, 5, 8) != null) return error.ArchiveReadProducedShortAccepted;
    if (typed.machine.entryStaging(&staging, 9, 8) != null) return error.ArchiveReadProducedOverAccepted;
    const empty = typed.machine.entryStaging(&.{}, 0, 0) orelse return error.ArchiveReadProducedEmptyRejected;
    if (empty.len != 0) return error.ArchiveReadProducedEmptyLength;
}

fn archiveLocatedOrdinalMismatch(r: *Runner) anyerror!void {
    _ = r;
    const located = typed.machine.archive_mod.ordinalLocated;
    if (located(null, 0)) return error.ArchiveLocatedNoneAccepted;
    if (located(0, 1)) return error.ArchiveLocatedMismatchAccepted;
    if (located(1, 0)) return error.ArchiveLocatedStaleAccepted;
    if (!located(1, 1)) return error.ArchiveLocatedMatchRejected;
    if (!located(0, 0)) return error.ArchiveLocatedZeroRejected;
    if (located(0, std.math.maxInt(u64))) return error.ArchiveLocatedOverflowAccepted;
}

fn pkgGzip(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, pkgProfile());
    var entry_storage: [2]ArcEntry = undefined;
    const entries = arcDefaultEntries(&entry_storage);
    const archive = try volumeWriteArchive(r, entries);
    if (try volumeCount(r, archive) != 2) return error.PkgCountMismatch;
    try volumeReadOrdinal(r, archive, 0, &arc_state.data1);
    try volumeReadOrdinal(r, archive, 1, &arc_state.data2);
    const callback_outcome = readOrdinal(r, pkgProfile(), archive, 0, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (callback_outcome.produced != arc_state.data1.len or !std.mem.eql(u8, r.output[0..arc_state.data1.len], &arc_state.data1)) {
        return error.PkgCallbackMismatch;
    }
    const names = [_][]const u8{ "m1.txt", "m2.txt" };
    const sizes = [_]u64{ arc_state.data1.len, arc_state.data2.len };
    var name_bufs: [2][16]u8 = undefined;
    var slots: [2]ManifestSlot = undefined;
    for (0..2) |index| slots[index].name = name_bufs[index][0..];
    const manifest = readManifest(r, pkgProfile(), archive, &slots, &.{}, .{});
    if (manifest.status != abi.Status.ok) return error.PkgManifestFailed;
    if (manifest.total != 2 or r.response.byte_length != 2) return error.PkgManifestCountMismatch;
    for (0..2) |index| {
        if (slots[index].meta.name_length != names[index].len or !std.mem.eql(u8, name_bufs[index][0..names[index].len], names[index])) return error.PkgManifestNameMismatch;
        if (slots[index].meta.size != sizes[index]) return error.PkgManifestSizeMismatch;
        if (slots[index].meta.uid != 0 or slots[index].meta.mtime != 0) return error.PkgManifestScalarMismatch;
    }
}

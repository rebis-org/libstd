const std = @import("std");

const options = @import("options");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const fixtures = @import("fixtures.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");

const Runner = harness.Runner;
const typed = harness.typed;

const SzEntry = struct {
    name: []const u8,
    data: []const u8 = &.{},
    typeflag: ?u64 = null,
    method: ?u64 = null,
    filter: ?u64 = null,
};

fn entryPlain(name: []const u8, data: []const u8) SzEntry {
    return .{ .name = name, .data = data };
}

fn entryWithMethod(name: []const u8, data: []const u8, method: u64) SzEntry {
    return .{ .name = name, .data = data, .method = method };
}

fn entryWithMethodAndFilter(name: []const u8, data: []const u8, method: u64, filter: u64) SzEntry {
    return .{ .name = name, .data = data, .method = method, .filter = filter };
}

fn dirEntry(name: []const u8) SzEntry {
    return .{ .name = name, .typeflag = '5' };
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

    fn appendEntries(self: *OptionList, entries: []const SzEntry) void {
        var uniform_method: ?u64 = null;
        var method_varies = false;
        var uniform_filter: ?u64 = null;
        var filter_varies = false;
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
        }
        if (!method_varies and entries.len > 0) {
            if (uniform_method) |value| self.push(typed.scalarOption(2, 7, value));
        }
        if (!filter_varies and entries.len > 0) {
            if (uniform_filter) |value| self.push(typed.scalarOption(2, 13, value));
        }
    }

    fn encode(self: *OptionList, storage: []u8) []u8 {
        return typed.encodeOptions(storage, self.items[0..self.count]);
    }
};

fn buildManifest(storage: []typed.Metadata, entries: []const SzEntry) []typed.Metadata {
    std.debug.assert(entries.len <= storage.len);
    for (entries, 0..) |item, index| {
        storage[index] = typed.metadataFor(.{
            .name = item.name,
            .data = item.data,
            .typeflag = item.typeflag,
        }, index);
    }
    return storage[0..entries.len];
}

fn entryParts(storage: [][]const u8, entries: []const SzEntry) []const []const u8 {
    std.debug.assert(entries.len <= storage.len);
    for (entries, 0..) |item, index| storage[index] = item.data;
    return storage[0..entries.len];
}

fn encodeWriteOptions(storage: []u8, extra: []const typed.Option, entries: []const SzEntry) []u8 {
    var list = OptionList{};
    for (extra) |item| list.push(item);
    list.appendEntries(entries);
    return list.encode(storage);
}

fn queryWrite(r: *Runner, entries: []const SzEntry, extra: []const typed.Option, config: PlanConfig) typed.Outcome {
    var metas: [16]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, entries);
    var parts_storage: [16][]const u8 = undefined;
    const parts = entryParts(&parts_storage, entries);
    var source = typed.Source.concat(parts);
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = encodeWriteOptions(&option_storage, extra, entries);
    var plan = typed.profilePlan(harness.ids.sevenzip, typed.verb.write, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .manifest = manifest,
        .limits = config.limits,
    }).?;
    return typed.execute(r, &plan, &source, &sink, .{});
}

fn writeArchive(r: *Runner, entries: []const SzEntry, destination: []u8, extra: []const typed.Option, config: PlanConfig) typed.Outcome {
    var metas: [16]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, entries);
    var parts_storage: [16][]const u8 = undefined;
    const parts = entryParts(&parts_storage, entries);
    var source = typed.Source.concat(parts);
    var sink = typed.Sink.staged(r.gpa, destination);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = encodeWriteOptions(&option_storage, extra, entries);
    var plan = typed.profilePlan(harness.ids.sevenzip, typed.verb.write, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .manifest = manifest,
        .limits = config.limits,
    }).?;
    return typed.execute(r, &plan, &source, &sink, .{});
}

fn readOrdinal(r: *Runner, archive: []const u8, ordinal: u64, destination: []u8, extra: []const typed.Option, config: PlanConfig) typed.Outcome {
    var source = typed.Source.span(archive);
    var sink = typed.Sink.staged(r.gpa, destination);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = typed.encodeOptions(&option_storage, extra);
    var plan = typed.profilePlan(harness.ids.sevenzip, typed.verb.read, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .limits = config.limits,
    }).?;
    var storage_len: usize = @intCast(typed.probePlan(&plan).resolution.storage_size);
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
        const outcome = typed.execute(r, &plan, &source, &sink, .{ .workspace = storage, .begin_ordinal = ordinal });
        if (outcome.status == typed.Status.ok) return outcome;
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

const CountOutcome = struct {
    status: u32 = typed.Status.ok,
    fault: typed.Fault = undefined,
    count: u64 = 0,
};

fn readCount(r: *Runner, archive: []const u8, extra: []const typed.Option, config: PlanConfig) CountOutcome {
    var out = CountOutcome{ .fault = typed.emptyFault() };
    var source = typed.Source.span(archive);
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = typed.encodeOptions(&option_storage, extra);
    var plan = typed.profilePlan(harness.ids.sevenzip, typed.verb.read, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .limits = config.limits,
    }).?;
    var session = typed.Session.init(&plan);
    out.status = session.probe();
    if (out.status == typed.Status.ok) {
        var storage: ?[]u8 = null;
        defer if (storage) |slice| r.gpa.free(slice);
        out.status = typed.openReadSession(r, &session, &source, &storage);
        if (out.status == typed.Status.ok) {
            var meta = typed.emptyMetadata();
            out.status = session.entry(typed.op.count, &meta);
            if (out.status == typed.Status.ok) out.count = meta.count;
            _ = session.close();
        }
    }
    out.fault = if (out.status == typed.Status.ok) typed.emptyFault() else session.fault;
    r.status = out.status;
    r.fault = out.fault;
    r.resolution = session.resolution;
    r.response.byte_length = if (out.status == typed.Status.ok) out.count else 0;
    return out;
}

fn readInfo(r: *Runner, archive: []const u8, ordinal: u64, name_buf: []u8, extra: []const typed.Option, config: PlanConfig) typed.InfoOutcome {
    return typed.readInfo(r, harness.ids.sevenzip, archive, ordinal, name_buf, extra, .{ .provider = config.provider, .limits = config.limits });
}

fn setup7z(r: *Runner) void {
    r.profile_id = harness.ids.sevenzip;
}

var sz_strict_archive: [64 * 1024]u8 = undefined;
var sz_strict_output: [1024]u8 = undefined;

fn sevenZipMetadata(r: *Runner, archive: []const u8, ordinal: u64, expected_name: []const u8, expected_size: usize, expected_typeflag: u8) !void {
    var name_buffer: [64]u8 = undefined;
    const info = readInfo(r, archive, ordinal, &name_buffer, &.{}, .{});
    if (info.status != abi.Status.ok) return error.SevenZipMetadataQueryFailed;
    if (r.response.byte_length != expected_size or info.meta.size != expected_size) return error.SevenZipMetadataSizeMismatch;
    if (info.meta.name_length != expected_name.len or !std.mem.eql(u8, name_buffer[0..expected_name.len], expected_name)) return error.SevenZipMetadataNameMismatch;
    if (info.meta.type != expected_typeflag) return error.SevenZipMetadataTypeflagMismatch;
    const facts = typed.metadata_flags.method | typed.metadata_flags.encrypted | typed.metadata_flags.encoding;
    if ((info.meta.flags & facts) != facts) return error.SevenZipMetadataFactsAbsent;
    if (info.meta.method != typed.method.store or info.meta.encrypted != 0 or info.meta.encoding != typed.encoding.utf8) return error.SevenZipMetadataFactsMismatch;
}

fn sevenZipRejectWrite(r: *Runner, entries: []const SzEntry, status: u32) !void {
    @memset(&sz_strict_output, 0xa5);
    _ = writeArchive(r, entries, &sz_strict_output, &.{}, .{});
    try harness.requireStatus(r, status);
    if (!harness.allBytesEqual(&sz_strict_output, 0xa5)) return error.OutputChanged;
}

fn sevenZipExpectInvalidArchive(r: *Runner, data: []const u8) !void {
    _ = readCount(r, data, &.{}, .{});
    try harness.requireStatus(r, abi.Status.invalid_data);
}

fn runStrictness(r: *Runner) anyerror!void {
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_small);
    const entries = [_]SzEntry{ entryPlain("a.txt", &sz_small), .{ .name = "dir/" } };
    const size = try sevenZipWrite(r, &entries, &sz_strict_archive, &.{});
    if (options.grammar_impl == .onprem or options.grammar_impl == .mergeable) {
        try sevenZipMetadata(r, sz_strict_archive[0..size], 0, "a.txt", sz_small.len, '0');
        try sevenZipMetadata(r, sz_strict_archive[0..size], 1, "dir", 0, '5');
        sz_strict_archive[size] = 0xaa;
        try sevenZipExpectInvalidArchive(r, sz_strict_archive[0 .. size + 1]);
        sz_strict_archive[size] = 0;
        var empty_header: [33]u8 = undefined;
        @memcpy(empty_header[0..6], &[_]u8{ '7', 'z', 0xbc, 0xaf, 0x27, 0x1c });
        empty_header[6] = 0;
        empty_header[7] = 4;
        const start_payload: [20]u8 = @splat(0);
        std.mem.writeInt(u32, empty_header[8..12], harness.crc32Ieee(&start_payload), .little);
        @memcpy(empty_header[12..32], &start_payload);
        empty_header[32] = 0xaa;
        try sevenZipExpectInvalidArchive(r, &empty_header);
        const empty_outcome = readCount(r, empty_header[0..32], &.{}, .{});
        try harness.requireStatus(r, abi.Status.ok);
        if (empty_outcome.count != 0) return error.EmptySevenZipCountMismatch;
    }
    const bad_dir = [_]SzEntry{.{ .name = "bad/", .data = &sz_small }};
    try sevenZipRejectWrite(r, &bad_dir, abi.Status.invalid_call);
}

var sz_adv_payload: [445]u8 = undefined;
var sz_small: [32]u8 = undefined;
var sz_solid_data: [600]u8 = undefined;
var sz_enc_data: [97]u8 = undefined;
var sz_adv_archive: [65536]u8 = undefined;
var sz_adv_output: [1024]u8 = undefined;
var sz_adv_archive_size: usize = 0;
var sz_enc_archive: [4096]u8 = undefined;
var sz_enc_output: [512]u8 = undefined;
var sz_enc_archive_size: usize = 0;
var sz_dec_archive: [4096]u8 = undefined;
var sz_dec_output: [512]u8 = undefined;
var sz_dec_archive_size: usize = 0;
var sz_dec_data1_buf: [16]u8 = undefined;
var sz_dec_data2_buf: [16]u8 = undefined;
var sz_dec_data3_buf: [16]u8 = undefined;
var sz_coded_data2_buf: [100]u8 = undefined;
var sz_coded_data3_buf: [16]u8 = undefined;
var sz_coded_archive: [16384]u8 = undefined;
var sz_coded_output: [512]u8 = undefined;
var sz_coded_archive_size: usize = 0;
var sz_filter_payload: [600]u8 = undefined;

fn sevenZipWrite(r: *Runner, entries: []const SzEntry, archive: []u8, extra: []const typed.Option) !usize {
    const query = queryWrite(r, entries, extra, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (query.produced == 0 or query.produced > archive.len) return error.SevenZipQueryCapacity;
    const size: usize = @intCast(query.produced);
    const write = writeArchive(r, entries, archive[0..size], extra, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (write.produced != size) return error.SevenZipWriteLengthMismatch;
    return size;
}

fn sevenZipRead(r: *Runner, archive: []const u8, ordinal: u64, output: []u8, extra: []const typed.Option, config: PlanConfig) !usize {
    const outcome = readOrdinal(r, archive, ordinal, output, extra, config);
    return @intCast(outcome.produced);
}

fn sevenZipEntryCount(r: *Runner, archive: []const u8, expected: u64) !void {
    const outcome = readCount(r, archive, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (outcome.count != expected) return error.SevenZipEntryCountMismatch;
}

fn sevenZipReadExpected(r: *Runner, archive: []const u8, ordinal: u64, output: []u8, expected: []const u8, extra: []const typed.Option, config: PlanConfig) !void {
    @memset(output, 0xa5);
    _ = try sevenZipRead(r, archive, ordinal, output, extra, config);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, output[0..expected.len], expected)) {
        return error.SevenZipReadMismatch;
    }
}

fn runDecoded(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_dec_data1_buf);
    corpus.fillTiled(r.corpus_index, &sz_dec_data2_buf);
    corpus.fillTiled(r.corpus_index, &sz_dec_data3_buf);
    const entries = [_]SzEntry{
        entryWithMethod("m1.txt", &sz_dec_data1_buf, 0),
        entryWithMethod("m2.txt", &sz_dec_data2_buf, 0),
        entryWithMethod("unicode/\xe4\xbd\xa0\xe5\xa5\xbd.txt", &sz_dec_data3_buf, 0),
        dirEntry("dir/"),
    };
    sz_dec_archive_size = try sevenZipWrite(r, &entries, &sz_dec_archive, &.{});
    try sevenZipEntryCount(r, sz_dec_archive[0..sz_dec_archive_size], 4);
    const expected_data = [_][]const u8{ &sz_dec_data1_buf, &sz_dec_data2_buf, &sz_dec_data3_buf };
    for (0..3) |i| {
        try sevenZipReadExpected(r, sz_dec_archive[0..sz_dec_archive_size], i, &sz_dec_output, expected_data[i], &.{}, .{});
    }
    var fail_sink = typed.Sink.counting();
    fail_sink.max_per_call = 2;
    fail_sink.fail_after = 5;
    fail_sink.fail_code = abi.Status.insufficient_capacity;
    var fail_source = typed.Source.span(sz_dec_archive[0..sz_dec_archive_size]);
    var fail_source_stream = fail_source.stream();
    var fail_sink_stream = fail_sink.stream();
    var fail_plan = typed.profilePlan(harness.ids.sevenzip, typed.verb.read, &fail_source_stream, &fail_sink_stream, .{}).?;
    _ = typed.execute(r, &fail_plan, &fail_source, &fail_sink, .{ .begin_ordinal = 0 });
    try harness.requireStatus(r, abi.Status.io_failure);
    if (fail_sink.total != 4 or fail_sink.last_fail_status != abi.Status.insufficient_capacity) {
        return error.DecodedDownstreamDiagnosticMismatch;
    }
    sz_dec_archive[0] ^= 0xff;
    @memset(&sz_dec_output, 0xa5);
    _ = readOrdinal(r, sz_dec_archive[0..sz_dec_archive_size], 0, &sz_dec_output, &.{}, .{});
    sz_dec_archive[0] ^= 0xff;
    if (r.status == abi.Status.ok or !harness.allBytesEqual(&sz_dec_output, 0xa5)) return error.DecodedCorruptionAccepted;
    @memset(&sz_dec_output, 0xa5);
    _ = readOrdinal(r, sz_dec_archive[0 .. sz_dec_archive_size - 1], 0, &sz_dec_output, &.{}, .{});
    if (r.status == abi.Status.ok or !harness.allBytesEqual(&sz_dec_output, 0xa5)) return error.DecodedTruncationAccepted;
    const expected = [_]lib.ExpectedEntry{
        .{ .name = "m1.txt", .data = &sz_dec_data1_buf },
        .{ .name = "m2.txt", .data = &sz_dec_data2_buf },
        .{ .name = "unicode/\xe4\xbd\xa0\xe5\xa5\xbd.txt", .data = &sz_dec_data3_buf },
        .{ .name = "dir/", .filetype = 0o040000 },
    };
    const oracle = lib.archiveReadMatches(sz_dec_archive[0..sz_dec_archive_size], &expected);
    if (oracle == .mismatch) return error.DecodedOracleRejected;
    if (oracle == .unsupported) harness.unverified(r, "libarchive cannot read this archive.");
}

fn runCoded(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (harness.leafVendorSkip(r, "the seven_zip format's vendor grammar implementation does not serve this operation.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_coded_data2_buf);
    corpus.fillTiled(r.corpus_index, &sz_coded_data3_buf);
    corpus.fillTiled(r.corpus_index, &sz_small);
    const methods = [_]u64{ 0, 1, 2, 3, 4 };
    for (methods) |method| {
        const entries = [_]SzEntry{
            entryWithMethod("m1.txt", &sz_small, method),
            entryWithMethod("m2.txt", &sz_coded_data2_buf, method),
            entryWithMethod("unicode/\xe4\xbd\xa0\xe5\xa5\xbd.txt", &sz_coded_data3_buf, method),
            dirEntry("dir/"),
        };
        sz_coded_archive_size = try sevenZipWrite(r, &entries, &sz_coded_archive, &.{});
        try sevenZipEntryCount(r, sz_coded_archive[0..sz_coded_archive_size], 4);
        var coded_name: [64]u8 = undefined;
        const coded_info = readInfo(r, sz_coded_archive[0..sz_coded_archive_size], 0, &coded_name, &.{}, .{});
        if (coded_info.status != abi.Status.ok) return error.CodedInfoStatus;
        const coded_facts = typed.metadata_flags.method | typed.metadata_flags.encrypted | typed.metadata_flags.encoding;
        if ((coded_info.meta.flags & coded_facts) != coded_facts) return error.CodedInfoFactsAbsent;
        if (coded_info.meta.method != typed.method.store or coded_info.meta.encrypted != 0 or coded_info.meta.encoding != typed.encoding.utf8) return error.CodedInfoFactsMismatch;
        var unicode_name: [64]u8 = undefined;
        const unicode_info = readInfo(r, sz_coded_archive[0..sz_coded_archive_size], 2, &unicode_name, &.{}, .{});
        if (unicode_info.status != abi.Status.ok or unicode_info.meta.encoding != typed.encoding.utf8) return error.CodedInfoUnicodeEncoding;
        const datas = [_][]const u8{ &sz_small, &sz_coded_data2_buf, &sz_coded_data3_buf };
        for (0..3) |i| {
            try sevenZipReadExpected(r, sz_coded_archive[0..sz_coded_archive_size], i, &sz_coded_output, datas[i], &.{}, .{});
        }
        const expected = [_]lib.ExpectedEntry{
            .{ .name = "m1.txt", .data = &sz_small },
            .{ .name = "m2.txt", .data = &sz_coded_data2_buf },
            .{ .name = "unicode/\xe4\xbd\xa0\xe5\xa5\xbd.txt", .data = &sz_coded_data3_buf },
            .{ .name = "dir/", .filetype = 0o040000 },
        };
        const oracle = lib.archiveReadMatches(sz_coded_archive[0..sz_coded_archive_size], &expected);
        if (oracle == .mismatch) return error.CodedOracleRejected;
        if (oracle == .unsupported) harness.unverifiedPrint(r, "libarchive cannot read method {d}.", .{method});
    }
    const mixed = [_]SzEntry{
        entryWithMethod("copy.txt", &sz_small, 0),
        entryWithMethod("deflate.txt", &sz_coded_data2_buf, 1),
        entryWithMethod("bzip2.txt", &sz_coded_data3_buf, 2),
        dirEntry("dir/"),
    };
    sz_coded_archive_size = try sevenZipWrite(r, &mixed, &sz_coded_archive, &.{});
    const datas = [_][]const u8{ &sz_small, &sz_coded_data2_buf, &sz_coded_data3_buf };
    for (0..3) |i| {
        try sevenZipReadExpected(r, sz_coded_archive[0..sz_coded_archive_size], i, &sz_coded_output, datas[i], &.{}, .{});
    }
    if (lib.archiveWrite(.seven_zip, &.{
        .{ .name = "m1.txt", .data = &sz_small },
        .{ .name = "m2.txt", .data = &sz_coded_data2_buf },
    })) |external_bytes| {
        const external_expected = [_]lib.ExpectedEntry{
            .{ .name = "m1.txt", .data = &sz_small },
            .{ .name = "m2.txt", .data = &sz_coded_data2_buf },
        };
        const external_oracle = lib.archiveReadMatches(external_bytes, &external_expected);
        if (external_oracle == .mismatch) return error.CodedExternalReferenceRoundtripMismatch;
        if (external_oracle == .unsupported) harness.unverified(r, "libarchive cannot read its own 7z output.");
        const external_count = readCount(r, external_bytes, &.{}, .{});
        if (r.status == abi.Status.unsupported) {
            harness.unverified(r, "decoder rejects libarchive 7z encoding.");
        } else {
            try harness.requireStatus(r, abi.Status.ok);
            if (external_count.count != 2) return error.CodedExternalCountMismatch;
            const ext_datas = [_][]const u8{ &sz_small, &sz_coded_data2_buf };
            for (0..2) |i| {
                @memset(&sz_coded_output, 0xa5);
                _ = try sevenZipRead(r, external_bytes, i, &sz_coded_output, &.{}, .{});
                if (r.status == abi.Status.unsupported) {
                    harness.unverified(r, "decoder rejects libarchive 7z encoding.");
                    break;
                }
                try harness.requireStatus(r, abi.Status.ok);
                if (r.response.byte_length != ext_datas[i].len or !std.mem.eql(u8, sz_coded_output[0..ext_datas[i].len], ext_datas[i])) {
                    return error.CodedExternalOrdinalMismatch;
                }
            }
        }
        std.heap.page_allocator.free(external_bytes);
    } else {
        harness.unverified(r, "libarchive cannot write 7z.");
    }
}

fn runChecksumBeforePublish(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (harness.leafVendorSkip(r, "the seven_zip format's vendor grammar implementation does not serve this operation.")) return;
    setup7z(r);
    var payload: [48]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    const entries = [_]SzEntry{entryWithMethod("badcrc.txt", &payload, 0)};
    var archive: [4096]u8 = undefined;
    const size = try sevenZipWrite(r, &entries, &archive, &.{});
    const payload_at = std.mem.find(u8, archive[0..size], &payload) orelse return error.SevenZipFixturePayload;
    archive[payload_at + 3] ^= 0x5a;
    var output: [64]u8 = @splat(0xa5);
    @memset(&output, 0xa5);
    _ = readOrdinal(r, archive[0..size], 0, &output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.integrity_failure);
    if (!harness.allBytesEqual(&output, 0xa5)) return error.OutputChanged;
}

fn runEncodeAdvanced(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (harness.leafVendorSkip(r, "the seven_zip format's vendor grammar implementation does not serve this operation.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_adv_payload);
    corpus.fillTiled(r.corpus_index, &sz_small);
    corpus.fillTiled(r.corpus_index, &sz_solid_data);
    const methods = [_]u64{ 5, 6, 14 };
    for (methods) |method| {
        const entries = [_]SzEntry{entryWithMethod("adv.txt", &sz_adv_payload, method)};
        sz_adv_archive_size = try sevenZipWrite(r, &entries, &sz_adv_archive, &.{});
        try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], 0, &sz_adv_output, &sz_adv_payload, &.{}, .{});
        const expected = [_]lib.ExpectedEntry{
            .{ .name = "adv.txt", .data = &sz_adv_payload },
        };
        const oracle = lib.archiveReadMatches(sz_adv_archive[0..sz_adv_archive_size], &expected);
        if (oracle == .mismatch) return error.AdvMethodsOracleRejected;
        if (oracle == .unsupported) harness.unverifiedPrint(r, "libarchive cannot read method {d}.", .{method});
    }
    const solids = [_][]const u8{ sz_solid_data[0..160], sz_solid_data[160..320], sz_solid_data[320..480] };
    var solid_entries: [3]SzEntry = undefined;
    var name_buffers: [3][16]u8 = undefined;
    for (0..3) |i| {
        var name_writer: std.Io.Writer = std.Io.Writer.fixed(&name_buffers[i]);
        name_writer.print("s{d}.txt", .{i}) catch return error.NameFormat;
        const name = name_writer.buffered();
        solid_entries[i] = entryWithMethod(name, solids[i], 4);
    }
    sz_adv_archive_size = try sevenZipWrite(r, solid_entries[0..], &sz_adv_archive, &.{});
    for (0..3) |i| {
        try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], i, &sz_adv_output, solids[i], &.{}, .{});
    }
    const entries = [_]SzEntry{
        entryWithMethod("full.txt", &sz_small, 4),
        entryWithMethod("empty.txt", &.{}, 4),
    };
    sz_adv_archive_size = try sevenZipWrite(r, &entries, &sz_adv_archive, &.{});
    try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], 0, &sz_adv_output, &sz_small, &.{}, .{});
    try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], 1, &sz_adv_output, "", &.{}, .{});
}

const sz_enc_password = "secret";

fn runFilters(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (harness.leafVendorSkip(r, "the seven_zip format's vendor grammar implementation does not serve this operation.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_filter_payload);
    const combos = [_]struct { filter: u64, method: u64 }{
        .{ .filter = 6, .method = 3 },
        .{ .filter = 5, .method = 3 },
        .{ .filter = 6, .method = 4 },
    };
    for (combos) |combo| {
        const entries = [_]SzEntry{entryWithMethodAndFilter("f.txt", &sz_filter_payload, combo.method, combo.filter)};
        sz_adv_archive_size = try sevenZipWrite(r, &entries, &sz_adv_archive, &.{});
        try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], 0, &sz_adv_output, &sz_filter_payload, &.{}, .{});
        const expected = [_]lib.ExpectedEntry{
            .{ .name = "f.txt", .data = &sz_filter_payload },
        };
        const oracle = lib.archiveReadMatches(sz_adv_archive[0..sz_adv_archive_size], &expected);
        if (oracle == .mismatch) return error.FilterOracleRejected;
        if (oracle == .unsupported) harness.unverifiedPrint(r, "libarchive cannot read filter {d} with method {d}.", .{ combo.filter, combo.method });
    }
}

fn runEncryptedProvider(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (!harness.offprem_servable) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_enc_data);
    const entries = [_]SzEntry{entryPlain("m.txt", &sz_enc_data)};
    const crypto_options = [_]typed.Option{typed.bytesOption(1, 1, sz_enc_password)};
    sz_enc_archive_size = try sevenZipWrite(r, &entries, &sz_enc_archive, &crypto_options);
    try sevenZipReadExpected(r, sz_enc_archive[0..sz_enc_archive_size], 0, &sz_enc_output, &sz_enc_data, &crypto_options, .{ .provider = 1 });
}

fn runEncrypted(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (harness.leafVendorSkip(r, "the seven_zip format's vendor grammar implementation does not serve this operation.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_enc_data);
    const entries = [_]SzEntry{entryPlain("m.txt", &sz_enc_data)};
    const crypto_options = [_]typed.Option{typed.bytesOption(1, 1, sz_enc_password)};
    sz_enc_archive_size = try sevenZipWrite(r, &entries, &sz_enc_archive, &crypto_options);
    var encrypted_name: [32]u8 = undefined;
    const encrypted_info = readInfo(r, sz_enc_archive[0..sz_enc_archive_size], 0, &encrypted_name, &.{}, .{});
    if (encrypted_info.status != abi.Status.ok) return error.EncryptedInfoStatus;
    const encrypted_facts = typed.metadata_flags.method | typed.metadata_flags.encrypted | typed.metadata_flags.encoding;
    if ((encrypted_info.meta.flags & encrypted_facts) != encrypted_facts) return error.EncryptedInfoFactsAbsent;
    if (encrypted_info.meta.method != typed.method.store or encrypted_info.meta.encrypted != 1 or encrypted_info.meta.encoding != typed.encoding.utf8) return error.EncryptedInfoFactsMismatch;
    try sevenZipReadExpected(r, sz_enc_archive[0..sz_enc_archive_size], 0, &sz_enc_output, &sz_enc_data, &crypto_options, .{});
    @memset(&sz_enc_output, 0xa5);
    _ = readOrdinal(r, sz_enc_archive[0..sz_enc_archive_size], 0, &sz_enc_output, &crypto_options, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != sz_enc_data.len or !std.mem.eql(u8, sz_enc_output[0..sz_enc_data.len], &sz_enc_data)) {
        return error.EncryptedCallbackReadMismatch;
    }
    @memset(&sz_enc_output, 0xa5);
    _ = readOrdinal(r, sz_enc_archive[0..sz_enc_archive_size], 0, &sz_enc_output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.unsupported);
    if (!harness.allBytesEqual(&sz_enc_output, 0xa5)) return error.OutputChanged;
    @memset(&sz_enc_output, 0xa5);
    const wrong_options = [_]typed.Option{typed.bytesOption(1, 1, "wrong")};
    _ = readOrdinal(r, sz_enc_archive[0..sz_enc_archive_size], 0, &sz_enc_output, &wrong_options, .{});
    try harness.requireStatus(r, abi.Status.integrity_failure);
    const kdf_options = [_]typed.Option{
        typed.bytesOption(1, 1, sz_enc_password),
        typed.scalarOption(1, 3, 100),
    };
    _ = readOrdinal(r, sz_enc_archive[0..sz_enc_archive_size], 0, &sz_enc_output, &kdf_options, .{});
    try harness.requireStatus(r, abi.Status.resource_limit);
    if (std.mem.find(u8, typed.detailText(&r.fault), "kdf_limit") == null) return error.EncryptedKdfLimitMismatch;
    const lifetime_options = [_]typed.Option{
        typed.bytesOption(1, 1, sz_enc_password),
        typed.scalarOption(1, 4, 1),
    };
    _ = readOrdinal(r, sz_enc_archive[0..sz_enc_archive_size], 0, &sz_enc_output, &lifetime_options, .{});
    try harness.requireStatus(r, abi.Status.resource_limit);
    if (std.mem.find(u8, typed.detailText(&r.fault), "password_lifetime") == null) return error.EncryptedLifetimeMismatch;
    const lzma2_entries = [_]SzEntry{entryWithMethod("l2.txt", &sz_enc_data, 4)};
    const lzma2_size = try sevenZipWrite(r, &lzma2_entries, &sz_enc_archive, &crypto_options);
    var lzma2_name: [32]u8 = undefined;
    const lzma2_info = readInfo(r, sz_enc_archive[0..lzma2_size], 0, &lzma2_name, &.{}, .{});
    if (lzma2_info.status != abi.Status.ok) return error.Lzma2InfoStatus;
    const lzma2_facts = typed.metadata_flags.method | typed.metadata_flags.encrypted | typed.metadata_flags.encoding;
    if ((lzma2_info.meta.flags & lzma2_facts) != lzma2_facts) return error.Lzma2InfoFactsAbsent;
    if (lzma2_info.meta.method != typed.method.lzma2 or lzma2_info.meta.encrypted != 1 or lzma2_info.meta.encoding != typed.encoding.utf8) return error.Lzma2InfoFactsMismatch;
    try sevenZipReadExpected(r, sz_enc_archive[0..lzma2_size], 0, &sz_enc_output, &sz_enc_data, &crypto_options, .{});
    const fixture_data = [_][]const u8{
        &fixtures.sz_lzma2_fixture,
        &fixtures.sz_copy97_fixture,
        &fixtures.sz_deflate_fixture,
        &fixtures.sz_bzip2_fixture,
        &fixtures.sz_lzma_fixture,
    };
    const fixture_methods = [_]u64{ typed.method.lzma2, typed.method.store, typed.method.deflate, typed.method.bzip2, typed.method.lzma };
    for (fixture_data, fixture_methods) |fixture_bytes, expected_method| {
        @memset(&sz_enc_output, 0xa5);
        _ = readOrdinal(r, fixture_bytes, 0, &sz_enc_output, &crypto_options, .{});
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != 97) return error.EncryptedFixtureReadMismatch;
        var fixture_name: [32]u8 = undefined;
        const fixture_info = readInfo(r, fixture_bytes, 0, &fixture_name, &crypto_options, .{});
        if (fixture_info.status != abi.Status.ok) return error.EncryptedFixtureInfoStatus;
        if (fixture_info.meta.method != expected_method or fixture_info.meta.encrypted != 1 or fixture_info.meta.encoding != typed.encoding.utf8) return error.EncryptedFixtureInfoFactsMismatch;
    }
    @memset(&sz_enc_output, 0xa5);
    _ = readOrdinal(r, &fixtures.sz_copy53_fixture, 0, &sz_enc_output, &crypto_options, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 53) return error.Copy53FixtureMismatch;
}

fn runEncodedHeaders(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (harness.leafVendorSkip(r, "the seven_zip format's vendor grammar implementation does not serve this operation.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_enc_data);
    const entries = [_]SzEntry{entryPlain("m.txt", &sz_enc_data)};

    const mhc_options = [_]typed.Option{typed.scalarOption(14, 1, 1)};
    const mhc_size = try sevenZipWrite(r, &entries, &sz_enc_archive, &mhc_options);
    try sevenZipReadExpected(r, sz_enc_archive[0..mhc_size], 0, &sz_enc_output, &sz_enc_data, &.{}, .{});
    const expected = [_]lib.ExpectedEntry{.{ .name = "m.txt", .data = &sz_enc_data }};
    const oracle = lib.archiveReadMatches(sz_enc_archive[0..mhc_size], &expected);
    if (oracle == .mismatch) return error.EncodedHeaderOracleRejected;
    if (oracle == .unsupported) harness.unverified(r, "libarchive cannot read encoded headers.");

    const mhe_read_nodes = [_]typed.Option{typed.bytesOption(1, 1, sz_enc_password)};
    const mhe_write_nodes = [_]typed.Option{
        typed.bytesOption(1, 1, sz_enc_password),
        typed.scalarOption(14, 1, 2),
    };
    const mhe_size = try sevenZipWrite(r, &entries, &sz_enc_archive, &mhe_write_nodes);
    _ = readCount(r, sz_enc_archive[0..mhe_size], &.{}, .{});
    try harness.requireStatus(r, abi.Status.unsupported);
    try sevenZipReadExpected(r, sz_enc_archive[0..mhe_size], 0, &sz_enc_output, &sz_enc_data, &mhe_read_nodes, .{});
    @memset(&sz_enc_output, 0xa5);
    const wrong_options = [_]typed.Option{typed.bytesOption(1, 1, "wrong")};
    _ = readOrdinal(r, sz_enc_archive[0..mhe_size], 0, &sz_enc_output, &wrong_options, .{});
    try harness.requireStatus(r, abi.Status.integrity_failure);
    if (std.mem.find(u8, typed.detailText(&r.fault), "wrong_password") == null) return error.EncodedHeaderWrongPasswordMismatch;
    if (!harness.allBytesEqual(&sz_enc_output, 0xa5)) return error.EncodedHeaderWrongPasswordWroteSink;

    @memset(&sz_enc_output, 0xa5);
    _ = try sevenZipRead(r, &fixtures.sz_encoded_header_fixture, 0, &sz_enc_output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 97) return error.EncodedHeaderFixtureMismatch;
    @memset(&sz_enc_output, 0xa5);
    _ = try sevenZipRead(r, &fixtures.sz_encrypted_header_fixture, 0, &sz_enc_output, &mhe_read_nodes, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 97) return error.EncryptedHeaderFixtureMismatch;
}

fn runSolid(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_solid_data);
    const parts = [_][]const u8{ sz_solid_data[0..200], sz_solid_data[200..400], sz_solid_data[400..600] };
    var nodes: [3]SzEntry = undefined;
    var name_buffers: [3][16]u8 = undefined;
    for (0..3) |index| {
        var name_writer: std.Io.Writer = std.Io.Writer.fixed(&name_buffers[index]);
        name_writer.print("s{d}.bin", .{index}) catch return error.NameFormat;
        nodes[index] = entryPlain(name_writer.buffered(), parts[index]);
    }
    const archive_size = try sevenZipWrite(r, nodes[0..], &sz_coded_archive, &.{});
    try sevenZipEntryCount(r, sz_coded_archive[0..archive_size], 3);
    for (0..3) |index| {
        try sevenZipReadExpected(r, sz_coded_archive[0..archive_size], @intCast(index), &sz_coded_output, parts[index], &.{}, .{});
    }
}

fn runPpmdErrors(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_ppmd_data);
    const entries = [_]SzEntry{entryWithMethod("p0.bin", &sz_ppmd_data, 14)};
    const archive_size = try sevenZipWrite(r, &entries, &sz_coded_archive, &.{});
    var empty: [0]u8 = .{};
    _ = readOrdinal(r, sz_coded_archive[0..archive_size], 0, &empty, &.{}, .{});
    if (r.status == abi.Status.ok) return error.UnexpectedAcceptance;
}

var sz_ppmd_data: [600]u8 = undefined;

fn runPpmd(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_ppmd_data);
    const parts = [_][]const u8{ sz_ppmd_data[0..200], sz_ppmd_data[200..400], sz_ppmd_data[400..600] };
    var nodes: [3]SzEntry = undefined;
    var name_buffers: [3][16]u8 = undefined;
    for (0..3) |i| {
        var name_writer: std.Io.Writer = std.Io.Writer.fixed(&name_buffers[i]);
        name_writer.print("p{d}.bin", .{i}) catch return error.NameFormat;
        const name = name_writer.buffered();
        nodes[i] = entryWithMethod(name, parts[i], 14);
    }
    const archive_size = try sevenZipWrite(r, nodes[0..], &sz_coded_archive, &.{});
    for (0..3) |i| {
        try sevenZipReadExpected(r, sz_coded_archive[0..archive_size], i, &sz_coded_output, parts[i], &.{}, .{});
    }
    var expected: [3]lib.ExpectedEntry = undefined;
    for (0..3) |i| {
        var expected_name: std.Io.Writer = std.Io.Writer.fixed(&name_buffers[i]);
        expected_name.print("p{d}.bin", .{i}) catch return error.NameFormat;
        expected[i] = .{ .name = expected_name.buffered(), .data = parts[i] };
    }
    const oracle = lib.archiveReadMatches(sz_coded_archive[0..archive_size], &expected);
    if (oracle == .mismatch) return error.PpmdSolidOracleRejected;
    if (oracle == .unsupported) harness.unverified(r, "libarchive lacks solid PPMd; readback covers the archive.");
}

const sz_base: harness.Plan = .{ .label = "", .run = undefined, .workspace_size = undefined, .output_size = 1024, .encoded_size = 65536 };

const vendor_provider: u64 = 2;
const grammar_vendor_servable = options.grammar_impl == .vendor or options.grammar_impl == .mergeable;

var sz_vendor_archive: [64 * 1024]u8 = undefined;
var sz_vendor_output: [1024]u8 = undefined;
var sz_vendor_payload: [512]u8 = undefined;

fn writeWithProvider(r: *Runner, provider: u32, entries: []const SzEntry, archive: []u8) !usize {
    const query = queryWrite(r, entries, &.{}, .{ .provider = provider });
    try harness.requireStatus(r, abi.Status.ok);
    const size = std.math.cast(usize, query.produced) orelse return error.ProviderQueryCapacity;
    if (size == 0 or size > archive.len) return error.ProviderQueryCapacity;
    const write = writeArchive(r, entries, archive[0..size], &.{}, .{ .provider = provider });
    try harness.requireStatus(r, abi.Status.ok);
    if (write.produced != size) return error.ProviderWriteLengthMismatch;
    return size;
}

fn readWithProvider(r: *Runner, provider: u32, archive: []const u8, ordinal: u64, output: []u8) !usize {
    const outcome = readOrdinal(r, archive, ordinal, output, &.{}, .{ .provider = provider });
    try harness.requireStatus(r, abi.Status.ok);
    return @intCast(outcome.produced);
}

fn rejectWithProvider(r: *Runner, provider: u32, entries: []const SzEntry, sink: []u8) !void {
    @memset(sink, 0xa5);
    _ = writeArchive(r, entries, sink, &.{}, .{ .provider = provider });
    try harness.requireStatus(r, abi.Status.unsupported);
    if (!harness.allBytesEqual(sink, 0xa5)) return error.OutputChanged;
}

fn runVendorRoundTrip(r: *Runner) anyerror!void {
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_small);
    corpus.fillTiled(r.corpus_index, &sz_solid_data);
    const entries = [_]SzEntry{
        entryPlain("a.txt", &sz_small),
        entryPlain("b.bin", &sz_solid_data),
        .{ .name = "dir/" },
    };
    const size = try writeWithProvider(r, vendor_provider, &entries, &sz_vendor_archive);
    const archive = sz_vendor_archive[0..size];
    if (try readWithProvider(r, vendor_provider, archive, 0, &sz_vendor_output) != 0) return error.SzVendorDirectoryLength;
    if (try readWithProvider(r, vendor_provider, archive, 1, &sz_vendor_output) != sz_small.len) return error.SzVendorFirstLength;
    if (!std.mem.eql(u8, sz_vendor_output[0..sz_small.len], &sz_small)) return error.SzVendorFirstContent;
    if (try readWithProvider(r, vendor_provider, archive, 2, &sz_vendor_output) != sz_solid_data.len) return error.SzVendorSecondLength;
    if (!std.mem.eql(u8, sz_vendor_output[0..sz_solid_data.len], &sz_solid_data)) return error.SzVendorSecondContent;
}

fn runVendorUnsupported(r: *Runner) anyerror!void {
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_vendor_payload);
    const entries = [_]SzEntry{entryWithMethod("a.bin", &sz_vendor_payload, 1)};
    try rejectWithProvider(r, vendor_provider, &entries, &sz_vendor_output);
}

pub const vendor_scenarios: []const harness.Scenario = if (grammar_vendor_servable) blk: {
    const rows = harness.scenarios("seven_zip", &.{}, &.{
        .{ .name = "seven_zip vendor round trip", .run = runVendorRoundTrip, .workspace_size = 64 * 1024, .output_size = 1024, .encoded_size = 64 * 1024 },
        .{ .name = "seven_zip vendor unsupported method", .run = runVendorUnsupported, .workspace_size = 64 * 1024, .output_size = 1024, .encoded_size = 64 * 1024 },
    });
    break :blk &rows;
} else &.{};

pub const scenarios = harness.scenarios("seven_zip", harness.planRows(sz_base, &.{
    .{ .label = "seven_zip decoded", .run = runDecoded, .workspace_size = 65536 },
    .{ .label = "seven_zip checksum before publish", .run = runChecksumBeforePublish, .workspace_size = 65536 },
    .{ .label = "seven_zip coded", .run = runCoded, .workspace_size = 64 * 1024 * 1024 },
    .{ .label = "seven_zip encode advanced", .run = runEncodeAdvanced, .workspace_size = 48 * 1024 * 1024 },
    .{ .label = "seven_zip encrypted", .run = runEncrypted, .workspace_size = 64 * 1024 * 1024 },
    .{ .label = "seven_zip encrypted provider", .run = runEncryptedProvider, .workspace_size = 64 * 1024 * 1024 },
    .{ .label = "seven_zip encoded headers", .run = runEncodedHeaders, .workspace_size = 64 * 1024 * 1024 },
    .{ .label = "seven_zip filters", .run = runFilters, .workspace_size = 48 * 1024 * 1024 },
    .{ .label = "seven_zip solid", .run = runSolid, .workspace_size = 32 * 1024 * 1024 },
    .{ .label = "seven_zip ppmd", .run = runPpmd, .workspace_size = 32 * 1024 * 1024 },
    .{ .label = "seven_zip strictness", .run = runStrictness, .workspace_size = 1024 * 1024 },
}), &.{
    .{ .name = "seven_zip ppmd errors", .run = runPpmdErrors, .workspace_size = 32 * 1024 * 1024, .output_size = 2048, .encoded_size = 16384 },
});

const system_provider: u64 = 3;
const grammar_system_linked = options.grammar_system or options.grammar_impl == .mergeable;
const grammar_system_sevenzip_servable = grammar_system_linked and options.system_libarchive;

var sz_system_archive: [64 * 1024]u8 = undefined;
var sz_system_output: [1024]u8 = undefined;

fn runSystemRoundTrip(r: *Runner) anyerror!void {
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_small);
    corpus.fillTiled(r.corpus_index, &sz_solid_data);
    const entries = [_]SzEntry{
        entryPlain("a.txt", &sz_small),
        entryPlain("b.bin", &sz_solid_data),
        .{ .name = "dir/" },
    };
    const size = try writeWithProvider(r, system_provider, &entries, &sz_system_archive);
    const archive = sz_system_archive[0..size];
    if (try readWithProvider(r, system_provider, archive, 0, &sz_system_output) != sz_small.len) return error.SzSystemFirstLength;
    if (!std.mem.eql(u8, sz_system_output[0..sz_small.len], &sz_small)) return error.SzSystemFirstContent;
    if (try readWithProvider(r, system_provider, archive, 1, &sz_system_output) != sz_solid_data.len) return error.SzSystemSecondLength;
    if (!std.mem.eql(u8, sz_system_output[0..sz_solid_data.len], &sz_solid_data)) return error.SzSystemSecondContent;
    if (try readWithProvider(r, system_provider, archive, 2, &sz_system_output) != 0) return error.SzSystemDirectoryLength;
}

fn runSystemRejected(r: *Runner) anyerror!void {
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_small);
    const entries = [_]SzEntry{entryPlain("a.txt", &sz_small)};
    try rejectWithProvider(r, system_provider, &entries, &sz_system_output);
}

pub const system_scenarios: []const harness.Scenario = if (grammar_system_linked) blk: {
    const rows = harness.scenarios("seven_zip", &.{}, &.{
        .{
            .name = if (grammar_system_sevenzip_servable) "seven_zip system round trip" else "seven_zip system unprovisioned rejected",
            .run = if (grammar_system_sevenzip_servable) runSystemRoundTrip else runSystemRejected,
            .workspace_size = 64 * 1024,
            .output_size = 1024,
            .encoded_size = 64 * 1024,
        },
    });
    break :blk &rows;
} else &.{};

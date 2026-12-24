const std = @import("std");

const options = @import("options");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const fixtures = @import("fixtures.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");

const Runner = harness.Runner;
const typed = harness.typed;

const ZipEntry = struct {
    name: []const u8,
    data: []const u8 = &.{},
    typeflag: ?u64 = null,
    method: ?u64 = null,
    mode: ?u64 = null,
    data_descriptor: bool = false,
};

fn entryWithMethod(name: []const u8, data: []const u8, method: u64) ZipEntry {
    return .{ .name = name, .data = data, .method = method };
}

const PlanConfig = struct {
    provider: ?u32 = null,
    limits: typed.LimitsSpec = .{},
};

const ZipCrypto = struct {
    password: ?[]const u8 = null,
    algorithm: ?u64 = null,
    kdf_limit: ?u64 = null,
    lifetime: ?u64 = null,
    profile: ?bool = null,
};

fn cryptoProfilePresent(spec: ZipCrypto) bool {
    return spec.profile orelse (spec.password != null);
}

fn cryptoPairingStatus(spec: ZipCrypto) u32 {
    return if (cryptoProfilePresent(spec) == (spec.password != null)) abi.Status.ok else abi.Status.invalid_call;
}

fn cryptoOptions(spec: ZipCrypto, out: []typed.Option) []const typed.Option {
    var count: usize = 0;
    if (spec.password) |value| {
        if (value.len != 0) {
            out[count] = typed.bytesOption(1, 1, value);
            count += 1;
        }
    }
    if (spec.algorithm) |value| {
        out[count] = typed.scalarOption(1, 2, value);
        count += 1;
    }
    if (spec.kdf_limit) |value| {
        out[count] = typed.scalarOption(1, 3, value);
        count += 1;
    }
    if (spec.lifetime) |value| {
        out[count] = typed.scalarOption(1, 4, value);
        count += 1;
    }
    return out[0..count];
}

const OptionList = struct {
    items: [32]typed.Option = undefined,
    count: usize = 0,

    fn push(self: *OptionList, item: typed.Option) void {
        self.items[self.count] = item;
        self.count += 1;
    }

    fn appendEntries(self: *OptionList, entries: []const ZipEntry) void {
        var uniform_method: ?u64 = null;
        var method_varies = false;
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
            if (entry.data_descriptor) any_descriptor = true;
        }
        if (!method_varies and entries.len > 0) {
            if (uniform_method) |value| self.push(typed.scalarOption(2, 7, value));
        }
        if (any_descriptor) self.push(typed.scalarOption(1, 5, 1));
    }

    fn encode(self: *OptionList, storage: []u8) []u8 {
        return typed.encodeOptions(storage, self.items[0..self.count]);
    }
};

fn buildManifest(storage: []typed.Metadata, entries: []const ZipEntry) []typed.Metadata {
    std.debug.assert(entries.len <= storage.len);
    for (entries, 0..) |item, index| {
        storage[index] = typed.metadataFor(.{
            .name = item.name,
            .data = item.data,
            .typeflag = item.typeflag,
            .mode = item.mode,
        }, index);
    }
    return storage[0..entries.len];
}

fn entryParts(storage: [][]const u8, entries: []const ZipEntry) []const []const u8 {
    std.debug.assert(entries.len <= storage.len);
    for (entries, 0..) |item, index| storage[index] = item.data;
    return storage[0..entries.len];
}

fn encodeWriteOptions(storage: []u8, extra: []const typed.Option, entries: []const ZipEntry) []u8 {
    var list = OptionList{};
    for (extra) |item| list.push(item);
    list.appendEntries(entries);
    return list.encode(storage);
}

fn queryWrite(r: *Runner, entries: []const ZipEntry, extra: []const typed.Option, config: PlanConfig) typed.Outcome {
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
    var plan = typed.profilePlan(harness.ids.zip, typed.verb.write, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = option_bytes,
        .manifest = manifest,
        .limits = config.limits,
    }).?;
    return typed.execute(r, &plan, &source, &sink, .{});
}

fn writeArchive(r: *Runner, entries: []const ZipEntry, destination: []u8, extra: []const typed.Option, config: PlanConfig) typed.Outcome {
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
    var plan = typed.profilePlan(harness.ids.zip, typed.verb.write, &source_stream, &sink_stream, .{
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
    var plan = typed.profilePlan(harness.ids.zip, typed.verb.read, &source_stream, &sink_stream, .{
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

const InfoOutcome = struct {
    status: u32 = typed.Status.ok,
    fault: typed.Fault = undefined,
    meta: typed.Metadata = undefined,
};

fn readInfo(r: *Runner, archive: []const u8, ordinal: u64, name_buf: []u8) InfoOutcome {
    var out = InfoOutcome{ .fault = typed.emptyFault(), .meta = typed.emptyMetadata() };
    var source = typed.Source.span(archive);
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var plan = typed.profilePlan(harness.ids.zip, typed.verb.read, &source_stream, &sink_stream, .{}).?;
    var session = typed.Session.init(&plan);
    out.status = session.probe();
    if (out.status == typed.Status.ok) {
        var storage_len: usize = std.math.cast(usize, session.resolution.storage_size) orelse return out;
        var storage: ?[]u8 = null;
        defer if (storage) |slice| r.gpa.free(slice);
        var attempts: usize = 0;
        while (attempts < 64) : (attempts += 1) {
            if (storage) |slice| {
                r.gpa.free(slice);
                storage = null;
            }
            storage = r.gpa.alloc(u8, storage_len) catch {
                session.fault = typed.emptyFault();
                session.fault.cause = typed.cause.memory;
                out.status = typed.Status.insufficient_capacity;
                break;
            };
            source.reset();
            const open_status = session.open(storage.?);
            if (open_status == typed.Status.ok) {
                out.status = typed.Status.ok;
                break;
            }
            out.status = open_status;
            if (open_status == typed.Status.insufficient_capacity and session.fault.cause == typed.cause.capacity) {
                const required = std.math.cast(usize, session.fault.required) orelse 0;
                if (required > storage_len and attempts < 63) {
                    storage_len = required;
                    continue;
                }
            }
            break;
        }
        if (out.status == typed.Status.ok) {
            var meta = typed.emptyMetadata();
            meta.ordinal = ordinal;
            if (name_buf.len != 0) meta.name = name_buf.ptr;
            meta.name_capacity = name_buf.len;
            var link_buf: [4096]u8 = undefined;
            meta.link = &link_buf;
            meta.link_capacity = link_buf.len;
            out.status = session.entry(typed.op.info, &meta);
            out.meta = meta;
            _ = session.close();
        }
    }
    out.fault = if (out.status == typed.Status.ok) typed.emptyFault() else session.fault;
    r.status = out.status;
    r.fault = out.fault;
    r.resolution = session.resolution;
    r.response.byte_length = if (out.status == typed.Status.ok) out.meta.size else 0;
    return out;
}

fn volumeLens(parts: []const []const u8, storage: []u8) []u8 {
    std.debug.assert(parts.len * 8 <= storage.len);
    for (parts, 0..) |part, index| std.mem.writeInt(u64, storage[index * 8 ..][0..8], part.len, .little);
    return storage[0 .. parts.len * 8];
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

fn zipReadOrdinal0(r: *Runner, archive: []const u8, output: []u8, expected: []const u8) !void {
    @memset(output, 0xa5);
    _ = readOrdinal(r, archive, 0, output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, output[0..expected.len], expected)) {
        return error.ZipReadMismatch;
    }
}

fn expectWrongPasswordRejected(r: *Runner) !void {
    if (r.status == abi.Status.integrity_failure) {
        if (std.mem.find(u8, typed.detailText(&r.fault), "wrong_password") != null) return error.WrongPasswordDiagnosticMismatch;
        return;
    }
    try harness.requireStatus(r, abi.Status.invalid_data);
    if (std.mem.find(u8, typed.detailText(&r.fault), "wrong_password") == null) return error.WrongPasswordDiagnosticMismatch;
}

fn expectCryptoRejection(r: *Runner, sink: []u8, password: []const u8, extra: []const typed.Option, entries: []const ZipEntry, status: u32, detail_marker: []const u8) !void {
    var combined: [8]typed.Option = undefined;
    combined[0] = typed.bytesOption(1, 1, password);
    std.debug.assert(1 + extra.len <= combined.len);
    for (extra, 0..) |item, index| combined[1 + index] = item;
    _ = writeArchive(r, entries, sink, combined[0 .. 1 + extra.len], .{});
    try harness.requireStatus(r, status);
    if (std.mem.find(u8, typed.detailText(&r.fault), detail_marker) == null) return error.CryptoDiagnosticMismatch;
}

fn setupZip(r: *Runner) void {
    r.profile_id = harness.ids.zip;
}

var zip_meta_archive: [64 * 1024]u8 = undefined;
var zip_meta_output: [1024]u8 = undefined;

fn zipMetadata(r: *Runner, archive: []const u8, ordinal: u64, expected_name: []const u8, expected_size: usize, expected_typeflag: u8) !void {
    var name_buffer: [64]u8 = undefined;
    const info = readInfo(r, archive, ordinal, &name_buffer);
    if (info.status != abi.Status.ok) return error.ZipMetadataQueryFailed;
    if (r.response.byte_length != expected_size or info.meta.size != expected_size) return error.ZipMetadataSizeMismatch;
    if (info.meta.name_length != expected_name.len or !std.mem.eql(u8, name_buffer[0..expected_name.len], expected_name)) return error.ZipMetadataNameMismatch;
    if (info.meta.type != expected_typeflag) return error.ZipMetadataTypeflagMismatch;
}

fn zipRejectWrite(r: *Runner, entries: []const ZipEntry, status: u32) !void {
    @memset(&zip_meta_output, 0xa5);
    _ = writeArchive(r, entries, &zip_meta_output, &.{}, .{});
    try harness.requireStatus(r, status);
    if (!harness.allBytesEqual(&zip_meta_output, 0xa5)) return error.OutputChanged;
}

fn runMetadata(r: *Runner) anyerror!void {
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_small);
    const entries = [_]ZipEntry{ .{ .name = "dir/" }, entryWithMethod("a.txt", &zip_small, 0) };
    const size = try zipWriteWithCrypto(r, &entries, &zip_meta_archive, "", null, null, null);
    try zipMetadata(r, zip_meta_archive[0..size], 0, "dir/", 0, '5');
    try zipMetadata(r, zip_meta_archive[0..size], 1, "a.txt", zip_small.len, '0');
    const zero_mode = [_]ZipEntry{.{ .name = "m0.txt", .data = &zip_small, .mode = 0 }};
    try zipRejectWrite(r, &zero_mode, abi.Status.invalid_call);
    const dir_data = [_]ZipEntry{.{ .name = "bad/", .data = &zip_small }};
    try zipRejectWrite(r, &dir_data, abi.Status.invalid_call);
}

var zip_small: [32]u8 = undefined;
var zip_large: [445]u8 = undefined;
var zip_big: [882]u8 = undefined;
var zip_encmethods_payload: [128]u8 = undefined;
var zip_enc_archive: [4096]u8 = undefined;
var zip_enc_archive_size: usize = 0;
var zip_trad_archive: [16384]u8 = undefined;
var zip_trad_archive_size: usize = 0;
var zip_methods_archive: [65536]u8 = undefined;

const archive_volumes: u32 = 14;
const archive_volume_size: u32 = 15;

const zip_span_volume: u64 = 4096;

var zip_span_a: [32]u8 = undefined;
var zip_span_b: [6144]u8 = undefined;
var zip_span_archive: [16384]u8 = undefined;

fn zipWrapOne(out: []u8, name: []const u8, method: u16, flags: u16, compressed: []const u8, crc: u32, uncompressed_size: u32) usize {
    @memset(out[0..512], 0);
    var pos: usize = 0;
    const put16 = struct {
        fn f(dst: []u8, cursor: *usize, value: u16) void {
            dst[cursor.*] = @truncate(value);
            dst[cursor.* + 1] = @truncate(value >> 8);
            cursor.* += 2;
        }
    }.f;
    const put32 = struct {
        fn f(dst: []u8, cursor: *usize, value: u32) void {
            dst[cursor.*] = @truncate(value);
            dst[cursor.* + 1] = @truncate(value >> 8);
            dst[cursor.* + 2] = @truncate(value >> 16);
            dst[cursor.* + 3] = @truncate(value >> 24);
            cursor.* += 4;
        }
    }.f;
    out[pos..][0..4].* = "PK\x03\x04".*;
    pos += 4;
    out[pos] = 20;
    pos += 1;
    out[pos] = 0;
    pos += 1;
    put16(out, &pos, flags);
    put16(out, &pos, method);
    put32(out, &pos, 0);
    put32(out, &pos, crc);
    put32(out, &pos, @intCast(compressed.len));
    put32(out, &pos, uncompressed_size);
    put16(out, &pos, @intCast(name.len));
    put16(out, &pos, 0);
    @memcpy(out[pos .. pos + name.len], name);
    pos += name.len;
    @memcpy(out[pos .. pos + compressed.len], compressed);
    pos += compressed.len;
    const local_size = pos;
    const central = pos;
    out[pos..][0..4].* = "PK\x01\x02".*;
    pos += 4;
    out[pos] = 20;
    pos += 1;
    out[pos] = 0;
    pos += 1;
    out[pos] = 20;
    pos += 1;
    out[pos] = 0;
    pos += 1;
    put16(out, &pos, flags);
    put16(out, &pos, method);
    put32(out, &pos, 0);
    put32(out, &pos, crc);
    put32(out, &pos, @intCast(compressed.len));
    put32(out, &pos, uncompressed_size);
    put16(out, &pos, @intCast(name.len));
    put16(out, &pos, 0);
    put16(out, &pos, 0);
    put16(out, &pos, 0);
    put16(out, &pos, 0);
    put32(out, &pos, 0);
    put32(out, &pos, 0);
    @memcpy(out[pos .. pos + name.len], name);
    pos += name.len;
    const central_end = pos;
    out[pos..][0..4].* = "PK\x05\x06".*;
    pos += 4;
    put32(out, &pos, 0);
    put16(out, &pos, 1);
    put16(out, &pos, 1);
    const central_size = central_end - central;
    put32(out, &pos, @intCast(central_size));
    put32(out, &pos, @intCast(local_size));
    put16(out, &pos, 0);
    return pos;
}

fn expectCryptoPairingRejected(r: *Runner, spec: ZipCrypto, sink: []u8) !void {
    const status_value = cryptoPairingStatus(spec);
    if (status_value == abi.Status.ok) return error.CryptoPairingNotRejected;
    @memset(sink, 0xa5);
    r.status = status_value;
    r.fault = typed.emptyFault();
    r.fault.cause = typed.cause.call;
    r.response.byte_length = 0;
    try harness.requireStatus(r, abi.Status.invalid_call);
    if (!harness.allBytesEqual(sink, 0xa5)) return error.OutputChanged;
}

fn zipWriteWithCrypto(r: *Runner, entries: []const ZipEntry, archive: []u8, password: []const u8, algo: ?u64, kdf_limit: ?u64, lifetime: ?u64) !usize {
    const spec = ZipCrypto{
        .password = if (password.len != 0) password else null,
        .algorithm = algo,
        .kdf_limit = kdf_limit,
        .lifetime = lifetime,
    };
    var option_storage: [16]typed.Option = undefined;
    const crypto_opts = cryptoOptions(spec, option_storage[0..]);
    const query = queryWrite(r, entries, crypto_opts, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (query.produced == 0 or query.produced > archive.len) return error.ZipQueryCapacity;
    const size: usize = @intCast(query.produced);
    const write = writeArchive(r, entries, archive[0..size], crypto_opts, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (write.produced != size) return error.ZipWriteLengthMismatch;
    return size;
}

fn zipReadWithPassword(r: *Runner, archive: []const u8, ordinal: u64, output: []u8, password: []const u8) !usize {
    const spec = ZipCrypto{ .password = if (password.len != 0) password else null };
    var option_storage: [8]typed.Option = undefined;
    const crypto_opts = cryptoOptions(spec, option_storage[0..]);
    const outcome = readOrdinal(r, archive, ordinal, output, crypto_opts, .{});
    return @intCast(outcome.produced);
}

fn zipReadWithPasswordProvider(r: *Runner, archive: []const u8, ordinal: u64, output: []u8, password: []const u8, provider: u64) !usize {
    const spec = ZipCrypto{ .password = if (password.len != 0) password else null };
    var option_storage: [8]typed.Option = undefined;
    const crypto_opts = cryptoOptions(spec, option_storage[0..]);
    const outcome = readOrdinal(r, archive, ordinal, output, crypto_opts, .{ .provider = @intCast(provider) });
    return @intCast(outcome.produced);
}

fn zipWriteWithProvider(r: *Runner, provider: u32, entries: []const ZipEntry, archive: []u8) !usize {
    const query = queryWrite(r, entries, &.{}, .{ .provider = provider });
    try harness.requireStatus(r, abi.Status.ok);
    const size = std.math.cast(usize, query.produced) orelse return error.ProviderQueryCapacity;
    if (size == 0 or size > archive.len) return error.ProviderQueryCapacity;
    const write = writeArchive(r, entries, archive[0..size], &.{}, .{ .provider = provider });
    try harness.requireStatus(r, abi.Status.ok);
    if (write.produced != size) return error.ProviderWriteLengthMismatch;
    return size;
}

fn zipReadWithProvider(r: *Runner, provider: u32, archive: []const u8, ordinal: u64, output: []u8) !usize {
    const outcome = readOrdinal(r, archive, ordinal, output, &.{}, .{ .provider = provider });
    try harness.requireStatus(r, abi.Status.ok);
    return @intCast(outcome.produced);
}

fn zipRejectWithProvider(r: *Runner, provider: u32, entries: []const ZipEntry, sink: []u8) !void {
    @memset(sink, 0xa5);
    _ = writeArchive(r, entries, sink, &.{}, .{ .provider = provider });
    try harness.requireStatus(r, abi.Status.unsupported);
    if (!harness.allBytesEqual(sink, 0xa5)) return error.OutputChanged;
}

fn runProviderSelection(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation serves store and deflate in the clear; this first-party route is counted as a skip.")) return;
    if (!harness.offprem_servable) return;
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_small);
    corpus.fillTiled(r.corpus_index, &zip_large);
    const entries = [_]ZipEntry{ entryWithMethod("a.txt", &zip_small, 8), entryWithMethod("b.txt", &zip_large, 0) };
    zip_enc_archive_size = try zipWriteWithCrypto(r, &entries, &zip_enc_archive, "s3cret", null, null, null);
    var default_output: [zip_large.len]u8 = undefined;
    const default_len = try zipReadWithPassword(r, zip_enc_archive[0..zip_enc_archive_size], 1, &default_output, "s3cret");
    var provider_output: [zip_large.len]u8 = undefined;
    const provider_len = try zipReadWithPasswordProvider(r, zip_enc_archive[0..zip_enc_archive_size], 1, &provider_output, "s3cret", 1);
    if (provider_len != default_len) return error.ProviderReadLengthMismatch;
    if (!std.mem.eql(u8, provider_output[0..provider_len], default_output[0..default_len])) return error.ProviderReadContentMismatch;
    if (!std.mem.eql(u8, provider_output[0..zip_large.len], &zip_large)) return error.ProviderPlaintextMismatch;
}

fn runEncrypted(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation serves store and deflate in the clear; this first-party route is counted as a skip.")) return;
    if (harness.leafVendorSkip(r, "the zip format's vendor grammar implementation does not serve this operation.")) return;
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_small);
    corpus.fillTiled(r.corpus_index, &zip_large);
    const entries = [_]ZipEntry{ entryWithMethod("a.txt", &zip_small, 8), entryWithMethod("b.txt", &zip_large, 0) };
    const password = "s3cret";
    const password_options = [_]typed.Option{typed.bytesOption(1, 1, password)};
    zip_enc_archive_size = try zipWriteWithCrypto(r, &entries, &zip_enc_archive, password, null, null, null);
    const version: u16 = @as(u16, zip_enc_archive[4]) | (@as(u16, zip_enc_archive[5]) << 8);
    const flags: u16 = @as(u16, zip_enc_archive[6]) | (@as(u16, zip_enc_archive[7]) << 8);
    const method: u16 = @as(u16, zip_enc_archive[8]) | (@as(u16, zip_enc_archive[9]) << 8);
    const crc: u32 = @as(u32, zip_enc_archive[14]) | (@as(u32, zip_enc_archive[15]) << 8) | (@as(u32, zip_enc_archive[16]) << 16) | (@as(u32, zip_enc_archive[17]) << 24);
    const name_length: u16 = @as(u16, zip_enc_archive[26]) | (@as(u16, zip_enc_archive[27]) << 8);
    const extra_length: u16 = @as(u16, zip_enc_archive[28]) | (@as(u16, zip_enc_archive[29]) << 8);
    if (method != 99 or (flags & 1) == 0 or version != 51 or crc != 0 or name_length != 5 or extra_length != 11) {
        return error.EncryptedLocalHeaderMismatch;
    }
    const extra = zip_enc_archive[30 + name_length ..];
    const ef_id: u16 = @as(u16, extra[0]) | (@as(u16, extra[1]) << 8);
    const ef_len: u16 = @as(u16, extra[2]) | (@as(u16, extra[3]) << 8);
    if (ef_id != 0x9901 or ef_len != 7 or extra[4] != 2 or extra[5] != 0 or extra[6] != 'A' or extra[7] != 'E' or extra[8] != 3) {
        return error.AesExtraFieldMismatch;
    }
    const actual_method: u16 = @as(u16, extra[9]) | (@as(u16, extra[10]) << 8);
    if (actual_method != 8) return error.AesActualMethodMismatch;
    var output: [1024]u8 = undefined;
    _ = try zipReadWithPassword(r, zip_enc_archive[0..zip_enc_archive_size], 0, &output, password);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_small.len or !std.mem.eql(u8, output[0..zip_small.len], &zip_small)) {
        return error.EncryptedSpanReadMismatch;
    }
    var output2: [512]u8 = undefined;
    _ = try zipReadWithPassword(r, zip_enc_archive[0..zip_enc_archive_size], 1, &output2, password);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_large.len or !std.mem.eql(u8, output2[0..zip_large.len], &zip_large)) {
        return error.EncryptedOrdinalMismatch;
    }
    @memset(&output, 0xa5);
    _ = readOrdinal(r, zip_enc_archive[0..zip_enc_archive_size], 0, &output, &password_options, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_small.len or !std.mem.eql(u8, output[0..zip_small.len], &zip_small)) {
        return error.EncryptedCallbackReadMismatch;
    }
    @memset(&output, 0xa5);
    _ = readOrdinal(r, zip_enc_archive[0..zip_enc_archive_size], 0, &output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.unsupported);
    if (!harness.allBytesEqual(&output, 0xa5)) return error.OutputChanged;
    @memset(&output, 0xa5);
    const wrong_options = [_]typed.Option{typed.bytesOption(1, 1, "wrong")};
    _ = readOrdinal(r, zip_enc_archive[0..zip_enc_archive_size], 0, &output, &wrong_options, .{});
    try expectWrongPasswordRejected(r);
    if (!harness.allBytesEqual(&output, 0xa5)) return error.WrongPasswordDiagnosticMismatch;
    zip_enc_archive[64] ^= 0xff;
    @memset(&output, 0xa5);
    _ = readOrdinal(r, zip_enc_archive[0..zip_enc_archive_size], 0, &output, &password_options, .{});
    zip_enc_archive[64] ^= 0xff;
    try harness.requireStatus(r, abi.Status.integrity_failure);
    if (!harness.allBytesEqual(&output, 0xa5)) return error.EncryptedCorruptionChangedOutput;
    @memset(&output, 0xa5);
    _ = readOrdinal(r, zip_enc_archive[0 .. zip_enc_archive_size / 2], 0, &output, &password_options, .{});
    if (r.status == abi.Status.ok or !harness.allBytesEqual(&output, 0xa5)) return error.UnexpectedAcceptance;
    var sink_buffer: [512]u8 = undefined;
    const kdf_extra = [_]typed.Option{typed.scalarOption(1, 3, 500)};
    try expectCryptoRejection(r, &sink_buffer, password, &kdf_extra, &entries, abi.Status.resource_limit, "kdf_limit");
    const lifetime_extra = [_]typed.Option{typed.scalarOption(1, 4, 1)};
    try expectCryptoRejection(r, &sink_buffer, password, &lifetime_extra, &entries, abi.Status.resource_limit, "password_lifetime");
    var aes128_archive: [4096]u8 = undefined;
    const aes128_size = try zipWriteWithCrypto(r, &entries, &aes128_archive, password, 1, null, null);
    const aes128_extra = aes128_archive[30 + 5 ..];
    const aes128_id: u16 = @as(u16, aes128_extra[0]) | (@as(u16, aes128_extra[1]) << 8);
    if (aes128_id != 0x9901 or aes128_extra[4] != 2 or aes128_extra[8] != 1) return error.Aes128ExtraMismatch;
    var aes128_out: [1024]u8 = undefined;
    _ = try zipReadWithPassword(r, aes128_archive[0..aes128_size], 0, &aes128_out, password);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_small.len or !std.mem.eql(u8, aes128_out[0..zip_small.len], &zip_small)) {
        return error.Aes128RoundtripMismatch;
    }
    const algorithm_extra = [_]typed.Option{typed.scalarOption(1, 2, 4)};
    try expectCryptoRejection(r, &sink_buffer, password, &algorithm_extra, &entries, abi.Status.unsupported, "unsupported_algorithm");
    try expectCryptoPairingRejected(r, .{ .password = password, .profile = false }, &sink_buffer);
    try expectCryptoPairingRejected(r, .{ .profile = true }, &sink_buffer);
    const expected = [_]lib.ExpectedEntry{
        .{ .name = "a.txt", .data = &zip_small },
        .{ .name = "b.txt", .data = &zip_large },
    };
    const oracle = lib.archiveReadMatches(zip_enc_archive[0..zip_enc_archive_size], &expected);
    if (oracle == .mismatch) return error.EncryptedOracleRejected;
    if (oracle == .unsupported) harness.unverified(r, "libarchive cannot read AES zip.");
    const fixture_data = [_][]const u8{ &fixtures.zip_aes128_fixture, &fixtures.zip_aes192_fixture, &fixtures.zip_aes256_fixture };
    const fixture_expected = "encrypted\n";
    for (fixture_data) |fixture_bytes| {
        var fixture_output: [1024]u8 = undefined;
        @memset(&fixture_output, 0xa5);
        const fixture_options = [_]typed.Option{typed.bytesOption(1, 1, "foofoofoo")};
        _ = readOrdinal(r, fixture_bytes, 1, &fixture_output, &fixture_options, .{});
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != fixture_expected.len or !std.mem.eql(u8, fixture_output[0..fixture_expected.len], fixture_expected)) {
            return error.EncryptedFixtureReadMismatch;
        }
    }
    var eocd: usize = zip_enc_archive_size - 22;
    while (eocd > 0 and !(zip_enc_archive[eocd] == 0x50 and zip_enc_archive[eocd + 1] == 0x4b and zip_enc_archive[eocd + 2] == 0x05 and zip_enc_archive[eocd + 3] == 0x06)) {
        eocd -= 1;
    }
    if (eocd == 0) return error.EocdSignatureMissing;
    const central_offset: usize = @intCast(@as(u32, zip_enc_archive[eocd + 16]) | (@as(u32, zip_enc_archive[eocd + 17]) << 8) | (@as(u32, zip_enc_archive[eocd + 18]) << 16) | (@as(u32, zip_enc_archive[eocd + 19]) << 24));
    if (central_offset + 46 > zip_enc_archive_size or zip_enc_archive[central_offset] != 0x50 or zip_enc_archive[central_offset + 1] != 0x4b or zip_enc_archive[central_offset + 2] != 0x01 or zip_enc_archive[central_offset + 3] != 0x02) {
        return error.CentralHeaderSignatureMissing;
    }
    zip_enc_archive[central_offset + 8] |= 0x20;
    @memset(&output, 0xa5);
    _ = readOrdinal(r, zip_enc_archive[0..zip_enc_archive_size], 0, &output, &.{}, .{});
    zip_enc_archive[central_offset + 8] &= ~@as(u8, 0x20);
    try harness.requireStatus(r, abi.Status.unsupported);
    if (!harness.allBytesEqual(&output, 0xa5)) return error.Bit5ReadChangedOutput;
}

fn makeTraditionalZip(r: *Runner, method: u64) !void {
    const entries = [_]ZipEntry{ entryWithMethod("a.txt", &zip_small, method), entryWithMethod("b.txt", &zip_big, method) };
    const password = "s3cret";
    zip_trad_archive_size = try zipWriteWithCrypto(r, &entries, &zip_trad_archive, password, 0, null, null);
}

fn runTraditional(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation serves store and deflate in the clear; this first-party route is counted as a skip.")) return;
    if (harness.leafVendorSkip(r, "the zip format's vendor grammar implementation does not serve this operation.")) return;
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_small);
    corpus.fillTiled(r.corpus_index, &zip_big);
    try makeTraditionalZip(r, 0);
    var output: [1024]u8 = undefined;
    _ = try zipReadWithPassword(r, zip_trad_archive[0..zip_trad_archive_size], 0, &output, "s3cret");
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_small.len or !std.mem.eql(u8, output[0..zip_small.len], &zip_small)) {
        return error.TraditionalSpanReadMismatch;
    }
    _ = try zipReadWithPassword(r, zip_trad_archive[0..zip_trad_archive_size], 1, &output, "s3cret");
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_big.len or !std.mem.eql(u8, output[0..zip_big.len], &zip_big)) {
        return error.TraditionalCallbackReadMismatch;
    }
    @memset(&output, 0xa5);
    const wrong_options = [_]typed.Option{typed.bytesOption(1, 1, "wrong")};
    _ = readOrdinal(r, zip_trad_archive[0..zip_trad_archive_size], 0, &output, &wrong_options, .{});
    try expectWrongPasswordRejected(r);
    try makeTraditionalZip(r, 8);
    _ = try zipReadWithPassword(r, zip_trad_archive[0..zip_trad_archive_size], 0, &output, "s3cret");
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_small.len or !std.mem.eql(u8, output[0..zip_small.len], &zip_small)) {
        return error.TraditionalDeflateSpanMismatch;
    }
    _ = try zipReadWithPassword(r, zip_trad_archive[0..zip_trad_archive_size], 1, &output, "s3cret");
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_big.len or !std.mem.eql(u8, output[0..zip_big.len], &zip_big)) {
        return error.TraditionalDeflateCallbackMismatch;
    }
}

var zip_methods_bz_saved: [8192]u8 = undefined;
var zip_methods_bz_saved_size: usize = 0;
var zip_methods_saved: [4][8192]u8 = undefined;
var zip_methods_saved_sizes: [4]usize = @splat(0);

fn runMethods(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation serves store and deflate in the clear; this first-party route is counted as a skip.")) return;
    if (harness.leafVendorSkip(r, "the zip format's vendor grammar implementation does not serve this operation.")) return;
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_large);
    const crc = harness.crc32Ieee(&zip_large);
    var output: [1024]u8 = undefined;
    if (lib.bzip2Compress(&zip_large, &zip_methods_bz_saved)) |bz_size| {
        zip_methods_bz_saved_size = bz_size;
        var direct_output: [1024]u8 = undefined;
        var direct_source = typed.Source.span(zip_methods_bz_saved[0..bz_size]);
        var direct_sink = typed.Sink.staged(r.gpa, &direct_output);
        defer direct_sink.deinit();
        var direct_source_stream = direct_source.stream();
        var direct_sink_stream = direct_sink.stream();
        var direct_plan = typed.profilePlan(harness.ids.bzip2, typed.verb.decode, &direct_source_stream, &direct_sink_stream, .{}).?;
        _ = typed.execute(r, &direct_plan, &direct_source, &direct_sink, .{});
        const archive_size = zipWrapOne(&zip_methods_archive, "in.txt", 12, 0, zip_methods_bz_saved[0..bz_size], crc, @intCast(zip_large.len));
        try zipReadOrdinal0(r, zip_methods_archive[0..archive_size], &output, &zip_large);
    }
    var lzma_payload: [8192]u8 = undefined;
    var lzma_source = typed.Source.span(&zip_large);
    var lzma_sink = typed.Sink.staged(r.gpa, &lzma_payload);
    defer lzma_sink.deinit();
    var lzma_source_stream = lzma_source.stream();
    var lzma_sink_stream = lzma_sink.stream();
    const lzma_option_list = [_]typed.Option{typed.scalarOption(6, 1, 1 << 20)};
    var lzma_option_storage: [64]u8 = undefined;
    const lzma_option_bytes = typed.encodeOptions(&lzma_option_storage, &lzma_option_list);
    var lzma_plan = typed.profilePlan(harness.ids.lzma, typed.verb.encode, &lzma_source_stream, &lzma_sink_stream, .{ .options = lzma_option_bytes }).?;
    _ = typed.execute(r, &lzma_plan, &lzma_source, &lzma_sink, .{});
    if (r.status == abi.Status.ok) {
        const stream_size: usize = @intCast(r.response.byte_length);
        if (stream_size != 0 and stream_size + 9 <= zip_methods_saved[0].len) {
            std.mem.writeInt(u16, zip_methods_saved[0][0..2], 0x0306, .little);
            std.mem.writeInt(u16, zip_methods_saved[0][2..4], 5, .little);
            zip_methods_saved[0][4] = 0x5d;
            std.mem.writeInt(u32, zip_methods_saved[0][5..9], 1 << 20, .little);
            @memcpy(zip_methods_saved[0][9 .. 9 + stream_size], lzma_payload[0..stream_size]);
            zip_methods_saved_sizes[0] = 9 + stream_size;
        }
    }
    if (zip_methods_saved_sizes[0] != 0) {
        const archive_size = zipWrapOne(&zip_methods_archive, "in.txt", 14, 0x0002, zip_methods_saved[0][0..zip_methods_saved_sizes[0]], crc, @intCast(zip_large.len));
        try zipReadOrdinal0(r, zip_methods_archive[0..archive_size], &output, &zip_large);
    }
    var damaged: [2048]u8 = undefined;
    if (zip_methods_bz_saved_size >= 8) {
        const sizes = [_]usize{ zip_methods_bz_saved_size, zip_methods_saved_sizes[0] };
        const datas = [_][]const u8{ zip_methods_bz_saved[0..zip_methods_bz_saved_size], zip_methods_saved[0][0..zip_methods_saved_sizes[0]] };
        const methods = [_]u16{ 12, 14 };
        for (0..2) |t| {
            if (sizes[t] == 0) continue;
            @memcpy(damaged[0..sizes[t]], datas[t]);
            const damaged_size = sizes[t] - sizes[t] / 4;
            const bad_size = zipWrapOne(&zip_methods_archive, "bad.txt", methods[t], 0, damaged[0..damaged_size], crc, @intCast(zip_large.len));
            @memset(&output, 0xa5);
            _ = readOrdinal(r, zip_methods_archive[0..bad_size], 0, &output, &.{}, .{});
            if (r.status == abi.Status.ok) return error.DamagedMethodAccepted;
        }
    }
    var xz_payload: [4096]u8 = undefined;
    var xz_source = typed.Source.span(&zip_large);
    var xz_sink = typed.Sink.staged(r.gpa, &xz_payload);
    defer xz_sink.deinit();
    var xz_source_stream = xz_source.stream();
    var xz_sink_stream = xz_sink.stream();
    const xz_option_list = [_]typed.Option{typed.scalarOption(7, 4, 1 << 20)};
    var xz_option_storage: [64]u8 = undefined;
    const xz_option_bytes = typed.encodeOptions(&xz_option_storage, &xz_option_list);
    var xz_plan = typed.profilePlan(harness.ids.xz, typed.verb.encode, &xz_source_stream, &xz_sink_stream, .{ .options = xz_option_bytes }).?;
    _ = typed.execute(r, &xz_plan, &xz_source, &xz_sink, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const xz_size: usize = @intCast(r.response.byte_length);
    if (xz_size == 0 or xz_size >= xz_payload.len) return error.XzEncodeFailed;
    const archive_size = zipWrapOne(&zip_methods_archive, "in.txt", 95, 0, xz_payload[0..xz_size], crc, @intCast(zip_large.len));
    try zipReadOrdinal0(r, zip_methods_archive[0..archive_size], &output, &zip_large);
    const bad_size = zipWrapOne(&zip_methods_archive, "bad.txt", 95, 0, xz_payload[0 .. xz_size - 4], crc, @intCast(zip_large.len));
    @memset(&output, 0xa5);
    _ = readOrdinal(r, zip_methods_archive[0..bad_size], 0, &output, &.{}, .{});
    if (r.status == abi.Status.ok) return error.XzTruncatedAccepted;
    @memcpy(damaged[0..xz_size], xz_payload[0..xz_size]);
    damaged[xz_size / 2] ^= 0x20;
    const bad2_size = zipWrapOne(&zip_methods_archive, "bad.txt", 95, 0, damaged[0..xz_size], crc, @intCast(zip_large.len));
    @memset(&output, 0xa5);
    _ = readOrdinal(r, zip_methods_archive[0..bad2_size], 0, &output, &.{}, .{});
    if (r.status == abi.Status.ok) return error.XzDamagedAccepted;
}

fn runEncodeMethods(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation serves store and deflate in the clear; this first-party route is counted as a skip.")) return;
    if (harness.leafVendorSkip(r, "the zip format's vendor grammar implementation does not serve this operation.")) return;
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_encmethods_payload);
    const methods = [_]u16{ 12, 14, 93, 95, 9, 98 };
    var archive: [65536]u8 = undefined;
    var output: [1024]u8 = undefined;
    for (methods) |method| {
        const entries = [_]ZipEntry{entryWithMethod("enc.txt", &zip_encmethods_payload, method)};
        const size = try zipWriteWithCrypto(r, &entries, &archive, "", null, null, null);
        try zipReadOrdinal0(r, archive[0..size], &output, &zip_encmethods_payload);
        if (method != 95) {
            const expected = [_]lib.ExpectedEntry{
                .{ .name = "enc.txt", .data = &zip_encmethods_payload },
            };
            const oracle = lib.archiveReadMatches(archive[0..size], &expected);
            if (oracle == .mismatch) return error.EncmethodsOracleRejected;
            if (oracle == .unsupported) harness.unverifiedPrint(r, "libarchive cannot read method {d}.", .{method});
        }
    }
    const empty_methods = [_]u16{ 14, 98 };
    for (empty_methods) |method| {
        const entries = [_]ZipEntry{entryWithMethod("empty.txt", &.{}, method)};
        const size = try zipWriteWithCrypto(r, &entries, &archive, "", null, null, null);
        try zipReadOrdinal0(r, archive[0..size], &output, "");
    }
    const password = "zipcrypto-secret";
    const entries = [_]ZipEntry{entryWithMethod("crypto.txt", &zip_encmethods_payload, 14)};
    const size = try zipWriteWithCrypto(r, &entries, &archive, password, 0, null, null);
    @memset(&output, 0xa5);
    _ = try zipReadWithPassword(r, archive[0..size], 0, &output, password);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_encmethods_payload.len or !std.mem.eql(u8, output[0..zip_encmethods_payload.len], &zip_encmethods_payload)) {
        return error.EncmethodsCryptoReadMismatch;
    }
}

fn runRobust(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation serves store and deflate in the clear; this first-party route is counted as a skip.")) return;
    if (harness.leafVendorSkip(r, "the zip format's vendor grammar implementation does not serve this operation.")) return;
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_small);
    const entries = [_]ZipEntry{entryWithMethod("sfx.txt", &zip_small, 8)};
    const size = try zipWriteWithCrypto(r, &entries, &zip_enc_archive, "", null, null, null);
    const prefix = "#!/bin/sh\nexec unzip\n";
    var prefixed: [2048]u8 = undefined;
    @memcpy(prefixed[0..prefix.len], prefix);
    @memcpy(prefixed[prefix.len .. prefix.len + size], zip_enc_archive[0..size]);
    var output: [1024]u8 = undefined;
    @memset(&output, 0xa5);
    _ = readOrdinal(r, prefixed[0 .. prefix.len + size], 0, &output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != zip_small.len or !std.mem.eql(u8, output[0..zip_small.len], &zip_small)) {
        return error.SfxReadMismatch;
    }
    const data = "crc mismatch probe";
    const entries2 = [_]ZipEntry{entryWithMethod("crc.txt", data, 8)};
    const size2 = try zipWriteWithCrypto(r, &entries2, &zip_enc_archive, "", null, null, null);
    var index: usize = 0;
    while (index + 4 <= size2) : (index += 1) {
        if (zip_enc_archive[index] == 0x50 and zip_enc_archive[index + 1] == 0x4b and zip_enc_archive[index + 2] == 0x01 and zip_enc_archive[index + 3] == 0x02) {
            if (index + 20 <= size2) zip_enc_archive[index + 16] ^= 0xff;
            break;
        }
    }
    @memset(&output, 0xa5);
    _ = readOrdinal(r, zip_enc_archive[0..size2], 0, &output, &.{}, .{});
    if (r.status != abi.Status.ok and !harness.allBytesEqual(&output, 0xa5)) return error.CentralCrcChangedOutput;
    const entries3 = [_]ZipEntry{entryWithMethod("bad.txt", "unsupported method", 99)};
    _ = writeArchive(r, &entries3, &zip_enc_archive, &.{}, .{});
    try harness.requireStatus(r, abi.Status.unsupported);
    const foreign_data = "system unzip check";
    const entries4 = [_]ZipEntry{entryWithMethod("system.txt", foreign_data, 8)};
    const size4 = try zipWriteWithCrypto(r, &entries4, &zip_enc_archive, "", null, null, null);
    const expected = [_]lib.ExpectedEntry{
        .{ .name = "system.txt", .data = foreign_data },
    };
    const oracle = lib.archiveReadMatches(zip_enc_archive[0..size4], &expected);
    if (oracle == .mismatch) return error.ZipForeignRejected;
}

fn runDataDescriptor(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation serves store and deflate in the clear; this first-party route is counted as a skip.")) return;
    if (harness.leafVendorSkip(r, "the zip format's vendor grammar implementation does not serve this operation.")) return;
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_large);
    const entries = [_]ZipEntry{.{ .name = "dd.txt", .data = &zip_large, .method = 8, .data_descriptor = true }};
    var archive: [4096]u8 = undefined;
    const size = try zipWriteWithCrypto(r, &entries, &archive, "", null, null, null);
    var output: [zip_large.len]u8 = undefined;
    try zipReadOrdinal0(r, archive[0..size], &output, &zip_large);
    if (archive[6] & 0x08 == 0) return error.DescriptorLocalFlagMissing;
    for (archive[14..26]) |byte| {
        if (byte != 0) return error.DescriptorLocalSizesNotZeroed;
    }
    var found = false;
    var scan: usize = 30 + "dd.txt".len;
    while (scan + 16 <= size) : (scan += 1) {
        if (std.mem.eql(u8, archive[scan..][0..4], &[4]u8{ 0x50, 0x4b, 0x07, 0x08 })) {
            const crc = std.mem.readInt(u32, archive[scan + 4 ..][0..4], .little);
            if (crc == harness.crc32Ieee(&zip_large)) found = true;
            break;
        }
    }
    if (!found) return error.DescriptorRecordMissing;
    const expected = [_]lib.ExpectedEntry{.{ .name = "dd.txt", .data = &zip_large }};
    const oracle = lib.archiveReadMatches(archive[0..size], &expected);
    if (oracle != .ok) return error.DescriptorOracleRejected;
}

fn runChecksumBeforePublish(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation serves store and deflate in the clear; this first-party route is counted as a skip.")) return;
    if (harness.leafVendorSkip(r, "the zip format's vendor grammar implementation does not serve this operation.")) return;
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_large);
    var archive: [4096]u8 = undefined;
    const wrong_crc = harness.crc32Ieee(&zip_large) ^ 0x0102_0304;
    const size = zipWrapOne(&archive, "badcrc.txt", 0, 0, &zip_large, wrong_crc, @intCast(zip_large.len));
    @memset(r.output, 0xa5);
    _ = readOrdinal(r, archive[0..size], 0, r.output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.integrity_failure);
    if (!harness.allBytesEqual(r.output, 0xa5)) return error.OutputChanged;
}

fn zipSpannedRead(r: *Runner, head: []const u8, tails: []const []const u8, ordinal: u64, expected: []const u8) !void {
    var part_storage: [9][]const u8 = undefined;
    part_storage[0] = head;
    for (tails, 0..) |tail, index| part_storage[1 + index] = tail;
    const parts = part_storage[0 .. 1 + tails.len];
    var source = typed.Source.concat(parts);
    var sink = typed.Sink.staged(r.gpa, r.output);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var lens_storage: [9 * 8]u8 = undefined;
    const volume_option = [_]typed.Option{typed.bytesOption(2, 14, volumeLens(parts, &lens_storage))};
    var option_storage: [256]u8 = undefined;
    const option_bytes = typed.encodeOptions(&option_storage, &volume_option);
    var plan = typed.profilePlan(harness.ids.zip, typed.verb.read, &source_stream, &sink_stream, .{ .options = option_bytes }).?;
    _ = typed.execute(r, &plan, &source, &sink, .{ .begin_ordinal = ordinal });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) {
        return error.SpannedReadMismatch;
    }
}

fn zipSpannedForeignFile(r: *Runner, out_path: []const u8, name: []const u8, expected: []const u8) !void {
    const oracle_io = harness.oracle_io;
    const got_path = try r.gpa.print("{s}/{s}", .{ out_path, name });
    defer r.gpa.free(got_path);
    const got = try std.Io.Dir.cwd().readFileAlloc(oracle_io, got_path, r.gpa, .limited(1 << 20));
    defer r.gpa.free(got);
    if (!std.mem.eql(u8, got, expected)) return error.SpannedForeignExtractMismatch;
}

fn runZipSpannedSet(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation serves store and deflate in the clear; this first-party route is counted as a skip.")) return;
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_span_a);
    corpus.fillTiled(r.corpus_index, &zip_span_b);
    const entries = [_]ZipEntry{
        entryWithMethod("span-a.txt", &zip_span_a, 0),
        entryWithMethod("span-b.txt", &zip_span_b, 0),
    };

    const gran = [_]typed.Option{typed.scalarOption(2, 15, zip_span_volume)};
    const gran_query = queryWrite(r, &entries, &gran, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(gran_query.produced);
    if (total <= zip_span_volume or total > zip_span_archive.len) return error.SpannedQueryShape;
    r.required = total;

    const under_floor = [_]typed.Option{typed.scalarOption(2, 15, zip_span_volume / 4)};
    _ = queryWrite(r, &entries, &under_floor, .{});
    try harness.requireStatus(r, abi.Status.invalid_call);

    var metas: [2]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, &entries);
    var source_parts_storage: [2][]const u8 = undefined;
    const source_parts = entryParts(&source_parts_storage, &entries);
    var source = typed.Source.concat(source_parts);
    var sink = typed.Sink.staged(r.gpa, zip_span_archive[0..total]);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const option_bytes = encodeWriteOptions(&option_storage, &gran, &entries);
    var plan = typed.profilePlan(harness.ids.zip, typed.verb.write, &source_stream, &sink_stream, .{
        .options = option_bytes,
        .manifest = manifest,
    }).?;
    var split_storage: []u8 = &.{};
    defer if (split_storage.len != 0) r.gpa.free(split_storage);
    const outcome = executeSplitWrite(r, &plan, &source, &sink, &split_storage);
    if (r.status != abi.Status.ok) return error.SpannedWriteFailed;
    if (outcome.produced != total) return error.SpannedWriteLengthMismatch;
    const handle = outcome.handle orelse return error.SpannedWriteHandleMissing;
    var tail_buffers: [4][4096]u8 = undefined;
    var tail_slices: [4][]u8 = undefined;
    for (&tail_buffers, 0..) |*buffer, index| tail_slices[index] = buffer;
    const split = try collectSplitTails(handle, sink.stagedBytes(), &tail_slices);
    _ = typed.control(handle, typed.op.close);

    const tails = split.tails;
    var parts: [5][]const u8 = undefined;
    var tail_bytes: usize = 0;
    for (0..tails) |index| {
        parts[1 + index] = tail_slices[index];
        tail_bytes += tail_slices[index].len;
    }
    if (tails == 0 or total <= tail_bytes) return error.SpannedShapeMismatch;
    parts[0] = zip_span_archive[0 .. total - tail_bytes];
    if (parts[0].len != zip_span_volume) return error.SpannedHeadVolumeMismatch;

    const set = zip_span_archive[0..total];
    if (std.mem.readInt(u32, set[0..4], .little) != 0x0807_4b50) return error.SpanningSignatureMismatch;
    const eocd = total - 22;
    if (std.mem.readInt(u32, set[eocd..][0..4], .little) != 0x0605_4b50) return error.EocdSignatureMismatch;
    if (std.mem.readInt(u16, set[eocd + 4 ..][0..2], .little) != tails) return error.EocdDiskMismatch;
    const cd_disk: usize = std.mem.readInt(u16, set[eocd + 6 ..][0..2], .little);
    if (cd_disk != 1) return error.CentralDiskMismatch;
    const cd_relative: usize = std.mem.readInt(u32, set[eocd + 16 ..][0..4], .little);
    const cd_absolute = cd_disk * @as(usize, @intCast(zip_span_volume)) + cd_relative;
    if (cd_absolute + 4 > eocd) return error.CentralPositionMismatch;
    if (std.mem.readInt(u32, set[cd_absolute..][0..4], .little) != 0x0201_4b50) return error.CentralPositionMismatch;

    try zipSpannedRead(r, parts[0], parts[1 .. 1 + tails], 0, &zip_span_a);
    try zipSpannedRead(r, parts[0], parts[1 .. 1 + tails], 1, &zip_span_b);

    const bin = "zig-out/benchmark/bin/7zz";
    const oracle_io = harness.oracle_io;
    std.Io.Dir.cwd().access(oracle_io, bin, .{}) catch return error.ReferenceToolUnavailable;
    std.Io.Dir.cwd().createDirPath(oracle_io, "zig-out/oracles") catch {};
    const stem = try r.gpa.print("zig-out/oracles/zip-span-{d}", .{r.corpus_index});
    defer r.gpa.free(stem);
    const out_path = try r.gpa.print("zig-out/oracles/zip-span-out-{d}", .{r.corpus_index});
    defer r.gpa.free(out_path);
    _ = std.Io.Dir.cwd().deleteTree(oracle_io, out_path) catch {};
    try std.Io.Dir.cwd().createDirPath(oracle_io, out_path);
    var part_paths: [5][]const u8 = @splat("");
    defer {
        for (part_paths) |path| {
            if (path.len != 0) r.gpa.free(path);
        }
    }
    for (0..tails) |index| {
        const part_path = try r.gpa.print("{s}.z{d:0>2}", .{ stem, index + 1 });
        part_paths[index] = part_path;
        try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = part_path, .data = parts[index] });
    }
    const last_path = try r.gpa.print("{s}.zip", .{stem});
    part_paths[tails] = last_path;
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = last_path, .data = parts[tails] });
    const out_arg = try r.gpa.print("-o{s}", .{out_path});
    defer r.gpa.free(out_arg);
    var child = try std.process.spawn(oracle_io, .{ .argv = &.{ bin, "x", "-y", out_arg, last_path } });
    const term = try child.wait(oracle_io);
    if (term != .exited or term.exited != 0) return error.ReferenceToolExtractFailed;
    try zipSpannedForeignFile(r, out_path, "span-a.txt", &zip_span_a);
    try zipSpannedForeignFile(r, out_path, "span-b.txt", &zip_span_b);
    _ = std.Io.Dir.cwd().deleteTree(oracle_io, out_path) catch {};
    for (part_paths) |path| {
        if (path.len != 0) _ = std.Io.Dir.cwd().deleteFile(oracle_io, path) catch {};
    }
}

const zip_base: harness.Plan = .{ .label = "", .run = undefined, .workspace_size = undefined, .output_size = 1024, .encoded_size = undefined };

const vendor_provider: u64 = 2;
const grammar_vendor_servable = options.grammar_impl == .vendor or options.grammar_impl == .mergeable;

var zip_vendor_archive: [64 * 1024]u8 = undefined;
var zip_vendor_output: [64 * 1024]u8 = undefined;

fn runVendorRoundTrip(r: *Runner) anyerror!void {
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_small);
    corpus.fillTiled(r.corpus_index, &zip_large);
    const entries = [_]ZipEntry{
        .{ .name = "dir/" },
        entryWithMethod("dir/a.txt", &zip_small, 0),
        entryWithMethod("dir/b.txt", &zip_large, 8),
    };
    const size = try zipWriteWithProvider(r, @intCast(vendor_provider), &entries, &zip_vendor_archive);
    const archive = zip_vendor_archive[0..size];
    if (try zipReadWithProvider(r, @intCast(vendor_provider), archive, 1, &zip_vendor_output) != zip_small.len) return error.ZipVendorStoredLength;
    if (!std.mem.eql(u8, zip_vendor_output[0..zip_small.len], &zip_small)) return error.ZipVendorStoredContent;
    if (try zipReadWithProvider(r, @intCast(vendor_provider), archive, 2, &zip_vendor_output) != zip_large.len) return error.ZipVendorDeflatedLength;
    if (!std.mem.eql(u8, zip_vendor_output[0..zip_large.len], &zip_large)) return error.ZipVendorDeflatedContent;
    if (try zipReadWithProvider(r, @intCast(vendor_provider), archive, 0, &zip_vendor_output) != 0) return error.ZipVendorDirectoryLength;
}

fn runVendorUnsupported(r: *Runner) anyerror!void {
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_small);
    const entries = [_]ZipEntry{entryWithMethod("a.txt", &zip_small, 14)};
    try zipRejectWithProvider(r, @intCast(vendor_provider), &entries, &zip_vendor_output);
}

pub const vendor_scenarios: []const harness.Scenario = if (grammar_vendor_servable) blk: {
    const rows = harness.scenarios("zip", &.{}, &.{
        .{ .name = "zip vendor round trip", .run = runVendorRoundTrip, .workspace_size = 64 * 1024, .output_size = 1024, .encoded_size = 64 * 1024 },
        .{ .name = "zip vendor unsupported method", .run = runVendorUnsupported, .workspace_size = 64 * 1024, .output_size = 1024, .encoded_size = 64 * 1024 },
    });
    break :blk &rows;
} else &.{};

pub const scenarios = harness.scenarios("zip", harness.planRows(zip_base, &.{
    .{ .label = "zip encrypted", .run = runEncrypted, .workspace_size = 65536 + 4096, .encoded_size = 65536 },
    .{ .label = "zip data descriptor", .run = runDataDescriptor, .workspace_size = 65536 + 4096, .encoded_size = 4096 },
    .{ .label = "zip encrypted provider", .run = runProviderSelection, .workspace_size = 65536 + 4096, .encoded_size = 65536 },
    .{ .label = "zip traditional", .run = runTraditional, .workspace_size = 65536 + 4096, .encoded_size = 65536 },
    .{ .label = "zip methods", .run = runMethods, .workspace_size = 48 * 1024 * 1024, .encoded_size = 65536 },
    .{ .label = "zip encode methods", .run = runEncodeMethods, .workspace_size = 48 * 1024 * 1024, .encoded_size = 65536 },
    .{ .label = "zip robustness", .run = runRobust, .workspace_size = 32 * 1024 * 1024, .encoded_size = 65536 },
    .{ .label = "zip checksum before publish", .run = runChecksumBeforePublish, .workspace_size = 65536 + 4096, .encoded_size = 4096 },
    .{ .label = "zip spanned set", .run = runZipSpannedSet, .workspace_size = 72 * 1024, .output_size = 8192, .encoded_size = 16384 },
    .{ .label = "zip metadata", .run = runMetadata, .workspace_size = 65536 + 4096, .encoded_size = 65536 },
}), &.{});

const system_provider: u64 = 3;
const grammar_system_linked = options.grammar_system or options.grammar_impl == .mergeable;
const grammar_system_zip_servable = grammar_system_linked and options.system_libzip;

var zip_system_archive: [64 * 1024]u8 = undefined;
var zip_system_output: [64 * 1024]u8 = undefined;

fn runSystemRoundTrip(r: *Runner) anyerror!void {
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_small);
    corpus.fillTiled(r.corpus_index, &zip_large);
    const entries = [_]ZipEntry{
        .{ .name = "dir/" },
        entryWithMethod("dir/a.txt", &zip_small, 0),
        entryWithMethod("dir/b.txt", &zip_large, 8),
    };
    const size = try zipWriteWithProvider(r, @intCast(system_provider), &entries, &zip_system_archive);
    const archive = zip_system_archive[0..size];
    if (try zipReadWithProvider(r, @intCast(system_provider), archive, 1, &zip_system_output) != zip_small.len) return error.ZipSystemStoredLength;
    if (!std.mem.eql(u8, zip_system_output[0..zip_small.len], &zip_small)) return error.ZipSystemStoredContent;
    if (try zipReadWithProvider(r, @intCast(system_provider), archive, 2, &zip_system_output) != zip_large.len) return error.ZipSystemDeflatedLength;
    if (!std.mem.eql(u8, zip_system_output[0..zip_large.len], &zip_large)) return error.ZipSystemDeflatedContent;
    if (try zipReadWithProvider(r, @intCast(system_provider), archive, 0, &zip_system_output) != 0) return error.ZipSystemDirectoryLength;
}

fn runSystemRejected(r: *Runner) anyerror!void {
    setupZip(r);
    corpus.fillTiled(r.corpus_index, &zip_small);
    const entries = [_]ZipEntry{entryWithMethod("a.txt", &zip_small, 0)};
    try zipRejectWithProvider(r, @intCast(system_provider), &entries, &zip_system_output);
}

pub const system_scenarios: []const harness.Scenario = if (grammar_system_linked) blk: {
    const rows = harness.scenarios("zip", &.{}, &.{
        .{
            .name = if (grammar_system_zip_servable) "zip system round trip" else "zip system unprovisioned rejected",
            .run = if (grammar_system_zip_servable) runSystemRoundTrip else runSystemRejected,
            .workspace_size = 64 * 1024,
            .output_size = 1024,
            .encoded_size = 64 * 1024,
        },
    });
    break :blk &rows;
} else &.{};

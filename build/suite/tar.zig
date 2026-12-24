const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");

const Runner = harness.Runner;
const typed = harness.typed;

const TarEntry = struct {
    name: []const u8,
    data: []const u8 = &.{},
    link: ?[]const u8 = null,
    typeflag: ?u64 = null,
    uid: ?u64 = null,
    mtime: ?u64 = null,
    mode: ?u64 = null,
};

const PlanConfig = struct {
    limits: typed.LimitsSpec = .{},
};

fn buildManifest(storage: []typed.Metadata, entries: []const TarEntry) []typed.Metadata {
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

fn entryParts(storage: [][]const u8, entries: []const TarEntry) []const []const u8 {
    std.debug.assert(entries.len <= storage.len);
    for (entries, 0..) |item, index| storage[index] = item.data;
    return storage[0..entries.len];
}

fn queryWrite(r: *Runner, entries: []const TarEntry, config: PlanConfig) typed.Outcome {
    var metas: [16]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, entries);
    var parts_storage: [16][]const u8 = undefined;
    const parts = entryParts(&parts_storage, entries);
    var source = typed.Source.concat(parts);
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var plan = typed.profilePlan(harness.ids.tar, typed.verb.write, &source_stream, &sink_stream, .{
        .manifest = manifest,
        .limits = config.limits,
    }).?;
    return typed.execute(r, &plan, &source, &sink, .{});
}

fn writeArchive(r: *Runner, entries: []const TarEntry, destination: []u8, config: PlanConfig) typed.Outcome {
    var metas: [16]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, entries);
    var parts_storage: [16][]const u8 = undefined;
    const parts = entryParts(&parts_storage, entries);
    var source = typed.Source.concat(parts);
    var sink = typed.Sink.staged(r.gpa, destination);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var plan = typed.profilePlan(harness.ids.tar, typed.verb.write, &source_stream, &sink_stream, .{
        .manifest = manifest,
        .limits = config.limits,
    }).?;
    return typed.execute(r, &plan, &source, &sink, .{});
}

fn readOrdinal(r: *Runner, archive: []const u8, ordinal: u64, destination: []u8, limits: typed.LimitsSpec) typed.Outcome {
    var source = typed.Source.span(archive);
    var sink = typed.Sink.staged(r.gpa, destination);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var plan = typed.profilePlan(harness.ids.tar, typed.verb.read, &source_stream, &sink_stream, .{ .limits = limits }).?;
    return typed.execute(r, &plan, &source, &sink, .{ .begin_ordinal = ordinal });
}

const InfoOutcome = struct {
    status: u32 = typed.Status.ok,
    fault: typed.Fault = undefined,
    meta: typed.Metadata = undefined,
};

fn openReadSession(r: *Runner, session: *typed.Session, source: *typed.Source, storage_out: *?[]u8) u32 {
    var storage_len: usize = std.math.cast(usize, session.resolution.storage_size) orelse return typed.Status.insufficient_capacity;
    var attempts: usize = 0;
    while (attempts < 64) : (attempts += 1) {
        if (storage_out.*) |slice| {
            r.gpa.free(slice);
            storage_out.* = null;
        }
        const storage = r.gpa.alloc(u8, storage_len) catch {
            session.fault = typed.emptyFault();
            session.fault.cause = typed.cause.memory;
            return typed.Status.insufficient_capacity;
        };
        storage_out.* = storage;
        source.reset();
        if (session.plan.prefix_len > 0) _ = source.seekTo(session.plan.prefix_len);
        const status_value = session.open(storage);
        if (status_value == typed.Status.ok) return typed.Status.ok;
        if (status_value == typed.Status.insufficient_capacity and session.fault.cause == typed.cause.capacity) {
            const required = std.math.cast(usize, session.fault.required) orelse 0;
            if (required > storage_len and attempts < 63) {
                storage_len = required;
                continue;
            }
        }
        return status_value;
    }
    return typed.Status.insufficient_capacity;
}

fn readInfo(r: *Runner, profile: harness.Id, archive: []const u8, ordinal: u64, name_buf: []u8, extra: []const typed.Option) InfoOutcome {
    var out = InfoOutcome{ .fault = typed.emptyFault(), .meta = typed.emptyMetadata() };
    var source = typed.Source.span(archive);
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [256]u8 = undefined;
    const options = typed.encodeOptions(&option_storage, extra);
    var plan = typed.profilePlan(profile, typed.verb.read, &source_stream, &sink_stream, .{ .options = options }).?;
    var session = typed.Session.init(&plan);
    out.status = session.probe();
    if (out.status != typed.Status.ok) {
        out.fault = session.fault;
        r.status = out.status;
        r.fault = out.fault;
        r.resolution = session.resolution;
        r.response.byte_length = 0;
        return out;
    }
    var storage: ?[]u8 = null;
    defer if (storage) |slice| r.gpa.free(slice);
    const open_status = openReadSession(r, &session, &source, &storage);
    if (open_status != typed.Status.ok) {
        out.status = open_status;
        out.fault = session.fault;
        r.status = out.status;
        r.fault = out.fault;
        r.resolution = session.resolution;
        r.response.byte_length = 0;
        return out;
    }
    var meta = typed.emptyMetadata();
    meta.ordinal = ordinal;
    if (name_buf.len != 0) meta.name = name_buf.ptr;
    meta.name_capacity = name_buf.len;
    var link_buf: [4096]u8 = undefined;
    meta.link = &link_buf;
    meta.link_capacity = link_buf.len;
    out.status = session.entry(typed.op.info, &meta);
    out.meta = meta;
    out.fault = if (out.status == typed.Status.ok) typed.emptyFault() else session.fault;
    r.status = out.status;
    r.fault = out.fault;
    r.resolution = session.resolution;
    r.response.byte_length = if (out.status == typed.Status.ok) meta.size else 0;
    _ = session.close();
    return out;
}

fn setupTar(r: *Runner) void {
    r.profile_id = harness.ids.tar;
}

fn tarOctal(field: []u8, value: u64) void {
    @memset(field, 0);
    var index = field.len;
    var remaining = value;
    while (index > 0) {
        index -= 1;
        field[index] = '0' + @as(u8, @intCast(remaining & 7));
        remaining >>= 3;
    }
}

fn tarUpdateChecksum(block: *[512]u8) void {
    @memset(block[148..156], ' ');
    var sum: u64 = 0;
    for (block) |byte| sum += byte;
    var i: usize = 0;
    while (i < 6) : (i += 1) {
        block[153 - i] = '0' + @as(u8, @intCast(sum & 7));
        sum >>= 3;
    }
    block[154] = 0;
    block[155] = ' ';
}

fn tarFillHeader(block: *[512]u8, name: []const u8, typeflag: u8, size: u64, link_name: ?[]const u8) void {
    @memset(block, 0);
    @memcpy(block[0..name.len], name);
    tarOctal(block[100..108], 0o644);
    tarOctal(block[108..116], 0);
    tarOctal(block[116..124], 0);
    tarOctal(block[124..136], size);
    tarOctal(block[136..148], 0);
    block[156] = typeflag;
    if (link_name) |link| @memcpy(block[157 .. 157 + link.len], link);
    @memcpy(block[257..262], "ustar");
    @memcpy(block[263..265], "00");
    tarUpdateChecksum(block);
}

fn tarPaxRecord(buffer: []u8, key: []const u8, value: []const u8) usize {
    const content = key.len + 1 + value.len;
    var total: usize = 0;
    var digits: [32]u8 = undefined;
    for (1..64) |length| {
        var digit_writer: std.Io.Writer = std.Io.Writer.fixed(&digits);
        digit_writer.print("{d}", .{length}) catch return 0;
        const digit_text = digit_writer.buffered();
        total = digit_text.len + 1 + content + 1;
        if (total == length) break;
    }
    if (total >= buffer.len) return 0;
    var field_writer: std.Io.Writer = std.Io.Writer.fixed(buffer[0..buffer.len]);
    field_writer.print("{d} {s}={s}\n", .{ total, key, value }) catch return 0;
    return field_writer.buffered().len;
}

var tar_archive: [65536]u8 = undefined;
var tar_output: [1024]u8 = undefined;

fn tarEncode(r: *Runner, entries: []const TarEntry) !usize {
    const query = queryWrite(r, entries, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (query.produced == 0 or query.produced > tar_archive.len) return error.TarQueryCapacity;
    const size: usize = @intCast(query.produced);
    const write = writeArchive(r, entries, tar_archive[0..size], .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (write.produced != size) return error.TarWriteMismatch;
    return size;
}

fn pad512(buffer: []u8, pos: *usize) void {
    while (pos.* % 512 != 0) : (pos.* += 1) buffer[pos.*] = 0;
}

fn finishArchive(buffer: []u8, pos: *usize) void {
    pad512(buffer, pos);
    @memset(buffer[pos.*..][0..1024], 0);
    pos.* += 1024;
}

fn expectQuickBrown(r: *Runner, archive: []const u8, output: []u8) !void {
    @memset(output, 0xa5);
    tarSparseReadOrdinal(r, archive, 0, output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 100) return error.SparseLengthMismatch;
    for (0..100) |i| {
        const expected: u8 = if (i >= 10 and i < 15)
            "quick"[i - 10]
        else if (i >= 80 and i < 87)
            "brown!!"[i - 80]
        else
            0;
        if (output[i] != expected) return error.SparseContentMismatch;
    }
}

fn tarEncEntryTypes(r: *Runner) !void {
    var tar_corpus_buffer: [445]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &tar_corpus_buffer);
    const entries = [_]TarEntry{
        .{ .name = "afile.txt", .data = &tar_corpus_buffer, .typeflag = 0 },
        .{ .name = "adir/", .typeflag = '5' },
        .{ .name = "alink", .typeflag = '2', .link = "afile.txt" },
        .{ .name = "ahard", .typeflag = '1', .link = "afile.txt" },
    };
    const archive_size = try tarEncode(r, &entries);
    const expected_sizes = [_]usize{ tar_corpus_buffer.len, 0, 0, 0 };
    for (0..4) |i| {
        _ = readOrdinal(r, tar_archive[0..archive_size], i, &tar_output, .{});
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != expected_sizes[i]) return error.EntrySizeMismatch;
        if (i == 0 and !std.mem.eql(u8, tar_output[0..tar_corpus_buffer.len], &tar_corpus_buffer)) {
            return error.EntryContentMismatch;
        }
    }
    const expected = [_]lib.ExpectedEntry{
        .{ .name = "afile.txt", .data = &tar_corpus_buffer, .filetype = 0o100000 },
        .{ .name = "adir/", .filetype = 0o040000 },
        .{ .name = "alink", .symlink = "afile.txt", .filetype = 0o120000 },
        .{ .name = "ahard", .hardlink = "afile.txt" },
    };
    const result = lib.archiveReadMatches(tar_archive[0..archive_size], &expected);
    if (result == .mismatch) return error.TarListingMismatch;
}

fn tarEncPaxName(r: *Runner) !void {
    const long_name = "thisisaverylongfilenamethatexceedstheustarnamefieldcapacityandcannotbesplitintoprefixandnamepartssoapaxpathrecordisrequiredforthistest.txt";
    var payload: [32]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    const entry = [_]TarEntry{.{ .name = long_name, .data = &payload, .typeflag = 0 }};
    const archive_size = try tarEncode(r, &entry);
    _ = readOrdinal(r, tar_archive[0..archive_size], 0, &tar_output, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != payload.len or !std.mem.eql(u8, tar_output[0..payload.len], &payload)) {
        return error.PaxNameRoundtripMismatch;
    }
    if (!harness.containsBytes(tar_archive[0..archive_size], "path=")) return error.PaxPathRecordMissing;
    const expected = [_]lib.ExpectedEntry{
        .{ .name = long_name, .data = &payload },
    };
    const result = lib.archiveReadMatches(tar_archive[0..archive_size], &expected);
    if (result == .mismatch) return error.PaxExtractMismatch;
}

fn tarEncPaxUid(r: *Runner) !void {
    var tar_corpus_buffer: [445]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &tar_corpus_buffer);
    const entry = [_]TarEntry{.{ .name = "uidpax.txt", .data = &tar_corpus_buffer, .typeflag = 0, .uid = @as(u64, 1) << 22 }};
    const archive_size = try tarEncode(r, &entry);
    if (!harness.containsBytes(tar_archive[0..archive_size], "uid=4194304")) return error.PaxUidRecordMissing;
    _ = readOrdinal(r, tar_archive[0..archive_size], 0, &tar_output, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != tar_corpus_buffer.len or !std.mem.eql(u8, tar_output[0..tar_corpus_buffer.len], &tar_corpus_buffer)) {
        return error.PaxUidRoundtripMismatch;
    }
    const expected = [_]lib.ExpectedEntry{
        .{ .name = "uidpax.txt", .data = &tar_corpus_buffer, .uid = @as(i64, 1) << 22 },
    };
    const result = lib.archiveReadMatches(tar_archive[0..archive_size], &expected);
    if (result == .mismatch) return error.TarUidListingMismatch;
}

fn tarEncMode(r: *Runner) !void {
    setupTar(r);
    var payload: [32]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    const entry = [_]TarEntry{.{ .name = "mode.txt", .data = &payload, .mode = 0o600 }};
    const archive_size = try tarEncode(r, &entry);
    if (!std.mem.eql(u8, tar_archive[100..107], "0000600")) return error.TarModeFieldMissing;
    const plain = [_]TarEntry{.{ .name = "mode.txt", .data = &payload }};
    _ = try tarEncode(r, &plain);
    if (!std.mem.eql(u8, tar_archive[100..107], "0000644")) return error.TarModeDefaultMissing;
    _ = readOrdinal(r, tar_archive[0..archive_size], 0, &tar_output, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != payload.len or !std.mem.eql(u8, tar_output[0..payload.len], &payload)) {
        return error.TarModeRoundtripMismatch;
    }
}

fn tarEncErrors(r: *Runner) !void {
    const entry_bad_link = [_]TarEntry{.{ .name = "badlink", .typeflag = '2', .link = "" }};
    _ = writeArchive(r, &entry_bad_link, &tar_archive, .{});
    try harness.requireStatus(r, abi.Status.invalid_call);
    var tar_corpus_buffer: [445]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &tar_corpus_buffer);
    const entry_bad_dir = [_]TarEntry{.{ .name = "baddir/", .data = &tar_corpus_buffer, .typeflag = '5' }};
    _ = writeArchive(r, &entry_bad_dir, &tar_archive, .{});
    try harness.requireStatus(r, abi.Status.invalid_call);
    const entry_bad_type = [_]TarEntry{.{ .name = "badtype", .typeflag = '9' }};
    _ = writeArchive(r, &entry_bad_type, &tar_archive, .{});
    try harness.requireStatus(r, abi.Status.invalid_call);
}

fn queryTypeflag(r: *Runner, archive: []const u8, name_buffer: []u8) !u64 {
    const info = readInfo(r, harness.ids.tar, archive, 0, name_buffer, &.{});
    if (info.status != abi.Status.ok) return error.TarTypeflagQueryFailed;
    if (info.meta.name_length != "plain.txt".len or !std.mem.eql(u8, name_buffer[0.."plain.txt".len], "plain.txt")) return error.TarTypeflagNameMismatch;
    return info.meta.type;
}

fn runTypeflagDefault(r: *Runner) anyerror!void {
    setupTar(r);
    var payload: [32]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    const entry = [_]TarEntry{.{ .name = "plain.txt", .data = &payload }};
    const size = try tarEncode(r, &entry);
    if (tar_archive[156] != '0') return error.TarTypeflagWriteDefault;

    var name_buffer: [64]u8 = undefined;
    if (try queryTypeflag(r, tar_archive[0..size], &name_buffer) != '0') return error.TarTypeflagMetadata;

    var raw: [4096]u8 = undefined;
    @memcpy(raw[0..size], tar_archive[0..size]);
    raw[156] = 0;
    const block: *[512]u8 = @ptrCast(&raw);
    tarUpdateChecksum(block);
    if (try queryTypeflag(r, raw[0..size], &name_buffer) != '0') return error.TarTypeflagReadDefault;
    _ = readOrdinal(r, raw[0..size], 0, &tar_output, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != payload.len or !std.mem.eql(u8, tar_output[0..payload.len], &payload)) {
        return error.TarTypeflagReadMismatch;
    }
}

pub fn runEncode(r: *Runner) anyerror!void {
    setupTar(r);
    if (harness.grammar_offprem_default) return;
    try tarEncEntryTypes(r);
    try tarEncPaxName(r);
    try tarEncPaxUid(r);
    try tarEncErrors(r);
}

fn tarSparseReadOrdinal(r: *Runner, archive: []const u8, ordinal: u64, output: []u8) void {
    _ = readOrdinal(r, archive, ordinal, output, .{});
}

fn tarSparseOld(r: *Runner) !void {
    var archive: [16384]u8 = undefined;
    var block: [512]u8 = undefined;
    @memset(&archive, 0);
    tarFillHeader(&block, "sparse.bin", 'S', 12, null);
    tarOctal(block[345..357], 0);
    tarOctal(block[357..369], 0);
    tarOctal(block[369..381], 0);
    tarOctal(block[386..398], 10);
    tarOctal(block[398..410], 5);
    tarOctal(block[410..422], 80);
    tarOctal(block[422..434], 7);
    block[482] = 0;
    tarOctal(block[483..495], 100);
    tarUpdateChecksum(&block);
    var pos: usize = 0;
    @memcpy(archive[pos .. pos + 512], &block);
    pos += 512;
    @memcpy(archive[pos .. pos + 5], "quick");
    pos += 5;
    @memcpy(archive[pos .. pos + 7], "brown!!");
    pos += 7;
    finishArchive(&archive, &pos);
    var output: [2048]u8 = undefined;
    try expectQuickBrown(r, archive[0..pos], &output);
    var cb_output: [100]u8 = undefined;
    _ = readOrdinal(r, archive[0..pos], 0, &cb_output, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 100 or !std.mem.eql(u8, &cb_output, output[0..100])) return error.SparseOldCallbackMismatch;
}

fn tarSparseExtension(r: *Runner) !void {
    var archive: [16384]u8 = undefined;
    var output: [2048]u8 = undefined;
    var block: [512]u8 = undefined;
    const data = [_][3]u8{
        .{ 1, 2, 3 },
        .{ 4, 5, 6 },
        .{ 7, 8, 9 },
        .{ 10, 11, 12 },
        .{ 13, 14, 15 },
        .{ 16, 17, 18 },
    };
    const offsets = [_]u64{ 0, 8, 16, 24, 32, 40 };
    @memset(&archive, 0);
    tarFillHeader(&block, "sparse6.bin", 'S', 18, null);
    for (0..4) |i| {
        tarOctal(block[386 + 24 * i .. 398 + 24 * i], offsets[i]);
        tarOctal(block[398 + 24 * i .. 410 + 24 * i], 3);
    }
    block[482] = 1;
    tarOctal(block[483..495], 50);
    tarUpdateChecksum(&block);
    var pos: usize = 0;
    @memcpy(archive[pos .. pos + 512], &block);
    pos += 512;
    @memset(&block, 0);
    for (4..6) |i| {
        tarOctal(block[24 * (i - 4) .. 12 + 24 * (i - 4)], offsets[i]);
        tarOctal(block[12 + 24 * (i - 4) .. 24 + 24 * (i - 4)], 3);
    }
    block[504] = 0;
    @memcpy(archive[pos .. pos + 512], &block);
    pos += 512;
    for (0..6) |i| {
        @memcpy(archive[pos .. pos + 3], &data[i]);
        pos += 3;
    }
    finishArchive(&archive, &pos);
    @memset(&output, 0xa5);
    tarSparseReadOrdinal(r, archive[0..pos], 0, &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 50) return error.SparseExtensionLengthMismatch;
    for (0..50) |i| {
        const expected: u8 = if (i >= 0 and i < 3)
            data[0][i]
        else if (i >= 8 and i < 11)
            data[1][i - 8]
        else if (i >= 16 and i < 19)
            data[2][i - 16]
        else if (i >= 24 and i < 27)
            data[3][i - 24]
        else if (i >= 32 and i < 35)
            data[4][i - 32]
        else if (i >= 40 and i < 43)
            data[5][i - 40]
        else
            0;
        if (output[i] != expected) return error.SparseExtensionContentMismatch;
    }
}

var sparse_archive: [16384]u8 = undefined;

fn buildPaxSparse(pax_records: []const []const u8, file_name: []const u8, map_data: []const u8, file_data: []const u8, include_map_block: bool) ![]const u8 {
    var block: [512]u8 = undefined;
    var pax_data: [512]u8 = undefined;
    var pax_len: usize = 0;
    @memset(&sparse_archive, 0);
    @memset(&pax_data, 0);
    for (pax_records) |record| {
        const key = record[0..std.mem.findScalar(u8, record, '=').?];
        const value = record[std.mem.findScalar(u8, record, '=').? + 1 ..];
        pax_len += tarPaxRecord(pax_data[pax_len..], key, value);
    }
    tarFillHeader(&block, "pax/", 'x', pax_len, null);
    var pos: usize = 0;
    @memcpy(sparse_archive[pos .. pos + 512], &block);
    pos += 512;
    @memcpy(sparse_archive[pos .. pos + pax_len], pax_data[0..pax_len]);
    pos += pax_len;
    pad512(&sparse_archive, &pos);
    const file_size = if (include_map_block) map_data.len + 512 else file_data.len;
    tarFillHeader(&block, file_name, '0', file_size, null);
    @memcpy(sparse_archive[pos .. pos + 512], &block);
    pos += 512;
    if (include_map_block) {
        @memcpy(sparse_archive[pos .. pos + map_data.len], map_data);
        pos += map_data.len;
        pad512(&sparse_archive, &pos);
    }
    @memcpy(sparse_archive[pos .. pos + file_data.len], file_data);
    pos += file_data.len;
    finishArchive(&sparse_archive, &pos);
    return sparse_archive[0..pos];
}

fn tarSparsePax10(r: *Runner) !void {
    const records = [_][]const u8{
        "GNU.sparse.major=1",
        "GNU.sparse.minor=0",
        "GNU.sparse.name=spax.bin",
        "GNU.sparse.realsize=100",
    };
    var output: [2048]u8 = undefined;
    const archive = try buildPaxSparse(&records, "0/GNUSparseFile.1/spax.bin", "2\n10\n5\n80\n7\n", "quickbrown!!", true);
    try expectQuickBrown(r, archive, &output);
}

fn tarSparsePax01(r: *Runner) !void {
    const records = [_][]const u8{
        "GNU.sparse.size=100",
        "GNU.sparse.numblocks=2",
        "GNU.sparse.map=10,5,80,7",
        "GNU.sparse.name=pax01.bin",
    };
    var output: [2048]u8 = undefined;
    const archive = try buildPaxSparse(&records, "0/GNUSparseFile.1/pax01.bin", "10,5,80,7", "quickbrown!!", false);
    try expectQuickBrown(r, archive, &output);
}

fn tarSparsePaxSize(r: *Runner) !void {
    var archive: [16384]u8 = undefined;
    var output: [2048]u8 = undefined;
    var block: [512]u8 = undefined;
    var pax_data: [64]u8 = undefined;
    var pax_len: usize = 0;
    @memset(&archive, 0);
    @memset(&pax_data, 0);
    pax_len += tarPaxRecord(pax_data[pax_len..], "size", "5");
    tarFillHeader(&block, "pax/", 'x', pax_len, null);
    var pos: usize = 0;
    @memcpy(archive[pos .. pos + 512], &block);
    pos += 512;
    @memcpy(archive[pos .. pos + pax_len], pax_data[0..pax_len]);
    pos += pax_len;
    pad512(&archive, &pos);
    tarFillHeader(&block, "override.txt", '0', 3, null);
    @memcpy(archive[pos .. pos + 512], &block);
    pos += 512;
    @memcpy(archive[pos .. pos + 5], "quick");
    pos += 5;
    pad512(&archive, &pos);
    tarFillHeader(&block, "after.txt", '0', 2, null);
    @memcpy(archive[pos .. pos + 512], &block);
    pos += 512;
    @memcpy(archive[pos .. pos + 2], "go");
    pos += 2;
    finishArchive(&archive, &pos);
    @memset(&output, 0xa5);
    tarSparseReadOrdinal(r, archive[0..pos], 0, &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 5 or !std.mem.eql(u8, output[0..5], "quick")) return error.PaxSizeOverrideMismatch;
    @memset(&output, 0xa5);
    tarSparseReadOrdinal(r, archive[0..pos], 1, &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 2 or !std.mem.eql(u8, output[0..2], "go")) return error.PaxSizeSecondEntryMismatch;
}

fn tarSparseMalformed(r: *Runner) !void {
    var archive: [16384]u8 = undefined;
    var output: [2048]u8 = undefined;
    var block: [512]u8 = undefined;
    @memset(&archive, 0);
    tarFillHeader(&block, "bad.bin", 'S', 5, null);
    tarOctal(block[386..398], 80);
    tarOctal(block[398..410], 5);
    block[482] = 0;
    tarOctal(block[483..495], 10);
    tarUpdateChecksum(&block);
    var pos: usize = 0;
    @memcpy(archive[pos .. pos + 512], &block);
    pos += 512;
    @memcpy(archive[pos .. pos + 5], "quick");
    pos += 5;
    finishArchive(&archive, &pos);
    @memset(&output, 0xa5);
    tarSparseReadOrdinal(r, archive[0..pos], 0, &output);
    if (r.status == abi.Status.ok) return error.MalformedSparseAccepted;
    pos = 0;
    @memset(&archive, 0);
    var pax_data: [64]u8 = undefined;
    @memset(&pax_data, 0);
    const pax_len = tarPaxRecord(&pax_data, "size", "9999");
    tarFillHeader(&block, "pax/", 'x', pax_len, null);
    @memcpy(archive[pos .. pos + 512], &block);
    pos += 512;
    @memcpy(archive[pos .. pos + pax_len], pax_data[0..pax_len]);
    pos += pax_len;
    pad512(&archive, &pos);
    tarFillHeader(&block, "huge.txt", '0', 3, null);
    @memcpy(archive[pos .. pos + 512], &block);
    pos += 512;
    @memcpy(archive[pos .. pos + 3], "abc");
    pos += 3;
    finishArchive(&archive, &pos);
    @memset(&output, 0xa5);
    tarSparseReadOrdinal(r, archive[0..pos], 0, &output);
    if (r.status == abi.Status.ok) return error.OversizedPaxSizeAccepted;
}

pub fn runSparse(r: *Runner) anyerror!void {
    setupTar(r);
    if (harness.grammar_offprem_default) return;
    try tarSparseOld(r);
    try tarSparseExtension(r);
    try tarSparsePax10(r);
    try tarSparsePax01(r);
    try tarSparsePaxSize(r);
    try tarSparseMalformed(r);
}

pub fn runWriteCapability(r: *Runner) anyerror!void {
    setupTar(r);
    const entries = [_]TarEntry{.{ .name = "cap.txt", .data = "denied" }};
    var manifest_storage: [1]typed.Metadata = undefined;
    const manifest = buildManifest(&manifest_storage, &entries);
    var parts_storage: [1][]const u8 = undefined;
    const parts = entryParts(&parts_storage, &entries);
    var source = typed.Source.concat(parts);
    var sink_buffer: [1024]u8 = @splat(0xa5);
    var sink = typed.Sink.staged(r.gpa, &sink_buffer);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    sink_stream.flags &= ~typed.stream_flags.write;
    var plan = typed.profilePlan(harness.ids.tar, typed.verb.write, &source_stream, &sink_stream, .{ .manifest = manifest }).?;
    _ = typed.execute(r, &plan, &source, &sink, .{});
    try harness.requireStatus(r, abi.Status.invalid_call);
    if (!harness.allBytesEqual(&sink_buffer, 0xa5)) return error.SinkModified;
}

pub const scenarios = harness.scenarios("tar", &.{
    .{ .label = "tar entry mode", .run = tarEncMode, .workspace_size = 65536, .output_size = 1024, .encoded_size = 65536 },
    .{ .label = "tar encode advanced", .run = runEncode, .workspace_size = 65536, .output_size = 1024, .encoded_size = 65536 },
}, &.{
    .{ .name = "tar sparse", .run = runSparse, .workspace_size = 65536, .output_size = 2048, .encoded_size = 16384 },
    .{ .name = "tar write capability", .run = runWriteCapability, .workspace_size = 65536, .output_size = 1024, .encoded_size = 65536 },
    .{ .name = "tar typeflag default", .run = runTypeflagDefault, .workspace_size = 65536, .output_size = 1024, .encoded_size = 65536 },
});

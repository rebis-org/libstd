const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const fixtures = @import("fixtures.zig");
const harness = @import("harness.zig");

const Runner = harness.Runner;
const typed = harness.typed;

const rar5_signature = [8]u8{ 0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00 };
const rar_fixture_extra_size: u32 = 2;

const RarEntry = struct {
    name: []const u8,
    data: []const u8 = &.{},
    method: ?u64 = null,
};

const PlanConfig = struct {
    provider: ?u32 = null,
    limits: typed.LimitsSpec = .{},
};

fn buildManifest(storage: []typed.Metadata, entry: RarEntry) []typed.Metadata {
    storage[0] = typed.metadataFor(.{ .name = entry.name, .data = entry.data }, 0);
    return storage[0..1];
}

fn encodeWriteOptions(storage: []u8, extra: []const typed.Option, entry: RarEntry) []u8 {
    var options: [24]typed.Option = undefined;
    std.debug.assert(extra.len + 1 <= options.len);
    var count: usize = 0;
    for (extra) |item| {
        options[count] = item;
        count += 1;
    }
    if (entry.method) |value| {
        options[count] = typed.scalarOption(2, 7, value);
        count += 1;
    }
    return typed.encodeOptions(storage, options[0..count]);
}

fn queryWrite(r: *Runner, entry: RarEntry, extra: []const typed.Option, config: PlanConfig) typed.Outcome {
    var metas: [1]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, entry);
    const parts = [_][]const u8{entry.data};
    var source = typed.Source.concat(&parts);
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const options = encodeWriteOptions(&option_storage, extra, entry);
    var plan = typed.profilePlan(harness.ids.rar, typed.verb.write, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = options,
        .manifest = manifest,
        .limits = config.limits,
    }).?;
    return typed.execute(r, &plan, &source, &sink, .{});
}

fn writeArchive(r: *Runner, entry: RarEntry, destination: []u8, extra: []const typed.Option, config: PlanConfig) typed.Outcome {
    var metas: [1]typed.Metadata = undefined;
    const manifest = buildManifest(&metas, entry);
    const parts = [_][]const u8{entry.data};
    var source = typed.Source.concat(&parts);
    var sink = typed.Sink.staged(r.gpa, destination);
    defer sink.deinit();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const options = encodeWriteOptions(&option_storage, extra, entry);
    var plan = typed.profilePlan(harness.ids.rar, typed.verb.write, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = options,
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
    const options = typed.encodeOptions(&option_storage, extra);
    var plan = typed.profilePlan(harness.ids.rar, typed.verb.read, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = options,
        .limits = config.limits,
    }).?;
    return typed.execute(r, &plan, &source, &sink, .{ .begin_ordinal = ordinal });
}

fn readInfo(r: *Runner, archive: []const u8, ordinal: u64, name_buf: []u8, extra: []const typed.Option, config: PlanConfig) typed.InfoOutcome {
    return typed.readInfo(r, harness.ids.rar, archive, ordinal, name_buf, extra, .{ .provider = config.provider, .limits = config.limits });
}

fn setupRar(r: *Runner) void {
    r.profile_id = harness.ids.rar;
}

fn putUleb(out: []u8, value: u64) usize {
    var rest = value;
    var count: usize = 0;
    while (true) {
        var byte: u8 = @truncate(rest & 0x7f);
        rest >>= 7;
        if (rest != 0) byte |= 0x80;
        out[count] = byte;
        count += 1;
        if (rest == 0) return count;
    }
}

fn ulebLength(value: u64) usize {
    var rest = value;
    var count: usize = 1;
    while (rest > 0x7f) : (rest >>= 7) count += 1;
    return count;
}

fn readUleb(bytes: []const u8, pos: *usize) ?u64 {
    var value: u64 = 0;
    var shift: u6 = 0;
    while (pos.* < bytes.len) {
        if (shift == 63) return null;
        const byte = bytes[pos.*];
        pos.* += 1;
        value |= @as(u64, byte & 0x7f) << shift;
        if (byte & 0x80 == 0) return value;
        shift += 7;
    }
    return null;
}

fn appendRar5Block(archive: []u8, pos: *usize, body: []const u8) !void {
    var header_buf: [8192]u8 = undefined;
    const size_len = putUleb(&header_buf, body.len);
    const total = size_len + body.len;
    if (total > header_buf.len) return error.HeaderTooLarge;
    @memcpy(header_buf[size_len..total], body);
    if (pos.* + 4 + total > archive.len) return error.ArchiveTooSmall;
    std.mem.writeInt(u32, archive[pos.*..][0..4], harness.crc32Ieee(header_buf[0..total]), .little);
    @memcpy(archive[pos.* + 4 ..][0..total], header_buf[0..total]);
    pos.* += 4 + total;
}

fn buildRar5Stored(
    archive: []u8,
    name: []const u8,
    data: []const u8,
    tail: []const u8,
    extra_declared: ?u64,
    declared_unpacked: u64,
) !usize {
    if (archive.len < 8) return error.ArchiveTooSmall;
    @memcpy(archive[0..8], &rar5_signature);
    var pos: usize = 8;
    const main_body = [_]u8{ 1, 0, 0 };
    try appendRar5Block(archive, &pos, &main_body);
    var body: [4096]u8 = undefined;
    var n: usize = 0;
    n += putUleb(body[n..], 2);
    var flags: u64 = 2;
    if (extra_declared != null) flags |= 1;
    n += putUleb(body[n..], flags);
    if (extra_declared) |extra_size| n += putUleb(body[n..], extra_size);
    n += putUleb(body[n..], data.len);
    n += putUleb(body[n..], 4);
    n += putUleb(body[n..], declared_unpacked);
    n += putUleb(body[n..], 0);
    std.mem.writeInt(u32, body[n..][0..4], harness.crc32Ieee(data), .little);
    n += 4;
    n += putUleb(body[n..], 0);
    n += putUleb(body[n..], 1);
    n += putUleb(body[n..], name.len);
    if (n + name.len + tail.len > body.len) return error.HeaderTooLarge;
    @memcpy(body[n..][0..name.len], name);
    n += name.len;
    @memcpy(body[n..][0..tail.len], tail);
    n += tail.len;
    try appendRar5Block(archive, &pos, body[0..n]);
    if (pos + data.len > archive.len) return error.ArchiveTooSmall;
    @memcpy(archive[pos..][0..data.len], data);
    pos += data.len;
    const end_body = [_]u8{ 5, 0, 0 };
    try appendRar5Block(archive, &pos, &end_body);
    return pos;
}

const Rar5FileLayout = struct {
    block_start: usize,
    body_end: usize,
    data_start: usize,
    unpacked_pos: usize,
    unpacked_len: usize,
    unpacked: u64,
    crc_pos: usize,
    compression_pos: usize,
    compression_len: usize,
    compression: u64,
};

fn parseRar5File(archive: []const u8) !Rar5FileLayout {
    if (archive.len < 8 or !std.mem.eql(u8, archive[0..8], &rar5_signature)) return error.NotRar5;
    var pos: usize = 8;
    while (pos + 4 <= archive.len) {
        const block_start = pos;
        var q = pos + 4;
        const size = readUleb(archive, &q) orelse return error.BadHeader;
        const body_start = q;
        const body_end = body_start + @as(usize, @intCast(size));
        if (body_end > archive.len) return error.BadHeader;
        var b = body_start;
        const header_type = readUleb(archive, &b) orelse return error.BadHeader;
        const flags = readUleb(archive, &b) orelse return error.BadHeader;
        if (flags & 1 != 0) _ = readUleb(archive, &b) orelse return error.BadHeader;
        var data_size: u64 = 0;
        if (flags & 2 != 0) data_size = readUleb(archive, &b) orelse return error.BadHeader;
        if (header_type == 2) {
            const file_flags = readUleb(archive, &b) orelse return error.BadHeader;
            const unpacked_pos = b;
            const unpacked = readUleb(archive, &b) orelse return error.BadHeader;
            const unpacked_len = b - unpacked_pos;
            _ = readUleb(archive, &b) orelse return error.BadHeader;
            if (file_flags & 2 != 0) b += 4;
            const crc_pos = b;
            if (file_flags & 4 != 0) b += 4;
            const compression_pos = b;
            const compression = readUleb(archive, &b) orelse return error.BadHeader;
            const compression_len = b - compression_pos;
            _ = readUleb(archive, &b) orelse return error.BadHeader;
            const name_len = readUleb(archive, &b) orelse return error.BadHeader;
            b += @intCast(name_len);
            return .{
                .block_start = block_start,
                .body_end = body_end,
                .data_start = body_end,
                .unpacked_pos = unpacked_pos,
                .unpacked_len = unpacked_len,
                .unpacked = unpacked,
                .crc_pos = crc_pos,
                .compression_pos = compression_pos,
                .compression_len = compression_len,
                .compression = compression,
            };
        }
        pos = body_end + @as(usize, @intCast(data_size));
    }
    return error.NotRar5;
}

fn rarWrite(r: *Runner, entry: RarEntry, archive: []u8, extra: []const typed.Option, config: PlanConfig) !usize {
    const query = queryWrite(r, entry, extra, config);
    try harness.requireStatus(r, abi.Status.ok);
    const size: usize = @intCast(query.produced);
    if (size > archive.len) return error.ArchiveWriteCapacity;
    const write = writeArchive(r, entry, archive[0..size], extra, config);
    try harness.requireStatus(r, abi.Status.ok);
    if (write.produced != size) return error.RarWriteLengthMismatch;
    return size;
}

fn rarWriteReject(r: *Runner, entry: RarEntry, extra: []const typed.Option, expected: u32, sink: []u8) !void {
    @memset(sink, 0xa5);
    _ = writeArchive(r, entry, sink, extra, .{});
    try harness.requireStatus(r, expected);
    if (!harness.allBytesEqual(sink, 0xa5)) return error.OutputChanged;
}

fn expectReadStatus(r: *Runner, archive: []const u8, ordinal: u64, destination: []u8, extra: []const typed.Option, expected: u32, config: PlanConfig) !void {
    @memset(destination, 0xa5);
    _ = readOrdinal(r, archive, ordinal, destination, extra, config);
    try harness.requireStatus(r, expected);
    if (!harness.allBytesEqual(destination, 0xa5)) return error.OutputChanged;
}

fn expectMalformed(r: *Runner, archive: []const u8) !void {
    var output: [64]u8 = @splat(0xa5);
    try expectReadStatus(r, archive, 0, &output, &.{}, abi.Status.invalid_data, .{});
}

fn rarExtraUnderflow(r: *Runner) !void {
    setupRar(r);
    const data = "hello rar5 stored";
    var archive: [512]u8 = undefined;
    const tail = [_]u8{ 0x81, 0x80, 0x00 };
    const size = try buildRar5Stored(&archive, "x.txt", data, &tail, rar_fixture_extra_size, data.len);
    try expectMalformed(r, archive[0..size]);
}

fn rarExtraLengthMismatch(r: *Runner) !void {
    setupRar(r);
    const data = "hello rar5 stored";
    var archive: [512]u8 = undefined;
    const truncated_tail = [_]u8{ 0x0a, 0x03 };
    var size = try buildRar5Stored(&archive, "x.txt", data, &truncated_tail, 4, data.len);
    try expectMalformed(r, archive[0..size]);
    const trailing_tail = [_]u8{ 0x01, 0x03, 0x00 };
    size = try buildRar5Stored(&archive, "x.txt", data, &trailing_tail, 3, data.len);
    try expectMalformed(r, archive[0..size]);
}

fn rarStoredSizeMismatch(r: *Runner) !void {
    setupRar(r);
    var archive: [512]u8 = undefined;
    const data = "hello world";
    var size = try buildRar5Stored(&archive, "s.txt", data, &.{}, null, data.len + 1);
    try expectMalformed(r, archive[0..size]);
    const longer = "hello world!";
    size = try buildRar5Stored(&archive, "s.txt", longer, &.{}, null, data.len);
    try expectMalformed(r, archive[0..size]);
}

fn rar5ShortOutputRejected(r: *Runner) !void {
    setupRar(r);
    var payload: [48]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    const entry = RarEntry{ .name = "short.txt", .data = &payload, .method = 3 };
    var archive: [4096]u8 = undefined;
    const size = try rarWrite(r, entry, &archive, &.{}, .{});
    var info_name: [32]u8 = undefined;
    const info = readInfo(r, archive[0..size], 0, &info_name, &.{}, .{});
    if (info.status != abi.Status.ok) return error.RarInfoStatus;
    const rar_facts = typed.metadata_flags.method | typed.metadata_flags.encrypted | typed.metadata_flags.encoding;
    if ((info.meta.flags & rar_facts) != rar_facts) return error.RarInfoFactsAbsent;
    if (info.meta.method != typed.method.rar or info.meta.encrypted != 0 or info.meta.encoding != typed.encoding.utf8) return error.RarInfoFactsMismatch;
    const layout = try parseRar5File(archive[0..size]);
    if (layout.unpacked != payload.len or layout.unpacked_len != ulebLength(payload.len + 1)) return error.UnexpectedLayout;
    _ = putUleb(archive[layout.unpacked_pos..], payload.len + 1);
    var expected_output: [49]u8 = undefined;
    @memcpy(expected_output[0..payload.len], &payload);
    expected_output[payload.len] = 0xa5;
    std.mem.writeInt(u32, archive[layout.crc_pos..][0..4], harness.crc32Ieee(&expected_output), .little);
    const header_crc = harness.crc32Ieee(archive[layout.block_start + 4 .. layout.body_end]);
    std.mem.writeInt(u32, archive[layout.block_start..][0..4], header_crc, .little);
    var output: [64]u8 = @splat(0xa5);
    try expectReadStatus(r, archive[0..size], 0, output[0 .. payload.len + 1], &.{}, abi.Status.invalid_data, .{});
}

fn rar29ShortOutputRejected(r: *Runner) !void {
    setupRar(r);
    var archive: [256]u8 = undefined;
    @memcpy(archive[0..fixtures.rar4_comp_fixture.len], &fixtures.rar4_comp_fixture);
    var original: [900]u8 = undefined;
    const original_outcome = readOrdinal(r, archive[0..fixtures.rar4_comp_fixture.len], 1, &original, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (original_outcome.produced != original.len) return error.Rar4OriginalLength;
    const entry_pos: usize = 82;
    std.mem.writeInt(u32, archive[entry_pos + 11 ..][0..4], original.len + 1, .little);
    var expected_output: [901]u8 = undefined;
    @memcpy(expected_output[0..original.len], &original);
    expected_output[original.len] = 0xa5;
    std.mem.writeInt(u32, archive[entry_pos + 16 ..][0..4], harness.crc32Ieee(&expected_output), .little);
    const header_crc: u16 = @truncate(harness.crc32Ieee(archive[entry_pos + 2 .. entry_pos + 47]));
    std.mem.writeInt(u16, archive[entry_pos..][0..2], header_crc, .little);
    var output: [901]u8 = @splat(0xa5);
    try expectReadStatus(r, archive[0..fixtures.rar4_comp_fixture.len], 1, &output, &.{}, abi.Status.invalid_data, .{});
}

fn rarWindowDistanceZeroFill(r: *Runner) !void {
    setupRar(r);
    const half: usize = 130 * 1024;
    const total = half * 2;
    const input = try r.gpa.alloc(u8, total);
    defer r.gpa.free(input);
    harness.xorshiftFill(input[0..half], 0x5eed1234);
    @memcpy(input[half..], input[0..half]);
    const entry = RarEntry{ .name = "wrap.bin", .data = input, .method = 3 };
    const archive = try r.gpa.alloc(u8, total * 2 + 32768);
    defer r.gpa.free(archive);
    const size = try rarWrite(r, entry, archive, &.{}, .{});
    const layout = try parseRar5File(archive[0..size]);
    if (layout.unpacked != total) return error.UnexpectedLayout;
    const window_mask: u64 = 0x0f << 10;
    if (layout.compression & window_mask == 0) return error.UnexpectedWindow;
    const patched = layout.compression & ~window_mask;
    if (putUleb(archive[layout.compression_pos..], patched) != layout.compression_len) return error.UnexpectedLayout;
    var expected_output = try r.gpa.alloc(u8, total);
    defer r.gpa.free(expected_output);
    @memcpy(expected_output[0..half], input[0..half]);
    @memset(expected_output[half..], 0);
    std.mem.writeInt(u32, archive[layout.crc_pos..][0..4], harness.crc32Ieee(expected_output), .little);
    const header_crc = harness.crc32Ieee(archive[layout.block_start + 4 .. layout.body_end]);
    std.mem.writeInt(u32, archive[layout.block_start..][0..4], header_crc, .little);
    const output = try r.gpa.alloc(u8, total);
    defer r.gpa.free(output);
    @memset(output, 0xa5);
    const read_outcome = readOrdinal(r, archive[0..size], 0, output, &.{}, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (read_outcome.produced != total) return error.WindowOutputLength;
    if (!std.mem.eql(u8, output[0..half], input[0..half])) return error.WindowPrefixMismatch;
    for (output[half..]) |byte| {
        if (byte != 0) return error.WindowDistanceStaleBytes;
    }
}

fn rarOptionAlgorithm(r: *Runner) !void {
    setupRar(r);
    var payload: [64]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    const entry = RarEntry{ .name = "alg.txt", .data = &payload, .method = 0 };
    const password = "PASS";
    var sink: [1024]u8 = @splat(0xa5);
    for ([_]u64{ 0, 1, 2 }) |algorithm| {
        const crypto = [_]typed.Option{
            typed.bytesOption(1, 1, password),
            typed.scalarOption(1, 2, algorithm),
        };
        try rarWriteReject(r, entry, &crypto, abi.Status.unsupported, &sink);
    }
    const crypto = [_]typed.Option{
        typed.bytesOption(1, 1, password),
        typed.scalarOption(1, 2, 3),
    };
    var archive: [4096]u8 = undefined;
    const size = try rarWrite(r, entry, &archive, &crypto, .{});
    var output: [64]u8 = @splat(0xa5);
    const bad_crypto = [_]typed.Option{
        typed.bytesOption(1, 1, password),
        typed.scalarOption(1, 2, 2),
    };
    _ = readOrdinal(r, archive[0..size], 0, &output, &bad_crypto, .{});
    try harness.requireStatus(r, abi.Status.unsupported);
}

fn rarOptionHeaderEncode(r: *Runner) !void {
    setupRar(r);
    var payload: [64]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    const entry = RarEntry{ .name = "hdr.txt", .data = &payload, .method = 0 };
    var sink: [1024]u8 = @splat(0xa5);
    const crypto = [_]typed.Option{
        typed.bytesOption(1, 1, "PASS"),
        typed.scalarOption(15, 1, 1),
    };
    try rarWriteReject(r, entry, &crypto, abi.Status.unsupported, &sink);
    var archive: [1024]u8 = undefined;
    const size = try rarWrite(r, entry, &archive, &.{}, .{});
    var output: [64]u8 = @splat(0xa5);
    const header_option = [_]typed.Option{typed.scalarOption(15, 1, 1)};
    try expectReadStatus(r, archive[0..size], 0, &output, &header_option, abi.Status.unsupported, .{});
}

fn rarWriterNameValidation(r: *Runner) !void {
    setupRar(r);
    const payload = "payload";
    const invalid_names = [_][]const u8{
        "../escape.txt",
        "/absolute.txt",
        "dir\\win.txt",
        "nul\x00byte.txt",
        "",
        "C:drive.txt",
    };
    for (invalid_names) |name| {
        const entry = RarEntry{ .name = name, .data = payload, .method = 0 };
        var sink: [1024]u8 = @splat(0xa5);
        try rarWriteReject(r, entry, &.{}, abi.Status.invalid_call, &sink);
    }
}

fn rarWriterProvider(r: *Runner) !void {
    if (!harness.both_servable) return;
    setupRar(r);
    var payload: [64]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    const entry = RarEntry{ .name = "provider.txt", .data = &payload, .method = 3 };
    var onprem_archive: [8192]u8 = undefined;
    const onprem_extra = [_]typed.Option{typed.bytesOption(1, 1, "provider")};
    const onprem_size = try rarWrite(r, entry, &onprem_archive, &onprem_extra, .{ .provider = 0 });
    var info_name: [32]u8 = undefined;
    const info = readInfo(r, onprem_archive[0..onprem_size], 0, &info_name, &.{}, .{ .provider = 0 });
    if (info.status != abi.Status.ok) return error.RarInfoStatus;
    const rar_facts = typed.metadata_flags.method | typed.metadata_flags.encrypted | typed.metadata_flags.encoding;
    if ((info.meta.flags & rar_facts) != rar_facts) return error.RarInfoFactsAbsent;
    if (info.meta.method != typed.method.rar or info.meta.encrypted != 1 or info.meta.encoding != typed.encoding.utf8) return error.RarInfoFactsMismatch;
    var offprem_archive: [8192]u8 = undefined;
    const offprem_extra = [_]typed.Option{typed.bytesOption(1, 1, "provider")};
    const offprem_size = try rarWrite(r, entry, &offprem_archive, &offprem_extra, .{ .provider = 1 });
    if (onprem_size != offprem_size) return error.RarProviderSizeMismatch;
    var output: [64]u8 = undefined;
    const read_options = [_]typed.Option{typed.bytesOption(1, 1, "provider")};
    const read_outcome = readOrdinal(r, offprem_archive[0..offprem_size], 0, &output, &read_options, .{ .provider = 1 });
    try harness.requireStatus(r, abi.Status.ok);
    if (read_outcome.produced != payload.len or !std.mem.eql(u8, output[0..payload.len], &payload)) {
        return error.RarProviderWriteMismatch;
    }
}

const rar_base: harness.Plan = .{ .label = "", .run = undefined, .workspace_size = undefined, .output_size = 256, .encoded_size = 256 };

pub const scenarios = harness.scenarios(
    "rar",
    harness.planRows(rar_base, &.{}),
    &.{
        .{ .name = "rar extra underflow", .run = rarExtraUnderflow, .workspace_size = 65536, .output_size = 64, .encoded_size = 256 },
        .{ .name = "rar extra length mismatch", .run = rarExtraLengthMismatch, .workspace_size = 65536, .output_size = 64, .encoded_size = 256 },
        .{ .name = "rar stored size mismatch", .run = rarStoredSizeMismatch, .workspace_size = 65536, .output_size = 64, .encoded_size = 256 },
        .{ .name = "rar5 short output rejected", .run = rar5ShortOutputRejected, .workspace_size = 16 * 1024 * 1024, .output_size = 64, .encoded_size = 4096 },
        .{ .name = "rar29 short output rejected", .run = rar29ShortOutputRejected, .workspace_size = 16 * 1024 * 1024, .output_size = 64, .encoded_size = 256 },
        .{ .name = "rar window distance zero fill", .run = rarWindowDistanceZeroFill, .workspace_size = 48 * 1024 * 1024, .output_size = 64, .encoded_size = 64 },
        .{ .name = "rar option algorithm", .run = rarOptionAlgorithm, .workspace_size = 16 * 1024 * 1024, .output_size = 64, .encoded_size = 4096 },
        .{ .name = "rar option header encode", .run = rarOptionHeaderEncode, .workspace_size = 16 * 1024 * 1024, .output_size = 64, .encoded_size = 1024 },
        .{ .name = "rar writer name validation", .run = rarWriterNameValidation, .workspace_size = 16 * 1024 * 1024, .output_size = 64, .encoded_size = 1024 },
        .{ .name = "rar writer provider", .run = rarWriterProvider, .workspace_size = 16 * 1024 * 1024, .output_size = 64, .encoded_size = 4096 },
    },
);

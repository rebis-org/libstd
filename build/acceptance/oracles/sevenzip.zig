const std = @import("std");

const options = @import("options");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const fixtures = @import("fixtures.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");

const EntryNodes = harness.ArchiveEntryNodes;
const Runner = harness.Runner;
const entryWithMethod = harness.archiveEntryMethod;

const sz_caps: u64 = harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay;

fn setup7z(r: *Runner) void {
    harness.setup(r, harness.ids.sevenzip, harness.mode_archive);
}

const FilterNodes = struct {
    name: harness.Node,
    data: harness.Node,
    method: harness.Node,
    filter: harness.Node,
};

fn entryWithMethodAndFilter(nodes: *FilterNodes, name: []const u8, data: []const u8, method: u64, filter: u64) harness.Node {
    return harness.archiveEntryWithMethodAndFilter(&nodes.name, &nodes.data, &nodes.method, &nodes.filter, name, data, method, filter);
}

const PlainNodes = struct {
    name: harness.Node,
    data: harness.Node,
};

fn entryPlain(nodes: *PlainNodes, name: []const u8, data: []const u8) harness.Node {
    return harness.archiveEntryNode(&nodes.name, &nodes.data, name, data);
}

fn dirEntry(nodes: *EntryNodes, name: []const u8) harness.Node {
    const entry = harness.archiveEntryNode(&nodes.name, &nodes.data, name, &.{});
    nodes.data.next = &nodes.type;
    nodes.type = harness.archiveTypeFlagParam('5');
    return entry;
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

fn sevenZipWrite(r: *Runner, entries: harness.Node, archive: []u8, crypto_nodes: []const harness.Node) !usize {
    var nodes: [12]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &nodes };
    list.push(harness.paramTargetCommand(harness.ids.write));
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.capabilityParam(sz_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.pushAll(crypto_nodes);
    list.push(entries);
    _ = harness.call(r, harness.ids.query, list.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length == 0 or r.response.byte_length > archive.len) return error.SevenZipQueryCapacity;
    const size: usize = @intCast(r.response.byte_length);
    list.count = 0;
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.sinkSpan(archive[0..size]));
    list.push(harness.capabilityParam(sz_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.pushAll(crypto_nodes);
    list.push(entries);
    _ = harness.call(r, harness.ids.write, list.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != size) return error.SevenZipWriteLengthMismatch;
    return size;
}

fn sevenZipRead(r: *Runner, archive: []const u8, ordinal: u64, output: []u8, crypto_nodes: []const harness.Node) !usize {
    var nodes: [7]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &nodes };
    list.push(harness.archiveOrdinalParam(ordinal));
    list.push(harness.sourceSpan(archive));
    list.push(harness.sinkSpan(output));
    list.pushAll(crypto_nodes);
    _ = harness.call(r, harness.ids.read, list.items(), .{ .ctx = true });
    return @intCast(r.response.byte_length);
}

fn sevenZipEntryCount(r: *Runner, archive: []const u8, expected: u64) !void {
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(archive),
        harness.capabilityParam(sz_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected) return error.SevenZipEntryCountMismatch;
}

fn sevenZipReadExpected(r: *Runner, archive: []const u8, ordinal: u64, output: []u8, expected: []const u8, crypto: []const harness.Node) !void {
    @memset(output, 0xa5);
    _ = try sevenZipRead(r, archive, ordinal, output, crypto);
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
    var store1: EntryNodes = undefined;
    var store2: EntryNodes = undefined;
    var store3: EntryNodes = undefined;
    var store_dir: EntryNodes = undefined;
    const entry1 = entryWithMethod(&store1, "m1.txt", &sz_dec_data1_buf, 0);
    const entry2 = entryWithMethod(&store2, "m2.txt", &sz_dec_data2_buf, 0);
    const entry3 = entryWithMethod(&store3, "unicode/\xe4\xbd\xa0\xe5\xa5\xbd.txt", &sz_dec_data3_buf, 0);
    const entry_dir = dirEntry(&store_dir, "dir/");
    var entries = [_]harness.Node{ entry1, entry2, entry3, entry_dir };
    harness.linkNodes(entries[0..]);
    sz_dec_archive_size = try sevenZipWrite(r, entries[0], &sz_dec_archive, &.{});
    try sevenZipEntryCount(r, sz_dec_archive[0..sz_dec_archive_size], 4);
    const expected_data = [_][]const u8{ &sz_dec_data1_buf, &sz_dec_data2_buf, &sz_dec_data3_buf };
    for (0..3) |i| {
        try sevenZipReadExpected(r, sz_dec_archive[0..sz_dec_archive_size], i, &sz_dec_output, expected_data[i], &.{});
    }
    var downstream = harness.scalarNode(harness.ids.diagnostic_downstream_status);
    var diagnostic = harness.node(null, 0);
    diagnostic.child = &downstream;
    var fail_ctx = harness.SinkBudget{ .fail_after = 5 };
    _ = harness.call(r, harness.ids.read, &.{
        harness.sourceSpan(sz_dec_archive[0..sz_dec_archive_size]),
        harness.sinkCallbackNode(0, 0),
    }, .{ .ctx = true, .callback = harness.sinkCallback, .context = &fail_ctx, .diagnostic = &diagnostic });
    try harness.requireStatus(r, abi.Status.io_failure);
    if (fail_ctx.accepted_total != 4 or downstream.value_low != abi.Status.insufficient_capacity) {
        return error.DecodedDownstreamDiagnosticMismatch;
    }
    sz_dec_archive[0] ^= 0xff;
    const corrupted_nodes = &.{
        harness.sourceSpan(sz_dec_archive[0..sz_dec_archive_size]),
        harness.sinkSpan(&sz_dec_output),
    };
    @memset(&sz_dec_output, 0xa5);
    _ = harness.call(r, harness.ids.read, corrupted_nodes, .{ .ctx = true });
    sz_dec_archive[0] ^= 0xff;
    if (r.status == abi.Status.ok or !harness.allBytesEqual(&sz_dec_output, 0xa5)) return error.DecodedCorruptionAccepted;
    @memset(&sz_dec_output, 0xa5);
    _ = harness.call(r, harness.ids.read, &.{
        harness.sourceSpan(sz_dec_archive[0 .. sz_dec_archive_size - 1]),
        harness.sinkSpan(&sz_dec_output),
    }, .{ .ctx = true });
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
        var store1: EntryNodes = undefined;
        var store2: EntryNodes = undefined;
        var store3: EntryNodes = undefined;
        var store_dir: EntryNodes = undefined;
        const entry1 = entryWithMethod(&store1, "m1.txt", &sz_small, method);
        const entry2 = entryWithMethod(&store2, "m2.txt", &sz_coded_data2_buf, method);
        const entry3 = entryWithMethod(&store3, "unicode/\xe4\xbd\xa0\xe5\xa5\xbd.txt", &sz_coded_data3_buf, method);
        const entry_dir = dirEntry(&store_dir, "dir/");
        var entries = [_]harness.Node{ entry1, entry2, entry3, entry_dir };
        harness.linkNodes(entries[0..]);
        sz_coded_archive_size = try sevenZipWrite(r, entries[0], &sz_coded_archive, &.{});
        try sevenZipEntryCount(r, sz_coded_archive[0..sz_coded_archive_size], 4);
        const datas = [_][]const u8{ &sz_small, &sz_coded_data2_buf, &sz_coded_data3_buf };
        for (0..3) |i| {
            try sevenZipReadExpected(r, sz_coded_archive[0..sz_coded_archive_size], i, &sz_coded_output, datas[i], &.{});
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
    var store1: EntryNodes = undefined;
    var store2: EntryNodes = undefined;
    var store3: EntryNodes = undefined;
    var store_dir: EntryNodes = undefined;
    const entry1 = entryWithMethod(&store1, "copy.txt", &sz_small, 0);
    const entry2 = entryWithMethod(&store2, "deflate.txt", &sz_coded_data2_buf, 1);
    const entry3 = entryWithMethod(&store3, "bzip2.txt", &sz_coded_data3_buf, 2);
    const entry_dir = dirEntry(&store_dir, "dir/");
    var mixed = [_]harness.Node{ entry1, entry2, entry3, entry_dir };
    harness.linkNodes(mixed[0..]);
    sz_coded_archive_size = try sevenZipWrite(r, mixed[0], &sz_coded_archive, &.{});
    const datas = [_][]const u8{ &sz_small, &sz_coded_data2_buf, &sz_coded_data3_buf };
    for (0..3) |i| {
        try sevenZipReadExpected(r, sz_coded_archive[0..sz_coded_archive_size], i, &sz_coded_output, datas[i], &.{});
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
        _ = harness.call(r, harness.ids.query, &.{
            harness.paramTargetCommand(harness.ids.read),
            harness.sourceSpan(external_bytes),
            harness.capabilityParam(sz_caps),
            harness.sizingModeParam(harness.size_metadata_exact),
            harness.commitModeParam(harness.commit_tentative),
        }, .{});
        if (r.status == abi.Status.unsupported) {
            harness.unverified(r, "decoder rejects libarchive 7z encoding.");
        } else {
            try harness.requireStatus(r, abi.Status.ok);
            if (r.response.byte_length != 2) return error.CodedExternalCountMismatch;
            const ext_datas = [_][]const u8{ &sz_small, &sz_coded_data2_buf };
            for (0..2) |i| {
                @memset(&sz_coded_output, 0xa5);
                _ = try sevenZipRead(r, external_bytes, i, &sz_coded_output, &.{});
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

fn runEncodeAdvanced(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (harness.leafVendorSkip(r, "the seven_zip format's vendor grammar implementation does not serve this operation.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_adv_payload);
    corpus.fillTiled(r.corpus_index, &sz_small);
    corpus.fillTiled(r.corpus_index, &sz_solid_data);
    const methods = [_]u64{ 5, 6, 14 };
    for (methods) |method| {
        var store: EntryNodes = undefined;
        const entry = entryWithMethod(&store, "adv.txt", &sz_adv_payload, method);
        sz_adv_archive_size = try sevenZipWrite(r, entry, &sz_adv_archive, &.{});
        try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], 0, &sz_adv_output, &sz_adv_payload, &.{});
        const expected = [_]lib.ExpectedEntry{
            .{ .name = "adv.txt", .data = &sz_adv_payload },
        };
        const oracle = lib.archiveReadMatches(sz_adv_archive[0..sz_adv_archive_size], &expected);
        if (oracle == .mismatch) return error.AdvMethodsOracleRejected;
        if (oracle == .unsupported) harness.unverifiedPrint(r, "libarchive cannot read method {d}.", .{method});
    }
    const solids = [_][]const u8{ sz_solid_data[0..160], sz_solid_data[160..320], sz_solid_data[320..480] };
    var solid_stores: [3]EntryNodes = undefined;
    var solid_entries: [3]harness.Node = undefined;
    var name_buffers: [3][16]u8 = undefined;
    for (0..3) |i| {
        var name_writer: std.Io.Writer = std.Io.Writer.fixed(&name_buffers[i]);
        name_writer.print("s{d}.txt", .{i}) catch return error.NameFormat;
        const name = name_writer.buffered();
        solid_entries[i] = entryWithMethod(&solid_stores[i], name, solids[i], 4);
        if (i > 0) solid_entries[i - 1].next = &solid_entries[i];
    }
    sz_adv_archive_size = try sevenZipWrite(r, solid_entries[0], &sz_adv_archive, &.{});
    for (0..3) |i| {
        try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], i, &sz_adv_output, solids[i], &.{});
    }
    var store_full: EntryNodes = undefined;
    var store_empty: EntryNodes = undefined;
    const entry_full = entryWithMethod(&store_full, "full.txt", &sz_small, 4);
    const entry_empty = entryWithMethod(&store_empty, "empty.txt", &.{}, 4);
    var entries = [_]harness.Node{ entry_full, entry_empty };
    harness.linkNodes(entries[0..]);
    sz_adv_archive_size = try sevenZipWrite(r, entries[0], &sz_adv_archive, &.{});
    try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], 0, &sz_adv_output, &sz_small, &.{});
    try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], 1, &sz_adv_output, "", &.{});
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
        var store: FilterNodes = undefined;
        const entry = entryWithMethodAndFilter(&store, "f.txt", &sz_filter_payload, combo.method, combo.filter);
        sz_adv_archive_size = try sevenZipWrite(r, entry, &sz_adv_archive, &.{});
        try sevenZipReadExpected(r, sz_adv_archive[0..sz_adv_archive_size], 0, &sz_adv_output, &sz_filter_payload, &.{});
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
    var store: PlainNodes = undefined;
    const entry = entryPlain(&store, "m.txt", &sz_enc_data);
    const crypto_nodes = [_]harness.Node{
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(sz_enc_password),
    };
    sz_enc_archive_size = try sevenZipWrite(r, entry, &sz_enc_archive, &crypto_nodes);
    const read_nodes = [_]harness.Node{
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(sz_enc_password),
        harness.providerParam(1),
    };
    try sevenZipReadExpected(r, sz_enc_archive[0..sz_enc_archive_size], 0, &sz_enc_output, &sz_enc_data, &read_nodes);
}

fn runEncrypted(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (harness.leafVendorSkip(r, "the seven_zip format's vendor grammar implementation does not serve this operation.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_enc_data);
    var store: PlainNodes = undefined;
    const entry = entryPlain(&store, "m.txt", &sz_enc_data);
    const crypto_nodes = [_]harness.Node{
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(sz_enc_password),
    };
    sz_enc_archive_size = try sevenZipWrite(r, entry, &sz_enc_archive, &crypto_nodes);
    try sevenZipReadExpected(r, sz_enc_archive[0..sz_enc_archive_size], 0, &sz_enc_output, &sz_enc_data, &crypto_nodes);
    var source_ctx = harness.SourceCursor{ .data = sz_enc_archive[0..sz_enc_archive_size] };
    @memset(&sz_enc_output, 0xa5);
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceCallbackNode(0, 0),
        harness.sinkSpan(&sz_enc_output),
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(sz_enc_password),
    }, .{ .ctx = true, .callback = harness.sourceCallback, .context = &source_ctx });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != sz_enc_data.len or !std.mem.eql(u8, sz_enc_output[0..sz_enc_data.len], &sz_enc_data)) {
        return error.EncryptedCallbackReadMismatch;
    }
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(sz_enc_archive[0..sz_enc_archive_size]),
        harness.sinkSpan(&sz_enc_output),
    }, .{ .ctx = true }, abi.Status.unsupported, &sz_enc_output);
    var diag: harness.CryptoDiag = undefined;
    harness.cryptoDiag(&diag);
    @memset(&sz_enc_output, 0xa5);
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(sz_enc_archive[0..sz_enc_archive_size]),
        harness.sinkSpan(&sz_enc_output),
        harness.cryptoProfile(),
        harness.cryptoPasswordParam("wrong"),
    }, .{ .ctx = true, .diagnostic = &diag.diagnostic });
    try harness.requireStatus(r, abi.Status.integrity_failure);
    var diag2: harness.CryptoDiag = undefined;
    harness.cryptoDiag(&diag2);
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(sz_enc_archive[0..sz_enc_archive_size]),
        harness.sinkSpan(&sz_enc_output),
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(sz_enc_password),
        harness.cryptoKdfLimitParam(100),
    }, .{ .ctx = true, .diagnostic = &diag2.diagnostic });
    try harness.requireStatus(r, abi.Status.resource_limit);
    if (diag2.kdf_limit.value_low != abi.Status.resource_limit) return error.EncryptedKdfLimitMismatch;
    var diag3: harness.CryptoDiag = undefined;
    harness.cryptoDiag(&diag3);
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(sz_enc_archive[0..sz_enc_archive_size]),
        harness.sinkSpan(&sz_enc_output),
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(sz_enc_password),
        harness.cryptoPasswordLifetimeParam(1),
    }, .{ .ctx = true, .diagnostic = &diag3.diagnostic });
    try harness.requireStatus(r, abi.Status.resource_limit);
    if (diag3.password_lifetime.value_low != abi.Status.resource_limit) return error.EncryptedLifetimeMismatch;
    var store_lzma2: EntryNodes = undefined;
    const lzma2_entry = entryWithMethod(&store_lzma2, "l2.txt", &sz_enc_data, 4);
    const lzma2_size = try sevenZipWrite(r, lzma2_entry, &sz_enc_archive, &crypto_nodes);
    try sevenZipReadExpected(r, sz_enc_archive[0..lzma2_size], 0, &sz_enc_output, &sz_enc_data, &crypto_nodes);
    const fixture_data = [_][]const u8{
        &fixtures.sz_lzma2_fixture,
        &fixtures.sz_copy97_fixture,
        &fixtures.sz_deflate_fixture,
        &fixtures.sz_bzip2_fixture,
        &fixtures.sz_lzma_fixture,
    };
    for (fixture_data) |fixture_bytes| {
        @memset(&sz_enc_output, 0xa5);
        _ = harness.call(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(0),
            harness.sourceSpan(fixture_bytes),
            harness.sinkSpan(&sz_enc_output),
            harness.cryptoProfile(),
            harness.cryptoPasswordParam(sz_enc_password),
        }, .{ .ctx = true });
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != 97) return error.EncryptedFixtureReadMismatch;
    }
    @memset(&sz_enc_output, 0xa5);
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&fixtures.sz_copy53_fixture),
        harness.sinkSpan(&sz_enc_output),
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(sz_enc_password),
    }, .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 53) return error.Copy53FixtureMismatch;
}

fn runEncodedHeaders(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    if (harness.leafVendorSkip(r, "the seven_zip format's vendor grammar implementation does not serve this operation.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_enc_data);
    var store: PlainNodes = undefined;
    const entry = entryPlain(&store, "m.txt", &sz_enc_data);

    const mhc_nodes = [_]harness.Node{harness.sevenzipHeaderEncodeParam(1)};
    const mhc_size = try sevenZipWrite(r, entry, &sz_enc_archive, &mhc_nodes);
    try sevenZipReadExpected(r, sz_enc_archive[0..mhc_size], 0, &sz_enc_output, &sz_enc_data, &.{});
    const expected = [_]lib.ExpectedEntry{.{ .name = "m.txt", .data = &sz_enc_data }};
    const oracle = lib.archiveReadMatches(sz_enc_archive[0..mhc_size], &expected);
    if (oracle == .mismatch) return error.EncodedHeaderOracleRejected;
    if (oracle == .unsupported) harness.unverified(r, "libarchive cannot read encoded headers.");

    const mhe_write_nodes = [_]harness.Node{
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(sz_enc_password),
        harness.sevenzipHeaderEncodeParam(2),
    };
    const mhe_read_nodes = [_]harness.Node{
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(sz_enc_password),
    };
    const mhe_size = try sevenZipWrite(r, entry, &sz_enc_archive, &mhe_write_nodes);
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(sz_enc_archive[0..mhe_size]),
        harness.capabilityParam(sz_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{});
    try harness.requireStatus(r, abi.Status.unsupported);
    try sevenZipReadExpected(r, sz_enc_archive[0..mhe_size], 0, &sz_enc_output, &sz_enc_data, &mhe_read_nodes);
    var diag: harness.CryptoDiag = undefined;
    harness.cryptoDiag(&diag);
    @memset(&sz_enc_output, 0xa5);
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(sz_enc_archive[0..mhe_size]),
        harness.sinkSpan(&sz_enc_output),
        harness.cryptoProfile(),
        harness.cryptoPasswordParam("wrong"),
    }, .{ .ctx = true, .diagnostic = &diag.diagnostic });
    try harness.requireStatus(r, abi.Status.integrity_failure);
    if (diag.wrong_password.value_low != abi.Status.invalid_data) return error.EncodedHeaderWrongPasswordMismatch;
    if (!harness.allBytesEqual(&sz_enc_output, 0xa5)) return error.EncodedHeaderWrongPasswordWroteSink;

    @memset(&sz_enc_output, 0xa5);
    _ = try sevenZipRead(r, &fixtures.sz_encoded_header_fixture, 0, &sz_enc_output, &.{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 97) return error.EncodedHeaderFixtureMismatch;
    @memset(&sz_enc_output, 0xa5);
    _ = try sevenZipRead(r, &fixtures.sz_encrypted_header_fixture, 0, &sz_enc_output, &mhe_read_nodes);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 97) return error.EncryptedHeaderFixtureMismatch;
}

fn runSolid(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_solid_data);
    const parts = [_][]const u8{ sz_solid_data[0..200], sz_solid_data[200..400], sz_solid_data[400..600] };
    var stores: [3]PlainNodes = undefined;
    var nodes: [3]harness.Node = undefined;
    var name_buffers: [3][16]u8 = undefined;
    for (0..3) |index| {
        var name_writer: std.Io.Writer = std.Io.Writer.fixed(&name_buffers[index]);
        name_writer.print("s{d}.bin", .{index}) catch return error.NameFormat;
        nodes[index] = entryPlain(&stores[index], name_writer.buffered(), parts[index]);
        if (index > 0) nodes[index - 1].next = &nodes[index];
    }
    const archive_size = try sevenZipWrite(r, nodes[0], &sz_coded_archive, &.{});
    try sevenZipEntryCount(r, sz_coded_archive[0..archive_size], 3);
    for (0..3) |index| {
        try sevenZipReadExpected(r, sz_coded_archive[0..archive_size], @intCast(index), &sz_coded_output, parts[index], &.{});
    }
}

fn runPpmdErrors(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_ppmd_data);
    var store: EntryNodes = undefined;
    const entry = entryWithMethod(&store, "p0.bin", &sz_ppmd_data, 14);
    const archive_size = try sevenZipWrite(r, entry, &sz_coded_archive, &.{});
    var empty: [0]u8 = .{};
    try harness.rejectAny(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(sz_coded_archive[0..archive_size]),
        harness.sinkSpan(&empty),
    }, .{}, &empty);
}

var sz_ppmd_data: [600]u8 = undefined;

fn runPpmd(r: *Runner) anyerror!void {
    if (harness.grammarVendorSkip(r, "the vendor grammar implementation decodes the 7-Zip C SDK method set and writes stored archives only.")) return;
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_ppmd_data);
    const parts = [_][]const u8{ sz_ppmd_data[0..200], sz_ppmd_data[200..400], sz_ppmd_data[400..600] };
    var stores: [3]EntryNodes = undefined;
    var nodes: [3]harness.Node = undefined;
    var name_buffers: [3][16]u8 = undefined;
    for (0..3) |i| {
        var name_writer: std.Io.Writer = std.Io.Writer.fixed(&name_buffers[i]);
        name_writer.print("p{d}.bin", .{i}) catch return error.NameFormat;
        const name = name_writer.buffered();
        nodes[i] = entryWithMethod(&stores[i], name, parts[i], 14);
        if (i > 0) nodes[i - 1].next = &nodes[i];
    }
    const archive_size = try sevenZipWrite(r, nodes[0], &sz_coded_archive, &.{});
    for (0..3) |i| {
        try sevenZipReadExpected(r, sz_coded_archive[0..archive_size], i, &sz_coded_output, parts[i], &.{});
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

fn szVendorWrite(r: *Runner, entries: harness.Node, archive: []u8) !usize {
    var calls: [8]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &calls };
    list.push(harness.paramTargetCommand(harness.ids.write));
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.capabilityParam(sz_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.push(harness.providerParam(vendor_provider));
    list.push(entries);
    _ = harness.call(r, harness.ids.query, list.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    const size = std.math.cast(usize, r.response.byte_length) orelse return error.SzVendorQueryCapacity;
    if (size == 0 or size > archive.len) return error.SzVendorQueryCapacity;
    list.count = 0;
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.sinkSpan(archive[0..size]));
    list.push(harness.capabilityParam(sz_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.push(harness.providerParam(vendor_provider));
    list.push(entries);
    _ = harness.call(r, harness.ids.write, list.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != size) return error.SzVendorWriteLengthMismatch;
    return size;
}

fn szVendorRead(r: *Runner, archive: []const u8, ordinal: u64, output: []u8) !usize {
    var calls: [4]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &calls };
    list.push(harness.archiveOrdinalParam(ordinal));
    list.push(harness.sourceSpan(archive));
    list.push(harness.sinkSpan(output));
    list.push(harness.providerParam(vendor_provider));
    _ = harness.call(r, harness.ids.read, list.items(), .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    return std.math.cast(usize, r.response.byte_length) orelse error.SzVendorReadLength;
}

fn runVendorRoundTrip(r: *Runner) anyerror!void {
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_small);
    corpus.fillTiled(r.corpus_index, &sz_solid_data);
    var plain_a: PlainNodes = undefined;
    var plain_b: PlainNodes = undefined;
    var dir_nodes: EntryNodes = undefined;
    const file = entryPlain(&plain_a, "a.txt", &sz_small);
    const second = entryPlain(&plain_b, "b.bin", &sz_solid_data);
    const directory = harness.archiveEntryNode(&dir_nodes.name, &dir_nodes.data, "dir/", &.{});
    var entries = [_]harness.Node{ file, second, directory };
    harness.linkNodes(entries[0..]);
    const size = try szVendorWrite(r, entries[0], &sz_vendor_archive);
    const archive = sz_vendor_archive[0..size];
    if (try szVendorRead(r, archive, 0, &sz_vendor_output) != 0) return error.SzVendorDirectoryLength;
    if (try szVendorRead(r, archive, 1, &sz_vendor_output) != sz_small.len) return error.SzVendorFirstLength;
    if (!std.mem.eql(u8, sz_vendor_output[0..sz_small.len], &sz_small)) return error.SzVendorFirstContent;
    if (try szVendorRead(r, archive, 2, &sz_vendor_output) != sz_solid_data.len) return error.SzVendorSecondLength;
    if (!std.mem.eql(u8, sz_vendor_output[0..sz_solid_data.len], &sz_solid_data)) return error.SzVendorSecondContent;
}

fn runVendorUnsupported(r: *Runner) anyerror!void {
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_vendor_payload);
    var nodes: EntryNodes = undefined;
    const entry = entryWithMethod(&nodes, "a.bin", &sz_vendor_payload, 1);
    var calls: [7]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &calls };
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.sinkSpan(&sz_vendor_output));
    list.push(harness.capabilityParam(sz_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.push(harness.providerParam(vendor_provider));
    list.push(entry);
    try harness.reject(r, harness.ids.write, list.items(), .{}, abi.Status.unsupported, &sz_vendor_output);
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
    .{ .label = "seven_zip coded", .run = runCoded, .workspace_size = 64 * 1024 * 1024 },
    .{ .label = "seven_zip encode advanced", .run = runEncodeAdvanced, .workspace_size = 48 * 1024 * 1024 },
    .{ .label = "seven_zip encrypted", .run = runEncrypted, .workspace_size = 64 * 1024 * 1024 },
    .{ .label = "seven_zip encrypted provider", .run = runEncryptedProvider, .workspace_size = 64 * 1024 * 1024 },
    .{ .label = "seven_zip encoded headers", .run = runEncodedHeaders, .workspace_size = 64 * 1024 * 1024 },
    .{ .label = "seven_zip filters", .run = runFilters, .workspace_size = 48 * 1024 * 1024 },
    .{ .label = "seven_zip solid", .run = runSolid, .workspace_size = 32 * 1024 * 1024 },
    .{ .label = "seven_zip ppmd", .run = runPpmd, .workspace_size = 32 * 1024 * 1024 },
}), &.{
    .{ .name = "seven_zip ppmd errors", .run = runPpmdErrors, .workspace_size = 32 * 1024 * 1024, .output_size = 2048, .encoded_size = 16384 },
});

const system_provider: u64 = 3;
const grammar_system_linked = options.grammar_system or options.grammar_impl == .mergeable;
const grammar_system_sevenzip_servable = grammar_system_linked and options.system_libarchive;

var sz_system_archive: [64 * 1024]u8 = undefined;
var sz_system_output: [1024]u8 = undefined;

fn szSystemWrite(r: *Runner, entries: harness.Node, archive: []u8) !usize {
    var calls: [8]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &calls };
    list.push(harness.paramTargetCommand(harness.ids.write));
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.capabilityParam(sz_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.push(harness.providerParam(system_provider));
    list.push(entries);
    _ = harness.call(r, harness.ids.query, list.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    const size = std.math.cast(usize, r.response.byte_length) orelse return error.SzSystemQueryCapacity;
    if (size == 0 or size > archive.len) return error.SzSystemQueryCapacity;
    list.count = 0;
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.sinkSpan(archive[0..size]));
    list.push(harness.capabilityParam(sz_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.push(harness.providerParam(system_provider));
    list.push(entries);
    _ = harness.call(r, harness.ids.write, list.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != size) return error.SzSystemWriteLengthMismatch;
    return size;
}

fn szSystemRead(r: *Runner, archive: []const u8, ordinal: u64, output: []u8) !usize {
    var calls: [4]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &calls };
    list.push(harness.archiveOrdinalParam(ordinal));
    list.push(harness.sourceSpan(archive));
    list.push(harness.sinkSpan(output));
    list.push(harness.providerParam(system_provider));
    _ = harness.call(r, harness.ids.read, list.items(), .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    return std.math.cast(usize, r.response.byte_length) orelse error.SzSystemReadLength;
}

fn runSystemRoundTrip(r: *Runner) anyerror!void {
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_small);
    corpus.fillTiled(r.corpus_index, &sz_solid_data);
    var plain_a: PlainNodes = undefined;
    var plain_b: PlainNodes = undefined;
    var dir_nodes: EntryNodes = undefined;
    const file = entryPlain(&plain_a, "a.txt", &sz_small);
    const second = entryPlain(&plain_b, "b.bin", &sz_solid_data);
    const directory = harness.archiveEntryNode(&dir_nodes.name, &dir_nodes.data, "dir/", &.{});
    var entries = [_]harness.Node{ file, second, directory };
    harness.linkNodes(entries[0..]);
    const size = try szSystemWrite(r, entries[0], &sz_system_archive);
    const archive = sz_system_archive[0..size];
    if (try szSystemRead(r, archive, 0, &sz_system_output) != sz_small.len) return error.SzSystemFirstLength;
    if (!std.mem.eql(u8, sz_system_output[0..sz_small.len], &sz_small)) return error.SzSystemFirstContent;
    if (try szSystemRead(r, archive, 1, &sz_system_output) != sz_solid_data.len) return error.SzSystemSecondLength;
    if (!std.mem.eql(u8, sz_system_output[0..sz_solid_data.len], &sz_solid_data)) return error.SzSystemSecondContent;
    if (try szSystemRead(r, archive, 2, &sz_system_output) != 0) return error.SzSystemDirectoryLength;
}

fn runSystemRejected(r: *Runner) anyerror!void {
    setup7z(r);
    corpus.fillTiled(r.corpus_index, &sz_small);
    var nodes: PlainNodes = undefined;
    const file = entryPlain(&nodes, "a.txt", &sz_small);
    var calls: [8]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &calls };
    list.push(harness.paramTargetCommand(harness.ids.write));
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.sinkSpan(&sz_system_output));
    list.push(harness.capabilityParam(sz_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.push(harness.providerParam(system_provider));
    list.push(file);
    try harness.reject(r, harness.ids.write, list.items(), .{}, abi.Status.unsupported, &sz_system_output);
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

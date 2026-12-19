const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const fixtures = @import("fixtures.zig");
const harness = @import("harness.zig");
const lib = @import("lib.zig");

const Runner = harness.Runner;

const arc_caps: u64 = harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay;

const ArcFixture = struct {
    archive: [65536]u8,
    corrupt_offset: usize = 0,
    archive_size: usize = 0,
    data1: [32]u8,
    data2: [445]u8,
    name1: harness.Node,
    data_node1: harness.Node,
    entry1: harness.Node,
    name2: harness.Node,
    data_node2: harness.Node,
    entry2: harness.Node,
};

var arc_state: ArcFixture = .{
    .archive = undefined,
    .data1 = undefined,
    .data2 = undefined,
    .name1 = undefined,
    .data_node1 = undefined,
    .entry1 = undefined,
    .name2 = undefined,
    .data_node2 = undefined,
    .entry2 = undefined,
};

fn arcBuildEntries(index: usize) void {
    corpus.fillTiled(index, &arc_state.data1);
    corpus.fillTiled(index, &arc_state.data2);
    arc_state.entry1 = harness.archiveEntryNode(
        &arc_state.name1,
        &arc_state.data_node1,
        "m1.txt",
        &arc_state.data1,
    );
    arc_state.entry2 = harness.archiveEntryNode(
        &arc_state.name2,
        &arc_state.data_node2,
        "m2.txt",
        &arc_state.data2,
    );
    arc_state.entry1.next = &arc_state.entry2;
}

fn setupArchive(r: *Runner, profile_id: harness.Id) void {
    harness.setup(r, profile_id, harness.mode_archive);
    arcBuildEntries(r.corpus_index);
}

fn arcQueryWrite(r: *Runner) !void {
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.write),
        harness.scalarNode(harness.ids.source),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_confirmed),
        arc_state.entry1,
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length == 0 or r.response.byte_length > arc_state.archive.len) return error.ArchiveQueryCapacity;
    arc_state.archive_size = @intCast(r.response.byte_length);
    r.required = arc_state.archive_size;
}

fn arcWrite(r: *Runner) !void {
    _ = harness.call(r, harness.ids.write, &.{
        harness.scalarNode(harness.ids.source),
        harness.sinkSpan(arc_state.archive[0..arc_state.archive_size]),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_write),
        arc_state.entry1,
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != arc_state.archive_size) return error.ArchiveWriteLengthMismatch;
}

fn arcQueryRead(r: *Runner) !void {
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(arc_state.archive[0..arc_state.archive_size]),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_read),
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 2) return error.ArchiveEntryCountMismatch;
}

fn arcReadOrdinal(r: *Runner, ordinal: u64, expected: []const u8) !void {
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(ordinal),
        harness.sourceSpan(arc_state.archive[0..arc_state.archive_size]),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) {
        return error.ArchiveOrdinalMismatch;
    }
}

fn arcReadCallback0(r: *Runner) !void {
    var source_ctx = harness.SourceCursor{ .data = arc_state.archive[0..arc_state.archive_size] };
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceCallbackNode(0, 0),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true, .callback = harness.sourceCallback, .context = &source_ctx });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != arc_state.data1.len or !std.mem.eql(u8, r.output[0..arc_state.data1.len], &arc_state.data1)) {
        return error.ArchiveCallbackOrdinalMismatch;
    }
}

fn arcWriteCallbackSource(r: *Runner) !void {
    var source_ctx = harness.SourceCursor{ .data = &.{} };
    _ = harness.call(r, harness.ids.write, &.{
        harness.paramProfile(r.profile_id),
        harness.sourceCallbackNode(0, 0),
        harness.sinkSpan(arc_state.archive[0..arc_state.archive_size]),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_write),
        arc_state.entry1,
    }, .{ .profile = false, .callback = harness.sourceCallback, .context = &source_ctx });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != arc_state.archive_size) return error.ArchiveCallbackSourceWriteLengthMismatch;
}

fn arcReadCallbackSink(r: *Runner) !void {
    var sink_ctx = harness.SinkBuffer{ .buffer = r.output, .accept_limit = std.math.maxInt(usize) };
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(arc_state.archive[0..arc_state.archive_size]),
        harness.sinkCallbackNode(0, 0),
    }, .{ .ctx = true, .callback = harness.sinkBufferCallback, .context = &sink_ctx });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != arc_state.data1.len or sink_ctx.offset != arc_state.data1.len or !std.mem.eql(u8, r.output[0..arc_state.data1.len], &arc_state.data1)) {
        return error.ArchiveCallbackSinkMismatch;
    }
}

fn arcCapacity(r: *Runner) !void {
    try harness.expectCapacity(r, harness.ids.write, &.{
        harness.paramProfile(r.profile_id),
        harness.scalarNode(harness.ids.source),
        harness.sinkSpan(r.output[0..1]),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_write),
        arc_state.entry1,
    }, .{ .profile = false }, arc_state.archive_size, 1, r.output[0..1]);
}

fn arcCorrupt(r: *Runner) !void {
    arc_state.archive[arc_state.corrupt_offset] ^= 0xff;
    const nodes = &.{
        harness.sourceSpan(arc_state.archive[0..arc_state.archive_size]),
        harness.sinkSpan(r.output),
    };
    @memset(r.output, 0xa5);
    _ = harness.call(r, harness.ids.read, nodes, .{ .ctx = true });
    arc_state.archive[arc_state.corrupt_offset] ^= 0xff;
    if (r.status == abi.Status.ok or !harness.allBytesEqual(r.output, 0xa5)) return error.CorruptArchiveChangedOutput;
}

fn arcLimit(r: *Runner) !void {
    try harness.reject(r, harness.ids.read, &.{
        harness.sourceSpan(arc_state.archive[0..arc_state.archive_size]),
        harness.sinkSpan(r.output),
        harness.resourceLimitParam(arc_state.archive_size - 1),
    }, .{ .ctx = true }, abi.Status.resource_limit, r.output);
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
    try arcQueryWrite(r);
    try arcWrite(r);
    try arcQueryRead(r);
    try arcReadOrdinal(r, 0, &arc_state.data1);
    try arcReadOrdinal(r, 1, &arc_state.data2);
    try arcReadCallback0(r);
    try arcWriteCallbackSource(r);
    try arcReadCallbackSink(r);
    try arcCapacity(r);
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
        var sub_name_node: harness.Node = undefined;
        var sub_data_node: harness.Node = undefined;
        if (pair[2].len != 6) {
            arc_state.entry1 = harness.archiveEntryNode(&sub_name_node, &sub_data_node, "sub/m1.txt", &arc_state.data1);
            arc_state.entry1.next = &arc_state.entry2;
        }
        var typeflag_node: harness.Node = undefined;
        var mtime_node: harness.Node = undefined;
        if (is_tar) {
            typeflag_node = harness.paramScalar(harness.param_family_archive, harness.archive_entry_typeflag, harness.cmd_query_write, '0');
            mtime_node = harness.paramScalar(harness.param_family_archive, harness.archive_entry_mtime, harness.cmd_query_write, 1000000000);
            var tail = arc_state.entry1.child;
            while (tail.?.next) |next| tail = next;
            tail.?.next = &typeflag_node;
            typeflag_node.next = &mtime_node;
        }
        try arcQueryWrite(r);
        try arcWrite(r);
        const archive = arc_state.archive[0..arc_state.archive_size];

        var name_buffer: [64]u8 = undefined;
        var out_nodes: [4]harness.Node = undefined;
        out_nodes[0] = harness.node(&name_buffer, name_buffer.len);
        out_nodes[0].id = harness.ids.parameter;
        out_nodes[0].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_name, 0x22, 0);
        out_nodes[1] = harness.scalarNode(harness.ids.parameter);
        out_nodes[1].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_size, 0x21, 0);
        out_nodes[2] = harness.scalarNode(harness.ids.parameter);
        out_nodes[2].value_high = harness.paramSelector(harness.param_family_archive, if (is_tar) harness.archive_entry_typeflag else harness.archive_entry_uid, 0x21, 0);
        out_nodes[3] = harness.scalarNode(harness.ids.parameter);
        out_nodes[3].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_mtime, 0x21, 0);
        harness.linkNodes(&out_nodes);

        var response = abi.Node.init();
        response.child = &out_nodes[0];

        var req_nodes: [8]harness.Node = undefined;
        req_nodes[0] = harness.paramProfile(profile_id);
        req_nodes[1] = harness.paramTargetCommand(harness.ids.read);
        req_nodes[2] = harness.sourceSpan(archive);
        req_nodes[3] = harness.capabilityParam(r.caps_query);
        req_nodes[4] = harness.sizingModeParam(r.sizing);
        req_nodes[5] = harness.commitModeParam(r.commit_read);
        const query_ordinal: u64 = if (expected_name.len != 6) 1 else 0;
        req_nodes[6] = harness.paramScalar(harness.param_family_archive, harness.archive_ordinal, harness.cmd_query, query_ordinal);
        req_nodes[7] = harness.scalarNode(harness.ids.parameter);
        req_nodes[7].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry, 0x13, harness.cmd_query);
        harness.linkNodes(&req_nodes);

        const status = harness.invoke(harness.ids.query, &req_nodes[0], &response, r.workspace.ptr, r.workspace.len, null, null, null);
        if (status != abi.Status.ok) {
            std.debug.print("metadata status {d}, tar={}.\n", .{ status, is_tar });
            return error.MetadataQueryFailed;
        }
        if (response.byte_length != arc_state.data1.len or out_nodes[1].value_low != arc_state.data1.len) {
            std.debug.print("size mismatch: name={s}, byte length={d}, node={d}, expected={d}.\n", .{ expected_name, response.byte_length, out_nodes[1].value_low, arc_state.data1.len });
            return error.MetadataSizeMismatch;
        }
        if (out_nodes[0].byte_length != expected_name.len or !std.mem.eql(u8, name_buffer[0..expected_name.len], expected_name)) return error.MetadataNameMismatch;
        if (is_tar) {
            if (out_nodes[2].value_low != '0' or out_nodes[3].value_low != 1000000000) return error.MetadataTarMismatch;
        } else {
            if (out_nodes[2].value_low != 0 or out_nodes[3].value_low != 0) return error.MetadataScalarMismatch;
        }

        var tiny: [2]u8 = undefined;
        out_nodes[0].bytes = &tiny;
        out_nodes[0].byte_capacity = tiny.len;
        out_nodes[0].byte_length = 0;
        const cramped = harness.invoke(harness.ids.query, &req_nodes[0], &response, r.workspace.ptr, r.workspace.len, null, null, null);
        if (cramped != abi.Status.insufficient_capacity) return error.MetadataCapacityAccepted;
    }
}

const archive_volumes: u32 = 14;
const archive_volume_size: u32 = 15;

pub fn runTarVolumeSet(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.tar);
    const volume_size: u64 = 1024;
    const gran = harness.paramScalar(harness.param_family_archive, archive_volume_size, harness.cmds, volume_size);

    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.write),
        harness.scalarNode(harness.ids.source),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_confirmed),
        arc_state.entry1,
        gran,
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(r.response.byte_length);
    if (total == 0 or total > arc_state.archive.len) return error.ArchiveQueryCapacity;
    r.required = total;

    var tail_buffers: [8][4096]u8 = undefined;
    var tail_nodes: [8]harness.Node = undefined;
    for (&tail_nodes, &tail_buffers) |*t, *buf| {
        t.* = harness.node(buf, buf.len);
        t.*.id = harness.ids.parameter;
        t.*.value_high = harness.paramSelector(harness.param_family_archive, archive_volumes, 0x26, 0);
    }
    harness.linkNodes(&tail_nodes);
    var response = abi.Node.init();
    response.child = &tail_nodes[0];

    var req: [8]harness.Node = undefined;
    req[0] = harness.paramProfile(harness.ids.tar);
    req[1] = harness.scalarNode(harness.ids.source);
    req[2] = harness.sinkSpan(arc_state.archive[0..total]);
    req[3] = harness.capabilityParam(arc_caps);
    req[4] = harness.sizingModeParam(harness.size_metadata_exact);
    req[5] = harness.commitModeParam(r.commit_write);
    req[6] = arc_state.entry1;
    req[7] = gran;
    harness.linkNodes(&req);
    const status = harness.invoke(harness.ids.write, &req[0], &response, r.workspace.ptr, r.workspace.len, null, null, null);
    if (status != abi.Status.ok) return error.VolumeWriteFailed;
    if (response.byte_length != total) return error.VolumeWriteLengthMismatch;

    var parts: [9][]const u8 = undefined;
    var tails: usize = 0;
    var tail_bytes: usize = 0;
    for (tail_nodes) |t| {
        if (t.byte_length == 0) break;
        parts[1 + tails] = t.bytes.?[0..@intCast(t.byte_length)];
        tail_bytes += @intCast(t.byte_length);
        tails += 1;
    }
    if (tails == 0 or total <= tail_bytes) return error.VolumeShapeMismatch;
    parts[0] = arc_state.archive[0 .. total - tail_bytes];

    var volume_nodes: [8]harness.Node = undefined;
    for (0..tails) |index| {
        volume_nodes[index] = harness.paramBytesWithAttributes(harness.param_family_archive, archive_volumes, 0x16, harness.cmd_read, parts[1 + index]);
    }
    var read_req: [16]harness.Node = @splat(abi.Node.init());
    var count: usize = 0;
    read_req[count] = harness.archiveOrdinalParam(0);
    count += 1;
    read_req[count] = harness.sourceSpan(parts[0]);
    count += 1;
    for (0..tails) |index| {
        read_req[count] = volume_nodes[index];
        count += 1;
    }
    read_req[count] = harness.sinkSpan(r.output);
    count += 1;
    _ = harness.call(r, harness.ids.read, read_req[0..count], .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != arc_state.data1.len or !std.mem.eql(u8, r.output[0..arc_state.data1.len], &arc_state.data1)) {
        return error.VolumeReadMismatch;
    }

    const read_gran = harness.paramScalar(harness.param_family_archive, archive_volume_size, harness.cmd_write, volume_size);
    var rejected: [64]u8 = undefined;
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(parts[0]),
        read_gran,
        harness.sinkSpan(&rejected),
    }, .{ .ctx = true }, abi.Status.unsupported, &rejected);

    const stray_part = harness.paramBytesWithAttributes(harness.param_family_archive, archive_volumes, 0x16, harness.cmd_write, parts[1]);
    var rejected_write: [64]u8 = undefined;
    try harness.reject(r, harness.ids.write, &.{
        harness.scalarNode(harness.ids.source),
        harness.sinkSpan(&rejected_write),
        stray_part,
        arc_state.entry1,
    }, .{ .ctx = true }, abi.Status.unsupported, &rejected_write);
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
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(ordinal),
        harness.sourceSpan(xip_fixture.archive[0..archive_size]),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) {
        return error.XipWholeArchiveMismatch;
    }
}

fn runXip(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.xip);
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.write),
        harness.scalarNode(harness.ids.source),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_confirmed),
        arc_state.entry1,
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const archive_size: usize = @intCast(r.response.byte_length);
    if (archive_size == 0 or archive_size > xip_fixture.archive.len) return error.ArchiveQueryCapacity;
    _ = harness.call(r, harness.ids.write, &.{
        harness.scalarNode(harness.ids.source),
        harness.sinkSpan(xip_fixture.archive[0..archive_size]),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_write),
        arc_state.entry1,
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != archive_size) return error.ArchiveWriteLengthMismatch;

    try xipReadDirect(r, archive_size, 0, &arc_state.data1);
    try xipReadDirect(r, archive_size, 1, &arc_state.data2);

    var source_ctx = harness.SourceCursor{ .data = xip_fixture.archive[0..archive_size] };
    const through_window = harness.CallOpts{ .ctx = true, .callback = harness.sourceCallback, .context = &source_ctx };
    for ([_]struct { ordinal: u64, expected: []const u8 }{
        .{ .ordinal = 0, .expected = &arc_state.data1 },
        .{ .ordinal = 1, .expected = &arc_state.data2 },
    }) |want| {
        _ = harness.call(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(want.ordinal),
            harness.sourceCallbackNode(0, 0),
            harness.sinkSpan(r.output),
        }, through_window);
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != want.expected.len or !std.mem.eql(u8, r.output[0..want.expected.len], want.expected)) {
            return error.XipWindowMismatch;
        }
    }

    const count_ctx = harness.CallOpts{ .callback = harness.sourceCallback, .context = &source_ctx };
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceCallbackNode(0, 0),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_read),
    }, count_ctx);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 2) return error.ArchiveEntryCountMismatch;

    var seek_ctx = harness.SourceCursor{ .data = xip_fixture.archive[0..archive_size] };
    const through_seek = harness.CallOpts{ .callback = harness.sourceCallback, .context = &seek_ctx };
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(1),
        harness.sourceCallbackNode(0, 0),
        harness.sinkSpan(r.output),
        harness.capabilityParam(arc_caps | harness.cap_seek),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_read),
    }, through_seek);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != arc_state.data2.len or !std.mem.eql(u8, r.output[0..arc_state.data2.len], &arc_state.data2)) {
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
    const saved_entry2 = arc_state.entry2;
    const saved_name2 = arc_state.name2;
    arc_state.name2 = undefined;
    arc_state.entry2 = harness.archiveEntryNode(&arc_state.name2, &arc_state.data_node2, "sub/m2.txt", &arc_state.data2);
    arc_state.entry1.next = &arc_state.entry2;
    defer {
        arc_state.entry2 = saved_entry2;
        arc_state.name2 = saved_name2;
        arc_state.entry1.next = &arc_state.entry2;
    }
    try arcQueryWrite(r);
    try arcWrite(r);
    try arcQueryRead(r);
    try arcReadOrdinal(r, 0, &arc_state.data1);
    try arcReadOrdinal(r, 1, &arc_state.data2);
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
    try arcQueryWrite(r);
    try arcWrite(r);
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
    harness.setup(r, harness.ids.age, harness.mode_archive);
    var payload: [4096]u8 = undefined;
    corpus.fillTiled(r.corpus_index, payload[0..445]);
    var store: harness.ArchiveEntryNodes = undefined;
    const entry = harness.archiveEntryNode(&store.name, &store.data, "m1.txt", payload[0..445]);

    const x25519_params = [_]harness.Node{
        ageParamBytes(6, age_recipient),
        ageParamWord(8, 1),
    };
    const x_size = try ageWrite(r, entry, &x25519_params);
    try ageReadBack(r, x_size, payload[0..445], &[_]harness.Node{ageParamBytes(5, age_identity)});

    const scrypt_params = [_]harness.Node{
        harness.cryptoProfile(),
        harness.cryptoPasswordParam(age_password),
        ageParamWord(7, 10),
    };
    const s_size = try ageWrite(r, entry, &scrypt_params);
    try ageReadBack(r, s_size, payload[0..445], &scrypt_params);

    var diag: harness.CryptoDiag = undefined;
    harness.cryptoDiag(&diag);
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(r.output[0..0]),
        harness.sinkSpan(r.output),
        harness.cryptoProfile(),
        harness.cryptoPasswordParam("wrong"),
        ageParamWord(7, 10),
    }, .{ .ctx = true, .diagnostic = &diag.diagnostic });
    if (r.status != abi.Status.invalid_data) return error.AgeWrongPasswordStatus;
}

fn ageParamBytes(ordinal: u32, value: []const u8) harness.Node {
    return harness.paramBytes(harness.param_family_crypto, ordinal, harness.cmds, value);
}

fn ageParamWord(ordinal: u32, value: u64) harness.Node {
    return harness.paramScalar(harness.param_family_crypto, ordinal, harness.cmds, value);
}

fn ageWrite(r: *Runner, entry: harness.Node, extra: []const harness.Node) !usize {
    var nodes: [12]harness.Node = undefined;
    var count: usize = 0;
    nodes[count] = harness.scalarNode(harness.ids.source);
    count += 1;
    for (extra) |node| {
        nodes[count] = node;
        count += 1;
    }
    var query_nodes: [10]harness.Node = undefined;
    var query_count: usize = 0;
    query_nodes[query_count] = harness.paramTargetCommand(harness.ids.write);
    query_count += 1;
    query_nodes[query_count] = harness.scalarNode(harness.ids.source);
    query_count += 1;
    query_nodes[query_count] = harness.capabilityParam(arc_caps);
    query_count += 1;
    query_nodes[query_count] = harness.sizingModeParam(harness.size_metadata_exact);
    query_count += 1;
    query_nodes[query_count] = harness.commitModeParam(harness.commit_confirmed);
    query_count += 1;
    query_nodes[query_count] = entry;
    query_count += 1;
    for (extra) |node| {
        query_nodes[query_count] = node;
        query_count += 1;
    }
    _ = harness.call(r, harness.ids.query, query_nodes[0..query_count], .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length == 0 or r.response.byte_length > arc_state.archive.len) return error.AgeQueryCapacity;
    const size = r.response.byte_length;
    var write_nodes: [14]harness.Node = undefined;
    var write_count: usize = 0;
    write_nodes[write_count] = harness.scalarNode(harness.ids.source);
    write_count += 1;
    write_nodes[write_count] = harness.sinkSpan(arc_state.archive[0..size]);
    write_count += 1;
    write_nodes[write_count] = harness.capabilityParam(arc_caps);
    write_count += 1;
    write_nodes[write_count] = harness.sizingModeParam(harness.size_metadata_exact);
    write_count += 1;
    write_nodes[write_count] = harness.commitModeParam(r.commit_write);
    write_count += 1;
    write_nodes[write_count] = entry;
    write_count += 1;
    for (extra) |node| {
        write_nodes[write_count] = node;
        write_count += 1;
    }
    _ = harness.call(r, harness.ids.write, write_nodes[0..write_count], .{});
    try harness.requireStatus(r, abi.Status.ok);
    return size;
}

fn ageReadBack(r: *Runner, size: usize, expected: []const u8, extra: []const harness.Node) !void {
    var nodes: [10]harness.Node = undefined;
    var count: usize = 0;
    nodes[count] = harness.archiveOrdinalParam(0);
    count += 1;
    nodes[count] = harness.sourceSpan(arc_state.archive[0..size]);
    count += 1;
    nodes[count] = harness.sinkSpan(r.output[0..expected.len]);
    count += 1;
    for (extra) |node| {
        nodes[count] = node;
        count += 1;
    }
    _ = harness.call(r, harness.ids.read, nodes[0..count], .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) {
        return error.AgeRoundtripMismatch;
    }
}

fn runAgeInterop(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    const oracle_io = harness.oracle_io;
    try requireTool("/tmp/age_ref");
    harness.setup(r, harness.ids.age, harness.mode_archive);
    var payload: [445]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &payload);
    var store: harness.ArchiveEntryNodes = undefined;
    const entry = harness.archiveEntryNode(&store.name, &store.data, "m1.txt", &payload);

    const key_path = "zig-out/oracles/age-interop-key.txt";
    try std.Io.Dir.cwd().writeFile(oracle_io, .{ .sub_path = key_path, .data = age_identity ++ "\n" });
    defer std.Io.Dir.cwd().deleteFile(oracle_io, key_path) catch {};

    const x_params = [_]harness.Node{ageParamBytes(6, age_recipient)};
    const ours_size = try ageWrite(r, entry, &x_params);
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
    try ageReadBack(r, foreign.len, &payload, &[_]harness.Node{ageParamBytes(5, age_identity)});
}

pub fn runIso(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    arc_state.corrupt_offset = 16 * 2048;
    try runArchiveChecked(r, harness.ids.iso, false);
    arc_state.corrupt_offset = 0;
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
    const saved_entry2 = arc_state.entry2;
    const saved_name2 = arc_state.name2;
    arc_state.name2 = undefined;
    arc_state.entry2 = harness.archiveEntryNode(&arc_state.name2, &arc_state.data_node2, "sub/m2.txt", &arc_state.data2);
    arc_state.entry1.next = &arc_state.entry2;
    defer {
        arc_state.entry2 = saved_entry2;
        arc_state.name2 = saved_name2;
        arc_state.entry1.next = &arc_state.entry2;
    }
    try arcQueryWrite(r);
    try arcWrite(r);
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
    const saved_entry2 = arc_state.entry2;
    const saved_name2 = arc_state.name2;
    arc_state.name2 = undefined;
    arc_state.entry2 = harness.archiveEntryNode(&arc_state.name2, &arc_state.data_node2, "sub/m2.txt", &arc_state.data2);
    arc_state.entry1.next = &arc_state.entry2;
    defer {
        arc_state.entry2 = saved_entry2;
        arc_state.name2 = saved_name2;
        arc_state.entry1.next = &arc_state.entry2;
    }
    try arcQueryWrite(r);
    try arcWrite(r);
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
        try harness.reject(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(0),
            harness.sourceSpan(foreign),
            harness.sinkSpan(&poisoned),
        }, .{ .ctx = true }, abi.Status.unsupported, &poisoned);
        cleanupCapture(dir_path, image_path);
        return;
    }
    if (harness.grammar_vendor_only) {
        _ = harness.call(r, harness.ids.read, &.{harness.sourceSpan(foreign)}, .{ .ctx = true });
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != 2) return error.ArchiveEntryCountMismatch;
        var name_buffer: [64]u8 = undefined;
        var out_nodes: [2]harness.Node = undefined;
        out_nodes[0] = harness.node(&name_buffer, name_buffer.len);
        out_nodes[0].id = harness.ids.parameter;
        out_nodes[0].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_name, 0x22, 0);
        out_nodes[1] = harness.scalarNode(harness.ids.parameter);
        out_nodes[1].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_size, 0x21, 0);
        harness.linkNodes(&out_nodes);
        var response = abi.Node.init();
        response.child = &out_nodes[0];
        var req_nodes: [8]harness.Node = undefined;
        req_nodes[0] = harness.paramProfile(harness.ids.squashfs);
        req_nodes[1] = harness.paramTargetCommand(harness.ids.read);
        req_nodes[2] = harness.sourceSpan(foreign);
        req_nodes[3] = harness.capabilityParam(r.caps_query);
        req_nodes[4] = harness.sizingModeParam(r.sizing);
        req_nodes[5] = harness.commitModeParam(r.commit_read);
        req_nodes[6] = harness.archiveOrdinalParam(0);
        req_nodes[7] = harness.scalarNode(harness.ids.parameter);
        req_nodes[7].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry, 0x13, harness.cmd_query);
        harness.linkNodes(&req_nodes);
        const metadata_status = harness.invoke(harness.ids.query, &req_nodes[0], &response, r.workspace.ptr, r.workspace.len, null, null, null);
        if (metadata_status != abi.Status.ok) return error.ArchiveForeignMetadataStatus;
        if (out_nodes[0].byte_length != "m1.txt".len or !std.mem.eql(u8, name_buffer[0.."m1.txt".len], "m1.txt")) return error.ArchiveForeignNameMismatch;
        if (out_nodes[1].value_low != arc_state.data1.len) return error.ArchiveForeignSizeMismatch;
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
        _ = harness.call(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(ordinal),
            harness.sourceSpan(archive),
            harness.sinkSpan(r.output),
        }, .{ .ctx = true });
        try harness.requireStatus(r, abi.Status.ok);
        const data = expected.data orelse continue;
        if (r.response.byte_length != data.len or !std.mem.eql(u8, r.output[0..data.len], data)) {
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
    harness.setup(r, harness.ids.rar, harness.mode_archive);
}

fn rarReadExpected(r: *Runner, data: []const u8) !void {
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(data),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    try rarCheckOutput(r, null);
}

fn rarExpectUnsupported(r: *Runner, data: []const u8) !void {
    var output: [64]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(data),
        harness.sinkSpan(&output),
    }, .{ .ctx = true }, abi.Status.unsupported, &output);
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
        _ = harness.call(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(0),
            harness.sourceSpan(fixture.bytes),
            harness.sinkSpan(r.output),
            harness.cryptoProfile(),
            harness.cryptoPasswordParam("PASS"),
            harness.providerParam(1),
        }, .{ .ctx = true });
        try harness.requireStatus(r, abi.Status.ok);
        const produced = r.response.byte_length;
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
        _ = harness.call(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(0),
            harness.sourceSpan(fixture.bytes),
            harness.sinkSpan(r.output),
            harness.cryptoProfile(),
            harness.cryptoPasswordParam("PASS"),
        }, .{ .ctx = true });
        try harness.requireStatus(r, abi.Status.ok);
        const produced = r.response.byte_length;
        if (produced != rar_encrypted_expected.len) return error.RarEncryptedSizeMismatch;
        if (!std.mem.eql(u8, r.output[0..produced], rar_encrypted_expected)) return error.RarEncryptedMismatch;
        _ = harness.call(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(0),
            harness.sourceSpan(fixture.bytes),
            harness.sinkSpan(r.output),
            harness.cryptoProfile(),
            harness.cryptoPasswordParam("WRONG"),
        }, .{ .ctx = true });
        if (r.status == abi.Status.ok) return error.WrongPasswordAccepted;
        if (fixture.header_password) {
            try harness.reject(r, harness.ids.read, &.{
                harness.archiveOrdinalParam(0),
                harness.sourceSpan(fixture.bytes),
                harness.sinkSpan(r.output),
            }, .{ .ctx = true }, abi.Status.unsupported, r.output);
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
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(&rar_fixture),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 1) return error.RarEntryCountMismatch;
    try rarReadExpected(r, &rar_fixture);
    var prefixed: [2048]u8 = undefined;
    const prefix = "#!/bin/sh\nexec unrar\n";
    @memcpy(prefixed[0..prefix.len], prefix);
    @memcpy(prefixed[prefix.len .. prefix.len + rar_fixture.len], &rar_fixture);
    try rarReadExpected(r, prefixed[0 .. prefix.len + rar_fixture.len]);
    var corrupted: [rar_fixture.len]u8 = undefined;
    @memcpy(&corrupted, &rar_fixture);
    corrupted[8] ^= 0xff;
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&corrupted),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true }, abi.Status.integrity_failure, r.output);
    @memcpy(&corrupted, &rar_fixture);
    corrupted[corrupted.len - 5] ^= 0xff;
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&corrupted),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true }, abi.Status.integrity_failure, r.output);
    try harness.rejectAny(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(rar_fixture[0 .. rar_fixture.len - 5]),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true }, r.output);
    var source_ctx = harness.SourceCursor{ .data = &rar_fixture };
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceCallbackNode(0, 0),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true, .callback = harness.sourceCallback, .context = &source_ctx });
    try harness.requireStatus(r, abi.Status.ok);
    try rarCheckOutput(r, null);
    var sink_ctx = harness.SinkBuffer{ .buffer = r.output, .accept_limit = r.output.len };
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&rar_fixture),
        harness.sinkCallbackNode(0, 0),
    }, .{ .ctx = true, .callback = harness.sinkBufferCallback, .context = &sink_ctx });
    try harness.requireStatus(r, abi.Status.ok);
    try rarCheckOutput(r, sink_ctx.offset);
    var short_input: [4]u8 = @splat(0);
    try harness.rejectAny(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&short_input),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true }, r.output);
    var overlap: [128]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(overlap[0..rar_fixture.len]),
        harness.sinkSpan(&overlap),
    }, .{ .ctx = true }, abi.Status.invalid_call, &overlap);
    try harness.rejectAny(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&rar_fixture_encryption),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true }, r.output);
    try rarExpectUnsupported(r, &rar_fixture_multi_volume);
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(&rar_fixture_service),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 0) return error.RarServiceEntryCountMismatch;
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&rar_fixture_service),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true }, abi.Status.invalid_data, r.output);
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(&rar_fixture_unknown),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 0) return error.RarUnknownEntryCountMismatch;
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&rar_fixture_unknown),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true }, abi.Status.invalid_data, r.output);
    try harness.expect(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(&rar_fixture),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
        harness.resourceLimitParam(rar_fixture.len - 1),
    }, .{}, abi.Status.resource_limit);
    var small_output: [1]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&rar_fixture),
        harness.sinkSpan(&small_output),
    }, .{ .ctx = true }, abi.Status.insufficient_capacity, &small_output);
    var out: [64]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&rar_fixture),
        harness.sinkSpan(&out),
        harness.resourceLimitParam(rar_expected.len - 1),
    }, .{ .ctx = true }, abi.Status.resource_limit, &out);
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
    harness.setup(r, harness.ids.rar, harness.mode_archive);
    for (rar_official) |fix| {
        _ = harness.call(r, harness.ids.query, &.{
            harness.paramTargetCommand(harness.ids.read),
            harness.sourceSpan(fix.data),
            harness.capabilityParam(arc_caps),
            harness.sizingModeParam(harness.size_metadata_exact),
            harness.commitModeParam(harness.commit_tentative),
        }, .{});
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != fix.sizes.len) return error.RarOfficialEntryCountMismatch;
        for (fix.sizes, 0..) |expected_size, ordinal| {
            _ = harness.call(r, harness.ids.read, &.{
                harness.archiveOrdinalParam(ordinal),
                harness.sourceSpan(fix.data),
                harness.sinkSpan(r.output),
            }, .{ .ctx = true });
            try harness.requireStatus(r, abi.Status.ok);
            if (r.response.byte_length != expected_size) return error.RarOfficialSizeMismatch;
        }
    }
}

var rarw_payload: [445]u8 = undefined;
var rarw_archive: [16384]u8 = undefined;
var rarvs_archive: [24576]u8 = undefined;
const rarw_password = "PASS";

fn rarwWrite(r: *Runner, entry: harness.Node, archive: []u8, extra: []const harness.Node) !usize {
    var nodes: [14]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &nodes };
    list.push(harness.paramTargetCommand(harness.ids.write));
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.capabilityParam(arc_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.pushAll(extra);
    list.push(entry);
    _ = harness.call(r, harness.ids.query, list.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    const size: usize = @intCast(r.response.byte_length);
    list.count = 0;
    list.push(harness.scalarNode(harness.ids.source));
    list.push(harness.sinkSpan(archive[0..size]));
    list.push(harness.capabilityParam(arc_caps));
    list.push(harness.sizingModeParam(harness.size_metadata_exact));
    list.push(harness.commitModeParam(harness.commit_confirmed));
    list.pushAll(extra);
    list.push(entry);
    _ = harness.call(r, harness.ids.write, list.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    return size;
}

fn rarwReadBack(r: *Runner, archive: []const u8, expected: []const u8, crypto: []const harness.Node) !void {
    var nodes: [8]harness.Node = undefined;
    var list = harness.NodeList{ .nodes = &nodes };
    list.push(harness.archiveOrdinalParam(0));
    list.push(harness.sourceSpan(archive));
    list.push(harness.sinkSpan(r.output));
    list.pushAll(crypto);
    @memset(r.output, 0xa5);
    _ = harness.call(r, harness.ids.read, list.items(), .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) return error.RarWriteEncryptedMismatch;
}

fn runRarWriteEncrypted(r: *Runner) anyerror!void {
    setupRar(r);
    corpus.fillTiled(r.corpus_index, &rarw_payload);
    var store: harness.ArchiveEntryNodes = undefined;
    const entry = harness.archiveEntryMethod(&store, "enc.txt", &rarw_payload, 3);
    const crypto = [_]harness.Node{ harness.cryptoProfile(), harness.cryptoPasswordParam(rarw_password) };

    const p_size = try rarwWrite(r, entry, &rarw_archive, &crypto);
    try rarwReadBack(r, rarw_archive[0..p_size], &rarw_payload, &crypto);

    const hp_extra = [_]harness.Node{ harness.cryptoProfile(), harness.cryptoPasswordParam(rarw_password), harness.rarHeaderEncodeParam(2) };
    const hp_size = try rarwWrite(r, entry, &rarw_archive, &hp_extra);
    try rarwReadBack(r, rarw_archive[0..hp_size], &rarw_payload, &crypto);

    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(rarw_archive[0..hp_size]),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{});
    try harness.requireStatus(r, abi.Status.unsupported);

    var diag: harness.CryptoDiag = undefined;
    harness.cryptoDiag(&diag);
    var out2: [rarw_payload.len]u8 = undefined;
    @memset(&out2, 0xa5);
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(rarw_archive[0..hp_size]),
        harness.sinkSpan(&out2),
        harness.cryptoProfile(),
        harness.cryptoPasswordParam("wrong"),
    }, .{ .ctx = true, .diagnostic = &diag.diagnostic });
    try harness.requireStatus(r, abi.Status.integrity_failure);
    if (diag.wrong_password.value_low != abi.Status.invalid_data) return error.RarWriteWrongPasswordMismatch;
    if (!harness.allBytesEqual(&out2, 0xa5)) return error.RarWriteWrongPasswordWroteSink;
}

fn runRarWriteRecovery(r: *Runner) anyerror!void {
    setupRar(r);
    corpus.fillTiled(r.corpus_index, &rarw_payload);
    var store: harness.ArchiveEntryNodes = undefined;
    const entry = harness.archiveEntryMethod(&store, "rr.txt", &rarw_payload, 3);

    const plain_size = try rarwWrite(r, entry, &rarw_archive, &.{});
    const rr_extra = [_]harness.Node{harness.rarRecoveryParam(3)};
    const rr_size = try rarwWrite(r, entry, &rarw_archive, &rr_extra);
    if (rr_size <= plain_size) return error.RarRecoveryRecordMissing;
    try rarwReadBack(r, rarw_archive[0..rr_size], &rarw_payload, &.{});

    var too_much_nodes: [8]harness.Node = undefined;
    var too_much = harness.NodeList{ .nodes = &too_much_nodes };
    too_much.push(harness.scalarNode(harness.ids.source));
    too_much.push(harness.sinkSpan(r.output));
    too_much.push(harness.capabilityParam(arc_caps));
    too_much.push(harness.sizingModeParam(harness.size_metadata_exact));
    too_much.push(harness.commitModeParam(harness.commit_confirmed));
    too_much.push(harness.rarRecoveryParam(1001));
    too_much.push(entry);
    @memset(r.output, 0xa5);
    try harness.reject(r, harness.ids.write, too_much.items(), .{ .ctx = true }, abi.Status.invalid_call, r.output);
}

pub fn runRarVolumeSet(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupRar(r);
    var stored: [16384]u8 = undefined;
    corpus.fillTiled(r.corpus_index, &stored);
    const granularity: u64 = 4096;
    var store: harness.ArchiveEntryNodes = undefined;
    const entry = harness.archiveEntryMethod(&store, "split.bin", &stored, 0);
    const gran = harness.paramScalar(harness.param_family_archive, archive_volume_size, harness.cmds, granularity);

    var qnodes: [10]harness.Node = undefined;
    var q = harness.NodeList{ .nodes = &qnodes };
    q.push(harness.paramTargetCommand(harness.ids.write));
    q.push(harness.scalarNode(harness.ids.source));
    q.push(harness.capabilityParam(arc_caps));
    q.push(harness.sizingModeParam(harness.size_metadata_exact));
    q.push(harness.commitModeParam(harness.commit_confirmed));
    q.push(gran);
    q.push(entry);
    _ = harness.call(r, harness.ids.query, q.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(r.response.byte_length);
    if (total <= granularity or total > rarvs_archive.len) return error.ArchiveQueryCapacity;

    var req: [8]harness.Node = undefined;
    req[0] = harness.paramProfile(harness.ids.rar);
    req[1] = harness.scalarNode(harness.ids.source);
    req[2] = harness.sinkSpan(rarvs_archive[0..total]);
    req[3] = harness.capabilityParam(arc_caps);
    req[4] = harness.sizingModeParam(harness.size_metadata_exact);
    req[5] = harness.commitModeParam(harness.commit_confirmed);
    req[6] = gran;
    req[7] = entry;
    harness.linkNodes(&req);

    const tight = r.workspace[0 .. 64 * 1024];
    try harness.expectWorkspaceCapacity(r, harness.ids.write, req[1..], .{ .workspace = tight }, null, tight.len, rarvs_archive[0..total]);

    var tail_buffers: [8][4096]u8 = undefined;
    var tail_nodes: [8]harness.Node = undefined;
    for (&tail_nodes, &tail_buffers) |*t, *buf| {
        t.* = harness.node(buf, buf.len);
        t.*.id = harness.ids.parameter;
        t.*.value_high = harness.paramSelector(harness.param_family_archive, archive_volumes, 0x26, 0);
    }
    harness.linkNodes(&tail_nodes);
    var response = abi.Node.init();
    response.child = &tail_nodes[0];
    const status = harness.invoke(harness.ids.write, &req[0], &response, r.workspace.ptr, r.workspace.len, null, null, null);
    if (status != abi.Status.ok) return error.VolumeWriteFailed;
    if (response.byte_length != total) return error.VolumeWriteLengthMismatch;

    var parts: [9][]const u8 = undefined;
    var tails: usize = 0;
    var tail_bytes: usize = 0;
    for (tail_nodes) |t| {
        if (t.byte_length == 0) break;
        parts[1 + tails] = t.bytes.?[0..@intCast(t.byte_length)];
        tail_bytes += @intCast(t.byte_length);
        tails += 1;
    }
    if (tails == 0 or total <= tail_bytes) return error.VolumeShapeMismatch;
    parts[0] = rarvs_archive[0 .. total - tail_bytes];

    var volume_nodes: [8]harness.Node = undefined;
    for (0..tails) |index| {
        volume_nodes[index] = harness.paramBytesWithAttributes(harness.param_family_archive, archive_volumes, 0x16, harness.cmd_read, parts[1 + index]);
    }
    var read_req: [16]harness.Node = @splat(abi.Node.init());
    var count: usize = 0;
    read_req[count] = harness.archiveOrdinalParam(0);
    count += 1;
    read_req[count] = harness.sourceSpan(parts[0]);
    count += 1;
    for (0..tails) |index| {
        read_req[count] = volume_nodes[index];
        count += 1;
    }
    read_req[count] = harness.sinkSpan(r.output);
    count += 1;
    _ = harness.call(r, harness.ids.read, read_req[0..count], .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != stored.len or !std.mem.eql(u8, r.output[0..stored.len], &stored)) {
        return error.VolumeReadMismatch;
    }
}

var wimvs_names: [240][40]u8 = undefined;
var wimvs_name_slices: [240][]const u8 = undefined;
var wimvs_payloads: [240][1024]u8 = undefined;
var wimvs_stores: [240]harness.ArchiveEntryNodes = undefined;
var wimvs_entries: [240]harness.Node = undefined;
var wimvs_archive: [512 * 1024]u8 = undefined;

pub fn runWimVolumeSet(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    harness.setup(r, harness.ids.wim, harness.mode_archive);
    const granularity: u64 = 65536;
    for (&wimvs_payloads, 0..) |*payload, i| {
        for (payload, 0..) |*b, j| b.* = @truncate(i * 31 + j);
    }
    for (&wimvs_names, 0..) |*name, i| {
        wimvs_name_slices[i] = std.mem.print(name, "file{d:0>3}-payload-image-entry.bin", .{i}) catch unreachable;
    }
    const entry_count: usize = 240;
    for (wimvs_entries[0..entry_count], 0..) |*entry, i| {
        entry.* = harness.archiveEntryMethod(&wimvs_stores[i], wimvs_name_slices[i], &wimvs_payloads[i], 0);
        if (i > 0) wimvs_entries[i - 1].next = entry;
    }
    const gran = harness.paramScalar(harness.param_family_archive, archive_volume_size, harness.cmds, granularity);

    var qnodes: [12]harness.Node = undefined;
    var q = harness.NodeList{ .nodes = &qnodes };
    q.push(harness.paramTargetCommand(harness.ids.write));
    q.push(harness.scalarNode(harness.ids.source));
    q.push(harness.capabilityParam(arc_caps));
    q.push(harness.sizingModeParam(harness.size_metadata_exact));
    q.push(harness.commitModeParam(harness.commit_confirmed));
    q.push(gran);
    q.push(wimvs_entries[0]);
    _ = harness.call(r, harness.ids.query, q.items(), .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(r.response.byte_length);
    if (total <= granularity or total > wimvs_archive.len) return error.ArchiveQueryCapacity;

    var req: [8]harness.Node = undefined;
    req[0] = harness.paramProfile(harness.ids.wim);
    req[1] = harness.scalarNode(harness.ids.source);
    req[2] = harness.sinkSpan(wimvs_archive[0..total]);
    req[3] = harness.capabilityParam(arc_caps);
    req[4] = harness.sizingModeParam(harness.size_metadata_exact);
    req[5] = harness.commitModeParam(harness.commit_confirmed);
    req[6] = gran;
    req[7] = wimvs_entries[0];
    harness.linkNodes(&req);

    const tight = r.workspace[0 .. 320 * 1024];
    try harness.expectWorkspaceCapacity(r, harness.ids.write, req[1..], .{ .workspace = tight }, null, tight.len, wimvs_archive[0..total]);

    var tail_buffers: [8][65536]u8 = undefined;
    var tail_nodes: [8]harness.Node = undefined;
    for (&tail_nodes, &tail_buffers) |*t, *buf| {
        t.* = harness.node(buf, buf.len);
        t.*.id = harness.ids.parameter;
        t.*.value_high = harness.paramSelector(harness.param_family_archive, archive_volumes, 0x26, 0);
    }
    harness.linkNodes(&tail_nodes);
    var response = abi.Node.init();
    response.child = &tail_nodes[0];
    const status = harness.invoke(harness.ids.write, &req[0], &response, r.workspace.ptr, r.workspace.len, null, null, null);
    if (status != abi.Status.ok) return error.VolumeWriteFailed;
    if (response.byte_length != total) return error.VolumeWriteLengthMismatch;

    var parts: [9][]const u8 = undefined;
    var tails: usize = 0;
    var tail_bytes: usize = 0;
    for (tail_nodes) |t| {
        if (t.byte_length == 0) break;
        parts[1 + tails] = t.bytes.?[0..@intCast(t.byte_length)];
        tail_bytes += @intCast(t.byte_length);
        tails += 1;
    }
    if (tails == 0 or total <= tail_bytes) return error.VolumeShapeMismatch;
    parts[0] = wimvs_archive[0 .. total - tail_bytes];

    var volume_nodes: [8]harness.Node = undefined;
    for (0..tails) |index| {
        volume_nodes[index] = harness.paramBytesWithAttributes(harness.param_family_archive, archive_volumes, 0x16, harness.cmd_read, parts[1 + index]);
    }
    var read_req: [16]harness.Node = @splat(abi.Node.init());
    var count: usize = 0;
    read_req[count] = harness.archiveOrdinalParam(0);
    count += 1;
    read_req[count] = harness.sourceSpan(parts[0]);
    count += 1;
    for (0..tails) |index| {
        read_req[count] = volume_nodes[index];
        count += 1;
    }
    read_req[count] = harness.sinkSpan(r.output);
    count += 1;
    _ = harness.call(r, harness.ids.read, read_req[0..count], .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != wimvs_payloads[0].len or !std.mem.eql(u8, r.output[0..wimvs_payloads[0].len], &wimvs_payloads[0])) {
        return error.VolumeReadMismatch;
    }
}

var xipm_names: [240][40]u8 = undefined;
var xipm_name_slices: [240][]const u8 = undefined;
var xipm_payloads: [240][64]u8 = undefined;
var xipm_stores: [240]harness.ArchiveEntryNodes = undefined;
var xipm_entries: [240]harness.Node = undefined;
var xipm_archive: [2 * 1024 * 1024]u8 = undefined;

pub fn runXipManifest(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    harness.setup(r, harness.ids.xip, harness.mode_archive);
    for (&xipm_payloads, 0..) |*payload, i| {
        for (payload, 0..) |*b, j| b.* = @truncate(i * 13 + j);
    }
    for (&xipm_names, 0..) |*name, i| {
        xipm_name_slices[i] = std.mem.print(name, "file{d:0>3}-manifest-entry.bin", .{i}) catch unreachable;
    }
    for (&xipm_entries, 0..) |*entry, i| {
        entry.* = harness.archiveEntryMethod(&xipm_stores[i], xipm_name_slices[i], &xipm_payloads[i], 0);
        if (i > 0) xipm_entries[i - 1].next = entry;
    }

    var wreq: [7]harness.Node = undefined;
    wreq[0] = harness.paramProfile(harness.ids.xip);
    wreq[1] = harness.scalarNode(harness.ids.source);
    wreq[2] = harness.sinkSpan(xipm_archive[0..]);
    wreq[3] = harness.capabilityParam(arc_caps);
    wreq[4] = harness.sizingModeParam(harness.size_metadata_exact);
    wreq[5] = harness.commitModeParam(harness.commit_confirmed);
    wreq[6] = xipm_entries[0];
    harness.linkNodes(&wreq);
    var wresp = abi.Node.init();
    const wstatus = harness.invoke(harness.ids.write, &wreq[0], &wresp, r.workspace.ptr, r.workspace.len, null, null, null);
    if (wstatus != abi.Status.ok) {
        std.debug.print("manifest write status {d}.\n", .{wstatus});
        return error.ManifestWriteFailed;
    }
    const archive = xipm_archive[0..@intCast(wresp.byte_length)];

    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(archive),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 240) return error.ManifestBareCountMismatch;

    var groups: [240]harness.Node = undefined;
    var name_bufs: [240][64]u8 = undefined;
    var name_nodes: [240]harness.Node = undefined;
    var size_nodes: [240]harness.Node = undefined;
    var uid_nodes: [240]harness.Node = undefined;
    var mtime_nodes: [240]harness.Node = undefined;
    for (0..240) |i| {
        groups[i] = harness.scalarNode(harness.ids.parameter);
        groups[i].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry, 0x27, 0);
        name_nodes[i] = harness.node(&name_bufs[i], name_bufs[i].len);
        name_nodes[i].id = harness.ids.parameter;
        name_nodes[i].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_name, 0x22, 0);
        size_nodes[i] = harness.scalarNode(harness.ids.parameter);
        size_nodes[i].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_size, 0x21, 0);
        uid_nodes[i] = harness.scalarNode(harness.ids.parameter);
        uid_nodes[i].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_uid, 0x21, 0);
        mtime_nodes[i] = harness.scalarNode(harness.ids.parameter);
        mtime_nodes[i].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_mtime, 0x21, 0);
        groups[i].child = &name_nodes[i];
        name_nodes[i].next = &size_nodes[i];
        size_nodes[i].next = &uid_nodes[i];
        uid_nodes[i].next = &mtime_nodes[i];
        if (i > 0) groups[i - 1].next = &groups[i];
    }
    var response = abi.Node.init();
    response.child = &groups[0];
    var mreq: [7]harness.Node = undefined;
    mreq[0] = harness.paramProfile(harness.ids.xip);
    mreq[1] = harness.paramTargetCommand(harness.ids.read);
    mreq[2] = harness.sourceSpan(archive);
    mreq[3] = harness.capabilityParam(r.caps_query);
    mreq[4] = harness.sizingModeParam(r.sizing);
    mreq[5] = harness.commitModeParam(r.commit_read);
    mreq[6] = harness.scalarNode(harness.ids.parameter);
    mreq[6].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry, 0x13, harness.cmd_query);
    harness.linkNodes(&mreq);
    const mstatus = harness.invoke(harness.ids.query, &mreq[0], &response, r.workspace.ptr, r.workspace.len, null, null, null);
    if (mstatus != abi.Status.ok) return error.ManifestQueryFailed;
    if (response.byte_length != 240) return error.ManifestCountMismatch;
    for (0..240) |i| {
        const want = xipm_name_slices[i];
        if (name_nodes[i].byte_length != want.len or !std.mem.eql(u8, name_bufs[i][0..want.len], want)) return error.ManifestNameMismatch;
        if (size_nodes[i].value_low != xipm_payloads[i].len) return error.ManifestSizeMismatch;
        if (uid_nodes[i].value_low != 0 or mtime_nodes[i].value_low != 0) return error.ManifestScalarMismatch;
    }

    groups[9].next = null;
    var short_response = abi.Node.init();
    short_response.child = &groups[0];
    var diag_required: harness.Node = undefined;
    var diag_available: harness.Node = undefined;
    var diagnostic = harness.capacityDiagnostic(harness.ids.diagnostic_required_capacity, harness.ids.diagnostic_available_capacity, &diag_required, &diag_available);
    const short_status = harness.invoke(harness.ids.query, &mreq[0], &short_response, r.workspace.ptr, r.workspace.len, null, null, &diagnostic);
    groups[9].next = &groups[10];
    if (short_status != abi.Status.insufficient_capacity) return error.ManifestShortfallAccepted;
    if (diag_required.value_low != 240 or diag_available.value_low != 10) return error.ManifestShortfallPair;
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
    .{ .name = "archive xar malformed names", .run = xarMalformedNames, .workspace_size = 3 * 1024 * 1024, .output_size = 512, .encoded_size = 8192 },
    .{ .name = "archive xar checksum tamper", .run = xarChecksumTamper, .workspace_size = 3 * 1024 * 1024, .output_size = 512, .encoded_size = 8192 },
    .{ .name = "archive xip small callback", .run = xipSmallCallback, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 2 * 1024 * 1024 },
    .{ .name = "archive wim wrapped metadata", .run = wimWrappedMetadata, .workspace_size = 256 * 1024, .output_size = 512, .encoded_size = 8192 },
    .{ .name = "archive pkg gzip", .run = pkgGzip, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 65536 },
    .{ .name = "archive pkg stored", .run = pkgStored, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
    .{ .name = "archive pkg xz", .run = pkgXz, .workspace_size = 48 * 1024 * 1024, .output_size = 512, .encoded_size = 4096 },
});

pub fn runRarPpm(r: *Runner) anyerror!void {
    harness.setup(r, harness.ids.rar, harness.mode_archive);
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(&fixtures.rar4_ppm_fixture),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 1) return error.RarPpmEntryCountMismatch;
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(&fixtures.rar4_ppm_fixture),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 1590) return error.RarPpmSizeMismatch;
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

fn volumeWriteArchive(r: *Runner, entry: harness.Node) ![]u8 {
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.write),
        harness.scalarNode(harness.ids.source),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_confirmed),
        entry,
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    const total: usize = @intCast(r.response.byte_length);
    if (total == 0 or total > r.encoded.len) return error.ArchiveQueryCapacity;
    _ = harness.call(r, harness.ids.write, &.{
        harness.scalarNode(harness.ids.source),
        harness.sinkSpan(r.encoded[0..total]),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_write),
        entry,
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != total) return error.ArchiveWriteLengthMismatch;
    return r.encoded[0..total];
}

fn volumeQueryWrite(r: *Runner, entry: harness.Node) !void {
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.write),
        harness.scalarNode(harness.ids.source),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_confirmed),
        entry,
    }, .{});
}

fn volumeCount(r: *Runner, archive: []const u8) !u64 {
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(archive),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_read),
    }, .{});
    try harness.requireStatus(r, abi.Status.ok);
    return r.response.byte_length;
}

fn volumeReadOrdinal(r: *Runner, archive: []const u8, ordinal: u64, expected: []const u8) !void {
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(ordinal),
        harness.sourceSpan(archive),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != expected.len or !std.mem.eql(u8, r.output[0..expected.len], expected)) {
        return error.VolumeOrdinalMismatch;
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
        harness.setup(r, profile, harness.mode_archive);
        var name_node: harness.Node = undefined;
        var data_node: harness.Node = undefined;
        const entry = harness.archiveEntryNode(&name_node, &data_node, deep, &data);
        const archive = try volumeWriteArchive(r, entry);
        if (try volumeCount(r, archive) != 1) return error.VolumeDepthCountMismatch;
        try volumeReadOrdinal(r, archive, 0, &data);
    }
}

fn volumeDepthOverflow(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    var name_buffer: [256]u8 = undefined;
    const deep = volumeDepthName(&name_buffer, 65);
    const data = [_]u8{'x'};
    for ([_]harness.Id{ harness.ids.apfs, harness.ids.dwarfs, harness.ids.iso, harness.ids.squashfs }) |profile| {
        harness.setup(r, profile, harness.mode_archive);
        var name_node: harness.Node = undefined;
        var data_node: harness.Node = undefined;
        const entry = harness.archiveEntryNode(&name_node, &data_node, deep, &data);
        try volumeQueryWrite(r, entry);
        if (r.status != abi.Status.unsupported) return error.VolumeDepthOverflowAccepted;
    }
}

fn apfsLargeOmap(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    const count: usize = 110;
    const levels: usize = 10;
    const name_len: usize = levels * 256 + 4;
    harness.setup(r, harness.ids.apfs, harness.mode_archive);
    const names = try r.gpa.alloc([name_len]u8, count);
    defer r.gpa.free(names);
    const name_nodes = try r.gpa.alloc(harness.Node, count);
    defer r.gpa.free(name_nodes);
    const data_nodes = try r.gpa.alloc(harness.Node, count);
    defer r.gpa.free(data_nodes);
    const entries = try r.gpa.alloc(harness.Node, count);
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
        entries[index] = harness.archiveEntryNode(&name_nodes[index], &data_nodes[index], buffer[0..position], &payload);
        entries[index].next = if (index + 1 < count) &entries[index + 1] else null;
    }
    const archive = try volumeWriteArchive(r, entries[0]);
    if (try volumeCount(r, archive) != count) return error.ApfsLargeCountMismatch;
    try volumeReadOrdinal(r, archive, 0, &payload);
    try volumeReadOrdinal(r, archive, count - 1, &payload);
}

fn apfsReservedKind(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    harness.setup(r, harness.ids.apfs, harness.mode_archive);
    const payload = [_]u8{'p'};
    var name_node: harness.Node = undefined;
    var data_node: harness.Node = undefined;
    const entry = harness.archiveEntryNode(&name_node, &data_node, "f", &payload);
    const archive = try volumeWriteArchive(r, entry);
    if (archive.len < 4 * 4096 + 32) return error.ApfsFixtureShape;
    const kind_at = 3 * 4096 + 24;
    const saved = std.mem.readInt(u32, archive[kind_at..][0..4], .little);
    std.mem.writeInt(u32, archive[kind_at..][0..4], saved | 0x00010000, .little);
    defer std.mem.writeInt(u32, archive[kind_at..][0..4], saved, .little);
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(archive),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_read),
    }, .{});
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
    harness.setup(r, harness.ids.dwarfs, harness.mode_archive);
    var payload: [256]u8 = undefined;
    for (&payload, 0..) |*slot, index| slot.* = @intCast((index * 7 + 3) % 251);
    var name_node: harness.Node = undefined;
    var data_node: harness.Node = undefined;
    const entry = harness.archiveEntryNode(&name_node, &data_node, "p.bin", &payload);
    const source = try volumeWriteArchive(r, entry);
    var valid_storage: [4096]u8 = undefined;
    const valid = try dwarfsZstdFixture(source, &valid_storage, false);
    if (try volumeCount(r, valid) != 1) return error.DwarfsZstdCountMismatch;
    try volumeReadOrdinal(r, valid, 0, &payload);
    var trailing_storage: [4096]u8 = undefined;
    const trailing = try dwarfsZstdFixture(source, &trailing_storage, true);
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(trailing),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true }, abi.Status.invalid_data, r.output);
}

fn isoAliasExpansion(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    harness.setup(r, harness.ids.iso, harness.mode_archive);
    var name_storage: [18][64]u8 = undefined;
    var name_nodes: [18]harness.Node = undefined;
    var data_nodes: [18]harness.Node = undefined;
    var entries: [18]harness.Node = undefined;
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
        entries[index] = harness.archiveEntryNode(&name_nodes[index], &data_nodes[index], name_storage[index][0..length], &payload);
        entries[index].next = if (index + 1 < 18) &entries[index + 1] else null;
    }
    const archive = try volumeWriteArchive(r, entries[0]);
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
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceSpan(archive),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_read),
    }, .{});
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
    setupArchive(r, pkg_profile);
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

const pkg_profile = abi.Id{ .low = 0x6e6b82f08de17c2f, .high = 0xa7a351053e6e500a };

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
        const archive = try volumeWriteArchive(r, arc_state.entry1);
        const name_at = std.mem.find(u8, archive, "m1.txt") orelse return error.XarFixtureName;
        if (name_at + replacement.len > archive.len) return error.XarFixtureName;
        @memcpy(archive[name_at..][0..replacement.len], replacement);
        try xarRefreshToc(archive);
        _ = harness.call(r, harness.ids.query, &.{
            harness.paramTargetCommand(harness.ids.read),
            harness.sourceSpan(archive),
            harness.capabilityParam(arc_caps),
            harness.sizingModeParam(harness.size_metadata_exact),
            harness.commitModeParam(r.commit_read),
        }, .{});
        if (r.status != abi.Status.invalid_data) return error.XarMalformedNameAccepted;
        try harness.reject(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(0),
            harness.sourceSpan(archive),
            harness.sinkSpan(r.output),
        }, .{ .ctx = true }, abi.Status.invalid_data, r.output);
    }
}

fn xarChecksumTamper(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, harness.ids.xar);
    const payload = [_]u8{ 0x9b, 0x27, 0xe1, 0x44, 0x5c, 0x83, 0x10, 0xf2, 0x6d, 0xa8, 0x3e, 0x71, 0xc5, 0x0b, 0x96, 0x52, 0x38, 0xdf, 0x67, 0x1c, 0xb4, 0x7a, 0x05, 0xe9, 0x43, 0x8f, 0x2a, 0xd6, 0x7c, 0x11, 0x58, 0xfe };
    var name_node: harness.Node = undefined;
    var data_node: harness.Node = undefined;
    const entry = harness.archiveEntryNode(&name_node, &data_node, "m1.txt", &payload);
    const archive = try volumeWriteArchive(r, entry);
    const payload_at = std.mem.find(u8, archive, &payload) orelse return error.XarFixturePayload;
    archive[payload_at + 5] ^= 0x5a;
    if (try volumeCount(r, archive) != 1) return error.XarTamperCountMismatch;
    try harness.reject(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceSpan(archive),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true }, abi.Status.integrity_failure, r.output);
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
    const source = try volumeWriteArchive(r, arc_state.entry1);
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
        var source_ctx = harness.SourceCursor{ .data = small };
        _ = harness.call(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(want.ordinal),
            harness.sourceCallbackNode(0, 0),
            harness.sinkSpan(r.output),
        }, .{ .ctx = true, .callback = harness.sourceCallback, .context = &source_ctx });
        try harness.requireStatus(r, abi.Status.ok);
        if (r.response.byte_length != want.expected.len or !std.mem.eql(u8, r.output[0..want.expected.len], want.expected)) {
            return error.XipSmallCallbackMismatch;
        }
    }
    var count_ctx = harness.SourceCursor{ .data = small };
    _ = harness.call(r, harness.ids.query, &.{
        harness.paramTargetCommand(harness.ids.read),
        harness.sourceCallbackNode(0, 0),
        harness.capabilityParam(arc_caps),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(r.commit_read),
    }, .{ .callback = harness.sourceCallback, .context = &count_ctx });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 2) return error.XipSmallCallbackCountMismatch;
}

fn wimWrappedFixture(r: *Runner, stream: bool) ![]const u8 {
    setupArchive(r, harness.ids.wim);
    const archive = try volumeWriteArchive(r, arc_state.entry1);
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
        _ = harness.call(r, harness.ids.query, &.{
            harness.paramTargetCommand(harness.ids.read),
            harness.sourceSpan(archive),
            harness.capabilityParam(arc_caps),
            harness.sizingModeParam(harness.size_metadata_exact),
            harness.commitModeParam(r.commit_read),
        }, .{});
        if (r.status != abi.Status.invalid_data) return error.WimWrappedLengthAccepted;
        try harness.reject(r, harness.ids.read, &.{
            harness.archiveOrdinalParam(0),
            harness.sourceSpan(archive),
            harness.sinkSpan(r.output),
        }, .{ .ctx = true }, abi.Status.invalid_data, r.output);
    }
}

fn pkgGzip(r: *Runner) anyerror!void {
    if (isOffpremUnsupported()) return;
    setupArchive(r, pkg_profile);
    const archive = try volumeWriteArchive(r, arc_state.entry1);
    if (try volumeCount(r, archive) != 2) return error.PkgCountMismatch;
    try volumeReadOrdinal(r, archive, 0, &arc_state.data1);
    try volumeReadOrdinal(r, archive, 1, &arc_state.data2);
    var source_ctx = harness.SourceCursor{ .data = archive };
    _ = harness.call(r, harness.ids.read, &.{
        harness.archiveOrdinalParam(0),
        harness.sourceCallbackNode(0, 0),
        harness.sinkSpan(r.output),
    }, .{ .ctx = true, .callback = harness.sourceCallback, .context = &source_ctx });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != arc_state.data1.len or !std.mem.eql(u8, r.output[0..arc_state.data1.len], &arc_state.data1)) {
        return error.PkgCallbackMismatch;
    }
    var groups: [2]harness.Node = undefined;
    var name_bufs: [2][16]u8 = undefined;
    var name_nodes: [2]harness.Node = undefined;
    var size_nodes: [2]harness.Node = undefined;
    var uid_nodes: [2]harness.Node = undefined;
    var mtime_nodes: [2]harness.Node = undefined;
    const names = [_][]const u8{ "m1.txt", "m2.txt" };
    const sizes = [_]u64{ arc_state.data1.len, arc_state.data2.len };
    for (0..2) |index| {
        groups[index] = harness.scalarNode(harness.ids.parameter);
        groups[index].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry, 0x27, 0);
        @memcpy(name_bufs[index][0..names[index].len], names[index]);
        name_nodes[index] = harness.node(&name_bufs[index], name_bufs[index].len);
        name_nodes[index].id = harness.ids.parameter;
        name_nodes[index].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_name, 0x22, 0);
        size_nodes[index] = harness.scalarNode(harness.ids.parameter);
        size_nodes[index].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_size, 0x21, 0);
        uid_nodes[index] = harness.scalarNode(harness.ids.parameter);
        uid_nodes[index].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_uid, 0x21, 0);
        mtime_nodes[index] = harness.scalarNode(harness.ids.parameter);
        mtime_nodes[index].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry_mtime, 0x21, 0);
        groups[index].child = &name_nodes[index];
        name_nodes[index].next = &size_nodes[index];
        size_nodes[index].next = &uid_nodes[index];
        uid_nodes[index].next = &mtime_nodes[index];
        if (index == 1) groups[0].next = &groups[1];
    }
    var response = abi.Node.init();
    response.child = &groups[0];
    var mreq: [7]harness.Node = undefined;
    mreq[0] = harness.paramProfile(pkg_profile);
    mreq[1] = harness.paramTargetCommand(harness.ids.read);
    mreq[2] = harness.sourceSpan(archive);
    mreq[3] = harness.capabilityParam(r.caps_query);
    mreq[4] = harness.sizingModeParam(r.sizing);
    mreq[5] = harness.commitModeParam(r.commit_read);
    mreq[6] = harness.scalarNode(harness.ids.parameter);
    mreq[6].value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry, 0x13, harness.cmd_query);
    harness.linkNodes(&mreq);
    const mstatus = harness.invoke(harness.ids.query, &mreq[0], &response, r.workspace.ptr, r.workspace.len, null, null, null);
    if (mstatus != abi.Status.ok) return error.PkgManifestFailed;
    if (response.byte_length != 2) return error.PkgManifestCountMismatch;
    for (0..2) |index| {
        if (name_nodes[index].byte_length != names[index].len or !std.mem.eql(u8, name_bufs[index][0..names[index].len], names[index])) return error.PkgManifestNameMismatch;
        if (size_nodes[index].value_low != sizes[index]) return error.PkgManifestSizeMismatch;
        if (uid_nodes[index].value_low != 0 or mtime_nodes[index].value_low != 0) return error.PkgManifestScalarMismatch;
    }
}

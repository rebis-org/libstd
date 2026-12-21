const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");

const Runner = harness.Runner;

fn setup(r: *Runner) !void {
    harness.setup(r, harness.ids.test_echo, harness.mode_protocol);
    corpus.fillTiled(r.corpus_index, r.corpus_buffer[0..]);
    r.input = r.corpus_buffer[0..];
}

fn discoveryCapacity(r: *Runner) !void {
    var small_buffer: [4]u8 = @splat(0xa5);
    var required: harness.Node = undefined;
    var available: harness.Node = undefined;
    var diagnostic = harness.capacityDiagnostic(harness.ids.diagnostic_required_capacity, harness.ids.diagnostic_available_capacity, &required, &available);
    var discovery_response = harness.node(&small_buffer, small_buffer.len);
    r.status = harness.invoke(
        .{ .low = 0, .high = 0 },
        null,
        &discovery_response,
        r.workspace.ptr,
        r.workspace.len,
        null,
        null,
        &diagnostic,
    );
    try harness.requireStatus(r, abi.Status.insufficient_capacity);
    if (!harness.allBytesEqual(&small_buffer, 0xa5)) return error.DiscoveryChangedBuffer;
    if (required.value_low == 0) return error.DiscoveryRequiredMissing;
    if (available.value_low != small_buffer.len) return error.DiscoveryAvailableMismatch;
}

fn unknownId(r: *Runner) !void {
    var unknown = harness.node(null, 0);
    unknown.id = .{ .low = 1, .high = 1 };
    var subject = harness.scalarNode(harness.ids.diagnostic_subject);
    var diagnostic = harness.node(null, 0);
    diagnostic.child = &subject;
    r.response = harness.node(null, 0);
    r.status = harness.invoke(harness.ids.read, &unknown, &r.response, r.workspace.ptr, r.workspace.len, null, null, &diagnostic);
    try harness.requireStatus(r, abi.Status.unsupported);
    if (subject.value_low != unknown.id.low or subject.value_high != unknown.id.high) return error.UnknownIdDiagnosticMismatch;
}

fn duplicateSource(r: *Runner) !void {
    var first_source = harness.scalarNode(harness.ids.source);
    var second_source = harness.scalarNode(harness.ids.source);
    first_source.next = &second_source;
    r.response = harness.node(null, 0);
    r.response.value_low = 0xff;
    r.response.value_high = 0xff;
    r.response.byte_length = 0xff;
    r.status = harness.invoke(harness.ids.read, &first_source, &r.response, r.workspace.ptr, r.workspace.len, null, null, null);
    try harness.requireStatus(r, abi.Status.invalid_call);
    if (r.response.value_low != 0 or r.response.value_high != 0 or r.response.byte_length != 0) return error.DuplicateSourceResponseNotCleared;
}

fn echoReadSpan(r: *Runner) !void {
    var output: [64]u8 = @splat(0xa5);
    _ = harness.call(r, harness.ids.read, &.{
        harness.sourceSpan(r.input),
        harness.sinkSpan(&output),
    }, .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != r.input.len or !std.mem.eql(u8, output[0..r.input.len], r.input)) return error.EchoReadSpanMismatch;
}

fn echoWriteSpan(r: *Runner) !void {
    var output: [64]u8 = @splat(0xa5);
    _ = harness.call(r, harness.ids.write, &.{
        harness.sourceSpan(r.input),
        harness.sinkSpan(&output),
    }, .{ .ctx = true });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != r.input.len or !std.mem.eql(u8, output[0..r.input.len], r.input)) return error.EchoWriteSpanMismatch;
}

fn echoCallbackSource(r: *Runner) !void {
    var output: [64]u8 = @splat(0xa5);
    var source_ctx = harness.SourceCursor{ .data = r.input };
    _ = harness.call(r, harness.ids.read, &.{
        harness.sourceCallbackNode(0, 0),
        harness.sinkSpan(&output),
    }, .{ .ctx = true, .callback = harness.sourceCallback, .context = &source_ctx });
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != r.input.len or !std.mem.eql(u8, output[0..r.input.len], r.input)) return error.EchoCallbackSourceMismatch;
}

fn capabilityReject(r: *Runner) !void {
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.sourceCallbackNode(0, 0),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read),
        harness.sizingModeParam(harness.size_metadata_exact),
    }, .{}, abi.Status.unsupported, &output);
}

fn capacityReject(r: *Runner) !void {
    const input = "too long";
    var output: [4]u8 = @splat(0xa5);
    try harness.expectCapacity(r, harness.ids.read, &.{
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
    }, .{ .ctx = true }, input.len, output.len, &output);
}

fn integrityReject(r: *Runner) !void {
    const input = [_]u8{ 'a', 'b', 'c', 0xff };
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.sourceSpan(&input),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_confirmed),
    }, .{}, abi.Status.integrity_failure, &output);
}

fn limitReject(r: *Runner) !void {
    const input = "limited";
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
        harness.resourceLimitParam(2),
    }, .{ .ctx = true }, abi.Status.resource_limit, &output);
}

fn callbackDownstream(r: *Runner) !void {
    const input = "partial";
    var callback_ctx: harness.SinkBudget = undefined;
    var downstream: harness.Node = undefined;
    var diagnostic: harness.Node = undefined;
    harness.sinkFailureInit(&callback_ctx, &downstream, &diagnostic);
    _ = harness.call(r, harness.ids.read, &.{
        harness.sourceSpan(input),
        harness.sinkCallbackNode(0, 0),
    }, .{ .ctx = true, .callback = harness.sinkCallback, .context = &callback_ctx, .diagnostic = &diagnostic });
    try harness.expectSinkFailure(r, &callback_ctx, &downstream);
}

fn readOnlyReject(r: *Runner) !void {
    const input = "read-only";
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.write, &.{
        harness.paramProfile(harness.ids.test_read),
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{ .profile = false }, abi.Status.unsupported, &output);
}

fn sinkWriteBitReject(r: *Runner) !void {
    const input = "no write bit";
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.write, &.{
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_size | harness.cap_replay),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{}, abi.Status.unsupported, &output);
}

fn missingSource(r: *Runner) !void {
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
    }, .{}, abi.Status.invalid_call, &output);
}

fn missingSink(r: *Runner) !void {
    const input = "x";
    try harness.expect(r, harness.ids.read, &.{
        harness.sourceSpan(input),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
    }, .{}, abi.Status.invalid_call);
}

fn duplicateProfile(r: *Runner) !void {
    try harness.expect(r, harness.ids.read, &.{
        harness.paramProfile(harness.ids.test_echo),
        harness.paramProfile(harness.ids.test_echo),
    }, .{ .profile = false }, abi.Status.invalid_call);
}

fn badSizing(r: *Runner) !void {
    const input = "x";
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
        harness.sizingModeParam(99),
        harness.commitModeParam(harness.commit_tentative),
    }, .{}, abi.Status.invalid_call, &output);
}

fn badCommit(r: *Runner) !void {
    const input = "x";
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(99),
    }, .{}, abi.Status.invalid_call, &output);
}

fn forgedSelector(r: *Runner) !void {
    const input = "x";
    var output: [16]u8 = @splat(0xa5);
    var forged = harness.scalarNode(harness.ids.parameter);
    forged.value_high = harness.paramSelector(99, 1, 0x11, harness.cmds);
    try harness.reject(r, harness.ids.read, &.{
        harness.paramProfile(harness.ids.test_echo),
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
        forged,
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{ .profile = false }, abi.Status.unsupported, &output);
}

fn cryptoDirect(r: *Runner) !void {
    const input = "x";
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.paramProfile(harness.ids.crypto),
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_confirmed),
    }, .{ .profile = false }, abi.Status.unsupported, &output);
}

fn modeMismatch(r: *Runner) !void {
    const input = "x";
    var output: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.paramProfile(harness.ids.deflate),
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_size | harness.cap_replay),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{ .profile = false }, abi.Status.unsupported, &output);
}

fn depthLimit(r: *Runner) !void {
    var nodes: [40]harness.Node = undefined;
    for (&nodes, 0..) |*n, i| {
        n.* = harness.scalarNode(harness.ids.parameter);
        n.value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry, 0x17, harness.cmds);
        if (i + 1 < nodes.len) n.child = &nodes[i + 1];
    }
    r.response = harness.node(null, 0);
    r.status = harness.invoke(harness.ids.read, &nodes[0], &r.response, r.workspace.ptr, r.workspace.len, null, null, null);
    try harness.requireStatus(r, abi.Status.resource_limit);
}

fn cycleReject(r: *Runner) !void {
    var first = harness.scalarNode(harness.ids.parameter);
    first.value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry, 0x17, harness.cmds);
    var second = harness.scalarNode(harness.ids.parameter);
    second.value_high = first.value_high;
    first.child = &second;
    second.child = &first;
    r.response = harness.node(null, 0);
    r.status = harness.invoke(harness.ids.read, &first, &r.response, r.workspace.ptr, r.workspace.len, null, null, null);
    try harness.requireStatus(r, abi.Status.invalid_call);
}

fn siblingCycleReject(r: *Runner) !void {
    var first = harness.scalarNode(harness.ids.parameter);
    first.value_high = harness.paramSelector(harness.param_family_archive, harness.archive_entry, 0x17, harness.cmds);
    var second = harness.scalarNode(harness.ids.parameter);
    second.value_high = first.value_high;
    first.next = &second;
    second.next = &first;
    r.response = harness.node(null, 0);
    r.status = harness.invoke(harness.ids.read, &first, &r.response, r.workspace.ptr, r.workspace.len, null, null, null);
    try harness.requireStatus(r, abi.Status.invalid_call);
}

fn diagnosticCycle(r: *Runner) !void {
    var diagnostic = harness.scalarNode(harness.ids.invalid_call);
    diagnostic.child = &diagnostic;
    r.response = harness.node(null, 0);
    r.status = harness.invoke(harness.ids.read, null, &r.response, r.workspace.ptr, r.workspace.len, null, null, &diagnostic);
    try harness.requireStatus(r, abi.Status.invalid_call);
}

fn workspaceOverlap(r: *Runner) !void {
    var buffer: [16]u8 = @splat(0xa5);
    var output: [16]u8 = @splat(0xa5);
    try harness.expect(r, harness.ids.read, &.{
        harness.sourceSpan(buffer[0..4]),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{ .profile = false, .workspace = &buffer }, abi.Status.invalid_call);
}

fn sourceSinkOverlap(r: *Runner) !void {
    var buffer: [16]u8 = @splat(0xa5);
    try harness.reject(r, harness.ids.read, &.{
        harness.sourceSpan(buffer[0..4]),
        harness.sinkSpan(buffer[2..10]),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{}, abi.Status.invalid_call, &buffer);
}

fn nullSourceSpan(r: *Runner) !void {
    var output: [16]u8 = @splat(0xa5);
    var source = harness.node(null, 5);
    source.id = harness.ids.source;
    source.byte_length = 5;
    try harness.reject(r, harness.ids.read, &.{
        harness.paramProfile(harness.ids.test_echo),
        source,
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay | harness.cap_seek | harness.cap_range),
        harness.sizingModeParam(harness.size_metadata_exact),
        harness.commitModeParam(harness.commit_tentative),
    }, .{ .profile = false }, abi.Status.invalid_call, &output);
}

fn workspaceCapacity(r: *Runner) !void {
    const input = "workspace";
    var output: [64]u8 = @splat(0xa5);
    var small_workspace: [1]u8 = @splat(0);
    try harness.expectWorkspaceCapacity(r, harness.ids.write, &.{
        harness.paramProfile(harness.ids.deflate),
        harness.sourceSpan(input),
        harness.sinkSpan(&output),
        harness.capabilityParam(harness.cap_read | harness.cap_size | harness.cap_replay),
        harness.sizingModeParam(harness.size_measured),
        harness.commitModeParam(harness.commit_tentative),
    }, .{ .profile = false, .workspace = &small_workspace }, null, 1, &output);
    const big_workspace = try r.gpa.alloc(u8, 1 << 20);
    defer r.gpa.free(big_workspace);
    var success_output: [64]u8 = @splat(0);
    var required_ok: harness.Node = undefined;
    var available_ok: harness.Node = undefined;
    var diagnostic_ok = harness.capacityDiagnostic(harness.ids.workspace_required_capacity, harness.ids.workspace_available_capacity, &required_ok, &available_ok);
    _ = harness.call(r, harness.ids.write, &.{
        harness.paramProfile(harness.ids.deflate),
        harness.sourceSpan(input),
        harness.sinkSpan(&success_output),
        harness.capabilityParam(harness.cap_read | harness.cap_write | harness.cap_size | harness.cap_replay),
        harness.sizingModeParam(harness.size_measured),
        harness.commitModeParam(harness.commit_tentative),
    }, .{ .profile = false, .workspace = big_workspace, .diagnostic = &diagnostic_ok });
    try harness.requireStatus(r, abi.Status.ok);
    if (required_ok.value_low != 0 or available_ok.value_low != 0) return error.WorkspaceDiagnosticOnSuccess;
}

pub fn run(r: *Runner) anyerror!void {
    try setup(r);
    try discoveryCapacity(r);
    try unknownId(r);
    try duplicateSource(r);
    try echoReadSpan(r);
    try echoWriteSpan(r);
    try echoCallbackSource(r);
    try capabilityReject(r);
    try capacityReject(r);
    try integrityReject(r);
    try limitReject(r);
    try callbackDownstream(r);
    try readOnlyReject(r);
    try sinkWriteBitReject(r);
    try missingSource(r);
    try missingSink(r);
    try duplicateProfile(r);
    try badSizing(r);
    try badCommit(r);
    try forgedSelector(r);
    try cryptoDirect(r);
    try modeMismatch(r);
    try depthLimit(r);
    try cycleReject(r);
    try siblingCycleReject(r);
    try diagnosticCycle(r);
    try workspaceOverlap(r);
    try sourceSinkOverlap(r);
    try nullSourceSpan(r);
    try workspaceCapacity(r);
    try foreignBoundary();
}

const ForeignVersionInfo = extern struct {
    structure_size: u32,
    abi_version: u32,
    descriptor_version: u32,
    provider_mask: u32,
    library_count: u32,
    reserved: u32,
};

const ForeignQueryRequest = extern struct {
    structure_size: u32,
    abi_version: u32,
    provider: u32,
    library: u32,
    kind: u32,
    reserved: u32,
    output: ?[*]u8,
    output_capacity: u64,
    output_length: ?*u64,
    output_required: ?*u64,
    diagnostic: ?[*]u8,
    diagnostic_capacity: u64,
    diagnostic_length: ?*u64,
    reserved_tail: u64,
};

const ForeignCallback = *const fn (
    context: ?*anyopaque,
    token: u64,
    arguments: ?[*]const u8,
    arguments_length: u64,
    result: ?[*]u8,
    result_capacity: u64,
    result_length: ?*u64,
    diagnostic: ?[*]u8,
    diagnostic_capacity: u64,
    diagnostic_length: ?*u64,
) callconv(.c) u32;

const ForeignCallRequest = extern struct {
    structure_size: u32,
    abi_version: u32,
    provider: u32,
    library: u32,
    function: u32,
    flags: u32,
    arguments: ?[*]const u8,
    arguments_length: u64,
    output: ?[*]u8,
    output_capacity: u64,
    output_length: ?*u64,
    output_required: ?*u64,
    diagnostic: ?[*]u8,
    diagnostic_capacity: u64,
    diagnostic_length: ?*u64,
    workspace: ?[*]u8,
    workspace_capacity: u64,
    callback: ?ForeignCallback,
    callback_context: ?*anyopaque,
};

extern fn stdk_foreign_version(info: ?*ForeignVersionInfo) callconv(.c) u32;
extern fn stdk_foreign_query(query: ?*const ForeignQueryRequest) callconv(.c) u32;
extern fn stdk_foreign_call(call: ?*ForeignCallRequest) callconv(.c) u32;

comptime {
    if (@sizeOf(ForeignVersionInfo) != 24) @compileError("the foreign version frame must be 24 bytes.");
    if (@sizeOf(ForeignQueryRequest) != 88) @compileError("the foreign query frame must be 88 bytes.");
    if (@sizeOf(ForeignCallRequest) != 128) @compileError("the foreign call frame must be 128 bytes.");
    if (@offsetOf(ForeignCallRequest, "arguments") != 24) @compileError("the foreign call arguments offset must be 24.");
    if (@offsetOf(ForeignCallRequest, "workspace") != 96) @compileError("the foreign call workspace offset must be 96.");
    if (@offsetOf(ForeignCallRequest, "callback") != 112) @compileError("the foreign call callback offset must be 112.");
}

const ForeignField = struct {
    ordinal: u32,
    kind: u32,
    value: u64,
};

const ForeignFrame = struct {
    data: [512]u8 = undefined,
    len: usize = 0,

    fn putU32(self: *ForeignFrame, value: u32) void {
        std.mem.writeInt(u32, self.data[self.len..][0..4], value, .little);
        self.len += 4;
    }

    fn putU64(self: *ForeignFrame, value: u64) void {
        std.mem.writeInt(u64, self.data[self.len..][0..8], value, .little);
        self.len += 8;
    }

    fn raw(self: *ForeignFrame, value: []const u8) void {
        @memcpy(self.data[self.len..][0..value.len], value);
        self.len += value.len;
    }

    fn item(self: *ForeignFrame, tag: u32, body: []const u8) void {
        const start = self.len;
        self.putU32(tag);
        self.putU32(@intCast(body.len));
        self.raw(body);
        while ((self.len - start) % 4 != 0) {
            self.data[self.len] = 0;
            self.len += 1;
        }
    }

    fn argument(self: *ForeignFrame, parameter: u32, kind: u32, body: []const u8) void {
        var value: [256]u8 = undefined;
        std.mem.writeInt(u32, value[0..4], parameter, .little);
        std.mem.writeInt(u32, value[4..8], kind, .little);
        @memcpy(value[8..][0..body.len], body);
        self.item(1, value[0 .. 8 + body.len]);
    }

    fn scalar(self: *ForeignFrame, parameter: u32, value: u64) void {
        var body: [8]u8 = undefined;
        std.mem.writeInt(u64, &body, value, .little);
        self.argument(parameter, 0, body[0..]);
    }

    fn handle(self: *ForeignFrame, parameter: u32, address: usize) void {
        var body: [8]u8 = undefined;
        std.mem.writeInt(u64, &body, @intCast(address), .little);
        self.argument(parameter, 5, body[0..]);
    }

    fn bytes(self: *ForeignFrame, parameter: u32, value: []const u8) void {
        var body: [256]u8 = undefined;
        std.mem.writeInt(u64, body[0..8], @intCast(value.len), .little);
        @memcpy(body[8..][0..value.len], value);
        self.argument(parameter, 1, body[0 .. 8 + value.len]);
    }

    fn buffer(self: *ForeignFrame, parameter: u32, address: usize, capacity: usize) void {
        var body: [16]u8 = undefined;
        std.mem.writeInt(u64, body[0..8], @intCast(address), .little);
        std.mem.writeInt(u64, body[8..16], @intCast(capacity), .little);
        self.argument(parameter, 7, body[0..]);
    }

    fn structure(self: *ForeignFrame, parameter: u32, layout: u32, address: usize, flags: u32, fields: []const ForeignField) void {
        var body: [256]u8 = undefined;
        std.mem.writeInt(u32, body[0..4], layout, .little);
        std.mem.writeInt(u64, body[4..12], @intCast(address), .little);
        std.mem.writeInt(u32, body[12..16], flags, .little);
        var length: usize = 16;
        for (fields) |field| {
            const start = length;
            std.mem.writeInt(u32, body[length..][0..4], field.ordinal, .little);
            length += 4;
            std.mem.writeInt(u32, body[length..][0..4], 12, .little);
            length += 4;
            std.mem.writeInt(u32, body[length..][0..4], field.kind, .little);
            length += 4;
            std.mem.writeInt(u64, body[length..][0..8], field.value, .little);
            length += 8;
            while ((length - start) % 4 != 0) {
                body[length] = 0;
                length += 1;
            }
        }
        self.argument(parameter, 3, body[0..length]);
    }
};

var foreign_callback_token: u64 = 0;
var foreign_callback_status: u32 = 0;
var foreign_callback_calls: usize = 0;

fn foreignCallback(_: ?*anyopaque, token: u64, _: ?[*]const u8, _: u64, _: ?[*]u8, _: u64, _: ?*u64, diagnostic: ?[*]u8, diagnostic_capacity: u64, diagnostic_length: ?*u64) callconv(.c) u32 {
    foreign_callback_token = token;
    foreign_callback_calls += 1;
    const text = "foreign callback rejected";
    if (diagnostic) |bits| {
        const capacity: usize = @intCast(@min(diagnostic_capacity, @as(u64, @intCast(text.len))));
        @memcpy(bits[0..capacity], text[0..capacity]);
    }
    if (diagnostic_length) |length| length.* = @intCast(text.len);
    return foreign_callback_status;
}

const ForeignOutcome = struct {
    status: u32,
    output_length: u64 = 0,
    output_required: u64 = 0,
    diagnostic_length: u64 = 0,
    diagnostic: [128]u8 = undefined,
};

fn foreignCall(provider: u32, library: u32, function: u32, arguments: []const u8, output: []u8, workspace: []u8, callback: ?ForeignCallback) ForeignOutcome {
    var outcome: ForeignOutcome = .{ .status = 0 };
    var request = ForeignCallRequest{
        .structure_size = @sizeOf(ForeignCallRequest),
        .abi_version = 1,
        .provider = provider,
        .library = library,
        .function = function,
        .flags = 0,
        .arguments = if (arguments.len == 0) null else arguments.ptr,
        .arguments_length = @intCast(arguments.len),
        .output = output.ptr,
        .output_capacity = @intCast(output.len),
        .output_length = &outcome.output_length,
        .output_required = &outcome.output_required,
        .diagnostic = &outcome.diagnostic,
        .diagnostic_capacity = 128,
        .diagnostic_length = &outcome.diagnostic_length,
        .workspace = if (workspace.len == 0) null else workspace.ptr,
        .workspace_capacity = @intCast(workspace.len),
        .callback = callback,
        .callback_context = null,
    };
    outcome.status = stdk_foreign_call(&request);
    return outcome;
}

fn foreignQuery(provider: u32, library: u32, kind: u32, output: []u8, length: *u64) u32 {
    var required: u64 = 0;
    var diagnostic: [128]u8 = undefined;
    var diagnostic_length: u64 = 0;
    const request = ForeignQueryRequest{
        .structure_size = @sizeOf(ForeignQueryRequest),
        .abi_version = 1,
        .provider = provider,
        .library = library,
        .kind = kind,
        .reserved = 0,
        .output = output.ptr,
        .output_capacity = @intCast(output.len),
        .output_length = length,
        .output_required = &required,
        .diagnostic = &diagnostic,
        .diagnostic_capacity = 128,
        .diagnostic_length = &diagnostic_length,
        .reserved_tail = 0,
    };
    return stdk_foreign_query(&request);
}

fn jsonIdFor(json: []const u8, name: []const u8) ?u32 {
    var needle_buffer: [128]u8 = undefined;
    const needle = std.mem.print(&needle_buffer, "\"name\":\"{s}\"", .{name}) catch return null;
    const name_at = std.mem.find(u8, json, needle) orelse return null;
    const key = "\"id\":";
    var scan: usize = 0;
    var value_at: ?usize = null;
    while (std.mem.findPos(u8, json[0..name_at], scan, key)) |at| {
        value_at = at + key.len;
        scan = at + key.len;
    }
    const start = value_at orelse return null;
    var end = start;
    while (end < name_at and json[end] >= '0' and json[end] <= '9') end += 1;
    if (end == start) return null;
    return std.fmt.parseInt(u32, json[start..end], 10) catch null;
}

fn foreignBoundary() !void {
    var version = ForeignVersionInfo{
        .structure_size = @sizeOf(ForeignVersionInfo),
        .abi_version = 1,
        .descriptor_version = 0,
        .provider_mask = 0,
        .library_count = 0,
        .reserved = 0,
    };
    if (stdk_foreign_version(&version) != abi.Status.ok) return error.ForeignVersionStatus;
    if (version.descriptor_version != 1 or version.library_count != 11) return error.ForeignVersionMetadata;
    if (version.provider_mask == 0) return;
    const provider: u32 = if ((version.provider_mask & (@as(u32, 1) << 2)) != 0) 2 else 3;
    var section: [65536]u8 = undefined;
    var section_length: u64 = 0;
    if (foreignQuery(provider, 1, 1, section[0..], &section_length) != abi.Status.ok) return error.ForeignFunctionQuery;
    if (section_length == 0 or section_length > section.len) return error.ForeignFunctionQueryLength;
    const functions = section[0..@intCast(section_length)];
    const compress = jsonIdFor(functions, "compress") orelse return error.ForeignCompressMissing;
    const deflate_end = jsonIdFor(functions, "deflateEnd") orelse return error.ForeignDeflateEndMissing;
    const deflate_init = jsonIdFor(functions, "deflateInit_") orelse return error.ForeignDeflateInitMissing;
    const zlib_version = jsonIdFor(functions, "zlibVersion") orelse return error.ForeignZlibVersionMissing;
    section_length = 0;
    if (foreignQuery(provider, 1, 2, section[0..], &section_length) != abi.Status.ok) return error.ForeignLayoutQuery;
    if (section_length == 0 or section_length > section.len) return error.ForeignLayoutQueryLength;
    const zstream_layout = jsonIdFor(section[0..@intCast(section_length)], "z_stream") orelse return error.ForeignZStreamMissing;
    var workspace: [1024]u8 align(16) = @splat(0);
    const base = @intFromPtr(&workspace);
    var output: [256]u8 = @splat(0);
    var seed: [256]u8 = undefined;
    @memset(&seed, 0xa5);
    @memcpy(&output, &seed);
    const version_outcome = foreignCall(provider, 1, zlib_version, &.{}, output[0..], workspace[0..], null);
    if (version_outcome.status != abi.Status.ok) return error.ForeignZlibVersionStatus;
    if (version_outcome.output_length != 20) return error.ForeignZlibVersionFrame;
    const version_pointer: [*:0]const u8 = @ptrFromInt(std.mem.readInt(u64, output[12..20], .little));
    const version_text = std.mem.span(version_pointer);
    if (version_text.len == 0 or version_text.len >= 64) return error.ForeignZlibVersionText;
    var version_bytes: [64]u8 = undefined;
    @memcpy(version_bytes[0..version_text.len], version_text);
    version_bytes[version_text.len] = 0;
    const version_argument = version_bytes[0 .. version_text.len + 1];
    var frame = ForeignFrame{};
    frame.structure(0, zstream_layout, base + 1, 0, &.{});
    const unaligned_structure = foreignCall(provider, 1, deflate_end, frame.data[0..frame.len], output[0..], workspace[0..], null);
    if (unaligned_structure.status != abi.Status.invalid_call) return error.ForeignUnalignedStructure;
    frame = ForeignFrame{};
    frame.buffer(0, base + 64, 32);
    frame.buffer(1, base + 1, 8);
    frame.bytes(2, "abc");
    frame.scalar(3, 3);
    const unaligned_buffer = foreignCall(provider, 1, compress, frame.data[0..frame.len], output[0..], workspace[0..], null);
    if (unaligned_buffer.status != abi.Status.invalid_call) return error.ForeignUnalignedBuffer;
    frame = ForeignFrame{};
    frame.buffer(0, base + 64, 32);
    frame.handle(1, base + 1);
    frame.bytes(2, "abc");
    frame.scalar(3, 3);
    const unaligned_handle = foreignCall(provider, 1, compress, frame.data[0..frame.len], output[0..], workspace[0..], null);
    if (unaligned_handle.status != abi.Status.invalid_call) return error.ForeignUnalignedHandle;
    const bad_state = [_]ForeignField{.{ .ordinal = 7, .kind = 5, .value = @intCast(base + 1) }};
    frame = ForeignFrame{};
    frame.structure(0, zstream_layout, base + 64, 0, bad_state[0..]);
    const unaligned_field = foreignCall(provider, 1, deflate_end, frame.data[0..frame.len], output[0..], workspace[0..], null);
    if (unaligned_field.status != abi.Status.invalid_call) return error.ForeignUnalignedOptionalPointer;
    foreign_callback_status = abi.Status.resource_limit;
    foreign_callback_token = 0;
    foreign_callback_calls = 0;
    const alloc_field = [_]ForeignField{.{ .ordinal = 8, .kind = 6, .value = 0x1234 }};
    frame = ForeignFrame{};
    frame.structure(0, zstream_layout, base + 64, 0, alloc_field[0..]);
    frame.scalar(1, 6);
    frame.bytes(2, version_argument);
    frame.scalar(3, 112);
    const callback_outcome = foreignCall(provider, 1, deflate_init, frame.data[0..frame.len], output[0..], workspace[0..], &foreignCallback);
    if (callback_outcome.status != abi.Status.resource_limit) return error.ForeignCallbackStatus;
    if (foreign_callback_calls == 0) return error.ForeignCallbackNotCalled;
    if (foreign_callback_token != 0x1234) return error.ForeignCallbackToken;
    if (callback_outcome.diagnostic_length == 0 or callback_outcome.diagnostic_length > 128) return error.ForeignCallbackDiagnostic;
    if (!std.mem.eql(u8, callback_outcome.diagnostic[0..@intCast(callback_outcome.diagnostic_length)], "foreign callback rejected")) return error.ForeignCallbackDiagnosticText;
    foreign_callback_status = 42;
    const unmapped_outcome = foreignCall(provider, 1, deflate_init, frame.data[0..frame.len], output[0..], workspace[0..], &foreignCallback);
    if (unmapped_outcome.status != abi.Status.invalid_call) return error.ForeignCallbackUnmappedStatus;
    var init_frame = ForeignFrame{};
    init_frame.structure(0, zstream_layout, base + 128, 0, &.{});
    init_frame.scalar(1, 6);
    init_frame.bytes(2, version_argument);
    init_frame.scalar(3, 112);
    @memcpy(output[0..], seed[0..]);
    const init_outcome = foreignCall(provider, 1, deflate_init, init_frame.data[0..init_frame.len], output[0..], workspace[0..], null);
    if (init_outcome.status != abi.Status.ok) return error.ForeignDeflateInitStatus;
    if (init_outcome.output_length < 40) return error.ForeignStructOutShort;
    if (std.mem.readInt(u32, output[20..24], .little) != 3) return error.ForeignStructOutTag;
    const field_count = std.mem.readInt(u32, output[36..40], .little);
    if (field_count != 10) return error.ForeignStructOutCount;
    if (init_outcome.output_length != 40 + @as(u64, field_count) * 16) return error.ForeignStructOutLength;
    const expected_ordinals = [_]u32{ 0, 1, 2, 3, 4, 5, 6, 11, 12, 13 };
    for (expected_ordinals, 0..) |ordinal, index| {
        const at: usize = 40 + index * 16;
        if (std.mem.readInt(u32, output[at..][0..4], .little) != ordinal) return error.ForeignStructOutOrdinal;
        const expected_kind: u32 = if (ordinal == 0 or ordinal == 3 or ordinal == 6) 5 else 0;
        if (std.mem.readInt(u32, output[at + 4 ..][0..4], .little) != expected_kind) return error.ForeignStructOutKind;
    }
    var end_frame = ForeignFrame{};
    end_frame.structure(0, zstream_layout, base + 128, 1, &.{});
    const end_outcome = foreignCall(provider, 1, deflate_end, end_frame.data[0..end_frame.len], output[0..], workspace[0..], null);
    if (end_outcome.status != abi.Status.ok) return error.ForeignDeflateEndStatus;
}

pub const scenarios = harness.scenarios("protocol", &.{
    .{ .label = "protocol", .run = run, .workspace_size = 256, .output_size = 64, .encoded_size = 64 },
}, &.{});

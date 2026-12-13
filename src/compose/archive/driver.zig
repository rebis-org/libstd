const std = @import("std");

const bounds = @import("../../common/primitive/bounds.zig");
const abi = @import("../../kernel/envelope.zig");
const kernel_resource = @import("../../kernel/resource.zig");
const vocabulary = @import("../../kernel/vocabulary.zig");
const invocation = @import("../invocation.zig");
const execution = @import("../plan.zig");
const resource = @import("../resource.zig");
const request = @import("request.zig");
const response = @import("response.zig");
const run = @import("run.zig");
const volumes = @import("volumes.zig");

const Call = abi.Call;
const Exception = vocabulary.Exception;
const Run = run.Run;

pub fn serve(comptime F: type, invoked: *invocation.Invocation) Exception!void {
    const call = invoked.call;
    var workspace = try kernel_resource.Workspace.initTracked(
        call.workspace,
        call.workspace_capacity,
        &invoked.plan.workspace_required,
    );
    var archive_run = Run{ .core = .{ .invocation = invoked, .workspace = &workspace } };
    errdefer response.reportFailure(call, archive_run.cause);
    if (@hasDecl(F, "credential_component")) {
        archive_run.credentials = try request.credentials(
            F.credential_component,
            call.request,
            &archive_run.cause,
        );
    }
    switch (invoked.plan.command_mask) {
        vocabulary.command_mask_read => try readEngine(F, &archive_run),
        vocabulary.command_mask_write => try writeEngine(F, &archive_run),
        else => return error.UnsupportedException,
    }
}

fn materialization(comptime F: type) execution.SourceSizing {
    return if (@hasDecl(F, "materialization")) F.materialization else .size_or_budget;
}

fn readEngine(comptime F: type, running: *Run) Exception!void {
    const tail = try request.volumeParts(
        running.requestNode(),
        running.limits(),
        running.core.workspace,
    );
    try volumes.checkOverlap(running.core.workspace, running.sink(), tail);
    if (running.sink() == null) return inspect(F, running, tail);
    return decode(F, running, tail);
}

fn inspect(comptime F: type, running: *Run, tail: []const []const u8) Exception!void {
    const opened = try open(F, running, tail);
    var source = opened.source;
    switch (try request.projection(running.requestNode())) {
        .count => running.response().byte_length = try source.count(),
        .size => |ordinal| running.response().byte_length = (try source.locate(ordinal)).size,
        .metadata => |ordinal| try response.publishInfo(
            running.core.invocation.call,
            running.response(),
            try source.locate(ordinal),
        ),
        .manifest => running.response().byte_length = try manifest(F, running, tail),
    }
}

fn manifest(comptime F: type, running: *Run, tail: []const []const u8) Exception!u64 {
    if (!comptime @hasDecl(F.Read, "manifest")) return error.UnsupportedException;
    const opened = try open(F, running, tail);
    var source = opened.source;
    return source.manifest(running.core.invocation.call, running.response());
}

fn decode(comptime F: type, running: *Run, tail: []const []const u8) Exception!void {
    const call = running.core.invocation.call;
    const sink = running.sink().?;
    try resource.requireCommit(running.plan().commit, .irreversible);
    const ordinal = request.ordinal(call.request);
    var opened = try open(F, running, tail);
    const info = try opened.source.locate(ordinal);
    const size = std.math.cast(usize, info.size) orelse return error.ResourceException;
    if (size > running.limits().decoded_bytes) return error.ResourceException;
    try resource.requireSinkCapacity(sink, call, size);
    if (info.ready) |span| {
        if (span.len != size) return error.InternalException;
        _ = try publishReady(sink, call, try bounds.slice(opened.archive, span.offset, span.len));
    } else {
        const target = try resource.SinkTarget.open(
            sink,
            running.core.workspace,
            size,
            running.provider(),
            false,
        );
        _ = try opened.source.read(ordinal, target.output);
        _ = try target.publish(sink, call, size);
    }
    running.response().byte_length = size;
}

fn materialize(comptime F: type, running: *Run) Exception![]const u8 {
    return resource.materializeSource(
        materialization(F),
        running.core.invocation.source,
        running.core.workspace,
        running.limits().encoded_bytes,
    );
}

fn Opened(comptime F: type) type {
    return struct {
        archive: []const u8,
        source: F.Read,
    };
}

fn open(comptime F: type, running: *Run, tail: []const []const u8) Exception!Opened(F) {
    if (@hasDecl(F.Read, "initView") and running.core.invocation.source.kind == .callback_read) {
        return .{ .archive = &.{}, .source = try F.Read.initView(running, tail) };
    }
    const archive = try materialize(F, running);
    return .{ .archive = archive, .source = try F.Read.init(running, archive, tail) };
}

fn publishReady(sink: *kernel_resource.Resource, call: *Call, bytes: []const u8) Exception!usize {
    switch (sink.kind) {
        .direct_write => @memcpy(try resource.sinkDirectBuffer(sink, bytes.len), bytes),
        else => try resource.commitBytesToSink(sink, call, bytes),
    }
    return bytes.len;
}

fn writeEngine(comptime F: type, running: *Run) Exception!void {
    const call = running.core.invocation.call;
    try resource.requireCommit(running.plan().commit, .revertible);
    const entries = try run.collect(F.Entry, F.fill, running);
    var writer = try F.Write.init(running, entries);
    const volume_size = try request.volumeSize(call.request);
    if (volume_size != 0) {
        if (comptime @hasDecl(F.Write, "volumePlan")) {
            return split(F, running, &writer, volume_size);
        }
        return error.UnsupportedException;
    }
    const required = try writer.size();
    if (running.sink() == null) {
        running.response().byte_length = required;
        return;
    }
    const sink = running.sink().?;
    try resource.requireSink(sink, call, required);
    const target = try resource.SinkTarget.open(
        sink,
        running.core.workspace,
        required,
        running.provider(),
        true,
    );
    const written = if (@hasDecl(F.Write, "encodeSized"))
        try writer.encodeSized(target.output, required)
    else
        try writer.encode(target.output);
    running.response().byte_length = try target.publish(sink, call, written);
}

fn split(comptime F: type, running: *Run, writer: *F.Write, volume_size: u64) Exception!void {
    const call = running.core.invocation.call;
    const extent = try writer.volumePlan(volume_size);
    if (running.sink() == null) {
        running.response().byte_length = extent.total;
        return;
    }
    const total = std.math.cast(usize, extent.total) orelse return error.ResourceException;
    const sink = running.sink().?;
    try resource.requireSink(sink, call, total);
    const target = try resource.SinkTarget.open(
        sink,
        running.core.workspace,
        total,
        running.provider(),
        true,
    );
    const parts = try writer.volumeEmit(target.output, volume_size, extent);
    if (parts.len != extent.count) return error.InternalException;
    if (try volumes.totalBytes(parts) != total) return error.InternalException;
    running.response().byte_length = try target.publish(sink, call, total);
    try response.publishVolumeParts(call, running.response(), parts[1..]);
}

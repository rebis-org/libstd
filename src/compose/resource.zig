const std = @import("std");

const seam = @import("seam");

const measurement = @import("../common/primitive/measurement.zig");
const abi = @import("../kernel/envelope.zig");
const node_graph = @import("../kernel/node.zig");
const kernel_resource = @import("../kernel/resource.zig");
const vocabulary = @import("../kernel/vocabulary.zig");
const diagnostic = @import("diagnostic.zig");
const plan = @import("plan.zig");

const Call = abi.Call;
const Node = abi.Node;
const Limits = kernel_resource.Limits;
const Resource = kernel_resource.Resource;
const Workspace = kernel_resource.Workspace;
const Exception = vocabulary.Exception;
const SourceSizing = plan.SourceSizing;

pub fn requireSink(sink: *Resource, call: *Call, required: u64) Exception!void {
    if (!sink.hasCapability(kernel_resource.capability_bit_write)) return error.UnsupportedException;
    return requireSinkCapacity(sink, call, required);
}

pub fn requireCommit(commit: vocabulary.CommitMode, expected: vocabulary.CommitMode) Exception!void {
    if (commit != expected) return error.UnsupportedException;
}

pub fn requireSinkCapacity(sink: *Resource, call: *Call, required: u64) Exception!void {
    const capacity = sinkCapacity(sink);
    if (required > capacity) {
        diagnostic.capacity(call, required, capacity);
        return error.CapacityException;
    }
}

pub fn commitBytesToSink(sink: *Resource, call: *Call, chunk: []const u8) Exception!void {
    sink.writeAll(chunk) catch |exception| return mapSinkError(exception, call, sink);
}

fn budgetRequest(workspace: *Workspace, limit: u64) usize {
    const remaining = workspace.bytes.len - workspace.cursor;
    const capped = std.math.cast(usize, limit) orelse remaining;
    return @min(remaining, capped);
}

fn sizeWithin(source: *Resource, limit: u64) Exception!usize {
    const total = try source.size();
    if (total > limit) return error.ResourceException;
    return std.math.cast(usize, total) orelse error.ResourceException;
}

fn replayRequest(source: *Resource, limit: u64) Exception!usize {
    var buffer: [4096]u8 = undefined;
    var total: u64 = 0;
    while (true) {
        const bytes_read = try source.read(&buffer);
        if (bytes_read == 0) break;
        total = std.math.add(u64, total, bytes_read) catch return error.ResourceException;
        if (total > limit) return error.ResourceException;
    }
    try source.rewind();
    return std.math.cast(usize, total) orelse return error.ResourceException;
}

fn requestFor(strategy: SourceSizing, source: *Resource, workspace: *Workspace, limit: u64) Exception!usize {
    return switch (strategy) {
        .budget => budgetRequest(workspace, limit),
        .require_size => blk: {
            try source.requireCapability(kernel_resource.capability_bit_size);
            break :blk try sizeWithin(source, limit);
        },
        .size_or_budget => if (source.hasCapability(kernel_resource.capability_bit_size))
            try sizeWithin(source, limit)
        else
            budgetRequest(workspace, limit),
        .replay => try replayRequest(source, limit),
    };
}

pub fn materializeSource(comptime strategy: SourceSizing, source: *Resource, workspace: *Workspace, limit: u64) Exception![]const u8 {
    return switch (source.kind) {
        .direct_read => |bytes| {
            if (bytes.len > limit) return error.ResourceException;
            return bytes;
        },
        .callback_read => materialize_block: {
            if (strategy != .budget) try source.requireCapability(kernel_resource.capability_bit_replay);
            const request = try requestFor(strategy, source, workspace, limit);
            if ((strategy == .budget or strategy == .size_or_budget) and request == 0) return error.CapacityException;
            if (strategy == .require_size and request == 0) break :materialize_block &.{};
            const buffer = try workspace.take(u8, request);
            break :materialize_block try source.materialize(buffer);
        },
        else => return error.UnsupportedException,
    };
}

pub fn rejectOverLimit(source: *Resource, at_cap: bool) Exception!void {
    if (!at_cap) return;
    var extra: [1]u8 = undefined;
    const tail_read = try source.read(&extra);
    if (tail_read != 0) return error.ResourceException;
}

pub fn measureSource(source: *Resource, limit: u64) Exception!usize {
    if (source.hasCapability(kernel_resource.capability_bit_size)) return sizeWithin(source, limit);
    if (!source.hasCapability(kernel_resource.capability_bit_replay)) return error.UnsupportedException;
    var counter = measurement.Counter.init(null);
    var bounded_source: kernel_resource.BoundedReader = undefined;
    bounded_source.init(source, limit);
    _ = std.Io.Reader.streamRemaining(&bounded_source.reader, &counter.writer) catch |exception| return mapStreamError(exception);
    const total = try counter.written();
    try rejectOverLimit(source, total == limit);
    try source.rewind();
    return std.math.cast(usize, total) orelse error.ResourceException;
}

pub fn measureOutputSize(source: *Resource, limits: Limits) Exception!u64 {
    return std.math.cast(u64, try measureSource(source, limits.encoded_bytes)) orelse error.ResourceException;
}

fn mapStreamError(err: anyerror) Exception {
    return switch (err) {
        error.ReadFailed => error.IoException,
        error.WriteFailed => error.IoException,
        error.EndOfStream => error.IoException,
        else => error.InternalException,
    };
}

pub fn planOutputSize(source: *Resource, sizing: vocabulary.SizingMode, limits: Limits, workspace: *Workspace) Exception!usize {
    switch (sizing) {
        .unavailable => return error.UnsupportedException,
        .metadata_exact => {
            try source.requireCapability(kernel_resource.capability_bit_size);
            return sizeWithin(source, limits.encoded_bytes);
        },
        .measured => {
            try source.requireCapability(kernel_resource.capability_bit_replay);
            const total = try measureOutputSize(source, limits);
            return std.math.cast(usize, total) orelse error.ResourceException;
        },
        .bounded => return error.UnsupportedException,
        .materialization => {
            const budget = std.math.cast(usize, limits.encoded_bytes) orelse return error.ResourceException;
            const buffer = try workspace.take(u8, budget);
            const materialized = try source.materialize(buffer);
            return materialized.len;
        },
    }
}

pub fn validateBoundary(call: *Call, source_node: ?*Node, sink_node: ?*Node) Exception!void {
    if (call.workspace) |workspace| {
        const workspace_ptr = @intFromPtr(workspace);
        const workspace_len = std.math.cast(usize, call.workspace_capacity) orelse return error.ResourceException;
        if (source_node) |node| {
            if ((node.flags & abi.node_flag_callback_resource) == 0 and node.byte_length != 0) {
                const bytes = try kernel_resource.checkedConstBytes(node.bytes, node.byte_length);
                if (try spanOverlap(workspace_ptr, workspace_len, @intFromPtr(bytes.ptr), bytes.len)) return error.CallException;
            }
        }
        if (sink_node) |node| {
            if ((node.flags & abi.node_flag_callback_resource) == 0 and node.byte_capacity != 0) {
                const bytes = try kernel_resource.checkedMutBytes(node.bytes, node.byte_capacity);
                if (try spanOverlap(workspace_ptr, workspace_len, @intFromPtr(bytes.ptr), bytes.len)) return error.CallException;
            }
        }
    }
    if (source_node) |source| {
        if (sink_node) |sink| {
            if ((source.flags & abi.node_flag_callback_resource) == 0 and (sink.flags & abi.node_flag_callback_resource) == 0 and source.byte_length != 0 and sink.byte_capacity != 0) {
                const source_bytes = try kernel_resource.checkedConstBytes(source.bytes, source.byte_length);
                const sink_bytes = try kernel_resource.checkedMutBytes(sink.bytes, sink.byte_capacity);
                if (try spanOverlap(@intFromPtr(source_bytes.ptr), source_bytes.len, @intFromPtr(sink_bytes.ptr), sink_bytes.len)) return error.CallException;
            }
        }
    }
}

pub fn spanOverlap(first_ptr: usize, first_len: usize, second_ptr: usize, second_len: usize) Exception!bool {
    if (first_len == 0 or second_len == 0) return false;
    const first_end = std.math.add(usize, first_ptr, first_len) catch return error.ResourceException;
    const second_end = std.math.add(usize, second_ptr, second_len) catch return error.ResourceException;
    return first_ptr < second_end and second_ptr < first_end;
}

pub fn checkSourceSinkOverlap(source: *Resource, sink: *Resource) Exception!void {
    if (source.kind != .direct_read or sink.kind != .direct_write) return;
    const source_ptr = @intFromPtr(source.kind.direct_read.ptr);
    const source_len = source.kind.direct_read.len;
    const sink_ptr = @intFromPtr(sink.kind.direct_write.ptr);
    const sink_len = sink.kind.direct_write.len;
    if (try spanOverlap(source_ptr, source_len, sink_ptr, sink_len)) return error.CallException;
}

pub fn sinkCapacity(sink: *Resource) usize {
    return switch (sink.kind) {
        .direct_write => |destination| destination.len,
        .callback_write => std.math.maxInt(usize),
        else => 0,
    };
}

pub fn sinkDirectBuffer(sink: *Resource, required: usize) Exception![]u8 {
    return switch (sink.kind) {
        .direct_write => |destination| if (destination.len >= required) destination[0..required] else return error.CapacityException,
        else => return error.UnsupportedException,
    };
}

pub const SinkTarget = struct {
    output: []u8,
    staged: bool,

    pub fn open(sink: *Resource, workspace: *Workspace, byte_length: u64, provider: seam.Provider, comptime stage_external: bool) Exception!SinkTarget {
        const len = std.math.cast(usize, byte_length) orelse return error.ResourceException;
        return switch (sink.kind) {
            .direct_write => if (stage_external and (provider == .vendor or provider == .system))
                .{ .output = try workspace.take(u8, len), .staged = true }
            else
                .{ .output = try sinkDirectBuffer(sink, len), .staged = false },
            else => .{ .output = try workspace.take(u8, len), .staged = true },
        };
    }

    pub fn publish(self: SinkTarget, sink: *Resource, call: *Call, produced: usize) Exception!usize {
        if (self.staged) try commitBytesToSink(sink, call, self.output[0..produced]);
        return produced;
    }

    pub fn publishSized(self: SinkTarget, sink: *Resource, call: *Call, sizing: vocabulary.SizingMode, planned: usize, produced: usize) Exception!usize {
        if (sizing == .bounded) {
            if (produced > planned) return error.InternalException;
            return self.publish(sink, call, produced);
        }
        return self.publish(sink, call, planned);
    }
};

pub fn mapSinkError(exception: Exception, call: *Call, sink: *Resource) Exception {
    if (sink.downstream_status != 0) diagnostic.downstream(call, sink.downstream_status);
    return exception;
}

pub fn respondWrite(response: *Node, sizing: vocabulary.SizingMode, produced: anytype, limit: u64, planned: usize) Exception!bool {
    if (sizing == .bounded) {
        response.byte_length = try boundedProduced(produced, limit, planned);
        return true;
    }
    return false;
}

pub fn boundedProduced(bounded_sink: *kernel_resource.BoundedWriter, encoded_limit: u64, planned: usize) Exception!usize {
    const produced = encoded_limit - bounded_sink.limit;
    if (produced > planned) return error.InternalException;
    return std.math.cast(usize, produced) orelse error.InternalException;
}

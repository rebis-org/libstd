const kernel_catalog = @import("../kernel/catalog.zig");
const abi = @import("../kernel/envelope.zig");
const node_graph = @import("../kernel/node.zig");
const kernel_resource = @import("../kernel/resource.zig");
const vocabulary = @import("../kernel/vocabulary.zig");
const diagnostic = @import("diagnostic.zig");
const executor = @import("executor.zig");
const surface = @import("hooks.zig");
const invocation = @import("invocation.zig");
const plan = @import("plan.zig");
const resource = @import("resource.zig");

const catalog_json = kernel_catalog.catalog_json;
const Call = abi.Call;
const Id = abi.Id;
const Node = abi.Node;
const Status = abi.Status;
const Exception = vocabulary.Exception;
const command_mask_read = vocabulary.command_mask_read;
const ids = vocabulary.ids;

const MappedException = struct { status: u32, id: Id };

fn mapException(exception: Exception) MappedException {
    return .{ .status = vocabulary.statusFor(exception), .id = vocabulary.diagnosticFor(exception) };
}

fn report(call: *Call, exception: Exception) u32 {
    const mapped = mapException(exception);
    diagnostic.write(call, mapped.status, mapped.id);
    return mapped.status;
}

fn fail(call: *Call, exception: Exception) u32 {
    if (exception == error.UnsupportedException) if (unknownRequiredId(call.request)) |id| diagnostic.idValue(call, ids.diagnostic_subject, id);
    return report(call, exception);
}

pub fn invoke(call: ?*Call) u32 {
    const envelope = call orelse return Status.invalid_call;
    return run(envelope, executor.inline_executor);
}

pub fn run(envelope: *Call, exec: executor.Executor) u32 {
    return exec.run(.{ .context = envelope, .invoke = runTask });
}

fn runTask(context: *anyopaque) callconv(.c) u32 {
    const envelope: *Call = @ptrCast(@alignCast(context));
    return runInner(envelope);
}

fn runInner(envelope: *Call) u32 {
    if (envelope.structure_size < @sizeOf(Call)) return Status.invalid_call;
    if (!envelope.isValid()) return report(envelope, error.CallException);
    const response = envelope.response orelse return report(envelope, error.CallException);
    if (!response.isValid() or !vocabulary.isZero(response.id)) return report(envelope, error.CallException);
    if (envelope.diagnostic) |diagnostic_node| {
        node_graph.validateGraph(diagnostic_node.child, .out, 0) catch |exception| return report(envelope, exception);
    }
    response.value_low = 0;
    response.value_high = 0;
    response.byte_length = 0;
    node_graph.validateGraph(envelope.request, .in, vocabulary.commandMaskForId(envelope.operation)) catch |exception| return fail(envelope, exception);
    node_graph.validateGraph(response.child, .out, 0) catch |exception| return report(envelope, exception);
    if (vocabulary.isZero(envelope.operation)) return writeCatalog(envelope, response);
    dispatch(envelope, response) catch |exception| return fail(envelope, exception);
    return Status.ok;
}

fn writeCatalog(call: *Call, response: *Node) u32 {
    response.byte_length = catalog_json.len;
    if (response.byte_capacity < catalog_json.len) {
        diagnostic.capacity(call, catalog_json.len, response.byte_capacity);
        return Status.insufficient_capacity;
    }
    const output = response.bytes orelse return report(call, error.CallException);
    @memcpy(output[0..catalog_json.len], catalog_json);
    return Status.ok;
}

fn dispatch(envelope: *Call, response: *Node) Exception!void {
    const resolution = try plan.resolve(envelope);
    try resource.validateBoundary(envelope, resolution.source_node, resolution.sink_node);
    var source = try kernel_resource.Resource.sourceFromNode(envelope, resolution.source_node, resolution.plan.capabilities);
    var sink: ?kernel_resource.Resource = if (resolution.sink_node) |sink_node| try kernel_resource.Resource.sinkFromNode(envelope, sink_node, resolution.plan.capabilities) else null;
    const selected = if (resolution.is_query) &source else if (resolution.direction == command_mask_read) &source else if (sink) |*sink_resource| sink_resource else return error.CallException;
    if ((selected.capabilities & resolution.plan.policy.capabilities) != resolution.plan.policy.capabilities) return error.UnsupportedException;
    if (resolution.direction == command_mask_read) {
        if (sink) |*sink_resource| {
            if ((sink_resource.capabilities & kernel_resource.capability_bit_write) == 0) return error.UnsupportedException;
        }
    }
    if (resolution.plan.sizing == .unavailable) return error.UnsupportedException;
    var running = invocation.Invocation{
        .plan = resolution.plan,
        .source = &source,
        .sink = if (sink) |*sink_resource| sink_resource else null,
        .call = envelope,
        .response = response,
    };
    surface.dispatchToProfileHook(resolution.profile_id, &running) catch |err| {
        if (running.plan.workspace_required != 0)
            diagnostic.workspaceCapacity(envelope, running.plan.workspace_required, running.plan.workspace_available);
        return err;
    };
    if (resolution.is_query and running.plan.workspace_required != 0)
        diagnostic.workspaceCapacity(envelope, running.plan.workspace_required, running.plan.workspace_available);
}

fn unknownRequiredId(first: ?*Node) ?Id {
    var remaining: usize = 1024;
    return unknownRequiredIdInGraph(first, 0, &remaining);
}

fn unknownRequiredIdInGraph(first: ?*Node, depth: u16, remaining: *usize) ?Id {
    if (depth == 128) return null;
    var cursor = first;
    while (cursor) |node| : (cursor = node.next) {
        if (remaining.* == 0) return null;
        remaining.* -= 1;
        if (!kernel_catalog.isKnownId(node.id) and (node.flags & abi.node_flag_optional) == 0) return node.id;
        if (unknownRequiredIdInGraph(node.child, depth + 1, remaining)) |id| return id;
    }
    return null;
}

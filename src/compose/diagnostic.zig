const abi = @import("../kernel/envelope.zig");
const node_graph = @import("../kernel/node.zig");
const vocabulary = @import("../kernel/vocabulary.zig");

const Call = abi.Call;
const Id = abi.Id;

fn node(call: *Call) ?*abi.Node {
    const diagnostic = call.diagnostic orelse return null;
    return if (diagnostic.isValid()) diagnostic else null;
}

pub fn write(call: *Call, status: u32, id: Id) void {
    const diagnostic = node(call) orelse return;
    diagnostic.id = id;
    diagnostic.value_low = status;
    diagnostic.value_high = 0;
    diagnostic.byte_length = 0;
    diagnostic.child = null;
}

fn value(call: *Call, id: Id, low: u64, high: u64) void {
    const diagnostic = node(call) orelse return;
    const output = node_graph.findChild(diagnostic, id) catch return orelse return;
    if (output.bytes != null or output.byte_capacity != 0 or output.byte_length != 0 or output.child != null) return;
    output.value_low = low;
    output.value_high = high;
}

pub fn scalar(call: *Call, id: Id, scalar_value: u64) void {
    value(call, id, scalar_value, 0);
}

pub fn idValue(call: *Call, id: Id, named: Id) void {
    value(call, id, named.low, named.high);
}

fn capacityPair(call: *Call, required_id: Id, available_id: Id, required: u64, available: u64) void {
    scalar(call, required_id, required);
    scalar(call, available_id, available);
}

pub fn capacity(call: *Call, required: u64, available: u64) void {
    capacityPair(call, vocabulary.ids.diagnostic_required_capacity, vocabulary.ids.diagnostic_available_capacity, required, available);
}

pub fn workspaceCapacity(call: *Call, required: u64, available: u64) void {
    capacityPair(call, vocabulary.ids.workspace_required_capacity, vocabulary.ids.workspace_available_capacity, required, available);
}

pub fn downstream(call: *Call, status: u32) void {
    scalar(call, vocabulary.ids.diagnostic_downstream_status, status);
}

const machine = @import("../machine/machine.zig");
const abi = @import("types.zig");

pub export fn stdk_probe(raw_plan: ?*align(1) const abi.Plan, raw_out: ?*align(1) abi.Resolution, raw_fault: ?*align(1) abi.Fault) callconv(.c) abi.Status {
    return machine.probe(raw_plan, raw_out, raw_fault);
}

pub export fn stdk_open(
    raw_plan: ?*align(1) const abi.Plan,
    storage: ?*anyopaque,
    storage_len: u64,
    raw_alloc: ?*align(1) const abi.Allocator,
    raw_out: ?*align(1) ?*abi.Handle,
    raw_fault: ?*align(1) abi.Fault,
) callconv(.c) abi.Status {
    return machine.open(raw_plan, storage, storage_len, raw_alloc, raw_out, raw_fault);
}

pub export fn stdk_advance(raw_handle: ?*align(1) abi.Handle, op: abi.Op, raw_out: ?*align(1) abi.Progress) callconv(.c) abi.Status {
    return machine.advance(raw_handle, op, raw_out);
}

pub export fn stdk_control(raw_handle: ?*align(1) abi.Handle, op: abi.Op) callconv(.c) abi.Status {
    return machine.control(raw_handle, op);
}

pub export fn stdk_failure(raw_handle: ?*align(1) const abi.Handle, raw_out: ?*align(1) abi.Fault) callconv(.c) abi.Status {
    return machine.lastFailure(raw_handle, raw_out);
}

pub export fn stdk_entry(raw_handle: ?*align(1) abi.Handle, op: abi.Op, raw_metadata: ?*align(1) abi.Metadata) callconv(.c) abi.Status {
    return machine.entry(raw_handle, op, raw_metadata);
}

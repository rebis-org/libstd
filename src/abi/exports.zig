const catalog = @import("catalog.zig");
const abi = @import("types.zig");

fn resetFault(raw: ?*align(1) abi.Fault, out: *?*abi.Fault) bool {
    out.* = null;
    const pointer = raw orelse return true;
    if (@intFromPtr(pointer) % @alignOf(abi.Fault) != 0) return false;
    const fault: *abi.Fault = @ptrFromInt(@intFromPtr(pointer));
    fault.* = .{
        .header = .{ .structure_size = @sizeOf(abi.Fault), .kind = abi.kind.fault },
        .cause = abi.cause.none,
        .format = 0,
        .ordinal = 0,
        .required = 0,
        .available = 0,
        .detail = null,
    };
    out.* = fault;
    return true;
}

fn callFailure(fault: ?*abi.Fault, detail: [*]const u8) abi.Status {
    if (fault) |value| {
        value.cause = abi.cause.call;
        value.detail = detail;
    }
    return abi.status.fail;
}

fn aligned(comptime T: type, raw: ?*align(1) T) ?*T {
    const pointer = raw orelse return null;
    if (@intFromPtr(pointer) % @alignOf(T) != 0) return null;
    return @ptrFromInt(@intFromPtr(pointer));
}

pub export fn stdk_version(raw_out: ?*align(1) abi.Abi, raw_fault: ?*align(1) abi.Fault) callconv(.c) abi.Status {
    var fault: ?*abi.Fault = null;
    if (!resetFault(raw_fault, &fault)) return abi.status.fail;
    const out = aligned(abi.Abi, raw_out) orelse return callFailure(fault, "stdk_version: out is null or misaligned");
    out.* = catalog.version_info;
    return abi.status.ok;
}

pub export fn stdk_catalog(raw_out: ?*align(1) abi.Index, raw_fault: ?*align(1) abi.Fault) callconv(.c) abi.Status {
    var fault: ?*abi.Fault = null;
    if (!resetFault(raw_fault, &fault)) return abi.status.fail;
    const out = aligned(abi.Index, raw_out) orelse return callFailure(fault, "stdk_catalog: out is null or misaligned");
    out.* = catalog.index;
    return abi.status.ok;
}

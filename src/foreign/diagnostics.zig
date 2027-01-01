const std = @import("std");

const adapter = @import("adapter");

const abi = @import("../abi/types.zig");

pub const Failure = struct {
    cause: abi.Cause,
    text: []const u8,
    detail: [:0]const u8,
};

fn fixed(comptime cause: abi.Cause, comptime text: [:0]const u8) Failure {
    return .{ .cause = cause, .text = text, .detail = text };
}

pub const frame_null = fixed(abi.cause.call, "foreign: the call frame is null.");
pub const frame_aligned = fixed(abi.cause.call, "foreign: the frame pointer is not aligned for stdk_frame.");
pub const frame_small = fixed(abi.cause.call, "foreign: the frame is smaller than the known prefix.");
pub const frame_kind = fixed(abi.cause.call, "foreign: the frame kind is unknown.");
pub const frame_fields = fixed(abi.cause.call, "foreign: a frame pointer and its size disagree.");
pub const frame_arguments = fixed(abi.cause.call, "foreign: a version or query frame carries arguments.");
pub const unknown_op = fixed(abi.cause.call, "foreign: the operation is not a foreign sub-operation.");
pub const unknown_version = fixed(abi.cause.unsupported, "foreign: the ABI version is not supported.");
pub const unknown_descriptor_version = fixed(abi.cause.unsupported, "foreign: the descriptor version is not supported.");
pub const output_too_small = fixed(abi.cause.capacity, "foreign: the output buffer is too small for the result.");
pub const provider_absent = fixed(abi.cause.unsupported, "foreign: the provider has no generated descriptors in this build.");
pub const library_absent = fixed(abi.cause.unsupported, "foreign: the library descriptor is not generated in this build.");
pub const library_unknown = fixed(abi.cause.call, "foreign: the library id is unknown.");
pub const query_unknown = fixed(abi.cause.call, "foreign: the query kind is unknown.");
pub const function_zero = fixed(abi.cause.call, "foreign: the function id is zero.");
pub const function_unknown = fixed(abi.cause.call, "foreign: the function id is not declared by the library.");
pub const function_unavailable = fixed(abi.cause.unsupported, "foreign: the function is not available in this build.");
pub const layout_unavailable = fixed(abi.cause.unsupported, "foreign: the argument structure layout is not available.");
pub const adapter_absent = fixed(abi.cause.unsupported, "foreign: the function has no adapter in this build.");

pub const argument_frame = fixed(abi.cause.call, "foreign: the argument frame is malformed.");
pub const argument_tag = fixed(abi.cause.call, "foreign: the argument tag is unknown.");
pub const value_truncated = fixed(abi.cause.call, "foreign: the argument value is truncated.");
pub const value_string = fixed(abi.cause.call, "foreign: the argument string is not null-terminated.");
pub const value_kind = fixed(abi.cause.call, "foreign: the argument value kind is unknown.");
pub const value_unsupported = fixed(abi.cause.call, "foreign: the argument value kind is not callable.");
pub const unknown_parameter = fixed(abi.cause.call, "foreign: the argument parameter ordinal is unknown.");
pub const duplicate_parameter = fixed(abi.cause.call, "foreign: the argument parameter appears more than once.");
pub const unknown_layout = fixed(abi.cause.call, "foreign: the argument structure layout is unknown.");
pub const unknown_flags = fixed(abi.cause.call, "foreign: a flag bit is set.");
pub const too_many_parameters = fixed(abi.cause.unsupported, "foreign: the function declares more parameters than the call surface supports.");

pub const call_failed = fixed(abi.cause.call, "foreign: the call frame is malformed.");
pub const unsupported_failed = fixed(abi.cause.unsupported, "foreign: the target library cannot serve this call.");
pub const capacity_failed = fixed(abi.cause.capacity, "foreign: the output buffer is too small for the result.");
pub const data_failed = fixed(abi.cause.data, "foreign: the call argument data is invalid.");
pub const memory_failed = fixed(abi.cause.memory, "foreign: the call is out of memory.");
pub const integrity_failed = fixed(abi.cause.integrity, "foreign: the call failed an integrity check.");
pub const io_failed = fixed(abi.cause.io, "foreign: the call failed on input or output.");
pub const resource_failed = fixed(abi.cause.resource, "foreign: the call exceeded a resource limit.");
pub const internal_failed = fixed(abi.cause.internal, "foreign: the call failed internally.");
pub const cancelled_failed = fixed(abi.cause.cancelled, "foreign: the call was cancelled.");

pub fn failureForStatus(status: u32) Failure {
    return switch (status) {
        adapter.status_invalid_call => call_failed,
        adapter.status_unsupported => unsupported_failed,
        adapter.status_insufficient_capacity => capacity_failed,
        4 => data_failed,
        5 => integrity_failed,
        6 => io_failed,
        7 => resource_failed,
        8 => internal_failed,
        9 => cancelled_failed,
        else => internal_failed,
    };
}

pub fn statusForCause(cause: abi.Cause) u32 {
    return switch (cause) {
        abi.cause.none => adapter.status_ok,
        abi.cause.call => adapter.status_invalid_call,
        abi.cause.data => 4,
        abi.cause.unsupported => adapter.status_unsupported,
        abi.cause.capacity => adapter.status_insufficient_capacity,
        abi.cause.memory => 8,
        abi.cause.integrity => 5,
        abi.cause.io => 6,
        abi.cause.resource => 7,
        abi.cause.internal => 8,
        abi.cause.cancelled => 9,
        else => adapter.status_invalid_call,
    };
}

pub fn report(frame: *abi.Frame, text: []const u8) void {
    const capacity: usize = std.math.cast(usize, frame.diagnostic_size) orelse 0;
    if (frame.diagnostic) |bits| {
        const written = @min(capacity, text.len);
        @memcpy(bits[0..written], text[0..written]);
    }
    frame.diagnostic_size = text.len;
    frame.output_size = 0;
}

pub fn fail(fault: ?*abi.Fault, frame: ?*abi.Frame, reason: Failure, required: u64, available: u64) abi.Status {
    if (frame) |value| report(value, reason.text);
    if (fault) |out| {
        out.cause = reason.cause;
        out.required = required;
        out.available = available;
        out.detail = reason.detail.ptr;
    }
    return abi.status.fail;
}

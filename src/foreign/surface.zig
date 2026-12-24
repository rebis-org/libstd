const std = @import("std");

pub const adapter = @import("adapter");

const abi = @import("../abi/types.zig");
const arguments = @import("arguments.zig");
const descriptors = @import("descriptors.zig");
const diagnostics = @import("diagnostics.zig");

const Fault = abi.Fault;
const Frame = abi.Frame;
const Status = abi.Status;

pub export fn stdk_foreign(op: abi.Op, raw_frame: ?*align(1) Frame, raw_fault: ?*align(1) Fault) callconv(.c) Status {
    var fault: ?*Fault = null;
    if (raw_fault) |raw| {
        if (@intFromPtr(raw) % @alignOf(Fault) != 0) return abi.status.fail;
        fault = @ptrFromInt(@intFromPtr(raw));
        resetFault(fault.?);
    }
    const raw = raw_frame orelse return diagnostics.fail(fault, null, diagnostics.frame_null, 0, 0);
    if (@intFromPtr(raw) % @alignOf(Frame) != 0) return diagnostics.fail(fault, null, diagnostics.frame_aligned, 0, 0);
    const frame: *Frame = @ptrFromInt(@intFromPtr(raw));
    const size_field: *const u32 = @ptrCast(frame);
    if (size_field.* < @sizeOf(Frame)) return diagnostics.fail(fault, null, diagnostics.frame_small, 0, 0);
    if (frame.header.kind != abi.kind.frame) return diagnostics.fail(fault, null, diagnostics.frame_kind, 0, 0);
    if (validateFrame(frame)) |reason| return diagnostics.fail(fault, frame, reason, 0, 0);
    return switch (op) {
        abi.op.version => version(frame, fault),
        abi.op.query => query(frame, fault),
        abi.op.call => call(frame, fault),
        else => diagnostics.fail(fault, frame, diagnostics.unknown_op, 0, 0),
    };
}

fn resetFault(fault: *Fault) void {
    fault.* = .{
        .header = .{ .structure_size = @sizeOf(Fault), .kind = abi.kind.fault },
        .cause = abi.cause.none,
        .format = 0,
        .ordinal = 0,
        .required = 0,
        .available = 0,
        .detail = null,
    };
}

fn validateFrame(frame: *const Frame) ?diagnostics.Failure {
    if (frame.arguments == null and frame.arguments_size != 0) return diagnostics.frame_fields;
    if (frame.output == null and frame.output_size != 0) return diagnostics.frame_fields;
    if (frame.diagnostic == null and frame.diagnostic_size != 0) return diagnostics.frame_fields;
    if (frame.workspace == null and frame.workspace_size != 0) return diagnostics.frame_fields;
    return null;
}

const version_reply_size: u64 = 16;

fn version(frame: *Frame, fault: ?*Fault) Status {
    if (frame.arguments != null or frame.arguments_size != 0) return diagnostics.fail(fault, frame, diagnostics.frame_arguments, 0, 0);
    if (frame.library != 0 and frame.library != abi.abi_version) return diagnostics.fail(fault, frame, diagnostics.unknown_version, 0, 0);
    if (frame.function != 0 and frame.function != descriptors.descriptor_version) {
        return diagnostics.fail(fault, frame, diagnostics.unknown_descriptor_version, 0, 0);
    }
    if (frame.output) |output| {
        const capacity = frame.output_size;
        if (capacity < version_reply_size) return diagnostics.fail(fault, frame, diagnostics.output_too_small, version_reply_size, capacity);
        std.mem.writeInt(u32, output[0..4], abi.abi_version, .little);
        std.mem.writeInt(u32, output[4..8], descriptors.descriptor_version, .little);
        std.mem.writeInt(u32, output[8..12], descriptors.provider_mask, .little);
        std.mem.writeInt(u32, output[12..16], descriptors.library_count, .little);
        frame.output_size = version_reply_size;
    } else {
        frame.output_size = 0;
    }
    frame.diagnostic_size = 0;
    return abi.status.ok;
}

fn emit(frame: *Frame, fault: ?*Fault, section: []const u8) Status {
    const required: u64 = @intCast(section.len);
    if (required != 0 and (frame.output == null or frame.output_size < required)) {
        return diagnostics.fail(fault, frame, diagnostics.output_too_small, required, frame.output_size);
    }
    if (required != 0) @memcpy(frame.output.?[0..@intCast(required)], section);
    frame.output_size = required;
    frame.diagnostic_size = 0;
    return abi.status.ok;
}

fn query(frame: *Frame, fault: ?*Fault) Status {
    if (frame.arguments != null or frame.arguments_size != 0) return diagnostics.fail(fault, frame, diagnostics.frame_arguments, 0, 0);
    const kind = frame.function;
    if (kind >= descriptors.query_kind_count) return diagnostics.fail(fault, frame, diagnostics.query_unknown, 0, 0);
    if (kind == descriptors.query_libraries) {
        if (frame.library != 0) return diagnostics.fail(fault, frame, diagnostics.library_unknown, 0, 0);
        if (descriptors.library_count == 0) return diagnostics.fail(fault, frame, diagnostics.provider_absent, 0, 0);
        const required: u64 = @intCast(descriptors.libraryListLength());
        if (frame.output == null or frame.output_size < required) {
            return diagnostics.fail(fault, frame, diagnostics.output_too_small, required, frame.output_size);
        }
        descriptors.writeLibraryList(frame.output.?[0..@intCast(required)]);
        frame.output_size = required;
        frame.diagnostic_size = 0;
        return abi.status.ok;
    }
    if (!descriptors.isKnownLibrary(frame.library)) return diagnostics.fail(fault, frame, diagnostics.library_unknown, 0, 0);
    const library = descriptors.findLibrary(frame.library) orelse return diagnostics.fail(fault, frame, diagnostics.library_absent, 0, 0);
    const section = descriptors.section(library, kind) orelse return diagnostics.fail(fault, frame, diagnostics.query_unknown, 0, 0);
    return emit(frame, fault, section);
}

const UserCallback = *const fn (
    ?*anyopaque,
    u64,
    ?[*]const u8,
    u64,
    ?[*]u8,
    u64,
    ?*u64,
    ?[*]u8,
    u64,
    ?*u64,
    *Fault,
) callconv(.c) Status;

const CallbackBridge = struct {
    callback: UserCallback,
    context: ?*anyopaque,

    fn dispatch(context: ?*anyopaque, token: u64, args: ?[*]const u8, args_length: u64, result: ?[*]u8, result_capacity: u64, result_length: ?*u64, diagnostic: ?[*]u8, diagnostic_capacity: u64, diagnostic_length: ?*u64) callconv(.c) u32 {
        const self: *CallbackBridge = @ptrCast(@alignCast(context.?));
        var callback_fault = Fault{
            .header = .{ .structure_size = @sizeOf(Fault), .kind = abi.kind.fault },
            .cause = abi.cause.none,
            .format = 0,
            .ordinal = 0,
            .required = 0,
            .available = 0,
            .detail = null,
        };
        const status = self.callback(self.context, token, args, args_length, result, result_capacity, result_length, diagnostic, diagnostic_capacity, diagnostic_length, &callback_fault);
        if (status == abi.status.ok) return adapter.status_ok;
        if (callback_fault.cause == abi.cause.none) return adapter.status_invalid_call;
        return diagnostics.statusForCause(callback_fault.cause);
    }
};

fn call(frame: *Frame, fault: ?*Fault) Status {
    const output_capacity = frame.output_size;
    const diagnostic_capacity = frame.diagnostic_size;
    if (frame.function == 0) return diagnostics.fail(fault, frame, diagnostics.function_zero, 0, 0);
    if (!descriptors.isKnownLibrary(frame.library)) return diagnostics.fail(fault, frame, diagnostics.library_unknown, 0, 0);
    const library = descriptors.findLibrary(frame.library) orelse return diagnostics.fail(fault, frame, diagnostics.library_absent, 0, 0);
    var blob: []const u8 = &.{};
    if (frame.arguments) |bits| {
        const length = std.math.cast(usize, frame.arguments_size) orelse return diagnostics.fail(fault, frame, diagnostics.argument_frame, 0, 0);
        blob = bits[0..length];
    }
    if (arguments.validateFraming(blob)) |reason| return diagnostics.fail(fault, frame, reason, 0, 0);
    const function = descriptors.findFunction(library, frame.function) orelse return diagnostics.fail(fault, frame, diagnostics.function_unknown, 0, 0);
    if (!function.availability.available) {
        const unavailable = diagnostics.Failure{ .cause = abi.cause.unsupported, .text = function.availability.reason, .detail = diagnostics.function_unavailable.detail };
        return diagnostics.fail(fault, frame, unavailable, 0, 0);
    }
    const entry = descriptors.findAdapter(library.provider, library.id, function.id) orelse return diagnostics.fail(fault, frame, diagnostics.adapter_absent, 0, 0);
    if (arguments.validate(library, function, blob)) |reason| return diagnostics.fail(fault, frame, reason, 0, 0);

    var bridge: CallbackBridge = undefined;
    var callback: ?adapter.CallbackFn = null;
    var callback_context: ?*anyopaque = null;
    if (frame.callback) |user_callback| {
        bridge = .{ .callback = user_callback, .context = frame.callback_context };
        callback = &CallbackBridge.dispatch;
        callback_context = &bridge;
    }
    var output_length: u64 = 0;
    var output_required: u64 = 0;
    var diagnostic_length: u64 = 0;
    const request = adapter.Request{
        .output = frame.output,
        .output_capacity = output_capacity,
        .output_length = &output_length,
        .output_required = &output_required,
        .diagnostic = frame.diagnostic,
        .diagnostic_capacity = diagnostic_capacity,
        .diagnostic_length = &diagnostic_length,
        .workspace = frame.workspace,
        .workspace_capacity = frame.workspace_size,
        .callback = callback,
        .callback_context = callback_context,
    };
    var invocation = adapter.Invocation{ .request = request, .library = library, .function = function, .arguments = blob };
    const status = entry.invoke(&invocation);
    if (status == adapter.status_ok) {
        frame.output_size = output_length;
        frame.diagnostic_size = 0;
        return abi.status.ok;
    }
    const failure = diagnostics.failureForStatus(status);
    frame.output_size = 0;
    frame.diagnostic_size = diagnostic_length;
    if (fault) |out| {
        out.cause = failure.cause;
        out.required = if (failure.cause == abi.cause.capacity) output_required else 0;
        out.available = if (failure.cause == abi.cause.capacity) output_capacity else 0;
        out.detail = failure.detail.ptr;
    }
    return abi.status.fail;
}

const std = @import("std");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");

const adapter = abi.foreign_adapter;
const Surface = abi.surface;
const Runner = harness.Runner;

pub fn run(r: *Runner) anyerror!void {
    _ = r;
    try foreignBoundary();
}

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

fn suiteStatusForCause(cause: Surface.Cause) u32 {
    return switch (cause) {
        Surface.cause.none => abi.Status.ok,
        Surface.cause.call => abi.Status.invalid_call,
        Surface.cause.unsupported => abi.Status.unsupported,
        Surface.cause.capacity => abi.Status.insufficient_capacity,
        Surface.cause.data => abi.Status.invalid_data,
        Surface.cause.integrity => abi.Status.integrity_failure,
        Surface.cause.io => abi.Status.io_failure,
        Surface.cause.resource => abi.Status.resource_limit,
        else => abi.Status.internal_failure,
    };
}

fn causeForSuiteStatus(status: u32) Surface.Cause {
    return switch (status) {
        abi.Status.invalid_call => Surface.cause.call,
        abi.Status.unsupported => Surface.cause.unsupported,
        abi.Status.insufficient_capacity => Surface.cause.capacity,
        abi.Status.invalid_data => Surface.cause.data,
        abi.Status.integrity_failure => Surface.cause.integrity,
        abi.Status.io_failure => Surface.cause.io,
        abi.Status.resource_limit => Surface.cause.resource,
        abi.Status.internal_failure => Surface.cause.internal,
        else => Surface.cause.none,
    };
}

fn foreignCallbackAdapter(context: ?*anyopaque, token: u64, args: ?[*]const u8, args_length: u64, result: ?[*]u8, result_capacity: u64, result_length: ?*u64, diagnostic: ?[*]u8, diagnostic_capacity: u64, diagnostic_length: ?*u64, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const suite_callback: ForeignCallback = @ptrCast(@alignCast(context.?));
    const status = suite_callback(null, token, args, args_length, result, result_capacity, result_length, diagnostic, diagnostic_capacity, diagnostic_length);
    if (status == abi.Status.ok) {
        fault.cause = Surface.cause.none;
        return Surface.status.ok;
    }
    fault.cause = causeForSuiteStatus(status);
    return Surface.status.fail;
}

fn foreignCall(provider: u32, library: u32, function: u32, arguments: []const u8, output: []u8, workspace: []u8, callback: ?ForeignCallback) ForeignOutcome {
    _ = provider;
    var outcome: ForeignOutcome = .{ .status = 0 };
    var frame = Surface.Frame{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = library,
        .function = function,
        .arguments = if (arguments.len == 0) null else arguments.ptr,
        .arguments_size = @intCast(arguments.len),
        .output = if (output.len == 0) null else output.ptr,
        .output_size = @intCast(output.len),
        .diagnostic = &outcome.diagnostic,
        .diagnostic_size = outcome.diagnostic.len,
        .workspace = if (workspace.len == 0) null else workspace.ptr,
        .workspace_size = @intCast(workspace.len),
        .callback = if (callback == null) null else &foreignCallbackAdapter,
        .callback_context = if (callback) |cb| @ptrCast(@constCast(cb)) else null,
    };
    var fault = std.mem.zeroes(Surface.Fault);
    const status = stdk_foreign(Surface.op.call, &frame, &fault);
    outcome.status = if (status == Surface.status.ok) abi.Status.ok else suiteStatusForCause(fault.cause);
    outcome.output_length = frame.output_size;
    outcome.output_required = fault.required;
    outcome.diagnostic_length = frame.diagnostic_size;
    return outcome;
}

fn foreignQuery(provider: u32, library: u32, kind: u32, output: []u8, length: *u64) u32 {
    _ = provider;
    var diagnostic: [128]u8 = undefined;
    var frame = Surface.Frame{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = library,
        .function = kind,
        .arguments = null,
        .arguments_size = 0,
        .output = if (output.len == 0) null else output.ptr,
        .output_size = @intCast(output.len),
        .diagnostic = &diagnostic,
        .diagnostic_size = diagnostic.len,
        .workspace = null,
        .workspace_size = 0,
        .callback = null,
        .callback_context = null,
    };
    var fault = std.mem.zeroes(Surface.Fault);
    const status = stdk_foreign(Surface.op.query, &frame, &fault);
    if (status == Surface.status.ok) {
        length.* = frame.output_size;
        return abi.Status.ok;
    }
    length.* = 0;
    return suiteStatusForCause(fault.cause);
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

extern fn stdk_foreign(op: Surface.Op, frame: ?*align(1) Surface.Frame, fault: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;

const SurfaceOutcome = struct {
    status: Surface.Status,
    cause: Surface.Cause,
    output_length: u64,
    diagnostic_length: u64,
};

fn surfaceCall(library: u32, function: u32, arguments: []const u8, output: []u8, diagnostic: []u8, workspace: []u8) SurfaceOutcome {
    var frame = Surface.Frame{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = library,
        .function = function,
        .arguments = if (arguments.len == 0) null else arguments.ptr,
        .arguments_size = @intCast(arguments.len),
        .output = if (output.len == 0) null else output.ptr,
        .output_size = @intCast(output.len),
        .diagnostic = if (diagnostic.len == 0) null else diagnostic.ptr,
        .diagnostic_size = @intCast(diagnostic.len),
        .workspace = if (workspace.len == 0) null else workspace.ptr,
        .workspace_size = @intCast(workspace.len),
        .callback = null,
        .callback_context = null,
    };
    var fault = std.mem.zeroes(Surface.Fault);
    const status = stdk_foreign(Surface.op.call, &frame, &fault);
    return .{
        .status = status,
        .cause = fault.cause,
        .output_length = frame.output_size,
        .diagnostic_length = frame.diagnostic_size,
    };
}

var surface_callback_token: u64 = 0;
var surface_callback_status: u32 = 0;
var surface_callback_calls: usize = 0;

fn surfaceCallback(context: ?*anyopaque, token: u64, args: ?[*]const u8, args_length: u64, result: ?[*]u8, result_capacity: u64, result_length: ?*u64, diagnostic: ?[*]u8, diagnostic_capacity: u64, diagnostic_length: ?*u64, fault: *Surface.Fault) callconv(.c) Surface.Status {
    _ = context;
    _ = args;
    _ = args_length;
    _ = result;
    _ = result_capacity;
    _ = result_length;
    surface_callback_token = token;
    surface_callback_calls += 1;
    const text = "surface callback rejected";
    if (diagnostic) |bits| {
        const capacity: usize = @intCast(@min(diagnostic_capacity, @as(u64, @intCast(text.len))));
        @memcpy(bits[0..capacity], text[0..capacity]);
    }
    if (diagnostic_length) |length| length.* = @intCast(text.len);
    fault.cause = surface_callback_status;
    return Surface.status.fail;
}

fn foreignSurfaceBoundary(provider_mask: u32, zlib_version: u32, compress: u32, deflate_end: u32, deflate_init: u32, zstream_layout: u32, gz_header_layout: u32, version_argument: []const u8) !void {
    var version_output: [16]u8 = @splat(0);
    var version_diagnostic: [128]u8 = @splat(0);
    var version_frame = Surface.Frame{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = 0,
        .function = 0,
        .arguments = null,
        .arguments_size = 0,
        .output = &version_output,
        .output_size = version_output.len,
        .diagnostic = &version_diagnostic,
        .diagnostic_size = version_diagnostic.len,
        .workspace = null,
        .workspace_size = 0,
        .callback = null,
        .callback_context = null,
    };
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_foreign(Surface.op.version, &version_frame, &fault) != Surface.status.ok) return error.SurfaceVersionStatus;
    if (version_frame.output_size != 16 or version_frame.diagnostic_size != 0) return error.SurfaceVersionLength;
    if (std.mem.readInt(u32, version_output[0..4], .little) != 1) return error.SurfaceVersionAbi;
    if (std.mem.readInt(u32, version_output[8..12], .little) != provider_mask) return error.SurfaceVersionMask;
    if (std.mem.readInt(u32, version_output[12..16], .little) == 0) return error.SurfaceVersionCount;

    var workspace: [1024]u8 align(16) = @splat(0);
    var output: [256]u8 = @splat(0);
    var diagnostic: [256]u8 = @splat(0);
    const base = @intFromPtr(&workspace);
    var outcome = surfaceCall(1, zlib_version, &.{}, output[0..], diagnostic[0..], workspace[0..]);
    if (outcome.status != Surface.status.ok) return error.SurfaceVersionCallStatus;
    if (outcome.output_length != 20) return error.SurfaceVersionCallLength;
    const version_pointer: [*:0]const u8 = @ptrFromInt(std.mem.readInt(u64, output[12..20], .little));
    const version_text = std.mem.span(version_pointer);
    if (version_text.len + 1 != version_argument.len or !std.mem.eql(u8, version_text, version_argument[0 .. version_argument.len - 1])) return error.SurfaceVersionCallText;

    var unaligned_tlv = ForeignFrame{};
    unaligned_tlv.structure(0, zstream_layout, base + 1, 0, &.{});
    @memset(diagnostic[0..], 0);
    outcome = surfaceCall(1, deflate_end, unaligned_tlv.data[0..unaligned_tlv.len], output[0..], diagnostic[0..], workspace[0..]);
    if (outcome.status != Surface.status.fail or outcome.cause != Surface.cause.call) return error.SurfaceUnalignedStructure;
    if (outcome.diagnostic_length == 0 or outcome.diagnostic_length > diagnostic.len) return error.SurfaceUnalignedDiagnostic;
    if (outcome.output_length != 0) return error.SurfaceUnalignedOutput;

    var wrong_layout_tlv = ForeignFrame{};
    wrong_layout_tlv.structure(0, gz_header_layout, base + 64, 0, &.{});
    @memset(diagnostic[0..], 0);
    outcome = surfaceCall(1, deflate_end, wrong_layout_tlv.data[0..wrong_layout_tlv.len], output[0..], diagnostic[0..], workspace[0..]);
    if (outcome.status != Surface.status.fail or outcome.cause != Surface.cause.call) return error.SurfaceWrongLayout;
    if (outcome.diagnostic_length == 0 or outcome.diagnostic_length > diagnostic.len) return error.SurfaceWrongLayoutDiagnostic;
    if (std.mem.find(u8, diagnostic[0..@intCast(outcome.diagnostic_length)], "layout does not describe") == null) return error.SurfaceWrongLayoutDiagnosticText;

    var null_tlv = ForeignFrame{};
    null_tlv.handle(0, 0);
    outcome = surfaceCall(1, deflate_end, null_tlv.data[0..null_tlv.len], output[0..], diagnostic[0..], workspace[0..]);
    if (outcome.status != Surface.status.fail or outcome.cause != Surface.cause.call) return error.SurfaceNullHandle;
    if (outcome.diagnostic_length == 0) return error.SurfaceNullHandleDiagnostic;

    var payload: [128]u8 = @splat(0xaa);
    var dest_len: c_ulong = 256;
    var const_tlv = ForeignFrame{};
    const_tlv.bytes(0, payload[0..]);
    const_tlv.handle(1, @intFromPtr(&dest_len));
    const_tlv.bytes(2, "the foreign argument frame is read-only");
    const_tlv.scalar(3, "the foreign argument frame is read-only".len);
    var saved: [512]u8 = undefined;
    @memcpy(saved[0..const_tlv.len], const_tlv.data[0..const_tlv.len]);
    outcome = surfaceCall(1, compress, const_tlv.data[0..const_tlv.len], output[0..], diagnostic[0..], workspace[0..]);
    if (outcome.status != Surface.status.fail or outcome.cause != Surface.cause.call) return error.SurfaceConstArgumentStatus;
    if (outcome.diagnostic_length == 0) return error.SurfaceConstArgumentDiagnostic;
    if (!std.mem.eql(u8, saved[0..const_tlv.len], const_tlv.data[0..const_tlv.len])) return error.SurfaceConstArgumentWritten;

    var string_tlv = ForeignFrame{};
    var string_body: [16]u8 = undefined;
    std.mem.writeInt(u64, string_body[0..8], 3, .little);
    @memcpy(string_body[8..11], "abc");
    string_tlv.argument(2, 2, string_body[0..11]);
    @memset(diagnostic[0..], 0);
    outcome = surfaceCall(1, compress, string_tlv.data[0..string_tlv.len], output[0..], diagnostic[0..], workspace[0..]);
    if (outcome.status != Surface.status.fail or outcome.cause != Surface.cause.call) return error.SurfaceStringUnterminated;
    if (outcome.diagnostic_length == 0 or outcome.diagnostic_length > diagnostic.len) return error.SurfaceStringDiagnostic;
    if (std.mem.find(u8, diagnostic[0..@intCast(outcome.diagnostic_length)], "not null-terminated") == null) return error.SurfaceStringDiagnosticText;

    surface_callback_status = Surface.cause.resource;
    surface_callback_token = 0;
    surface_callback_calls = 0;
    const alloc_field = [_]ForeignField{.{ .ordinal = 8, .kind = 6, .value = 0x1234 }};
    var callback_tlv = ForeignFrame{};
    callback_tlv.structure(0, zstream_layout, base + 64, 0, alloc_field[0..]);
    callback_tlv.scalar(1, 6);
    callback_tlv.bytes(2, version_argument);
    callback_tlv.scalar(3, 112);
    var callback_frame = Surface.Frame{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = 1,
        .function = deflate_init,
        .arguments = callback_tlv.data[0..callback_tlv.len].ptr,
        .arguments_size = @intCast(callback_tlv.len),
        .output = &output,
        .output_size = output.len,
        .diagnostic = &diagnostic,
        .diagnostic_size = diagnostic.len,
        .workspace = &workspace,
        .workspace_size = workspace.len,
        .callback = &surfaceCallback,
        .callback_context = null,
    };
    fault = std.mem.zeroes(Surface.Fault);
    const callback_status = stdk_foreign(Surface.op.call, &callback_frame, &fault);
    if (callback_status != Surface.status.fail or fault.cause != Surface.cause.resource) return error.SurfaceCallbackStatus;
    if (surface_callback_calls == 0) return error.SurfaceCallbackNotCalled;
    if (surface_callback_token != 0x1234) return error.SurfaceCallbackToken;
    if (callback_frame.diagnostic_size == 0 or callback_frame.diagnostic_size > diagnostic.len) return error.SurfaceCallbackDiagnostic;
    if (std.mem.find(u8, diagnostic[0..@intCast(callback_frame.diagnostic_size)], "surface callback rejected") == null) return error.SurfaceCallbackDiagnosticText;
}

fn foreignBoundary() !void {
    const versionCall = struct {
        fn call(library: u32, function: u32, output: []u8, frame_out: *Surface.Frame, fault_out: *Surface.Fault) Surface.Status {
            var diagnostic: [128]u8 = @splat(0);
            frame_out.* = .{
                .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
                .library = library,
                .function = function,
                .arguments = null,
                .arguments_size = 0,
                .output = if (output.len == 0) null else output.ptr,
                .output_size = @intCast(output.len),
                .diagnostic = &diagnostic,
                .diagnostic_size = diagnostic.len,
                .workspace = null,
                .workspace_size = 0,
                .callback = null,
                .callback_context = null,
            };
            fault_out.* = std.mem.zeroes(Surface.Fault);
            return stdk_foreign(Surface.op.version, frame_out, fault_out);
        }
    }.call;
    {
        var output: [16]u8 = @splat(0);
        var frame: Surface.Frame = undefined;
        var fault: Surface.Fault = undefined;
        if (versionCall(2, 0, &output, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.unsupported) return error.ForeignUnknownVersionStatus;
        for (&output) |*byte| {
            if (byte.* != 0) return error.ForeignUnknownVersionWritten;
        }
    }
    {
        var output: [8]u8 = @splat(0);
        var frame: Surface.Frame = undefined;
        var fault: Surface.Fault = undefined;
        if (versionCall(0, 0, &output, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.capacity) return error.ForeignVersionSizeStatus;
        if (fault.required != 16 or fault.available != 8) return error.ForeignVersionSizeDetail;
    }
    {
        var output: [16]u8 = @splat(0);
        var diagnostic: [128]u8 = @splat(0);
        var frame = Surface.Frame{
            .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
            .library = 0,
            .function = 0,
            .arguments = &output,
            .arguments_size = 1,
            .output = &output,
            .output_size = output.len,
            .diagnostic = &diagnostic,
            .diagnostic_size = diagnostic.len,
            .workspace = null,
            .workspace_size = 0,
            .callback = null,
            .callback_context = null,
        };
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_foreign(Surface.op.version, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignVersionReservedStatus;
    }
    var version_output: [16]u8 = @splat(0);
    var version_frame: Surface.Frame = undefined;
    var version_fault: Surface.Fault = undefined;
    if (versionCall(0, 0, &version_output, &version_frame, &version_fault) != Surface.status.ok) return error.ForeignVersionStatus;
    if (version_frame.output_size != 16) return error.ForeignVersionLength;
    const descriptor_version = std.mem.readInt(u32, version_output[4..8], .little);
    const provider_mask = std.mem.readInt(u32, version_output[8..12], .little);
    const library_count = std.mem.readInt(u32, version_output[12..16], .little);
    _ = library_count;
    if (descriptor_version != 1) return error.ForeignVersionMetadata;
    if (provider_mask == 0) return;
    const provider: u32 = if ((provider_mask & (@as(u32, 1) << 2)) != 0) 2 else 3;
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
    const gz_header_layout = jsonIdFor(section[0..@intCast(section_length)], "gz_header") orelse return error.ForeignGzHeaderMissing;
    try foreignSurfaceBoundary(provider_mask, zlib_version, compress, deflate_end, deflate_init, zstream_layout, gz_header_layout, version_argument);
}

const ZlibForeign = struct {
    provider: u32,
    library: u32 = 1,
    compress: u32,
    deflate_end: u32,
    deflate_init: u32,
    zlib_version: u32,
    zstream_layout: u32,
};

fn discoverZlibForeign() ?ZlibForeign {
    var version_output: [16]u8 = @splat(0);
    var version_frame = Surface.Frame{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = 0,
        .function = 0,
        .arguments = null,
        .arguments_size = 0,
        .output = &version_output,
        .output_size = version_output.len,
        .diagnostic = null,
        .diagnostic_size = 0,
        .workspace = null,
        .workspace_size = 0,
        .callback = null,
        .callback_context = null,
    };
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_foreign(Surface.op.version, &version_frame, &fault) != Surface.status.ok) return null;
    const provider_mask = std.mem.readInt(u32, version_output[8..12], .little);
    if (provider_mask == 0) return null;
    const provider: u32 = if ((provider_mask & (@as(u32, 1) << 2)) != 0) 2 else 3;
    var section: [65536]u8 = undefined;
    var section_length: u64 = 0;
    if (foreignQuery(provider, 1, 1, section[0..], &section_length) != abi.Status.ok) return null;
    if (section_length == 0 or section_length > section.len) return null;
    const functions = section[0..@intCast(section_length)];
    const compress = jsonIdFor(functions, "compress") orelse return null;
    const deflate_end = jsonIdFor(functions, "deflateEnd") orelse return null;
    const deflate_init = jsonIdFor(functions, "deflateInit_") orelse return null;
    const zlib_version = jsonIdFor(functions, "zlibVersion") orelse return null;
    section_length = 0;
    if (foreignQuery(provider, 1, 2, section[0..], &section_length) != abi.Status.ok) return null;
    if (section_length == 0 or section_length > section.len) return null;
    const zstream_layout = jsonIdFor(section[0..@intCast(section_length)], "z_stream") orelse return null;
    return .{
        .provider = provider,
        .compress = compress,
        .deflate_end = deflate_end,
        .deflate_init = deflate_init,
        .zlib_version = zlib_version,
        .zstream_layout = zstream_layout,
    };
}

fn foreignActiveOrUnverified(r: *Runner) ?ZlibForeign {
    return discoverZlibForeign() orelse {
        harness.unverified(r, "the foreign surface links no provider in this configuration.");
        return null;
    };
}

fn foreignNullHandleRejected(r: *Runner) anyerror!void {
    const active = foreignActiveOrUnverified(r) orelse return;
    var output: [256]u8 = undefined;
    var workspace: [1024]u8 align(16) = @splat(0);
    var frame = ForeignFrame{};
    frame.handle(0, 0);
    const outcome = foreignCall(active.provider, active.library, active.deflate_end, frame.data[0..frame.len], output[0..], workspace[0..], null);
    if (outcome.status != abi.Status.invalid_call) return error.ForeignNullHandleStatus;
    if (outcome.diagnostic_length == 0) return error.ForeignNullHandleDiagnostic;
}

fn foreignConstArgumentRejected(r: *Runner) anyerror!void {
    const active = foreignActiveOrUnverified(r) orelse return;
    var output: [256]u8 = undefined;
    var workspace: [1024]u8 align(16) = @splat(0);
    var dest_len: c_ulong = 256;
    const source = "the foreign argument frame is read-only";
    var payload: [128]u8 = @splat(0xaa);
    var frame = ForeignFrame{};
    frame.bytes(0, payload[0..]);
    frame.handle(1, @intFromPtr(&dest_len));
    frame.bytes(2, source);
    frame.scalar(3, source.len);
    var saved: [512]u8 = undefined;
    @memcpy(saved[0..frame.len], frame.data[0..frame.len]);
    const outcome = foreignCall(active.provider, active.library, active.compress, frame.data[0..frame.len], output[0..], workspace[0..], null);
    if (outcome.status != abi.Status.invalid_call) return error.ForeignConstArgumentStatus;
    if (outcome.diagnostic_length == 0) return error.ForeignConstArgumentDiagnostic;
    if (!std.mem.eql(u8, saved[0..frame.len], frame.data[0..frame.len])) return error.ForeignConstArgumentWritten;
}

fn foreignResultBound(r: *Runner) anyerror!void {
    const active = foreignActiveOrUnverified(r) orelse return;
    var workspace: [1024]u8 align(16) = @splat(0);
    var version_output: [256]u8 = @splat(0);
    const version_outcome = foreignCall(active.provider, active.library, active.zlib_version, &.{}, version_output[0..], workspace[0..], null);
    if (version_outcome.status != abi.Status.ok) return error.ForeignBoundVersionStatus;
    if (version_outcome.output_length != 20) return error.ForeignBoundVersionLength;
    const version_pointer: [*:0]const u8 = @ptrFromInt(std.mem.readInt(u64, version_output[12..20], .little));
    const version_text = std.mem.span(version_pointer);
    var version_bytes: [64]u8 = undefined;
    @memcpy(version_bytes[0..version_text.len], version_text);
    version_bytes[version_text.len] = 0;
    const version_argument = version_bytes[0 .. version_text.len + 1];
    const base = @intFromPtr(&workspace);
    var frame = ForeignFrame{};
    frame.structure(0, active.zstream_layout, base + 128, 0, &.{});
    frame.scalar(1, 6);
    frame.bytes(2, version_argument);
    frame.scalar(3, 112);
    var large: [4096]u8 = @splat(0xa5);
    const outcome = foreignCall(active.provider, active.library, active.deflate_init, frame.data[0..frame.len], large[0..], workspace[0..], null);
    if (outcome.status != abi.Status.ok) return error.ForeignBoundLargeStatus;
    if (outcome.output_length != 200) return error.ForeignBoundLargeLength;
    const required = outcome.output_length;
    var small: [64]u8 = @splat(0xa5);
    const capped = foreignCall(active.provider, active.library, active.deflate_init, frame.data[0..frame.len], small[0..], workspace[0..], null);
    if (capped.status != abi.Status.insufficient_capacity) return error.ForeignBoundCapacityStatus;
    if (capped.output_required != required) return error.ForeignBoundCapacityRequired;
    const untouched: [64]u8 = @splat(0xa5);
    if (!std.mem.eql(u8, small[0..], &untouched)) return error.ForeignBoundCapacityWrite;
}

fn WideStruct(comptime n: usize) type {
    @setEvalBranchQuota(100000);
    const names = blk: {
        var list: [n][:0]const u8 = undefined;
        for (0..n) |i| list[i] = std.fmt.comptimePrint("f{}", .{i});
        break :blk list;
    };
    const types: [n]type = @splat(u32);
    const attrs: [n]std.lang.Type.Struct.FieldAttributes = @splat(.{});
    return @Struct(.auto, null, names[0..], &types, &attrs);
}

const Wide254 = WideStruct(254);
const Wide255 = WideStruct(255);

const WideFill = struct {
    pub fn fill254(out: *Wide254) callconv(.c) void {
        _ = out;
    }

    pub fn fill255(out: *Wide255) callconv(.c) void {
        _ = out;
    }
};

const WideOutcome = struct {
    status: u32,
    required: u64 = 0,
    length: u64 = 0,
    diagnostic_length: u64 = 0,
};

fn wideCall(invoke: adapter.Invoke, workspace: []u8, address: usize, output: []u8) WideOutcome {
    var frame = ForeignFrame{};
    frame.structure(0, 77, address, 1, &.{});
    const Library = std.meta.Child(@typeInfo(adapter.Invocation).@"struct".field_types[1]);
    const Function = std.meta.Child(@typeInfo(adapter.Invocation).@"struct".field_types[2]);
    var library: Library = std.mem.zeroes(Library);
    var function: Function = std.mem.zeroes(Function);
    var outcome = WideOutcome{ .status = 0 };
    var diagnostic: [128]u8 = undefined;
    const request = adapter.Request{
        .output = output.ptr,
        .output_capacity = @intCast(output.len),
        .output_length = &outcome.length,
        .output_required = &outcome.required,
        .diagnostic = &diagnostic,
        .diagnostic_capacity = diagnostic.len,
        .diagnostic_length = &outcome.diagnostic_length,
        .workspace = workspace.ptr,
        .workspace_capacity = @intCast(workspace.len),
        .callback = null,
        .callback_context = null,
    };
    var invocation = adapter.Invocation{ .request = request, .library = &library, .function = &function, .arguments = frame.data[0..frame.len] };
    outcome.status = invoke(&invocation);
    return outcome;
}

fn foreignResultBoundExact(r: *Runner) anyerror!void {
    _ = r;
    var workspace: [4096]u8 align(16) = @splat(0x2a);
    const base = @intFromPtr(&workspace);
    const sentinel: [8192]u8 = @splat(0xa5);
    var output: [8192]u8 = undefined;
    @memcpy(&output, &sentinel);
    const accepted = wideCall(adapter.make(WideFill, "fill254"), workspace[0..], base + 128, output[0..]);
    if (accepted.status != adapter.status_ok) return error.ForeignBoundExactStatus;
    if (accepted.length != 4084 or accepted.required != 4084) return error.ForeignBoundExactLength;
    if (std.mem.readInt(u32, output[0..4], .little) != adapter.result_out_tag) return error.ForeignBoundExactTag;
    if (std.mem.readInt(u32, output[4..8], .little) != 4076) return error.ForeignBoundExactItemLength;
    if (std.mem.readInt(u32, output[8..12], .little) != 0) return error.ForeignBoundExactParameter;
    if (std.mem.readInt(u32, output[12..16], .little) != 77) return error.ForeignBoundExactLayout;
    if (std.mem.readInt(u32, output[16..20], .little) != 254) return error.ForeignBoundExactCount;
    if (std.mem.readInt(u32, output[20..24], .little) != 0) return error.ForeignBoundExactOrdinal;
    if (std.mem.readInt(u64, output[28..36], .little) != 0x2a2a2a2a) return error.ForeignBoundExactValue;
    if (std.mem.readInt(u32, output[4068..][0..4], .little) != 253) return error.ForeignBoundExactLastOrdinal;
    if (std.mem.readInt(u64, output[4076..][0..8], .little) != 0x2a2a2a2a) return error.ForeignBoundExactLastValue;
    @memcpy(&output, &sentinel);
    const capped = wideCall(adapter.make(WideFill, "fill254"), workspace[0..], base + 128, output[0..4083]);
    if (capped.status != adapter.status_insufficient_capacity) return error.ForeignBoundExactCapacityStatus;
    if (capped.required != 4084) return error.ForeignBoundExactCapacityRequired;
    if (!std.mem.eql(u8, &output, &sentinel)) return error.ForeignBoundExactCapacityWrite;
    @memcpy(&output, &sentinel);
    const rejected = wideCall(adapter.make(WideFill, "fill255"), workspace[0..], base + 128, output[0..]);
    if (rejected.status != adapter.status_unsupported) return error.ForeignBoundExactOversizeStatus;
    if (rejected.diagnostic_length == 0) return error.ForeignBoundExactOversizeDiagnostic;
    if (!std.mem.eql(u8, &output, &sentinel)) return error.ForeignBoundExactOversizeWrite;
}

pub const scenarios = harness.scenarios("protocol", &.{
    .{ .label = "protocol", .run = run, .workspace_size = 256, .output_size = 64, .encoded_size = 64 },
}, &.{
    .{ .name = "foreign null handle rejected", .run = foreignNullHandleRejected, .workspace_size = 1024, .output_size = 256, .encoded_size = 64 },
    .{ .name = "foreign const argument rejected", .run = foreignConstArgumentRejected, .workspace_size = 1024, .output_size = 256, .encoded_size = 64 },
    .{ .name = "foreign result bound", .run = foreignResultBound, .workspace_size = 1024, .output_size = 256, .encoded_size = 64 },
    .{ .name = "foreign result bound exact", .run = foreignResultBoundExact, .workspace_size = 4096, .output_size = 8192, .encoded_size = 4096 },
});

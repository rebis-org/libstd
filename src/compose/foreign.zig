const std = @import("std");

const adapter = @import("adapter");
const descriptor = @import("descriptor");
const options = @import("options");
const tlv = @import("tlv");

const availability = @import("../kernel/availability.zig");
const envelope = @import("../kernel/envelope.zig");
const foreign = @import("../kernel/foreign.zig");
const adapters = @import("foreign/adapters.zig");
const schema = @import("foreign/schema.zig");

const Status = envelope.Status;

const diagnostic = struct {
    const unknown_version = "foreign: the ABI version is not supported.";
    const reserved_field = "foreign: a reserved field is not zero.";
    const unknown_provider = "foreign: the provider value is unknown.";
    const unavailable_provider = "foreign: the provider has no capability surface in this build.";
    const provider_unavailable = "foreign: the provider has no capability surface.";
    const unknown_library = "foreign: the library id is unknown.";
    const library_unavailable = "foreign: the library descriptor is not generated for this provider.";
    const unknown_kind = "foreign: the query kind is unknown.";
    const unknown_flags = "foreign: a flag bit is set.";
    const argument_frame = "foreign: the argument frame is malformed.";
    const argument_tag = "foreign: the argument tag is unknown.";
    const value_truncated = "foreign: the argument value is truncated.";
    const value_kind = "foreign: the argument value kind is unknown.";
    const unknown_parameter = "foreign: the argument parameter ordinal is unknown.";
    const duplicate_parameter = "foreign: the argument parameter appears more than once.";
    const unknown_layout = "foreign: the argument structure layout is unknown.";
    const function_zero = "foreign: the function id is zero.";
    const function_unknown = "foreign: the function id is not declared by the library.";
    const too_many_parameters = "foreign: the function declares more parameters than the call surface supports.";
    const output_frame = "foreign: the output buffer does not match its capacity.";
    const library_absent = "foreign: the library descriptor is not generated in this build.";
    const provider_absent = "foreign: the provider has no generated descriptors in this build.";
    const adapter_absent = "foreign: the function has no adapter in this build.";
    const workspace_frame = "foreign: the workspace buffer does not match its capacity.";
};

const max_parameters: usize = 64;

fn knownSize(comptime Frame: type) u32 {
    return @intCast(@sizeOf(Frame));
}

fn frameSupports(structure_size: u32, comptime Frame: type) bool {
    return structure_size >= knownSize(Frame);
}

fn diagnosticFrame(bits: ?[*]u8, capacity: u64, length: ?*u64) bool {
    if (bits == null) return capacity == 0 and length == null;
    return length != null;
}

fn outputFrame(output: ?[*]u8, capacity: u64, length: ?*u64) bool {
    if (output == null) return capacity == 0 and length == null;
    return capacity != 0 and length != null;
}

fn workspaceFrame(bits: ?[*]u8, capacity: u64) bool {
    if (bits == null) return capacity == 0;
    return true;
}

fn report(request: anytype, status: u32, text: []const u8) u32 {
    if (request.diagnostic) |bits| {
        const capacity = std.math.cast(usize, request.diagnostic_capacity) orelse 0;
        const written = @min(capacity, text.len);
        @memcpy(bits[0..written], text[0..written]);
    }
    if (request.diagnostic_length) |length| length.* = text.len;
    return status;
}

fn isVendorProvider(comptime name: []const u8) bool {
    return std.mem.eql(u8, name, "vendor") or std.mem.eql(u8, name, "mergeable");
}

fn isSystemFlag(comptime name: []const u8) bool {
    return std.mem.startsWith(u8, name, "system_") or std.mem.endsWith(u8, name, "_system");
}

fn specArmed() bool {
    inline for (std.meta.declarations(options)) |declaration| {
        const selected = @field(options, declaration);
        if (comptime @typeInfo(@TypeOf(selected)) == .@"enum") {
            if (comptime isVendorProvider(@tagName(selected))) return true;
        }
    }
    return false;
}

fn systemArmed() bool {
    inline for (std.meta.declarations(options)) |declaration| {
        const selected = @field(options, declaration);
        if (comptime @typeInfo(@TypeOf(selected)) == .bool) {
            if (comptime isSystemFlag(declaration)) {
                if (selected) return true;
            }
        }
    }
    return false;
}

const provider_mask: u32 = blk: {
    var mask: u32 = 0;
    if (specArmed()) mask |= @as(u32, 1) << foreign.provider_vendor;
    if (systemArmed()) mask |= @as(u32, 1) << foreign.provider_system;
    break :blk mask;
};

fn providerBit(provider: u32) u32 {
    return @as(u32, 1) << @intCast(provider);
}

fn providerName(provider: u32) ?[]const u8 {
    return switch (provider) {
        foreign.provider_vendor => "vendor",
        foreign.provider_system => "system",
        else => null,
    };
}

const Provider = enum { vendor, system };

fn providerFor(value: u32) ?Provider {
    const wire = availability.providerForWire(@as(u64, value)) orelse return null;
    return switch (wire) {
        .vendor => .vendor,
        .system => .system,
        else => null,
    };
}

const Failure = struct {
    status: u32,
    reason: []const u8,
};

const Resolution = struct {
    provider: Provider,
    library: *const descriptor.Library,
    function: *const descriptor.Function,
};

const ResolveResult = union(enum) {
    resolved: Resolution,
    failed: Failure,
};

fn resolve(table: *const descriptor.Table, provider_value: u32, library_id: u32, function_id: u32) ResolveResult {
    const wire = availability.providerForWire(@as(u64, provider_value));
    if (wire == null) return .{ .failed = .{ .status = Status.invalid_call, .reason = diagnostic.unknown_provider } };
    const provider = providerFor(provider_value) orelse return .{ .failed = .{ .status = Status.unsupported, .reason = diagnostic.provider_unavailable } };
    if (function_id == 0) return .{ .failed = .{ .status = Status.invalid_call, .reason = diagnostic.function_zero } };
    const name = @tagName(provider);
    var found: ?*const descriptor.Library = null;
    for (table.libraries) |*library| {
        if (library.id == library_id and std.mem.eql(u8, library.provider, name)) {
            found = library;
            break;
        }
    }
    const library = found orelse return .{ .failed = .{ .status = Status.unsupported, .reason = diagnostic.library_unavailable } };
    const function = schema.findFunction(library, function_id) orelse return .{ .failed = .{ .status = Status.invalid_call, .reason = diagnostic.function_unknown } };
    if (!function.availability.available) return .{ .failed = .{ .status = Status.unsupported, .reason = function.availability.reason } };
    return .{ .resolved = .{ .provider = provider, .library = library, .function = function } };
}

fn checkValue(kind: u32, body: []const u8, library: ?*const descriptor.Library) ?Failure {
    switch (kind) {
        foreign.value_scalar => {
            if (body.len != @sizeOf(u64)) return .{ .status = Status.invalid_call, .reason = diagnostic.value_truncated };
        },
        foreign.value_bytes, foreign.value_string => {
            if (body.len < @sizeOf(u64)) return .{ .status = Status.invalid_call, .reason = diagnostic.value_truncated };
            const length = std.mem.readInt(u64, body[0..8], .little);
            if (length > @as(u64, @intCast(body.len - @sizeOf(u64)))) return .{ .status = Status.invalid_call, .reason = diagnostic.value_truncated };
        },
        foreign.value_structure => {
            if (body.len < @sizeOf(u32)) return .{ .status = Status.invalid_call, .reason = diagnostic.value_truncated };
            const known = library orelse return null;
            const layout_id = std.mem.readInt(u32, body[0..4], .little);
            const layout = schema.findLayout(known, layout_id) orelse return .{ .status = Status.invalid_call, .reason = diagnostic.unknown_layout };
            if (!layout.availability.available) return .{ .status = Status.unsupported, .reason = layout.availability.reason };
        },
        foreign.value_array => {
            if (body.len < @sizeOf(u32)) return .{ .status = Status.invalid_call, .reason = diagnostic.value_truncated };
        },
        foreign.value_handle, foreign.value_callback => {
            if (body.len != @sizeOf(u64)) return .{ .status = Status.invalid_call, .reason = diagnostic.value_truncated };
        },
        foreign.value_buffer => {
            if (body.len != 2 * @sizeOf(u64)) return .{ .status = Status.invalid_call, .reason = diagnostic.value_truncated };
        },
        else => return .{ .status = Status.invalid_call, .reason = diagnostic.value_kind },
    }
    return null;
}

fn validateFraming(blob: []const u8) ?Failure {
    var iterator = tlv.Iterator{ .blob = blob };
    while (true) {
        const item = iterator.next() catch |err| return .{ .status = Status.invalid_call, .reason = switch (err) {
            error.TruncatedItem, error.NonZeroPadding => diagnostic.argument_frame,
        } };
        const framed = item orelse break;
        if (framed.tag != foreign.call_tag_argument) return .{ .status = Status.invalid_call, .reason = diagnostic.argument_tag };
        if (framed.value.len < 8) return .{ .status = Status.invalid_call, .reason = diagnostic.value_truncated };
        const kind = std.mem.readInt(u32, framed.value[4..8], .little);
        if (kind >= foreign.value_kind_count) return .{ .status = Status.invalid_call, .reason = diagnostic.value_kind };
        if (checkValue(kind, framed.value[8..], null)) |failure| return failure;
    }
    return null;
}

fn validateArguments(library: *const descriptor.Library, function: *const descriptor.Function, blob: []const u8) ?Failure {
    if (function.parameters.len > max_parameters) return .{ .status = Status.unsupported, .reason = diagnostic.too_many_parameters };
    var seen: [max_parameters]u32 = undefined;
    var count: usize = 0;
    var iterator = tlv.Iterator{ .blob = blob };
    while (true) {
        const item = iterator.next() catch |err| return .{ .status = Status.invalid_call, .reason = switch (err) {
            error.TruncatedItem, error.NonZeroPadding => diagnostic.argument_frame,
        } };
        const framed = item orelse break;
        if (framed.tag != foreign.call_tag_argument) return .{ .status = Status.invalid_call, .reason = diagnostic.argument_tag };
        if (framed.value.len < 8) return .{ .status = Status.invalid_call, .reason = diagnostic.value_truncated };
        const parameter = std.mem.readInt(u32, framed.value[0..4], .little);
        const kind = std.mem.readInt(u32, framed.value[4..8], .little);
        if (kind >= foreign.value_kind_count) return .{ .status = Status.invalid_call, .reason = diagnostic.value_kind };
        if (parameter >= function.parameters.len) return .{ .status = Status.invalid_call, .reason = diagnostic.unknown_parameter };
        for (seen[0..count]) |known| {
            if (known == parameter) return .{ .status = Status.invalid_call, .reason = diagnostic.duplicate_parameter };
        }
        if (count == max_parameters) return .{ .status = Status.invalid_call, .reason = diagnostic.too_many_parameters };
        seen[count] = parameter;
        count += 1;
        if (checkValue(kind, framed.value[8..], library)) |failure| return failure;
    }
    return null;
}

fn findServedLibrary(provider: u32, id: u32) ?*const schema.Library {
    const name = providerName(provider) orelse return null;
    for (schema.table.libraries) |*library| {
        if (library.id == id and std.mem.eql(u8, library.provider, name)) return library;
    }
    return null;
}

fn servedLibraryCount(provider: u32) usize {
    const name = providerName(provider) orelse return 0;
    var count: usize = 0;
    for (schema.table.libraries) |library| {
        if (std.mem.eql(u8, library.provider, name)) count += 1;
    }
    return count;
}

fn libraryListLength(provider: u32) usize {
    const name = providerName(provider) orelse return 0;
    var total: usize = 2;
    var first = true;
    for (schema.table.libraries) |library| {
        if (!std.mem.eql(u8, library.provider, name)) continue;
        if (!first) total += 1;
        first = false;
        total += library.sections.summary.len;
    }
    return total;
}

fn writeLibraryList(provider: u32, output: []u8) void {
    const name = providerName(provider) orelse return;
    var position: usize = 0;
    output[position] = '[';
    position += 1;
    var first = true;
    for (schema.table.libraries) |library| {
        if (!std.mem.eql(u8, library.provider, name)) continue;
        if (!first) {
            output[position] = ',';
            position += 1;
        }
        first = false;
        @memcpy(output[position..][0..library.sections.summary.len], library.sections.summary);
        position += library.sections.summary.len;
    }
    output[position] = ']';
}

fn sectionOf(library: *const schema.Library, kind: u32) ?[]const u8 {
    return switch (kind) {
        foreign.query_functions => library.sections.functions,
        foreign.query_layouts => library.sections.layouts,
        foreign.query_enums => library.sections.enumerations,
        foreign.query_constants => library.sections.constants,
        foreign.query_unsupported => library.sections.unsupported,
        else => null,
    };
}

pub export fn stdk_foreign_version(info: ?*foreign.VersionInfo) callconv(.c) u32 {
    const frame = info orelse return Status.invalid_call;
    if (!frameSupports(frame.structure_size, foreign.VersionInfo)) return Status.unsupported;
    if (frame.abi_version != foreign.abi_version) return Status.unsupported;
    if (frame.reserved != 0) return Status.invalid_call;
    frame.descriptor_version = foreign.descriptor_version;
    frame.provider_mask = provider_mask;
    frame.library_count = @intCast(foreign.libraries.len);
    return Status.ok;
}

pub export fn stdk_foreign_query(query: ?*const foreign.QueryRequest) callconv(.c) u32 {
    const request = query orelse return Status.invalid_call;
    if (!frameSupports(request.structure_size, foreign.QueryRequest)) return Status.unsupported;
    if (request.abi_version != foreign.abi_version) return report(request, Status.unsupported, diagnostic.unknown_version);
    if (request.reserved != 0 or request.reserved_tail != 0) return report(request, Status.invalid_call, diagnostic.reserved_field);
    if (!diagnosticFrame(request.diagnostic, request.diagnostic_capacity, request.diagnostic_length)) return Status.invalid_call;
    if (request.output_required == null) return report(request, Status.invalid_call, diagnostic.output_frame);
    if (!outputFrame(request.output, request.output_capacity, request.output_length)) return report(request, Status.invalid_call, diagnostic.output_frame);
    if (request.provider >= foreign.provider_count) return report(request, Status.invalid_call, diagnostic.unknown_provider);
    if (request.kind >= foreign.query_kind_count) return report(request, Status.invalid_call, diagnostic.unknown_kind);
    if (request.kind == foreign.query_libraries) {
        if (request.library != 0) return report(request, Status.invalid_call, diagnostic.unknown_library);
    } else if (foreign.Library.fromId(request.library) == null) {
        return report(request, Status.invalid_call, diagnostic.unknown_library);
    }
    if ((provider_mask & providerBit(request.provider)) == 0) return report(request, Status.unsupported, diagnostic.unavailable_provider);
    if (request.kind == foreign.query_libraries) {
        if (servedLibraryCount(request.provider) == 0) return report(request, Status.unsupported, diagnostic.provider_absent);
        const required = libraryListLength(request.provider);
        request.output_required.?.* = required;
        const capacity = std.math.cast(usize, request.output_capacity) orelse 0;
        const output = request.output orelse return Status.insufficient_capacity;
        if (required > capacity) return Status.insufficient_capacity;
        writeLibraryList(request.provider, output[0..required]);
        request.output_length.?.* = required;
        return Status.ok;
    }
    const library = findServedLibrary(request.provider, request.library) orelse return report(request, Status.unsupported, diagnostic.library_absent);
    const section = sectionOf(library, request.kind) orelse return report(request, Status.invalid_call, diagnostic.unknown_kind);
    request.output_required.?.* = section.len;
    const capacity = std.math.cast(usize, request.output_capacity) orelse 0;
    const output = request.output orelse return Status.insufficient_capacity;
    if (section.len > capacity) return Status.insufficient_capacity;
    @memcpy(output[0..section.len], section);
    request.output_length.?.* = section.len;
    return Status.ok;
}

pub export fn stdk_foreign_call(call: ?*foreign.CallRequest) callconv(.c) u32 {
    const request = call orelse return Status.invalid_call;
    if (!frameSupports(request.structure_size, foreign.CallRequest)) return Status.unsupported;
    if (request.abi_version != foreign.abi_version) return report(request, Status.unsupported, diagnostic.unknown_version);
    if (request.flags != 0) return report(request, Status.invalid_call, diagnostic.unknown_flags);
    if (!diagnosticFrame(request.diagnostic, request.diagnostic_capacity, request.diagnostic_length)) return Status.invalid_call;
    if (!outputFrame(request.output, request.output_capacity, request.output_length)) return report(request, Status.invalid_call, diagnostic.output_frame);
    if (!workspaceFrame(request.workspace, request.workspace_capacity)) return report(request, Status.invalid_call, diagnostic.workspace_frame);
    if (request.provider >= foreign.provider_count) return report(request, Status.invalid_call, diagnostic.unknown_provider);
    if (foreign.Library.fromId(request.library) == null) return report(request, Status.invalid_call, diagnostic.unknown_library);
    if (request.arguments) |bits| {
        const length = std.math.cast(usize, request.arguments_length) orelse return report(request, Status.invalid_call, diagnostic.argument_frame);
        if (validateFraming(bits[0..length])) |failure| return report(request, failure.status, failure.reason);
    } else if (request.arguments_length != 0) {
        return report(request, Status.invalid_call, diagnostic.argument_frame);
    }
    if ((provider_mask & providerBit(request.provider)) == 0) return report(request, Status.unsupported, diagnostic.unavailable_provider);
    switch (resolve(&schema.table, request.provider, request.library, request.function)) {
        .failed => |failure| return report(request, failure.status, failure.reason),
        .resolved => |resolved| {
            var arguments: []const u8 = &.{};
            if (request.arguments) |bits| {
                const length = std.math.cast(usize, request.arguments_length) orelse return report(request, Status.invalid_call, diagnostic.argument_frame);
                arguments = bits[0..length];
                if (validateArguments(resolved.library, resolved.function, arguments)) |failure| return report(request, failure.status, failure.reason);
            } else if (request.arguments_length != 0) {
                return report(request, Status.invalid_call, diagnostic.argument_frame);
            }
            const entry = adapters.find(resolved.library.provider, resolved.library.id, resolved.function.id) orelse return report(request, Status.unsupported, diagnostic.adapter_absent);
            const view = adapter.Request{
                .output = request.output,
                .output_capacity = request.output_capacity,
                .output_length = request.output_length,
                .output_required = request.output_required,
                .diagnostic = request.diagnostic,
                .diagnostic_capacity = request.diagnostic_capacity,
                .diagnostic_length = request.diagnostic_length,
                .workspace = request.workspace,
                .workspace_capacity = request.workspace_capacity,
                .callback = request.callback,
                .callback_context = request.callback_context,
            };
            var invocation = adapter.Invocation{ .request = view, .library = resolved.library, .function = resolved.function, .arguments = arguments };
            return entry.invoke(&invocation);
        },
    }
}

fn queryFrame(required: *u64) foreign.QueryRequest {
    return .{
        .structure_size = @intCast(@sizeOf(foreign.QueryRequest)),
        .abi_version = foreign.abi_version,
        .provider = foreign.provider_vendor,
        .library = 0,
        .kind = foreign.query_libraries,
        .reserved = 0,
        .output = null,
        .output_capacity = 0,
        .output_length = null,
        .output_required = required,
        .diagnostic = null,
        .diagnostic_capacity = 0,
        .diagnostic_length = null,
        .reserved_tail = 0,
    };
}

fn callFrame() foreign.CallRequest {
    return .{
        .structure_size = @intCast(@sizeOf(foreign.CallRequest)),
        .abi_version = foreign.abi_version,
        .provider = foreign.provider_vendor,
        .library = @backingInt(foreign.Library.zlib),
        .function = 1,
        .flags = 0,
        .arguments = null,
        .arguments_length = 0,
        .output = null,
        .output_capacity = 0,
        .output_length = null,
        .output_required = null,
        .diagnostic = null,
        .diagnostic_capacity = 0,
        .diagnostic_length = null,
        .workspace = null,
        .workspace_capacity = 0,
        .callback = null,
        .callback_context = null,
    };
}

const vendor_parameters = [_]descriptor.Parameter{
    .{ .name = "adler", .type_name = "unsigned long" },
    .{ .name = "buf", .type_name = "const unsigned char *" },
};

const vendor_functions = [_]descriptor.Function{
    .{ .id = 1, .name = "adler32", .return_type = "unsigned long", .parameters = &vendor_parameters, .availability = .{ .available = true } },
    .{ .id = 2, .name = "gzprintf", .return_type = "int", .parameters = &.{}, .variadic = true, .availability = .{ .available = false, .reason = "the function is variadic." } },
};

const vendor_layouts = [_]descriptor.Layout{
    .{ .id = 1, .name = "z_stream", .size = 112, .alignment = 8, .fields = &.{}, .availability = .{ .available = true } },
    .{ .id = 2, .name = "opaque", .size = 8, .alignment = 8, .fields = &.{}, .availability = .{ .available = false, .reason = "the struct is opaque." } },
};

const vendor_library = descriptor.Library{
    .id = @backingInt(foreign.Library.zlib),
    .name = "zlib",
    .provider = "vendor",
    .target = "aarch64-macos",
    .source = "vendor/zlib",
    .revision = "pin",
    .functions = &vendor_functions,
    .layouts = &vendor_layouts,
};

const system_library = descriptor.Library{
    .id = @backingInt(foreign.Library.zlib),
    .name = "zlib",
    .provider = "system",
    .target = "aarch64-macos",
    .source = "the target SDK",
    .revision = "os",
    .functions = &vendor_functions,
};

const dual_libraries = [_]descriptor.Library{ vendor_library, system_library };
const single_libraries = [_]descriptor.Library{vendor_library};

fn appendU32(list: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u32) !void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .little);
    try list.appendSlice(allocator, &bytes);
}

fn appendArgument(list: *std.ArrayList(u8), allocator: std.mem.Allocator, parameter: u32, kind: u32, body: []const u8) !void {
    const start = list.items.len;
    try appendU32(list, allocator, foreign.call_tag_argument);
    try appendU32(list, allocator, @intCast(8 + body.len));
    try appendU32(list, allocator, parameter);
    try appendU32(list, allocator, kind);
    try list.appendSlice(allocator, body);
    while ((list.items.len - start) % 4 != 0) try list.append(allocator, 0);
}

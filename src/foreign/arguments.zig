const std = @import("std");

const adapter = @import("adapter");
const descriptor = @import("descriptor");
const tlv = @import("tlv");

const abi = @import("../abi/types.zig");
const descriptors = @import("descriptors.zig");
const diagnostics = @import("diagnostics.zig");

const Failure = diagnostics.Failure;

pub const argument_tag: u32 = 0x0001;
pub const scalar_kind: u32 = 0;
pub const bytes_kind: u32 = 1;
pub const string_kind: u32 = 2;
pub const structure_kind: u32 = 3;
pub const array_kind: u32 = 4;
pub const handle_kind: u32 = 5;
pub const callback_kind: u32 = 6;
pub const buffer_kind: u32 = 7;
pub const value_kind_count: u32 = 8;

const max_parameters: usize = 64;

comptime {
    if (argument_tag != adapter.argument_tag) @compileError("the foreign argument tag drifted from the adapter tag.");
    if (scalar_kind != adapter.scalar_kind) @compileError("the foreign scalar kind drifted from the adapter kind.");
    if (bytes_kind != adapter.bytes_kind) @compileError("the foreign bytes kind drifted from the adapter kind.");
    if (string_kind != adapter.string_kind) @compileError("the foreign string kind drifted from the adapter kind.");
    if (structure_kind != adapter.structure_kind) @compileError("the foreign structure kind drifted from the adapter kind.");
    if (handle_kind != adapter.handle_kind) @compileError("the foreign handle kind drifted from the adapter kind.");
    if (callback_kind != adapter.callback_kind) @compileError("the foreign callback kind drifted from the adapter kind.");
    if (buffer_kind != adapter.buffer_kind) @compileError("the foreign buffer kind drifted from the adapter kind.");
}

fn checkValue(kind: u32, body: []const u8, library: ?*const descriptor.Library) ?Failure {
    switch (kind) {
        scalar_kind => {
            if (body.len != @sizeOf(u64)) return diagnostics.value_truncated;
        },
        bytes_kind, string_kind => {
            if (body.len < @sizeOf(u64)) return diagnostics.value_truncated;
            const length = std.mem.readInt(u64, body[0..8], .little);
            if (length > @as(u64, @intCast(body.len - @sizeOf(u64)))) return diagnostics.value_truncated;
            if (kind == string_kind) {
                if (length == 0) return diagnostics.value_string;
                const bytes = body[@sizeOf(u64)..][0..@intCast(length)];
                if (bytes[bytes.len - 1] != 0) return diagnostics.value_string;
            }
        },
        structure_kind => {
            if (body.len < 16) return diagnostics.value_truncated;
            const flags = std.mem.readInt(u32, body[12..16], .little);
            if (flags & ~@as(u32, 1) != 0) return diagnostics.unknown_flags;
            const known = library orelse return null;
            const layout_id = std.mem.readInt(u32, body[0..4], .little);
            const layout = descriptors.findLayout(known, layout_id) orelse return diagnostics.unknown_layout;
            if (!layout.availability.available) {
                return .{ .cause = abi.cause.unsupported, .text = layout.availability.reason, .detail = diagnostics.layout_unavailable.detail };
            }
        },
        array_kind => return diagnostics.value_unsupported,
        handle_kind, callback_kind => {
            if (body.len != @sizeOf(u64)) return diagnostics.value_truncated;
        },
        buffer_kind => {
            if (body.len != 2 * @sizeOf(u64)) return diagnostics.value_truncated;
        },
        else => return diagnostics.value_kind,
    }
    return null;
}

pub fn validateFraming(blob: []const u8) ?Failure {
    var iterator = tlv.Iterator{ .blob = blob };
    while (true) {
        const item = iterator.next() catch |err| return switch (err) {
            error.TruncatedItem, error.NonZeroPadding => diagnostics.argument_frame,
        };
        const framed = item orelse break;
        if (framed.tag != argument_tag) return diagnostics.argument_tag;
        if (framed.value.len < 8) return diagnostics.value_truncated;
        const kind = std.mem.readInt(u32, framed.value[4..8], .little);
        if (kind >= value_kind_count) return diagnostics.value_kind;
        if (checkValue(kind, framed.value[8..], null)) |failure| return failure;
    }
    return null;
}

pub fn validate(library: *const descriptor.Library, function: *const descriptor.Function, blob: []const u8) ?Failure {
    if (function.parameters.len > max_parameters) return diagnostics.too_many_parameters;
    var seen: [max_parameters]u32 = undefined;
    var count: usize = 0;
    var iterator = tlv.Iterator{ .blob = blob };
    while (true) {
        const item = iterator.next() catch |err| return switch (err) {
            error.TruncatedItem, error.NonZeroPadding => diagnostics.argument_frame,
        };
        const framed = item orelse break;
        if (framed.tag != argument_tag) return diagnostics.argument_tag;
        if (framed.value.len < 8) return diagnostics.value_truncated;
        const parameter = std.mem.readInt(u32, framed.value[0..4], .little);
        const kind = std.mem.readInt(u32, framed.value[4..8], .little);
        if (kind >= value_kind_count) return diagnostics.value_kind;
        if (parameter >= function.parameters.len) return diagnostics.unknown_parameter;
        for (seen[0..count]) |known| {
            if (known == parameter) return diagnostics.duplicate_parameter;
        }
        if (count == max_parameters) return diagnostics.too_many_parameters;
        seen[count] = parameter;
        count += 1;
        if (checkValue(kind, framed.value[8..], library)) |failure| return failure;
    }
    return null;
}

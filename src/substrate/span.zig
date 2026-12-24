const std = @import("std");

const diagnostic = @import("diagnostic.zig");
const exception = @import("primitive/exception.zig");

pub const Exception = exception.Exception;

pub const Violation = enum { out_of_bounds, use_after_free, lease_violation, overlap };

const empty_storage: [1]u8 = .{0};

pub fn trap(violation: Violation, context: []const u8) noreturn {
    diagnostic.writeStderr("interface trap: ");
    diagnostic.writeStderr(@tagName(violation));
    diagnostic.writeStderr(": ");
    diagnostic.writeStderr(context);
    diagnostic.writeStderr("\n");
    diagnostic.terminate();
}

pub fn checkRange(total: usize, offset: usize, length: usize) void {
    if (offset > total or length > total - offset) trap(.out_of_bounds, "subspan is out of bounds.");
}

pub fn hasOverlap(first_start: usize, first_len: usize, second_start: usize, second_len: usize) bool {
    if (first_len == 0 or second_len == 0) return false;
    const first_end = std.math.add(usize, first_start, first_len) catch trap(.out_of_bounds, "span end overflows usize.");
    const second_end = std.math.add(usize, second_start, second_len) catch trap(.out_of_bounds, "span end overflows usize.");
    return first_start < second_end and second_start < first_end;
}

fn SpanFor(comptime Pointer: type) type {
    const View = if (Pointer == [*]const u8) []const u8 else []u8;
    return struct {
        ptr: Pointer,
        len: usize,

        pub fn bytes(self: @This()) View {
            return self.ptr[0..self.len];
        }

        pub fn asConst(self: @This()) ConstSpan {
            return .{ .ptr = self.ptr, .len = self.len };
        }

        pub fn sub(self: @This(), offset: usize, length: usize) @This() {
            checkRange(self.len, offset, length);
            return .{ .ptr = self.ptr + offset, .len = length };
        }

        pub fn read(self: @This(), offset: usize, length: usize) View {
            return self.sub(offset, length).bytes();
        }

        pub fn write(self: @This(), offset: usize, chunk: []const u8) void {
            if (Pointer == [*]const u8) @compileError("a const span cannot be written.");
            @memmove(self.sub(offset, chunk.len).bytes(), chunk);
        }
    };
}

pub const Span = SpanFor([*]u8);
pub const ConstSpan = SpanFor([*]const u8);

fn spanFrom(comptime Pointer: type, base: ?Pointer, length: u64) Exception!SpanFor(Pointer) {
    const count = std.math.cast(usize, length) orelse return error.ResourceException;
    if (count == 0) return .{ .ptr = @constCast(&empty_storage), .len = 0 };
    const live = base orelse return error.CallException;
    return .{ .ptr = live, .len = count };
}

pub fn mutSpan(pointer: ?[*]u8, length: u64) Exception!Span {
    return spanFrom([*]u8, pointer, length);
}

pub fn constSpan(pointer: ?[*]const u8, length: u64) Exception!ConstSpan {
    return spanFrom([*]const u8, pointer, length);
}

pub fn requireDisjoint(first: ConstSpan, second: ConstSpan, context: []const u8) void {
    if (hasOverlap(@intFromPtr(first.ptr), first.len, @intFromPtr(second.ptr), second.len)) trap(.overlap, context);
}

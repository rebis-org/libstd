const std = @import("std");

const layout = @import("layout.zig");

pub const Exception = layout.Exception;

pub const stack_bytes = 16 * 1024;
pub const arena_bytes = 2 * 1024 * 1024;
pub const size = arena_bytes + stack_bytes;

pub const Slices = struct { arena: []u8, stack: []u8 };

pub fn carve(scratch: []u8) Exception!Slices {
    if (scratch.len < size) return error.CapacityException;
    return .{
        .arena = scratch[0 .. scratch.len - stack_bytes],
        .stack = scratch[scratch.len - stack_bytes ..],
    };
}

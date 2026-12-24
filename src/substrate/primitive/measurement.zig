const std = @import("std");

const exception = @import("exception.zig");
const tee = @import("tee.zig");

const Exception = exception.Exception;

pub const Counter = tee.CountingTee(.{});

pub fn measuredLength(counter: *const Counter) Exception!usize {
    return std.math.cast(usize, try counter.written()) orelse error.ResourceException;
}

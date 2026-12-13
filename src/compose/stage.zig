const std = @import("std");

const exception_prim = @import("../common/primitive/exception.zig");
const sessions = @import("sessions.zig");

const Exception = exception_prim.Exception;
const StepResult = sessions.StepResult;

pub fn compactPending(pending: []u8, len: *usize, floor: usize) Exception!void {
    if (floor > len.*) return error.InternalException;
    if (floor > 0) {
        @memmove(pending[0 .. len.* - floor], pending[floor..len.*]);
        len.* -= floor;
    }
}

pub fn compactWindow(pending: []u8, len: *usize, read: *usize, floor: usize) Exception!void {
    try compactPending(pending, len, floor);
    read.* -|= floor;
}

pub fn appendBytes(pending: []u8, len: *usize, input: []const u8, result: *StepResult) Exception!void {
    if (input.len > pending.len - len.*) {
        result.required_capacity = input.len - (pending.len - len.*);
        return error.CapacityException;
    }
    @memcpy(pending[len.*..][0..input.len], input);
    len.* += input.len;
}

pub fn drainBytes(pending: []u8, len: *usize, read: *usize, output: []u8, result: *StepResult) void {
    const available = pending[read.*..len.*];
    const amount = @min(available.len, output.len - result.produced);
    if (amount == 0) return;
    @memcpy(output[result.produced..][0..amount], available[0..amount]);
    result.produced += amount;
    read.* += amount;
    if (read.* == len.*) {
        len.* = 0;
        read.* = 0;
    }
}

pub const Need = enum { enough, stall, truncated };

pub fn Stage(comptime cap: usize) type {
    return struct {
        const Self = @This();

        buf: [cap]u8 = undefined,
        len: usize = 0,
        read: usize = 0,

        pub fn room(self: *const Self) usize {
            return self.buf.len - self.len;
        }

        pub fn available(self: *const Self) []const u8 {
            return self.buf[self.read..self.len];
        }

        pub fn compact(self: *Self) Exception!void {
            try compactWindow(self.buf[0..], &self.len, &self.read, self.read);
        }

        pub fn append(self: *Self, input: []const u8, result: *StepResult) Exception!void {
            try appendBytes(self.buf[0..], &self.len, input, result);
        }

        pub fn drain(self: *Self, output: []u8, result: *StepResult) void {
            drainBytes(self.buf[0..], &self.len, &self.read, output, result);
        }

        pub fn need(self: *const Self, n: usize, end_of_input: bool) Need {
            if (self.len - self.read >= n) return .enough;
            return if (end_of_input) .truncated else .stall;
        }
    };
}

pub const appendStaged = appendBytes;

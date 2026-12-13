const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const model = @import("model.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
const Info = model.Info;
const Options = model.Options;

pub extern "c" fn malloc(size: usize) ?*anyopaque;
pub extern "c" fn realloc(address: ?*anyopaque, size: usize) ?*anyopaque;
pub extern "c" fn free(address: ?*anyopaque) void;

pub fn allocate(size: usize) Exception![*]u8 {
    const pointer = malloc(@max(size, 1)) orelse return error.CapacityException;
    return @ptrCast(pointer);
}

pub fn release(pointer: [*]u8) void {
    free(pointer);
}

pub fn resize(address: ?*anyopaque, size: usize) ?*anyopaque {
    return realloc(address, @max(size, 1));
}

pub const View = struct {
    info: Info,
    supported: bool = true,
};

pub fn Reader(comptime Backend: type) type {
    return struct {
        pub fn inspectCount(archive: []const u8, workspace: *Workspace, limits: Limits, options: *const Options) Exception!u64 {
            _ = workspace;
            _ = options;
            const handle = try Backend.open(archive, limits);
            defer Backend.close(handle);
            const count = try Backend.count(handle, limits);
            if (count > limits.entries) return error.ResourceException;
            return count;
        }

        pub fn inspectOrdinal(archive: []const u8, workspace: *Workspace, limits: Limits, ordinal: u64, options: *const Options) Exception!Info {
            _ = options;
            const handle = try Backend.open(archive, limits);
            defer Backend.close(handle);
            const view = try Backend.locate(handle, ordinal, workspace, limits);
            return view.info;
        }

        pub fn decodeOrdinal(archive: []const u8, workspace: *Workspace, limits: Limits, ordinal: u64, output: []u8, options: Options) Exception!usize {
            options.failure_cause.* = .none;
            const handle = try Backend.open(archive, limits);
            defer Backend.close(handle);
            const view = try Backend.locate(handle, ordinal, workspace, limits);
            if (view.info.encrypted) return error.UnsupportedException;
            if (!view.supported) return error.UnsupportedException;
            if (view.info.is_directory) return 0;
            const size = std.math.cast(usize, view.info.size) orelse return error.ResourceException;
            if (size == 0) return 0;
            if (size > output.len) return error.CapacityException;
            const staging = try allocate(size);
            defer release(staging);
            try Backend.extract(handle, ordinal, staging[0..size]);
            @memcpy(output[0..size], staging[0..size]);
            return size;
        }
    };
}

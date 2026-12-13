const std = @import("std");

const bounds = @import("../../common/primitive/bounds.zig");
const kernel_resource = @import("../../kernel/resource.zig");
const vocabulary = @import("../../kernel/vocabulary.zig");
const resource = @import("../resource.zig");

const Resource = kernel_resource.Resource;
const Workspace = kernel_resource.Workspace;
const Exception = vocabulary.Exception;

pub fn list(head: []const u8, tail: []const []const u8, workspace: *Workspace) Exception![]const []const u8 {
    const parts = try workspace.take([]const u8, 1 + tail.len);
    parts[0] = head;
    for (tail, 0..) |part, index| parts[1 + index] = part;
    return parts;
}

pub fn largest(head: []const u8, tail: []const []const u8) usize {
    var widest = head.len;
    for (tail) |part| {
        if (part.len > widest) widest = part.len;
    }
    return widest;
}

pub fn setBytes(head: []const u8, tail: []const []const u8) Exception!usize {
    var total = head.len;
    for (tail) |part| total = try bounds.addUsize(total, part.len);
    return total;
}

pub fn totalBytes(parts: []const []const u8) Exception!usize {
    var total: usize = 0;
    for (parts) |part| total = try bounds.addUsize(total, part.len);
    return total;
}

pub fn checkOverlap(workspace: *Workspace, sink: ?*Resource, parts: []const []const u8) Exception!void {
    for (parts) |part| {
        if (part.len == 0) continue;
        if (try resource.spanOverlap(@intFromPtr(workspace.bytes.ptr), workspace.bytes.len, @intFromPtr(part.ptr), part.len)) return error.CallException;
        const sink_resource = sink orelse continue;
        switch (sink_resource.kind) {
            .direct_write => |destination| {
                if (try resource.spanOverlap(@intFromPtr(destination.ptr), destination.len, @intFromPtr(part.ptr), part.len)) return error.CallException;
            },
            else => {},
        }
    }
}

pub fn byChunk(set: []const u8, volume_size: u64, workspace: *Workspace) Exception![]const []const u8 {
    const width = std.math.cast(usize, volume_size) orelse return error.ResourceException;
    if (width == 0) return error.CallException;
    const count = if (set.len == 0) 1 else 1 + (set.len - 1) / width;
    const parts = try workspace.take([]const u8, count);
    var at: usize = 0;
    for (0..count) |index| {
        const take = @min(width, set.len - at);
        parts[index] = set[at..][0..take];
        at += take;
    }
    return parts;
}

pub fn byLength(set: []const u8, lengths: []const u64, workspace: *Workspace) Exception![]const []const u8 {
    const parts = try workspace.take([]const u8, lengths.len);
    var at: usize = 0;
    for (lengths, 0..) |len, index| {
        const take = std.math.cast(usize, len) orelse return error.ResourceException;
        if ((bounds.addUsize(at, take) catch return error.InternalException) > set.len) return error.InternalException;
        parts[index] = set[at..][0..take];
        at += take;
    }
    if (at != set.len) return error.InternalException;
    return parts;
}

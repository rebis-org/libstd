const std = @import("std");

pub const Replacement = struct { marker: []const u8, value: []const u8 };

pub fn substitute(comptime template: []const u8, comptime values: []const Replacement) []const u8 {
    const output = comptime blk: {
        var normalized: []const u8 = &.{};
        for (template) |byte| {
            if (byte != '\r') normalized = normalized ++ [1]u8{byte};
        }
        for (values) |replacement| {
            const found = std.mem.find(u8, normalized, replacement.marker) orelse @compileError("template marker is missing.");
            if (std.mem.findPos(u8, normalized, found + replacement.marker.len, replacement.marker) != null) @compileError("template marker must be unique.");
            normalized = normalized[0..found] ++ replacement.value ++ normalized[found + replacement.marker.len ..];
        }
        if (std.mem.find(u8, normalized, "@STDK_") != null) @compileError("template has an unresolved standard-kit marker.");
        break :blk normalized;
    };
    return output;
}

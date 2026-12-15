const std = @import("std");

const envelope = @import("envelope.zig");
const foreign = @import("foreign.zig");

pub const header = renderHeader();
pub const module_map = renderModuleMap();
pub const framework_module_map = renderFrameworkModuleMap();

fn renderHeader() []const u8 {
    comptime {
        var statuses: []const u8 = "#define STDK_ABI_EPOCH UINT32_C(13)\n";
        for (envelope.Status.definitions) |status| {
            statuses = statuses ++ std.fmt.comptimePrint("#define STDK_STATUS_{s} UINT32_C({d})\n", .{ status.name, status.value });
        }
        const layouts = std.fmt.comptimePrint(
            "#define STDK_SIZEOF_ID UINT32_C({d})\n#define STDK_SIZEOF_NODE UINT32_C({d})\n#define STDK_SIZEOF_CALL UINT32_C({d})\n",
            .{ @sizeOf(envelope.Id), @sizeOf(envelope.Node), @sizeOf(envelope.Call) },
        ) ++ std.fmt.comptimePrint(
            "#define STDK_SIZEOF_FOREIGN_VERSION UINT32_C({d})\n#define STDK_SIZEOF_FOREIGN_QUERY UINT32_C({d})\n#define STDK_SIZEOF_FOREIGN_CALL UINT32_C({d})\n",
            .{ @sizeOf(foreign.VersionInfo), @sizeOf(foreign.QueryRequest), @sizeOf(foreign.CallRequest) },
        );
        const assertions = std.fmt.comptimePrint(
            "STDK_STATIC_ASSERT(sizeof(stdk_id) == {d}, \"stdk_id size mismatch: the ABI fixes 16 bytes\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(stdk_call_envelope, operation) == {d}, \"stdk_call operation offset mismatch: the ABI fixes offset 8\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(stdk_node, id) == {d}, \"stdk_node id offset mismatch: the ABI fixes offset 8\");\n",
            .{ @sizeOf(envelope.Id), @offsetOf(envelope.Call, "operation"), @offsetOf(envelope.Node, "id") },
        );
        const call = "STDK_NODISCARD uint32_t stdk_call(stdk_call_envelope* call);";
        return substitute(@embedFile("stdk.h.in"), &.{
            .{ .marker = "@STDK_STATUS@", .value = statuses },
            .{ .marker = "@STDK_LAYOUT@", .value = layouts },
            .{ .marker = "@STDK_ASSERT@", .value = assertions },
            .{ .marker = "@STDK_CALL@", .value = call },
        });
    }
}

fn renderModuleMap() []const u8 {
    return "module StdK {\n  header \"stdk.h\"\n  export *\n}\n";
}

fn renderFrameworkModuleMap() []const u8 {
    return "framework module StdK {\n    header \"stdk.h\"\n    export *\n}\n";
}

const Replacement = struct { marker: []const u8, value: []const u8 };

fn substitute(comptime template: []const u8, comptime values: []const Replacement) []const u8 {
    const output = comptime blk: {
        var normalized: []const u8 = &.{};
        for (template) |byte| {
            if (byte != '\r') normalized = normalized ++ [1]u8{byte};
        }
        for (values) |replacement| {
            const index = std.mem.find(u8, normalized, replacement.marker) orelse @compileError("header template marker is missing.");
            if (std.mem.findPos(u8, normalized, index + replacement.marker.len, replacement.marker) != null) @compileError("header template marker must be unique.");
            normalized = normalized[0..index] ++ replacement.value ++ normalized[index + replacement.marker.len ..];
        }
        if (std.mem.find(u8, normalized, "@STDK_") != null) @compileError("template has an unresolved standard-kit marker.");
        break :blk normalized;
    };
    return output;
}

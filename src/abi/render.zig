const std = @import("std");

const catalog = @import("catalog.zig");
const template = @import("template.zig");
const types = @import("types.zig");

pub const section: []const u8 = render();

fn render() []const u8 {
    comptime {
        @setEvalBranchQuota(1_000_000);
        var typedefs: []const u8 = "";
        for (types.typedefs) |name| {
            typedefs = typedefs ++ "typedef uint32_t " ++ name ++ ";\n";
        }
        var constants: []const u8 = "";
        for (types.groups) |group| {
            for (group.definitions) |definition| {
                constants = constants ++ std.fmt.comptimePrint("#define {s}{s} UINT32_C({d})\n", .{ group.prefix, definition.name, definition.value });
            }
        }
        var formats: []const u8 = "\n";
        for (catalog.formats) |format| {
            formats = formats ++ std.fmt.comptimePrint("#define {s} UINT32_C({d})\n", .{ format.macro, format.value });
        }
        var assertions: []const u8 = "STDK_STATIC_ASSERT(sizeof(uint32_t) == 4, \"the ABI requires a 32-bit uint32_t\");\n" ++
            "STDK_STATIC_ASSERT(sizeof(uint64_t) == 8, \"the ABI requires a 64-bit uint64_t\");\n" ++
            "#if UINTPTR_MAX == " ++ (if (@sizeOf(usize) == 8) "UINT64_MAX" else "UINT32_MAX") ++ "\n";
        for (types.public_types) |entry| {
            assertions = assertions ++ std.fmt.comptimePrint("STDK_STATIC_ASSERT(sizeof({s}) == {d}, \"{s} size mismatch\");\n", .{ entry.c_name, @sizeOf(entry.T), entry.c_name });
            const info = @typeInfo(entry.T).@"struct";
            for (info.field_names) |field_name| {
                assertions = assertions ++ std.fmt.comptimePrint("STDK_STATIC_ASSERT(offsetof({s}, {s}) == {d}, \"{s}.{s} offset mismatch\");\n", .{ entry.c_name, field_name, @offsetOf(entry.T, field_name), entry.c_name, field_name });
            }
        }
        assertions = assertions ++ "#endif\n";
        return template.substitute(@embedFile("stdk.h.in"), &.{
            .{ .marker = "@STDK_ABI_TYPEDEFS@", .value = typedefs },
            .{ .marker = "@STDK_ABI_CONSTANTS@", .value = constants },
            .{ .marker = "@STDK_ABI_FORMATS@", .value = formats },
            .{ .marker = "@STDK_ABI_ASSERTS@", .value = assertions },
        });
    }
}

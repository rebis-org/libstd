const std = @import("std");

const executor = @import("../common/executor.zig");
const envelope = @import("envelope.zig");
const foreign = @import("foreign.zig");

pub const header = renderHeader();
pub const module_map = renderModuleMap();
pub const framework_module_map = renderFrameworkModuleMap();

comptime {
    if (executor.status.ok != envelope.Status.ok) @compileError("the executor status ok drifted from the boundary status.");
    if (executor.status.unsupported != envelope.Status.unsupported) @compileError("the executor status unsupported drifted from the boundary status.");
    if (executor.status.resource_limit != envelope.Status.resource_limit) @compileError("the executor status resource_limit drifted from the boundary status.");
    if (executor.status.internal_failure != envelope.Status.internal_failure) @compileError("the executor status internal_failure drifted from the boundary status.");
}

fn renderHeader() []const u8 {
    comptime {
        var statuses: []const u8 = std.fmt.comptimePrint("#define STDK_ABI_EPOCH UINT32_C({d})\n", .{envelope.abi_epoch});
        for (envelope.Status.definitions) |status| {
            statuses = statuses ++ std.fmt.comptimePrint("#define STDK_STATUS_{s} UINT32_C({d})\n", .{ status.name, status.value });
        }
        const providers = std.fmt.comptimePrint(
            "#define STDK_PROVIDER_ONPREM UINT32_C({d})\n" ++
                "#define STDK_PROVIDER_OFFPREM UINT32_C({d})\n" ++
                "#define STDK_PROVIDER_VENDOR UINT32_C({d})\n" ++
                "#define STDK_PROVIDER_SYSTEM UINT32_C({d})\n",
            .{ envelope.provider.onprem, envelope.provider.offprem, envelope.provider.vendor, envelope.provider.system },
        );
        const completion = std.fmt.comptimePrint(
            "#define STDK_COMPLETION_IN_PROGRESS UINT32_C({d})\n" ++
                "#define STDK_COMPLETION_DONE UINT32_C({d})\n" ++
                "#define STDK_COMPLETION_CANCELLING UINT32_C({d})\n" ++
                "#define STDK_COMPLETION_PENDING UINT32_C({d})\n",
            .{ envelope.Completion.in_progress, envelope.Completion.done, envelope.Completion.cancelling, envelope.Completion.pending },
        );
        const foreign_definitions = std.fmt.comptimePrint(
            "#define STDK_FOREIGN_ABI_VERSION UINT32_C({d})\n" ++
                "#define STDK_FOREIGN_DESCRIPTOR_VERSION UINT32_C({d})\n" ++
                "#define STDK_FOREIGN_QUERY_LIBRARIES UINT32_C({d})\n" ++
                "#define STDK_FOREIGN_QUERY_FUNCTIONS UINT32_C({d})\n" ++
                "#define STDK_FOREIGN_QUERY_LAYOUTS UINT32_C({d})\n" ++
                "#define STDK_FOREIGN_QUERY_ENUMS UINT32_C({d})\n" ++
                "#define STDK_FOREIGN_QUERY_CONSTANTS UINT32_C({d})\n" ++
                "#define STDK_FOREIGN_QUERY_UNSUPPORTED UINT32_C({d})\n",
            .{
                foreign.abi_version,
                foreign.descriptor_version,
                foreign.query_libraries,
                foreign.query_functions,
                foreign.query_layouts,
                foreign.query_enums,
                foreign.query_constants,
                foreign.query_unsupported,
            },
        );
        const layouts = std.fmt.comptimePrint(
            "#define STDK_SIZEOF_ID UINT32_C({d})\n#define STDK_SIZEOF_NODE UINT32_C({d})\n#define STDK_SIZEOF_CALL UINT32_C({d})\n",
            .{ @sizeOf(envelope.Id), @sizeOf(envelope.Node), @sizeOf(envelope.Call) },
        ) ++ std.fmt.comptimePrint(
            "#define STDK_SIZEOF_FOREIGN_VERSION UINT32_C({d})\n#define STDK_SIZEOF_FOREIGN_QUERY UINT32_C({d})\n#define STDK_SIZEOF_FOREIGN_CALL UINT32_C({d})\n",
            .{ @sizeOf(foreign.VersionInfo), @sizeOf(foreign.QueryRequest), @sizeOf(foreign.CallRequest) },
        ) ++ std.fmt.comptimePrint(
            "#define STDK_SIZEOF_COMPLETION UINT32_C({d})\n#define STDK_SIZEOF_SUBMISSION UINT32_C({d})\n#define STDK_SIZEOF_TASK UINT32_C({d})\n#define STDK_SIZEOF_EXECUTOR_VTABLE UINT32_C({d})\n#define STDK_SIZEOF_EXECUTOR UINT32_C({d})\n",
            .{ @sizeOf(envelope.Completion), @sizeOf(envelope.Submission), @sizeOf(executor.Task), @sizeOf(executor.Vtable), @sizeOf(executor.Executor) },
        );
        const assertions = std.fmt.comptimePrint(
            "STDK_STATIC_ASSERT(sizeof(stdk_id) == {d}, \"stdk_id size mismatch: the ABI fixes 16 bytes\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(stdk_call_envelope, operation) == {d}, \"stdk_call operation offset mismatch: the ABI fixes offset 8\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(stdk_node, id) == {d}, \"stdk_node id offset mismatch: the ABI fixes offset 8\");\n",
            .{ @sizeOf(envelope.Id), @offsetOf(envelope.Call, "operation"), @offsetOf(envelope.Node, "id") },
        );
        const execution_assertions = std.fmt.comptimePrint(
            "STDK_STATIC_ASSERT(sizeof(struct stdk_completion) == {d}, \"stdk_completion size mismatch: the ABI fixes 16 bytes\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(struct stdk_completion, state) == {d}, \"stdk_completion state offset mismatch: the ABI fixes offset 4\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(struct stdk_completion, status) == {d}, \"stdk_completion status offset mismatch: the ABI fixes offset 8\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(struct stdk_completion, reserved) == {d}, \"stdk_completion reserved offset mismatch: the ABI fixes offset 12\");\n" ++
                "STDK_STATIC_ASSERT(sizeof(struct stdk_submission) == {d}, \"stdk_submission size mismatch: the ABI fixes two pointers\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(struct stdk_submission, call) == {d}, \"stdk_submission call offset mismatch: the ABI fixes offset 0\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(struct stdk_submission, completion) == {d}, \"stdk_submission completion offset mismatch: the ABI fixes the second pointer\");\n" ++
                "STDK_STATIC_ASSERT(sizeof(struct stdk_task) == {d}, \"stdk_task size mismatch: the ABI fixes two pointers\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(struct stdk_task, context) == {d}, \"stdk_task context offset mismatch: the ABI fixes offset 0\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(struct stdk_task, invoke) == {d}, \"stdk_task invoke offset mismatch: the ABI fixes the second pointer\");\n" ++
                "STDK_STATIC_ASSERT(sizeof(struct stdk_executor_vtable) == {d}, \"stdk_executor_vtable size mismatch: the ABI fixes 8 bytes\");\n" ++
                "STDK_STATIC_ASSERT(sizeof(struct stdk_executor) == {d}, \"stdk_executor size mismatch: the ABI fixes two pointers\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(struct stdk_executor, ptr) == {d}, \"stdk_executor ptr offset mismatch: the ABI fixes offset 0\");\n" ++
                "STDK_STATIC_ASSERT(offsetof(struct stdk_executor, vtable) == {d}, \"stdk_executor vtable offset mismatch: the ABI fixes the second pointer\");\n",
            .{
                @sizeOf(envelope.Completion),
                @offsetOf(envelope.Completion, "state"),
                @offsetOf(envelope.Completion, "status"),
                @offsetOf(envelope.Completion, "reserved"),
                @sizeOf(envelope.Submission),
                @offsetOf(envelope.Submission, "call"),
                @offsetOf(envelope.Submission, "completion"),
                @sizeOf(executor.Task),
                @offsetOf(executor.Task, "context"),
                @offsetOf(executor.Task, "invoke"),
                @sizeOf(executor.Vtable),
                @sizeOf(executor.Executor),
                @offsetOf(executor.Executor, "ptr"),
                @offsetOf(executor.Executor, "vtable"),
            },
        );
        const call = "STDK_NODISCARD uint32_t stdk_call(stdk_call_envelope* call);";
        return substitute(@embedFile("stdk.h.in"), &.{
            .{ .marker = "@STDK_STATUS@", .value = statuses },
            .{ .marker = "@STDK_LAYOUT@", .value = layouts },
            .{ .marker = "@STDK_ASSERT@", .value = assertions },
            .{ .marker = "@STDK_CALL@", .value = call },
            .{ .marker = "@STDK_COMPLETION@", .value = completion },
            .{ .marker = "@STDK_PROVIDER@", .value = providers },
            .{ .marker = "@STDK_FOREIGN@", .value = foreign_definitions },
            .{ .marker = "@STDK_EXECUTION_ASSERT@", .value = execution_assertions },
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

const shared = @import("../common/executor.zig");
const envelope = @import("../kernel/envelope.zig");

pub const Executor = shared.Executor;
pub const Task = shared.Task;
pub const Vtable = shared.Vtable;
pub const inline_executor = shared.inline_executor;
pub const status = shared.status;

comptime {
    if (shared.status.ok != envelope.Status.ok) @compileError("common executor status.ok drifted from the kernel vocabulary.");
    if (shared.status.unsupported != envelope.Status.unsupported) @compileError("common executor status.unsupported drifted from the kernel vocabulary.");
    if (shared.status.resource_limit != envelope.Status.resource_limit) @compileError("common executor status.resource_limit drifted from the kernel vocabulary.");
}

const std = @import("std");

pub const status = struct {
    pub const ok: u32 = 0;
    pub const unsupported: u32 = 2;
    pub const resource_limit: u32 = 7;
    pub const internal_failure: u32 = 8;
};

pub const Task = extern struct {
    context: *anyopaque,
    invoke: *const fn (context: *anyopaque) callconv(.c) u32,
};

pub const Vtable = extern struct {
    run: *const fn (ptr: *anyopaque, task: Task) callconv(.c) u32,
};

pub const Executor = extern struct {
    ptr: *anyopaque,
    vtable: *const Vtable,

    pub inline fn run(self: Executor, task: Task) u32 {
        return self.vtable.run(self.ptr, task);
    }
};

const inline_state: u8 = 0;

fn inlineRun(_: *anyopaque, task: Task) callconv(.c) u32 {
    return task.invoke(task.context);
}

const inline_vtable: Vtable = .{ .run = inlineRun };

pub const inline_executor: Executor = .{
    .ptr = @constCast(@as(*const u8, &inline_state)),
    .vtable = &inline_vtable,
};

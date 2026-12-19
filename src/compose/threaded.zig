const builtin = @import("builtin");
const std = @import("std");

const executor_prim = @import("../common/executor.zig");
const lanes_prim = @import("../common/lanes.zig");

const Executor = executor_prim.Executor;
const Task = executor_prim.Task;
const status = executor_prim.status;
const Join = lanes_prim.Join;

pub const unsupported_os_tags = [_]std.Target.Os.Tag{ .ios, .tvos, .visionos, .watchos };

pub const supported = for (unsupported_os_tags) |tag| {
    if (tag == builtin.os.tag) break false;
} else true;

pub const Threaded = struct {
    const Self = @This();

    io_instance: if (supported) std.Io.Threaded else void,
    group: std.Io.Group = .init,
    active: std.atomic.Value(u32) = .init(0),
    lanes: u8,

    pub fn init(allocator: std.mem.Allocator, lanes: u8) error{CallException}!Self {
        if (!supported) @compileError("the threaded executor does not build for this target.");
        if (builtin.single_threaded) return error.CallException;
        if (lanes == 0 or lanes > lanes_prim.max_lanes) return error.CallException;
        return .{
            .io_instance = std.Io.Threaded.init(allocator, .{
                .async_limit = .nothing,
                .concurrent_limit = .unlimited,
            }),
            .lanes = lanes,
        };
    }

    pub fn deinit(self: *Self) void {
        self.io_instance.deinit();
    }

    pub fn handle(self: *Self) Executor {
        return .{ .ptr = self, .vtable = &executor_vtable };
    }

    pub fn join(self: *Self) Join {
        return .{ .context = self, .wait = waitAll };
    }

    const executor_vtable: executor_prim.Vtable = .{ .run = submit };

    fn submit(ptr: *anyopaque, task: Task) callconv(.c) u32 {
        const self: *Self = @ptrCast(@alignCast(ptr));
        if (self.active.fetchAdd(1, .acq_rel) >= @as(u32, self.lanes)) {
            _ = self.active.fetchSub(1, .acq_rel);
            return status.resource_limit;
        }
        self.group.concurrent(self.io_instance.io(), runTask, .{ self, task }) catch {
            _ = self.active.fetchSub(1, .acq_rel);
            return status.resource_limit;
        };
        return status.ok;
    }

    fn runTask(self: *Self, task: Task) std.Io.Cancelable!void {
        defer _ = self.active.fetchSub(1, .acq_rel);
        _ = task.invoke(task.context);
    }

    fn waitAll(ptr: *anyopaque) callconv(.c) u32 {
        const self: *Self = @ptrCast(@alignCast(ptr));
        self.group.await(self.io_instance.io()) catch return status.internal_failure;
        return status.ok;
    }
};

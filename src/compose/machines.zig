const std = @import("std");

const Exception = @import("../common/primitive/exception.zig").Exception;

pub const StepStatus = enum { running, done, failed };

pub fn MachineFor(comptime Event: type, comptime Action: type) type {
    return struct {
        state: *anyopaque,
        ops: *const Ops,
        failed: bool = false,
        destroyed: bool = false,

        pub const Ops = struct {
            step: *const fn (state: *anyopaque, event: Event, actions: []Action) Exception!StepStatus,
            destroy: *const fn (state: *anyopaque) void,
        };

        pub const StepResult = struct {
            status: StepStatus,
            actions: []Action,
        };

        pub fn step(self: *@This(), event: Event, actions: []Action) Exception!StepResult {
            if (self.failed or self.destroyed) return error.CallException;
            const status = self.ops.step(self.state, event, actions) catch |err| {
                self.failed = true;
                return err;
            };
            if (status == .failed) {
                self.failed = true;
                return .{ .status = .failed, .actions = actions };
            }
            return .{ .status = status, .actions = actions };
        }

        pub fn markFailed(self: *@This()) void {
            self.failed = true;
        }

        pub fn destroy(self: *@This()) void {
            if (self.destroyed) return;
            self.ops.destroy(self.state);
            self.destroyed = true;
        }
    };
}

const abi = @import("../kernel/envelope.zig");
const kernel_resource = @import("../kernel/resource.zig");
const vocabulary = @import("../kernel/vocabulary.zig");
const execution = @import("plan.zig");

const Call = abi.Call;
const Node = abi.Node;
const Limits = kernel_resource.Limits;
const Resource = kernel_resource.Resource;
const Workspace = kernel_resource.Workspace;
const Exception = vocabulary.Exception;

pub const Invocation = struct {
    plan: execution.ExecutionPlan,
    source: *Resource,
    sink: ?*Resource,
    call: *Call,
    response: *Node,
    temporaries: Temporaries = .{},
};

pub const Hook = *const fn (*Invocation) Exception!void;

pub const Temporaries = struct {
    pub const capacity = 8;

    const Slot = struct {
        state: *anyopaque,
        release: *const fn (state: *anyopaque) void,
    };

    slots: [capacity]Slot = undefined,
    len: usize = 0,

    pub fn register(self: *Temporaries, state: *anyopaque, comptime release: fn (state: *anyopaque) void) Exception!void {
        if (self.len == capacity) return error.CapacityException;
        self.slots[self.len] = .{ .state = state, .release = release };
        self.len += 1;
    }

    pub fn releaseAll(self: *Temporaries) void {
        while (self.len != 0) {
            self.len -= 1;
            const slot = self.slots[self.len];
            slot.release(slot.state);
        }
    }
};

pub const Core = struct {
    invocation: *Invocation,
    workspace: *Workspace,

    pub fn requestNode(self: Core) ?*Node {
        return self.invocation.call.request;
    }

    pub fn call(self: Core) *Call {
        return self.invocation.call;
    }

    pub fn plan(self: Core) *const execution.ExecutionPlan {
        return &self.invocation.plan;
    }

    pub fn provider(self: Core) @import("seam").Provider {
        return self.invocation.plan.provider;
    }

    pub fn limits(self: Core) Limits {
        return self.invocation.plan.limits;
    }

    pub fn source(self: Core) *Resource {
        return self.invocation.source;
    }

    pub fn sink(self: Core) ?*Resource {
        return self.invocation.sink;
    }

    pub fn response(self: Core) *Node {
        return self.invocation.response;
    }

    pub fn sizing(self: Core) vocabulary.SizingMode {
        return self.invocation.plan.sizing;
    }

    pub fn commit(self: Core) vocabulary.CommitMode {
        return self.invocation.plan.commit;
    }

    pub fn commandMask(self: Core) u32 {
        return self.invocation.plan.command_mask;
    }
};

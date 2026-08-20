const seam = @import("seam");

const abi = @import("../../kernel/envelope.zig");
const resource = @import("../../kernel/resource.zig");
const vocabulary = @import("../../kernel/vocabulary.zig");
const invocation_mod = @import("../invocation.zig");
const execution = @import("../plan.zig");

const Provider = seam.Provider;
const Node = abi.Node;
const Limits = resource.Limits;
const Resource = resource.Resource;
const Workspace = resource.Workspace;
const Exception = vocabulary.Exception;

pub const Run = struct {
    core: invocation_mod.Core,

    pub fn requestNode(self: Run) ?*Node {
        return self.core.requestNode();
    }

    pub fn call(self: Run) *abi.Call {
        return self.core.call();
    }

    pub fn plan(self: Run) *const execution.ExecutionPlan {
        return self.core.plan();
    }

    pub fn provider(self: Run) Provider {
        return self.core.provider();
    }

    pub fn limits(self: Run) Limits {
        return self.core.limits();
    }

    pub fn source(self: Run) *Resource {
        return self.core.source();
    }

    pub fn sink(self: Run) ?*Resource {
        return self.core.sink();
    }

    pub fn response(self: Run) *Node {
        return self.core.response();
    }

    pub fn sizing(self: Run) vocabulary.SizingMode {
        return self.core.sizing();
    }

    pub fn commit(self: Run) vocabulary.CommitMode {
        return self.core.commit();
    }

    pub fn commandMask(self: Run) u32 {
        return self.core.commandMask();
    }

    pub fn workspace(self: Run) *Workspace {
        return self.core.workspace;
    }
};

pub const Hook = fn (*Run) Exception!void;

pub fn requireReplay(running: *const Run, comptime revertible: bool) Exception!void {
    const sizing = running.sizing();
    if (sizing != .measured and sizing != .bounded) return error.UnsupportedException;
    const expected: vocabulary.CommitMode = if (revertible) .revertible else .irreversible;
    if (running.commit() != expected) return error.UnsupportedException;
    const source = running.source();
    if (!source.hasCapability(resource.capability_bit_read) or !source.hasCapability(resource.capability_bit_replay)) {
        return error.UnsupportedException;
    }
}

pub fn serve(invocation: *invocation_mod.Invocation, comptime hook: Hook) Exception!void {
    const call = invocation.call;
    var workspace = try Workspace.initTracked(call.workspace, call.workspace_capacity, &invocation.plan.workspace_required);
    var running = Run{ .core = .{ .invocation = invocation, .workspace = &workspace } };
    return hook(&running);
}

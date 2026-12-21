const resource = @import("../../kernel/resource.zig");
const vocabulary = @import("../../kernel/vocabulary.zig");
const invocation_mod = @import("../invocation.zig");

const Workspace = resource.Workspace;
const Exception = vocabulary.Exception;
pub const Run = invocation_mod.Core;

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
    var running = Run{ .invocation = invocation, .workspace_state = &workspace };
    return hook(&running);
}

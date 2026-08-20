const components = @import("components");

const abi = @import("../kernel/envelope.zig");
const vocabulary = @import("../kernel/vocabulary.zig");
const archive = @import("archive.zig");
const invocation = @import("invocation.zig");
const plan = @import("plan.zig");
const primitives = @import("primitives.zig");
const transform = @import("transform.zig");

const Id = abi.Id;
const Exception = vocabulary.Exception;
const Hook = invocation.Hook;

pub fn dispatchToProfileHook(profile_id: Id, running: *invocation.Invocation) Exception!void {
    const tag = plan.profileTagForId(profile_id) orelse return error.UnsupportedException;
    const hook = transform.hookFor(tag) orelse
        archive.hookFor(tag) orelse
        primitives.hookFor(tag) orelse
        return error.UnsupportedException;
    return hook(running);
}

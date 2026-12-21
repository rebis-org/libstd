const seam = @import("seam");

const crypto = @import("../../common/primitive/crypto.zig");
const abi = @import("../../kernel/envelope.zig");
const kernel_resource = @import("../../kernel/resource.zig");
const vocabulary = @import("../../kernel/vocabulary.zig");
const invocation = @import("../invocation.zig");
const execution = @import("../plan.zig");
const request = @import("request.zig");

const Provider = seam.Provider;
const Node = abi.Node;
const Limits = kernel_resource.Limits;
const Resource = kernel_resource.Resource;
const Exception = vocabulary.Exception;

pub const Capabilities = struct {
    credential_component: ?[]const u8 = null,
    materialization: execution.SourceSizing = .size_or_budget,
    manifest: bool = false,
    init_view: bool = false,
    volume: bool = false,
    encode_sized: bool = false,
};

pub const Run = struct {
    core: invocation.Core,
    credentials: ?request.Credentials = null,
    cause: crypto.FailureCause = .none,

    pub fn requestNode(self: Run) ?*Node {
        return self.core.requestNode();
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
};

pub const Extent = struct { total: u64, count: usize };

fn entryCount(run: Run) usize {
    return request.count(run.requestNode(), "entry");
}

pub fn collect(comptime E: type, comptime fill: anytype, run: *Run) Exception![]const E {
    const list = try run.core.workspace_state.take(E, entryCount(run.*));
    var index: usize = 0;
    var cursor = run.requestNode();
    while (cursor) |node| : (cursor = node.next) {
        if (!request.matches(node, "entry")) continue;
        try fill(&list[index], node, run);
        index += 1;
    }
    return list;
}

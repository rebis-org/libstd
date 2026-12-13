const std = @import("std");

const components = @import("components");
const seam = @import("seam");
const contract = @import("interface").contract;

const availability = @import("../kernel/availability.zig");
const kernel_catalog = @import("../kernel/catalog.zig");
const abi = @import("../kernel/envelope.zig");
const node_graph = @import("../kernel/node.zig");
const kernel_resource = @import("../kernel/resource.zig");
const vocabulary = @import("../kernel/vocabulary.zig");

const CommandPolicy = kernel_catalog.CommandPolicy;
const Call = abi.Call;
const Id = abi.Id;
const Node = abi.Node;
const Limits = kernel_resource.Limits;
const CommitMode = vocabulary.CommitMode;
const Exception = vocabulary.Exception;
const command_mask_read = vocabulary.command_mask_read;
const command_mask_write = vocabulary.command_mask_write;
const ids = vocabulary.ids;

pub fn toContractId(id: Id) contract.Id {
    return .{ .low = id.low, .high = id.high };
}

pub fn profileTagForId(id: Id) ?components.ProfileTag {
    const descriptor = kernel_catalog.findById(toContractId(id)) orelse return null;
    return components.tagForName(descriptor.name);
}

const all_capabilities = vocabulary.resource_capability_bit_read | vocabulary.resource_capability_bit_write | vocabulary.resource_capability_bit_size | vocabulary.resource_capability_bit_replay | vocabulary.resource_capability_bit_seek | vocabulary.resource_capability_bit_range;
const replay_capabilities = vocabulary.resource_capability_bit_read | vocabulary.resource_capability_bit_replay;
const archive_capabilities = all_capabilities & ~(vocabulary.resource_capability_bit_seek | vocabulary.resource_capability_bit_range);

fn io(direction: u32, capabilities: u32, sizing: vocabulary.SizingMode, read_commit: CommitMode, write_commit: CommitMode) CommandPolicy {
    return .{
        .capabilities = capabilities,
        .sizing = sizing,
        .commit = if (direction == command_mask_read) read_commit else write_commit,
    };
}

const fixture_io = io(command_mask_read, all_capabilities, .metadata_exact, .irreversible, .irreversible);

pub fn commandPolicyFor(id: Id, direction: u32) ?CommandPolicy {
    if (direction != command_mask_read and direction != command_mask_write) return null;
    if (vocabulary.eql(id, ids.test_echo)) return fixture_io;
    if (vocabulary.eql(id, ids.test_read)) return if (direction == command_mask_read) fixture_io else null;
    const descriptor = kernel_catalog.findById(toContractId(id)) orelse return null;
    if (descriptor.sizing == .metadata_exact) return io(direction, archive_capabilities, .metadata_exact, .irreversible, .revertible);
    const commit: CommitMode = if (descriptor.commit == .revertible) .revertible else .irreversible;
    return io(direction, replay_capabilities, .measured, commit, commit);
}

pub const SourceSizing = enum { budget, require_size, size_or_budget, replay };

pub const ExecutionPlan = struct {
    profile_id: Id,
    policy: CommandPolicy,
    sizing: vocabulary.SizingMode,
    commit: CommitMode,
    command_mask: u32,
    limits: Limits,
    capabilities: u32,
    provider: seam.Provider = seam.default_provider,
    source_strategy: SourceSizing,
    workspace_plan: kernel_resource.WorkspacePlan,
    workspace_required: usize = 0,
    workspace_available: usize = 0,
};

pub const Resolution = struct {
    plan: ExecutionPlan,
    profile_id: Id,
    direction: u32,
    is_query: bool,
    source_node: *Node,
    sink_node: ?*Node,
};

fn nodeId(node: *Node) Id {
    return .{ .low = node.value_low, .high = node.value_high };
}

fn requireParameter(first: ?*Node, id: Id) Exception!*Node {
    return node_graph.findParameter(first, id) orelse error.CallException;
}

fn protocolParam(request: ?*Node, comptime field: u32) ?*Node {
    return node_graph.findSelector(request, vocabulary.parameter_family_protocol, field);
}

fn parseCapabilities(node: ?*Node) u32 {
    const present = node orelse return 0;
    return @truncate(present.value_low);
}

pub fn parseSizingMode(node: ?*Node, default: vocabulary.SizingMode) Exception!vocabulary.SizingMode {
    const present = node orelse return default;
    return switch (present.value_low) {
        0 => .unavailable,
        1 => .metadata_exact,
        2 => .measured,
        3 => .materialization,
        else => error.CallException,
    };
}

pub fn parseCommitMode(node: ?*Node, default: CommitMode) Exception!CommitMode {
    const present = node orelse return default;
    return switch (present.value_low) {
        0 => .irreversible,
        1 => .revertible,
        else => error.CallException,
    };
}

pub fn parseProvider(profile: Id, node: ?*Node) Exception!seam.Provider {
    const present = node orelse return availability.defaultProvider(profile);
    const provider = availability.providerForWire(present.value_low) orelse return error.CallException;
    if (!seam.isServed(provider)) return error.UnsupportedException;
    return provider;
}

fn queryDirection(request: ?*Node) Exception!u32 {
    const direction = vocabulary.commandMaskForId(nodeId(try requireParameter(request, ids.target_command)));
    if (direction != command_mask_read and direction != command_mask_write) return error.CallException;
    return direction;
}

fn sourceStrategy(policy: CommandPolicy) SourceSizing {
    return switch (policy.sizing) {
        .metadata_exact => .require_size,
        else => if (policy.sizing == .materialization or policy.sizing == .unavailable) .budget else .replay,
    };
}

const volumes_selector = kernel_catalog.parameter("tar", "archive_volumes");
const volume_size_selector = kernel_catalog.parameter("tar", "archive_volume_size");

pub fn resolve(envelope: *Call) Exception!Resolution {
    const command_mask = vocabulary.commandMaskForId(envelope.operation);
    if (command_mask == 0) return error.UnsupportedException;
    const profile_id = nodeId(try requireParameter(envelope.request, ids.profile));
    const profile = kernel_catalog.descriptorFor(profile_id) orelse return error.UnsupportedException;
    if (profile.kind != .profile or (profile.command_mask & command_mask) == 0) return error.UnsupportedException;
    if (profileTagForId(profile_id) == null) return error.UnsupportedException;
    const is_query = vocabulary.eql(envelope.operation, ids.query);
    const direction = if (is_query) try queryDirection(envelope.request) else command_mask;
    const policy = commandPolicyFor(profile_id, direction) orelse return error.UnsupportedException;
    if (node_graph.findSelector(envelope.request, volumes_selector.family, volumes_selector.ordinal) != null and
        ((direction & command_mask_read) == 0 or (profile.volumes & command_mask_read) == 0))
        return error.UnsupportedException;
    if (node_graph.findSelector(envelope.request, volume_size_selector.family, volume_size_selector.ordinal) != null and
        ((direction & command_mask_write) == 0 or (profile.volumes & command_mask_write) == 0))
        return error.UnsupportedException;
    const sizing = try parseSizingMode(
        protocolParam(envelope.request, vocabulary.protocol_parameter.sizing_mode),
        policy.sizing,
    );
    const commit = try parseCommitMode(
        protocolParam(envelope.request, vocabulary.protocol_parameter.commit_mode),
        policy.commit,
    );
    const tag = profileTagForId(profile_id).?;
    if (tag != .test_echo and tag != .test_read and (sizing != policy.sizing or commit != policy.commit)) return error.UnsupportedException;
    const effective_sizing = if (node_graph.findParameter(envelope.request, ids.size_bound) == null) sizing else bounded: {
        if (policy.sizing != .measured or direction != command_mask_write) return error.UnsupportedException;
        break :bounded vocabulary.SizingMode.bounded;
    };
    const limits = Limits.fromScalar(node_graph.parseU64(protocolParam(
        envelope.request,
        vocabulary.protocol_parameter.resource_limit,
    )));
    const capabilities = parseCapabilities(protocolParam(
        envelope.request,
        vocabulary.protocol_parameter.resource_capabilities,
    ));
    const source_node = try requireParameter(envelope.request, ids.source);
    const sink_node = if (is_query) null else try requireParameter(envelope.request, ids.sink);
    const provider = try parseProvider(profile_id, protocolParam(
        envelope.request,
        vocabulary.protocol_parameter.provider,
    ));
    const plan = ExecutionPlan{
        .profile_id = profile_id,
        .policy = policy,
        .sizing = effective_sizing,
        .commit = commit,
        .command_mask = direction,
        .limits = limits,
        .capabilities = capabilities,
        .provider = provider,
        .source_strategy = sourceStrategy(policy),
        .workspace_plan = kernel_resource.WorkspacePlan.init(envelope.workspace),
        .workspace_available = std.math.cast(usize, envelope.workspace_capacity) orelse std.math.maxInt(usize),
    };
    try availability.requireAvailable(plan.provider, .{
        .profile = profile_id,
        .operation = envelope.operation,
        .direction = direction,
    });
    return .{
        .plan = plan,
        .profile_id = profile_id,
        .direction = direction,
        .is_query = is_query,
        .source_node = source_node,
        .sink_node = sink_node,
    };
}

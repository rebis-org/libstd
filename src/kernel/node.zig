const catalog = @import("catalog.zig");
const envelope = @import("envelope.zig");
const vocabulary = @import("vocabulary.zig");

const Id = envelope.Id;
const Node = envelope.Node;
const Exception = vocabulary.Exception;

const max_graph_depth = 32;
const max_node_count = 1024;
const max_response_node_count = 1 << 20;

const key_words = (catalog.node_key_count + 63) / 64;

const Seen = struct {
    bits: [key_words]u64 = @splat(0),

    fn add(self: *Seen, key: usize) bool {
        const mask = @as(u64, 1) << @intCast(key % 64);
        const word = &self.bits[key / 64];
        const present = word.* & mask != 0;
        word.* |= mask;
        return present;
    }
};

const Traversal = struct {
    direction: vocabulary.Direction,
    command_mask: u32,
    count: usize = 0,
    max_count: usize,
};

const Frame = struct {
    cursor: ?*Node,
    seen: Seen = .{},
};

fn siblingCycle(first: ?*Node) bool {
    var slow = first;
    var fast = first;
    while (fast) |node| {
        const next = node.next orelse return false;
        const next_next = next.next orelse return false;
        slow = slow.?.next;
        fast = next_next;
        if (slow == fast) return true;
    }
    return false;
}

pub fn validateGraph(siblings: ?*Node, direction: vocabulary.Direction, command_mask: u32) Exception!void {
    if (siblingCycle(siblings)) return error.CallException;
    const max_count: usize = if (direction == .out) max_response_node_count else max_node_count;
    var traversal = Traversal{
        .direction = direction,
        .command_mask = command_mask,
        .max_count = max_count,
    };
    var ancestors: [max_graph_depth + 1]?*Node = @splat(null);
    var frames: [max_graph_depth + 1]Frame = undefined;
    var depth: usize = 0;
    frames[0] = .{ .cursor = siblings };

    while (true) {
        const frame = &frames[depth];
        const node = frame.cursor orelse {
            if (depth == 0) return;
            depth -= 1;
            continue;
        };
        frame.cursor = node.next;

        if (traversal.count == traversal.max_count) return error.ResourceException;
        traversal.count += 1;
        if (!node.isValid()) return error.CallException;
        for (ancestors[0..depth]) |ancestor| {
            if (ancestor == node) return error.CallException;
        }

        var representation: vocabulary.Representation = undefined;
        if (node.id.eql(vocabulary.ids.parameter)) {
            const selector = vocabulary.selectorOf(node.value_high);
            const facts = try validateParameter(node, &traversal, selector, &frame.seen);
            representation = facts.representation;
        } else {
            const index = catalog.descriptorIndex(node.id) orelse {
                if ((node.flags & envelope.node_flag_optional) == 0) return error.UnsupportedException;
                continue;
            };
            const entry = &catalog.sorted_descriptors[index];
            switch (entry.kind) {
                .parameter => {
                    if (!isDirectionAccepted(entry.direction, traversal.direction)) return error.UnsupportedException;
                    if (traversal.direction == .in and (entry.command_mask & traversal.command_mask) == 0) return error.UnsupportedException;
                },
                .diagnostic => {
                    if (traversal.direction != .out) return error.UnsupportedException;
                },
                else => return error.UnsupportedException,
            }
            try validateRepresentation(node, entry.representation, false);
            const duplicate = frame.seen.add(index);
            if (entry.cardinality == .singleton and duplicate) return error.CallException;
            representation = entry.representation;
        }

        if (representation == .node_chain) {
            if (siblingCycle(node.child)) return error.CallException;
            if (depth == max_graph_depth) return error.ResourceException;
            ancestors[depth] = node;
            depth += 1;
            frames[depth] = .{ .cursor = node.child };
        }
    }
}

const ParameterFacts = struct {
    representation: vocabulary.Representation,
    slot: usize,
};

fn validateParameter(node: *Node, traversal: *const Traversal, selector: vocabulary.Selector, seen: *Seen) Exception!ParameterFacts {
    if (!vocabulary.isSelectorValid(selector)) return error.CallException;
    const slot = catalog.selectorSlot(selector.family, selector.ordinal) orelse return error.UnsupportedException;
    if (!isDirectionAccepted(vocabulary.directionOf(selector), traversal.direction)) return error.UnsupportedException;
    if (traversal.direction == .in and (selector.flags & traversal.command_mask) == 0) return error.UnsupportedException;
    const representation = vocabulary.representationOf(selector);
    try validateRepresentation(node, representation, true);
    const duplicate = seen.add(catalog.sorted_descriptors.len + slot);
    if (vocabulary.cardinalityOf(selector) == .singleton and duplicate) return error.CallException;
    return .{ .representation = representation, .slot = slot };
}

fn isDirectionAccepted(declared: vocabulary.Direction, used: vocabulary.Direction) bool {
    return switch (used) {
        .in => declared == .in or declared == .in_out,
        .out => declared == .out or declared == .in_out,
        else => false,
    };
}

fn validateRepresentation(node: *Node, representation: vocabulary.Representation, allow_value_high: bool) Exception!void {
    switch (representation) {
        .scalar_words => {
            if (node.bytes != null or node.byte_capacity != 0 or node.byte_length != 0 or node.child != null) return error.CallException;
        },
        .node_chain => {
            if (node.bytes != null or node.byte_capacity != 0 or node.byte_length != 0) return error.CallException;
        },
        .bytes => {
            if (node.child != null or node.byte_length > node.byte_capacity) return error.CallException;
            if ((node.flags & envelope.node_flag_callback_resource) != 0) {
                if (node.bytes != null or node.byte_capacity != 0) return error.CallException;
            } else {
                if (node.value_low != 0 or (!allow_value_high and node.value_high != 0) or (node.byte_capacity != 0 and node.bytes == null)) return error.CallException;
            }
        },
        .none => {
            if (node.bytes != null or node.byte_capacity != 0 or node.byte_length != 0 or node.child != null or node.value_low != 0 or node.value_high != 0) return error.CallException;
        },
    }
}

pub fn findParameter(siblings: ?*Node, id: Id) ?*Node {
    var cursor = siblings;
    while (cursor) |node| : (cursor = node.next) {
        if (node.id.eql(id)) return node;
    }
    return null;
}

pub fn findSelector(siblings: ?*Node, family: u16, ordinal: u32) ?*Node {
    var cursor = siblings;
    while (cursor) |node| : (cursor = node.next) {
        if (!node.id.eql(vocabulary.ids.parameter)) continue;
        const selector = vocabulary.selectorOf(node.value_high);
        if (selector.family == family and selector.ordinal == ordinal) return node;
    }
    return null;
}

pub fn findChild(parent: *Node, id: Id) Exception!?*Node {
    var match: ?*Node = null;
    var cursor = parent.child;
    while (cursor) |node| : (cursor = node.next) {
        if (!node.id.eql(id)) continue;
        if (match != null) return error.CallException;
        match = node;
    }
    return match;
}

pub fn parseU64(node: ?*Node) u64 {
    const found = node orelse return 0;
    return found.value_low;
}

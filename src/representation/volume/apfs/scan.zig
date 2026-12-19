const std = @import("std");

const btree = @import("btree.zig");
const catalog = @import("catalog.zig");
const container = @import("container.zig");
const layout = @import("layout.zig");

pub const Exception = layout.Exception;

pub const Phase = enum { enter, descend, after_child };

pub const Frame = struct {
    paddr: u64,
    depth: u32,
    index: u32 = 0,
    footer: btree.Footer = .{ .flags = 0, .node_size = 0, .key_size = 0, .val_size = 0 },
    phase: Phase = .enter,
};

fn fsKey(node: btree.Node, index: u32, footer: btree.Footer) Exception![]const u8 {
    const key = try node.key(index, footer);
    if (key.len < 8) return error.DataException;
    return key;
}

pub fn run(
    comptime Ctx: type,
    volume: *const container.Volume,
    root: u64,
    lo: []const u8,
    hi: []const u8,
    frames: []Frame,
    ctx: *Ctx,
    comptime yieldFn: fn (*Ctx, []const u8, []const u8) Exception!bool,
) Exception!void {
    if (frames.len == 0) return error.CapacityException;
    const max_visits = volume.container.image.geometry.block_count;
    var visits: u64 = 0;
    var depth: usize = 0;
    frames[0] = .{ .paddr = root, .depth = 0 };
    depth = 1;
    while (depth > 0) {
        const frame = &frames[depth - 1];
        if (frame.depth >= layout.max_tree_depth) return error.DataException;
        const node = try btree.Node.parse(
            try volume.container.image.block(frame.paddr),
            layout.subtype.file_system_tree,
        );
        switch (frame.phase) {
            .enter => {
                visits = std.math.add(u64, visits, 1) catch return error.DataException;
                if (visits > max_visits) return error.DataException;
                const footer = if (node.isRoot())
                    try node.footer()
                else if (frame.depth == 0)
                    return error.DataException
                else
                    frame.footer;
                frame.footer = footer;
                if (node.isLeaf()) {
                    var index: u32 = 0;
                    while (index < node.key_count) : (index += 1) {
                        const key = try fsKey(node, index, footer);
                        if (catalog.order(key, lo, volume.hashed_names) != .lt) break;
                    }
                    while (index < node.key_count) : (index += 1) {
                        const key = try fsKey(node, index, footer);
                        if (catalog.order(key, hi, volume.hashed_names) != .lt) break;
                        const value = try node.value(index, footer);
                        if (try yieldFn(ctx, key, value)) return;
                    }
                    depth -= 1;
                    continue;
                }
                var index: u32 = 0;
                while (index + 1 < node.key_count) : (index += 1) {
                    const key = try fsKey(node, index + 1, footer);
                    if (catalog.order(key, lo, volume.hashed_names) == .gt) break;
                }
                frame.index = index;
                frame.phase = .descend;
                continue;
            },
            .descend => {
                if (frame.index >= node.key_count) {
                    depth -= 1;
                    continue;
                }
                const value = try node.value(frame.index, frame.footer);
                if (value.len < layout.node.branch_value_size) return error.DataException;
                const child = try volume.resolve(
                    frame.footer.flags,
                    layout.readU64(value, 0),
                );
                var ancestor: usize = 0;
                while (ancestor < depth) : (ancestor += 1) {
                    if (frames[ancestor].paddr == child) return error.DataException;
                }
                frame.phase = .after_child;
                frames[depth] = .{
                    .paddr = child,
                    .depth = frame.depth + 1,
                    .footer = frame.footer,
                };
                depth += 1;
                continue;
            },
            .after_child => {
                const key = try fsKey(node, frame.index, frame.footer);
                if (catalog.order(key, hi, volume.hashed_names) != .lt) {
                    depth -= 1;
                    continue;
                }
                frame.index += 1;
                frame.phase = .descend;
                continue;
            },
        }
    }
}

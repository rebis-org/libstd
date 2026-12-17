const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const block = @import("block.zig");
const btree = @import("btree.zig");
const layout = @import("layout.zig");
const plan = @import("plan.zig");
const workspace = @import("workspace.zig");

pub const Exception = layout.Exception;
const block_size = plan.block_size;
pub const scratch_size = workspace.size;

const volume_oid: u64 = 100;
const xid: u64 = 1;
const nx_block: u64 = 0;
const container_omap_object: u64 = 1;
const container_omap_tree: u64 = 2;
const volume_block: u64 = 3;
const volume_omap_object: u64 = 4;
const volume_omap_first_block: u64 = 5;
const fs_oid_base: u64 = 1000;

fn origin() plan.Origin {
    return .{
        .fs_oid_base = fs_oid_base,
        .xid = xid,
        .volume_omap_first_block = volume_omap_first_block,
    };
}

pub fn size(entries: []const entry_prim.Entry, scratch: []u8) Exception!u64 {
    const slices = try workspace.carve(scratch);
    const built = try plan.build(entries, slices.arena, origin());
    return std.math.mul(u64, built.plan.blocks, block_size) catch return error.DataException;
}

pub fn encode(
    entries: []const entry_prim.Entry,
    output: []u8,
    scratch: []u8,
) Exception!usize {
    const slices = try workspace.carve(scratch);
    var built = try plan.build(entries, slices.arena, origin());
    const total = std.math.mul(u64, built.plan.blocks, block_size) catch
        return error.DataException;
    if (output.len < total) return error.CapacityException;
    @memset(output[0..@intCast(total)], 0);
    const alloc = built.allocator.allocator();
    try writeNx(output, built.plan.blocks);
    try writeOmapObject(output, container_omap_object, container_omap_tree);
    try writeOmapObject(output, volume_omap_object, built.plan.volume_omap_root);
    try writeVolume(output, fs_oid_base + built.plan.fs_node_count - 1);
    try writeOmapTree(
        output,
        alloc,
        try singleOmapLevel(alloc),
        container_omap_tree,
        volume_block,
        1,
        1,
    );
    try writeOmapTree(
        output,
        alloc,
        built.plan.omap_levels,
        volume_omap_first_block,
        built.plan.fs_first_block,
        built.plan.fs_node_count,
        built.plan.omap_node_count,
    );
    try writeFsTree(output, alloc, built.plan);
    try writeData(output, built.plan);
    return @intCast(total);
}

fn writeNx(output: []u8, blocks: u64) Exception!void {
    const bytes = try block.blockAt(output, block_size, nx_block);
    (block.Header{
        .oid = 1,
        .xid = xid,
        .kind = .container_superblock,
        .subtype = 0,
        .storage = .virtual,
    }).write(bytes);
    layout.writeU32(bytes, layout.superblock.magic, layout.container_magic);
    layout.writeU32(bytes, layout.container.block_size, @intCast(block_size));
    layout.writeU64(bytes, layout.container.block_count, blocks);
    layout.writeU64(bytes, layout.container.next_oid, volume_oid + 1);
    layout.writeU64(bytes, layout.container.next_xid, xid + 1);
    layout.writeU64(bytes, layout.container.object_map_oid, container_omap_object);
    layout.writeU32(bytes, layout.container.max_file_systems, 1);
    layout.writeU64(bytes, layout.container.file_systems, volume_oid);
    layout.seal(bytes);
}

fn writeOmapObject(output: []u8, oid: u64, tree_block: u64) Exception!void {
    const bytes = try block.blockAt(output, block_size, oid);
    (block.Header{
        .oid = oid,
        .xid = xid,
        .kind = .object_map,
        .subtype = 0,
        .storage = .physical,
    }).write(bytes);
    layout.writeU32(
        bytes,
        layout.object_map.tree_type,
        layout.storage_physical | layout.kind.btree,
    );
    layout.writeU64(bytes, layout.object_map.tree_oid, tree_block);
    layout.seal(bytes);
}

fn writeVolume(output: []u8, tree_root: u64) Exception!void {
    const bytes = try block.blockAt(output, block_size, volume_block);
    (block.Header{
        .oid = volume_oid,
        .xid = xid,
        .kind = .file_system,
        .subtype = 0,
        .storage = .virtual,
    }).write(bytes);
    layout.writeU32(bytes, layout.superblock.magic, layout.volume_magic);
    layout.writeU64(bytes, layout.volume.incompat, 0);
    layout.writeU32(bytes, layout.volume.tree_type, layout.kind.btree);
    layout.writeU64(bytes, layout.volume.object_map_oid, volume_omap_object);
    layout.writeU64(bytes, layout.volume.tree_oid, tree_root);
    layout.seal(bytes);
}

fn writeOmapTree(
    output: []u8,
    alloc: std.mem.Allocator,
    levels: []const plan.Level,
    first_block: u64,
    leaf_base: u64,
    key_count: u64,
    node_count: u64,
) Exception!void {
    var cursor = first_block;
    var child_blocks: []const u64 = &.{};
    for (levels, 0..) |level, level_index| {
        const blocks = alloc.alloc(u64, level.spans.len) catch return error.ResourceException;
        for (level.spans, 0..) |span, index| {
            const count = span.end - span.start;
            const pairs = alloc.alloc(btree.Pair, count) catch return error.ResourceException;
            const values = alloc.alloc([16]u8, count) catch return error.ResourceException;
            @memset(std.mem.sliceAsBytes(values), 0);
            for (pairs, 0..) |*pair, offset| {
                const child = span.start + @as(u32, @intCast(offset));
                if (level_index == 0) {
                    layout.writeU32(values[offset][0..4], 0, 0);
                    layout.writeU32(values[offset][4..8], 0, @intCast(block_size));
                    layout.writeU64(values[offset][8..16], 0, leaf_base + child);
                    pair.* = .{ .key = level.first_keys[child], .value = values[offset][0..] };
                } else {
                    layout.writeU64(values[offset][0..8], 0, child_blocks[child]);
                    pair.* = .{ .key = level.first_keys[child], .value = values[offset][0..8] };
                }
            }
            const node_block = cursor + @as(u64, @intCast(index));
            try btree.write(
                try block.blockAt(output, block_size, node_block),
                .{
                    .oid = node_block,
                    .xid = xid,
                    .subtype = layout.subtype.object_map,
                    .storage = .physical,
                    .level = @intCast(level_index),
                    .root = level_index + 1 == levels.len,
                    .fixed = true,
                    .key_size = 16,
                    .val_size = 16,
                    .key_count = key_count,
                    .node_count = node_count,
                    .tree_flags = layout.tree.physical_flag,
                },
                pairs,
            );
            blocks[index] = node_block;
        }
        child_blocks = blocks;
        cursor += @as(u64, @intCast(level.spans.len));
    }
}

fn singleOmapLevel(alloc: std.mem.Allocator) Exception![]plan.Level {
    const key_storage = alloc.alloc([16]u8, 1) catch return error.ResourceException;
    layout.writeU64(key_storage[0][0..], 0, volume_oid);
    layout.writeU64(key_storage[0][8..16], 0, xid);
    const keys = alloc.alloc([]const u8, 1) catch return error.ResourceException;
    keys[0] = key_storage[0][0..];
    const costs = alloc.alloc(usize, 1) catch return error.ResourceException;
    costs[0] = layout.node.fixed_entry_size + 16 + 16;
    return plan.packLevels(plan.omapInternalCost, alloc, keys, costs);
}

fn writeFsTree(output: []u8, alloc: std.mem.Allocator, built: plan.Plan) Exception!void {
    var cursor = built.fs_first_block;
    var child_oids: []const u64 = &.{};
    var node_index: u64 = 0;
    for (built.levels, 0..) |level, level_index| {
        const blocks = alloc.alloc(u64, level.spans.len) catch return error.ResourceException;
        for (level.spans, 0..) |span, index| {
            const count = span.end - span.start;
            const pairs = alloc.alloc(btree.Pair, count) catch return error.ResourceException;
            if (level_index == 0) {
                for (pairs, 0..) |*pair, offset| {
                    const record = span.start + @as(u32, @intCast(offset));
                    pair.* = .{ .key = built.keys[record], .value = built.values[record] };
                }
            } else {
                const values = alloc.alloc([8]u8, count) catch return error.ResourceException;
                @memset(std.mem.sliceAsBytes(values), 0);
                for (pairs, 0..) |*pair, offset| {
                    const child = span.start + @as(u32, @intCast(offset));
                    layout.writeU64(values[offset][0..8], 0, child_oids[child]);
                    pair.* = .{ .key = built.levels[level_index].first_keys[child], .value = values[offset][0..] };
                }
            }
            const oid = fs_oid_base + node_index + @as(u64, @intCast(index));
            try btree.write(
                try block.blockAt(output, block_size, cursor + @as(u64, @intCast(index))),
                .{
                    .oid = oid,
                    .xid = xid,
                    .subtype = layout.subtype.file_system_tree,
                    .storage = .virtual,
                    .level = @intCast(level_index),
                    .root = level_index + 1 == built.levels.len,
                    .fixed = false,
                    .key_size = 0,
                    .val_size = 0,
                    .key_count = @intCast(built.records.len),
                    .node_count = built.fs_node_count,
                    .tree_flags = 0,
                },
                pairs,
            );
            blocks[index] = oid;
        }
        child_oids = blocks;
        node_index += @as(u64, @intCast(level.spans.len));
        cursor += @as(u64, @intCast(level.spans.len));
    }
}

fn writeData(output: []u8, built: plan.Plan) Exception!void {
    var cursor = built.data_start;
    for (built.files) |file| {
        const start = std.math.mul(u64, cursor, block_size) catch return error.DataException;
        const end = std.math.add(u64, start, file.data.len) catch return error.DataException;
        if (end > output.len) return error.DataException;
        @memcpy(output[@intCast(start)..][0..file.data.len], file.data);
        const length = std.math.cast(u64, file.data.len) orelse return error.ResourceException;
        cursor = std.math.add(u64, cursor, @divCeil(length, block_size)) catch
            return error.DataException;
    }
}

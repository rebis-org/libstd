const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const tree = @import("../tree.zig");
const catalog = @import("catalog.zig");
const layout = @import("layout.zig");

pub const Exception = layout.Exception;

pub const block_size: u64 = 4096;

const first_inode: u64 = 16;

pub const Member = struct {
    name: []const u8,
    data: []const u8 = &.{},
    is_dir: bool,
    first_child: u32 = 0,
    child_count: u32 = 0,
    ino: u64 = 0,
};

pub const Members = struct { nodes: []Member, kids: []u32 };

pub const Span = struct { start: u32, end: u32 };
pub const Level = struct { first_keys: []const []const u8, spans: []const Span };
pub const FilePlan = struct { record: usize, data: []const u8 };

pub const Plan = struct {
    blocks: u64,
    records: []catalog.Record,
    keys: [][]const u8,
    values: [][]const u8,
    levels: []Level,
    omap_levels: []Level,
    fs_first_block: u64,
    volume_omap_root: u64,
    data_start: u64,
    files: []FilePlan,
    fs_node_count: u64,
    omap_node_count: u64,
};

pub const Built = struct { plan: Plan, allocator: std.heap.FixedBufferAllocator };

pub const Origin = struct {
    fs_oid_base: u64,
    xid: u64,
    volume_omap_first_block: u64,
};

fn pathOrder(left: []const u8, right: []const u8) std.math.Order {
    var left_parts = std.mem.splitScalar(u8, left, '/');
    var right_parts = std.mem.splitScalar(u8, right, '/');
    while (true) {
        const left_part = left_parts.next();
        const right_part = right_parts.next();
        if (left_part == null and right_part == null) return .eq;
        if (left_part == null) return .lt;
        if (right_part == null) return .gt;
        const order = std.mem.order(u8, left_part.?, right_part.?);
        if (order != .eq) return order;
    }
}

fn pathLess(entries: []const entry_prim.Entry, left: u32, right: u32) bool {
    return pathOrder(entries[left].name, entries[right].name) == .lt;
}

fn validateName(name: []const u8) Exception!void {
    var parts = std.mem.splitScalar(u8, name, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or part.len > tree.max_component_bytes or
            !entry_prim.isSafeComponent(part)) return error.UnsupportedException;
    }
}

pub fn buildMembers(entries: []const entry_prim.Entry, alloc: std.mem.Allocator) Exception!Members {
    const rules = tree.Rules{
        .max_nodes = std.math.maxInt(u32),
        .max_depth = tree.max_path_components,
        .entry_less = pathLess,
        .kid_less = tree.lessByName,
        .validate = validateName,
        .duplicates = .reject,
        .implied_dirs = true,
    };
    const forest = try tree.build(entries, alloc, rules);
    const members = alloc.alloc(Member, forest.nodes.len) catch return error.ResourceException;
    for (forest.nodes, 0..) |source, index| {
        members[index] = .{
            .name = source.name,
            .data = source.data,
            .is_dir = source.kind == .dir,
            .first_child = source.first_child,
            .child_count = source.child_count,
            .ino = if (index == 0)
                layout.root_directory_id
            else
                first_inode + @as(u64, @intCast(index - 1)),
        };
    }
    return .{ .nodes = members, .kids = forest.kids };
}

pub const Emitted = struct { records: []catalog.Record, files: []FilePlan };

pub fn emitRecords(members: []Member, kids: []const u32, alloc: std.mem.Allocator) Exception!Emitted {
    var records: std.ArrayList(catalog.Record) = .empty;
    var files: std.ArrayList(FilePlan) = .empty;
    for (members) |*member| {
        if (member.is_dir) {
            records.append(alloc, .{ .directory = .{
                .id = member.ino,
                .children = member.child_count,
            } }) catch return error.ResourceException;
            const end = member.first_child + member.child_count;
            for (member.first_child..end) |slot| {
                const child = &members[kids[slot]];
                records.append(alloc, .{ .entry = .{
                    .directory = member.ino,
                    .name = child.name,
                    .file = child.ino,
                } }) catch return error.ResourceException;
            }
            continue;
        }
        const data_size = std.math.cast(u64, member.data.len) orelse return error.ResourceException;
        records.append(alloc, .{ .file = .{ .id = member.ino, .size = data_size } }) catch
            return error.ResourceException;
        if (member.data.len == 0) continue;
        const extent_record = records.items.len;
        records.append(alloc, .{ .extent = .{
            .file = member.ino,
            .logical = 0,
            .size = data_size,
            .physical = 0,
        } }) catch return error.ResourceException;
        files.append(alloc, .{ .record = extent_record, .data = member.data }) catch
            return error.ResourceException;
    }
    return .{ .records = records.items, .files = files.items };
}

fn encodeKeys(records: []const catalog.Record, alloc: std.mem.Allocator) Exception![][]const u8 {
    const storage = alloc.alloc([catalog.key_capacity]u8, records.len) catch
        return error.ResourceException;
    const slices = alloc.alloc([]const u8, records.len) catch return error.ResourceException;
    for (records, 0..) |record, index|
        slices[index] = try catalog.encodeKey(record, storage[index][0..]);
    return slices;
}

fn encodeValues(records: []const catalog.Record, alloc: std.mem.Allocator) Exception![][]const u8 {
    const storage = alloc.alloc([catalog.value_capacity]u8, records.len) catch
        return error.ResourceException;
    const slices = alloc.alloc([]const u8, records.len) catch return error.ResourceException;
    for (records, 0..) |record, index|
        slices[index] = try catalog.encodeValue(record, storage[index][0..]);
    return slices;
}

pub fn packNodes(costs: []const usize, capacity: usize, alloc: std.mem.Allocator) Exception![]Span {
    if (costs.len == 0) return error.DataException;
    if (costs.len > std.math.maxInt(u32)) return error.ResourceException;
    for (costs) |cost| {
        if (cost > capacity) return error.UnsupportedException;
    }
    var spans: std.ArrayList(Span) = .empty;
    var start: u32 = 0;
    var used: usize = 0;
    for (costs, 0..) |cost, index| {
        const next = std.math.add(usize, used, cost) catch return error.ResourceException;
        if (next > capacity and used != 0) {
            spans.append(alloc, .{ .start = start, .end = @intCast(index) }) catch
                return error.ResourceException;
            start = @intCast(index);
            used = cost;
        } else {
            used = next;
        }
    }
    spans.append(alloc, .{ .start = start, .end = @intCast(costs.len) }) catch
        return error.ResourceException;
    return spans.items;
}

pub fn levelNodeCount(levels: []const Level) u64 {
    var total: u64 = 0;
    for (levels) |level| total += @as(u64, @intCast(level.spans.len));
    return total;
}

pub fn packLevels(
    comptime internalCost: fn ([]const u8) usize,
    alloc: std.mem.Allocator,
    first_keys: []const []const u8,
    leaf_costs: []const usize,
) Exception![]Level {
    if (first_keys.len != leaf_costs.len) return error.InternalException;
    const capacity = block_size - layout.node.header_size - layout.node.info_size;
    var levels: std.ArrayList(Level) = .empty;
    levels.append(alloc, .{
        .first_keys = first_keys,
        .spans = try packNodes(leaf_costs, capacity, alloc),
    }) catch return error.ResourceException;
    while (levels.items[levels.items.len - 1].spans.len > 1) {
        const below = levels.items[levels.items.len - 1];
        const costs = alloc.alloc(usize, below.spans.len) catch return error.ResourceException;
        const firsts = alloc.alloc([]const u8, below.spans.len) catch return error.ResourceException;
        for (below.spans, 0..) |span, index| {
            costs[index] = internalCost(below.first_keys[span.start]);
            firsts[index] = below.first_keys[span.start];
        }
        const spans = try packNodes(costs, capacity, alloc);
        if (spans.len >= below.spans.len) return error.UnsupportedException;
        levels.append(alloc, .{
            .first_keys = firsts,
            .spans = spans,
        }) catch return error.ResourceException;
    }
    return levels.items;
}

pub fn fsInternalCost(key: []const u8) usize {
    return 8 + key.len + 8;
}

pub fn omapInternalCost(key: []const u8) usize {
    _ = key;
    return layout.node.fixed_entry_size + 16 + layout.node.branch_value_size;
}

pub fn build(entries: []const entry_prim.Entry, arena: []u8, origin: Origin) Exception!Built {
    var allocator = std.heap.FixedBufferAllocator.init(arena);
    const alloc = allocator.allocator();
    const members = try buildMembers(entries, alloc);
    const emitted = try emitRecords(members.nodes, members.kids, alloc);
    const keys = try encodeKeys(emitted.records, alloc);
    const costs = alloc.alloc(usize, emitted.records.len) catch return error.ResourceException;
    for (emitted.records, 0..) |record, index|
        costs[index] = 8 + keys[index].len + catalog.valueLength(record);
    const levels = try packLevels(fsInternalCost, alloc, keys, costs);
    const fs_node_count = levelNodeCount(levels);
    const fs_count = std.math.cast(usize, fs_node_count) orelse return error.ResourceException;

    const entry_keys = alloc.alloc([16]u8, fs_count) catch return error.ResourceException;
    const entry_slices = alloc.alloc([]const u8, fs_count) catch return error.ResourceException;
    const entry_costs = alloc.alloc(usize, fs_count) catch return error.ResourceException;
    for (entry_keys, 0..) |*key, index| {
        layout.writeU64(key, 0, origin.fs_oid_base + @as(u64, @intCast(index)));
        layout.writeU64(key, 8, origin.xid);
        entry_slices[index] = key[0..];
        entry_costs[index] = layout.node.fixed_entry_size + 16 + 16;
    }
    const omap_levels = try packLevels(omapInternalCost, alloc, entry_slices, entry_costs);
    const omap_node_count = levelNodeCount(omap_levels);
    if (omap_node_count == 0) return error.ResourceException;
    const volume_omap_root = std.math.add(u64, origin.volume_omap_first_block, omap_node_count - 1) catch
        return error.ResourceException;

    const fs_first_block = std.math.add(u64, origin.volume_omap_first_block, omap_node_count) catch
        return error.ResourceException;
    const data_start = std.math.add(u64, fs_first_block, fs_node_count) catch
        return error.ResourceException;

    var cursor = data_start;
    for (emitted.files) |file| {
        emitted.records[file.record].extent.physical = cursor;
        const length = std.math.cast(u64, file.data.len) orelse return error.ResourceException;
        cursor = std.math.add(u64, cursor, @divCeil(length, block_size)) catch
            return error.ResourceException;
    }
    const values = try encodeValues(emitted.records, alloc);
    return .{
        .plan = .{
            .blocks = cursor,
            .records = emitted.records,
            .keys = keys,
            .values = values,
            .levels = levels,
            .omap_levels = omap_levels,
            .fs_first_block = fs_first_block,
            .volume_omap_root = volume_omap_root,
            .data_start = data_start,
            .files = emitted.files,
            .fs_node_count = fs_node_count,
            .omap_node_count = omap_node_count,
        },
        .allocator = allocator,
    };
}

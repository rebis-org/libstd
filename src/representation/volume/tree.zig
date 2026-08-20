const std = @import("std");

const entry_prim = @import("../../common/entry.zig");
const bounds = @import("../../common/primitive/bounds.zig");
const exception_prim = @import("../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const max_directory_depth: u32 = 64;
pub const max_path_components: u32 = max_directory_depth + 1;
pub const max_component_bytes: usize = 255;
pub const max_name_bytes: usize = 512;

fn componentSafe(name: []const u8) bool {
    if (name.len > max_component_bytes) return false;
    return entry_prim.isSafeComponent(name);
}

pub fn WalkState(comptime max_dir_depth: u32) type {
    return struct {
        const Self = @This();

        ordinal: u64 = 0,
        path_len: usize = 0,
        spans: [max_dir_depth]usize = undefined,
        path: []u8 = &.{},

        pub fn push(self: *Self, name: []const u8, depth: usize) Exception!void {
            if (!componentSafe(name)) return error.DataException;
            if (depth >= max_dir_depth) return error.DataException;
            self.spans[depth] = self.path_len;
            const extra = if (self.path_len == 0) name.len else name.len + 1;
            if (self.path_len + extra > self.path.len) return error.DataException;
            if (self.path_len != 0) {
                self.path[self.path_len] = '/';
                self.path_len += 1;
            }
            @memcpy(self.path[self.path_len..][0..name.len], name);
            self.path_len += name.len;
        }

        pub fn pop(self: *Self, depth: usize) void {
            self.path_len = self.spans[depth];
        }

        pub fn joined(self: *Self, name: []const u8) Exception![]const u8 {
            if (!componentSafe(name)) return error.DataException;
            const extra = if (self.path_len == 0) name.len else name.len + 1;
            if (self.path_len + extra > self.path.len) return error.DataException;
            var end = self.path_len;
            if (end != 0) {
                self.path[end] = '/';
                end += 1;
            }
            @memcpy(self.path[end..][0..name.len], name);
            return self.path[0 .. end + name.len];
        }
    };
}

pub const Kind = enum { dir, file };

pub const Node = struct {
    name: []const u8,
    data: []const u8 = &.{},
    kind: Kind,
    parent: u32,
    first_child: u32 = 0,
    child_count: u32 = 0,
    sibling: u32 = 0,
    last_child: u32 = 0,
};

pub const Duplicate = enum { merge_dir, reject, append };

pub const Rules = struct {
    max_nodes: usize,
    max_depth: u32,
    entry_less: ?fn ([]const entry_prim.Entry, u32, u32) bool = null,
    kid_less: fn ([]const Node, u32, u32) bool,
    validate: fn ([]const u8) Exception!void,
    duplicates: Duplicate = .merge_dir,
    implied_dirs: bool = false,
    precreate_dirs: bool = false,
};

pub const Forest = struct {
    nodes: []Node,
    kids: []u32,
    order: []u32,
    dirs: []u32,
    files: []u32,
};

pub fn lessByName(nodes: []const Node, left: u32, right: u32) bool {
    return std.mem.order(u8, nodes[left].name, nodes[right].name) == .lt;
}

const no_child: u32 = std.math.maxInt(u32);

fn findChild(nodes: []const Node, parent: u32, name: []const u8) ?u32 {
    var child = nodes[parent].first_child;
    while (child != no_child) : (child = nodes[child].sibling) {
        if (std.mem.eql(u8, nodes[child].name, name)) return child;
    }
    return null;
}

fn appendNode(nodes: *std.ArrayList(Node), alloc: std.mem.Allocator, max_nodes: usize, node: Node) Exception!u32 {
    if (nodes.items.len >= max_nodes) return error.UnsupportedException;
    const index: u32 = @intCast(nodes.items.len);
    nodes.append(alloc, node) catch return error.ResourceException;
    return index;
}

fn link(nodes: []Node, parent: u32, child: u32) void {
    nodes[parent].child_count += 1;
    if (nodes[parent].first_child == no_child) {
        nodes[parent].first_child = child;
    } else {
        nodes[nodes[parent].last_child].sibling = child;
    }
    nodes[parent].last_child = child;
}

const OrderFrame = struct { next: u32, end: u32 };

pub fn build(entries: []const entry_prim.Entry, alloc: std.mem.Allocator, comptime rules: Rules) Exception!Forest {
    if (entries.len > rules.max_nodes) return error.UnsupportedException;
    const sorted = alloc.alloc(u32, entries.len) catch return error.ResourceException;
    for (sorted, 0..) |*slot, index| slot.* = @intCast(index);
    if (rules.entry_less) |less| std.mem.sort(u32, sorted, entries, less);

    var nodes: std.ArrayList(Node) = .empty;
    nodes.append(alloc, .{
        .name = "",
        .kind = .dir,
        .parent = 0,
        .first_child = no_child,
        .sibling = no_child,
        .last_child = no_child,
    }) catch return error.ResourceException;
    if (rules.precreate_dirs) {
        for (sorted) |entry_index| {
            const source = entries[entry_index];
            var parts = std.mem.splitScalar(u8, source.name, '/');
            var depth: usize = 0;
            var parent: u32 = 0;
            while (parts.next()) |part| {
                if (parts.peek() == null) break;
                if (part.len == 0) return error.UnsupportedException;
                if (depth + 1 >= rules.max_depth) return error.UnsupportedException;
                const existing = findChild(nodes.items, parent, part);
                if (existing) |child| {
                    if (nodes.items[child].kind != .dir) return error.UnsupportedException;
                    parent = child;
                } else {
                    const dir = try appendNode(&nodes, alloc, rules.max_nodes, .{
                        .name = part,
                        .kind = .dir,
                        .parent = parent,
                        .first_child = no_child,
                        .sibling = no_child,
                        .last_child = no_child,
                    });
                    link(nodes.items, parent, dir);
                    parent = dir;
                }
                depth += 1;
            }
        }
    }

    var previous: ?[]const u8 = null;
    for (sorted, 0..) |entry_index, position| {
        const source = entries[entry_index];
        if (previous) |name| {
            if (rules.duplicates == .reject and std.mem.eql(u8, name, source.name))
                return error.UnsupportedException;
        }
        previous = source.name;
        try rules.validate(source.name);
        const implied = rules.implied_dirs and position + 1 < sorted.len and
            isPathPrefix(source.name, entries[sorted[position + 1]].name);
        if (implied and source.data.len != 0) return error.UnsupportedException;
        var parts = std.mem.splitScalar(u8, source.name, '/');
        var depth: usize = 0;
        var parent: u32 = 0;
        while (parts.next()) |part| {
            if (part.len == 0) return error.UnsupportedException;
            const last = parts.peek() == null;
            if (last) {
                if (depth + 1 > rules.max_depth) return error.UnsupportedException;
                if (implied) {
                    const existing = findChild(nodes.items, parent, part);
                    if (existing) |child| {
                        if (nodes.items[child].kind != .dir) return error.UnsupportedException;
                    } else {
                        const dir = try appendNode(&nodes, alloc, rules.max_nodes, .{
                            .name = part,
                            .kind = .dir,
                            .parent = parent,
                            .first_child = no_child,
                            .sibling = no_child,
                            .last_child = no_child,
                        });
                        link(nodes.items, parent, dir);
                    }
                    break;
                }
                const existing = findChild(nodes.items, parent, part);
                if (existing) |child| switch (rules.duplicates) {
                    .reject => return error.UnsupportedException,
                    .merge_dir => {
                        if (nodes.items[child].kind != .dir or source.data.len != 0) return error.CallException;
                        break;
                    },
                    .append => {},
                };
                const file = try appendNode(&nodes, alloc, rules.max_nodes, .{
                    .name = part,
                    .data = source.data,
                    .kind = .file,
                    .parent = parent,
                    .first_child = no_child,
                    .sibling = no_child,
                    .last_child = no_child,
                });
                link(nodes.items, parent, file);
                break;
            }
            if (depth + 1 >= rules.max_depth) return error.UnsupportedException;
            const existing = findChild(nodes.items, parent, part);
            if (existing) |child| {
                if (nodes.items[child].kind != .dir) return error.UnsupportedException;
                parent = child;
            } else {
                const dir = try appendNode(&nodes, alloc, rules.max_nodes, .{
                    .name = part,
                    .kind = .dir,
                    .parent = parent,
                    .first_child = no_child,
                    .sibling = no_child,
                    .last_child = no_child,
                });
                link(nodes.items, parent, dir);
                parent = dir;
            }
            depth += 1;
        }
    }

    const kids = alloc.alloc(u32, nodes.items.len - 1) catch return error.ResourceException;
    const starts = alloc.alloc(u32, nodes.items.len) catch return error.ResourceException;
    const cursor = alloc.alloc(u32, nodes.items.len) catch return error.ResourceException;
    var offset: u32 = 0;
    for (nodes.items, 0..) |node, index| {
        starts[index] = offset;
        cursor[index] = offset;
        offset += node.child_count;
    }
    for (nodes.items[1..], 1..) |node, index| {
        kids[cursor[node.parent]] = @intCast(index);
        cursor[node.parent] += 1;
    }
    const view: []const Node = nodes.items;
    for (nodes.items, 0..) |*node, index| {
        node.first_child = starts[index];
        std.mem.sort(u32, kids[starts[index]..][0..node.child_count], view, rules.kid_less);
    }

    const order = alloc.alloc(u32, nodes.items.len) catch return error.ResourceException;
    const dirs = alloc.alloc(u32, nodes.items.len) catch return error.ResourceException;
    const files = alloc.alloc(u32, nodes.items.len) catch return error.ResourceException;
    order[0] = 0;
    dirs[0] = 0;
    var order_len: usize = 1;
    var dir_len: usize = 1;
    var file_len: usize = 0;
    var frames: [rules.max_depth + 1]OrderFrame = undefined;
    frames[0] = .{ .next = 0, .end = nodes.items[0].child_count };
    var frame_depth: usize = 0;
    while (true) {
        const frame = &frames[frame_depth];
        if (frame.next >= frame.end) {
            if (frame_depth == 0) break;
            frame_depth -= 1;
            continue;
        }
        const child = kids[frame.next];
        frame.next += 1;
        order[order_len] = child;
        order_len += 1;
        if (nodes.items[child].kind == .dir) {
            dirs[dir_len] = child;
            dir_len += 1;
            frame_depth += 1;
            frames[frame_depth] = .{
                .next = nodes.items[child].first_child,
                .end = nodes.items[child].first_child + nodes.items[child].child_count,
            };
        } else {
            files[file_len] = child;
            file_len += 1;
        }
    }
    return .{
        .nodes = nodes.items,
        .kids = kids,
        .order = order[0..order_len],
        .dirs = dirs[0..dir_len],
        .files = files[0..file_len],
    };
}

fn isPathPrefix(path: []const u8, next: []const u8) bool {
    return next.len > path.len and next[path.len] == '/' and std.mem.eql(u8, path, next[0..path.len]);
}

pub fn validateName(name: []const u8) Exception!void {
    if (name.len == 0 or name.len > max_name_bytes) return error.CallException;
    if (bounds.isAbsoluteOrTraversal(name)) return error.CallException;
    var it = std.mem.splitScalar(u8, name, '/');
    while (it.next()) |part| {
        if (!componentSafe(part)) return error.CallException;
    }
}

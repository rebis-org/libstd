const std = @import("std");

const block = @import("block.zig");
const layout = @import("layout.zig");

pub const Exception = layout.Exception;

pub const Footer = struct {
    flags: u32,
    node_size: u32,
    key_size: u32,
    val_size: u32,

    pub fn parse(bytes: []const u8) Exception!Footer {
        if (bytes.len < layout.node.header_size + layout.node.info_size) return error.DataException;
        const base = bytes.len - layout.node.info_size;
        return .{
            .flags = layout.readU32(bytes, base),
            .node_size = layout.readU32(bytes, base + 4),
            .key_size = layout.readU32(bytes, base + 8),
            .val_size = layout.readU32(bytes, base + 12),
        };
    }
};

const Location = struct {
    key_offset: usize,
    key_length: usize,
    value_offset: usize,
    value_length: usize,
};

pub const Node = struct {
    bytes: []const u8,
    header: block.Header,
    flags: u16,
    level: u16,
    key_count: u32,
    fixed: bool,
    table_start: usize,
    key_area: usize,

    pub fn parse(bytes: []const u8, subtype: u32) Exception!Node {
        if (bytes.len < layout.node.header_size) return error.DataException;
        const header = try block.Header.parse(bytes);
        const flags = layout.readU16(bytes, layout.node.flags);
        const is_root = flags & layout.node.root_flag != 0;
        const expected: block.Kind = if (is_root) .btree else .btree_node;
        if (header.kind != expected) return error.DataException;
        if (header.subtype != subtype) return error.DataException;
        const level = layout.readU16(bytes, layout.node.level);
        if ((flags & layout.node.leaf_flag != 0) != (level == 0)) return error.DataException;
        const table_offset = layout.readU16(bytes, layout.node.table_offset);
        const table_length = layout.readU16(bytes, layout.node.table_length);
        const table_start = layout.node.header_size + @as(usize, table_offset);
        const key_area = table_start + table_length;
        const reserve: usize = if (is_root) layout.node.info_size else 0;
        if (bytes.len < reserve or key_area > bytes.len - reserve) return error.DataException;
        return .{
            .bytes = bytes,
            .header = header,
            .flags = flags,
            .level = level,
            .key_count = layout.readU32(bytes, layout.node.key_count),
            .fixed = flags & layout.node.fixed_flag != 0,
            .table_start = table_start,
            .key_area = key_area,
        };
    }

    pub fn isRoot(self: Node) bool {
        return self.flags & layout.node.root_flag != 0;
    }

    pub fn isLeaf(self: Node) bool {
        return self.flags & layout.node.leaf_flag != 0;
    }

    fn valueEnd(self: Node) Exception!usize {
        const reserve: usize = if (self.isRoot()) layout.node.info_size else 0;
        if (self.bytes.len < reserve) return error.DataException;
        return self.bytes.len - reserve;
    }

    fn location(self: Node, index: u32, tree_footer: Footer) Exception!Location {
        if (index >= self.key_count) return error.DataException;
        const base = std.math.add(
            usize,
            self.table_start,
            std.math.mul(usize, index, if (self.fixed) layout.node.fixed_entry_size else layout.node.variable_entry_size) catch
                return error.DataException,
        ) catch return error.DataException;
        if (self.fixed) {
            const entry_end = std.math.add(usize, base, layout.node.fixed_entry_size) catch
                return error.DataException;
            if (entry_end > self.key_area) return error.DataException;
            return .{
                .key_offset = layout.readU16(self.bytes, base),
                .key_length = tree_footer.key_size,
                .value_offset = layout.readU16(self.bytes, base + 2),
                .value_length = if (self.isLeaf()) tree_footer.val_size else layout.node.branch_value_size,
            };
        }
        const entry_end = std.math.add(usize, base, layout.node.variable_entry_size) catch
            return error.DataException;
        if (entry_end > self.key_area) return error.DataException;
        return .{
            .key_offset = layout.readU16(self.bytes, base),
            .key_length = layout.readU16(self.bytes, base + 2),
            .value_offset = layout.readU16(self.bytes, base + 4),
            .value_length = layout.readU16(self.bytes, base + 6),
        };
    }

    pub fn key(self: Node, index: u32, tree_footer: Footer) Exception![]const u8 {
        const place = try self.location(index, tree_footer);
        const start = std.math.add(usize, self.key_area, place.key_offset) catch
            return error.DataException;
        const end = try self.valueEnd();
        if (start > end or place.key_length > end - start) return error.DataException;
        return self.bytes[start..][0..place.key_length];
    }

    pub fn value(self: Node, index: u32, tree_footer: Footer) Exception![]const u8 {
        const place = try self.location(index, tree_footer);
        const end = try self.valueEnd();
        if (place.value_offset > end) return error.DataException;
        const start = end - place.value_offset;
        if (place.value_length > end - start) return error.DataException;
        return self.bytes[start..][0..place.value_length];
    }

    pub fn footer(self: Node) Exception!Footer {
        if (!self.isRoot()) return error.DataException;
        return Footer.parse(self.bytes);
    }
};

pub const Pair = struct { key: []const u8, value: []const u8 };

pub const Spec = struct {
    oid: u64,
    xid: u64,
    subtype: u32,
    storage: block.Storage,
    level: u16,
    root: bool,
    fixed: bool,
    key_size: u32,
    val_size: u32,
    key_count: u64,
    node_count: u64,
    tree_flags: u32,
};

pub fn write(bytes: []u8, spec: Spec, pairs: []const Pair) Exception!void {
    if (bytes.len < layout.node.header_size) return error.CapacityException;
    const is_leaf = spec.level == 0;
    const end = if (spec.root) blk: {
        if (bytes.len < layout.node.header_size + layout.node.info_size)
            return error.CapacityException;
        break :blk bytes.len - layout.node.info_size;
    } else bytes.len;

    const entry_size: usize = if (spec.fixed) layout.node.fixed_entry_size else layout.node.variable_entry_size;
    if (pairs.len > std.math.maxInt(u32)) return error.CapacityException;
    const table_length = std.math.mul(usize, pairs.len, entry_size) catch
        return error.CapacityException;
    if (table_length > std.math.maxInt(u16)) return error.CapacityException;
    const key_area = std.math.add(usize, layout.node.header_size, table_length) catch
        return error.CapacityException;
    if (key_area > end) return error.CapacityException;
    @memset(bytes, 0);

    var key_position = key_area;
    var value_position = end;
    var toc: usize = layout.node.header_size;
    for (pairs) |pair| {
        if (spec.fixed) {
            const expected_value: usize = if (is_leaf) spec.val_size else layout.node.branch_value_size;
            if (pair.key.len != spec.key_size or pair.value.len != expected_value)
                return error.InternalException;
        }
        if (pair.key.len > std.math.maxInt(u16) or pair.value.len > std.math.maxInt(u16))
            return error.CapacityException;
        value_position = std.math.sub(usize, value_position, pair.value.len) catch
            return error.CapacityException;
        const key_end = std.math.add(usize, key_position, pair.key.len) catch
            return error.CapacityException;
        if (key_end > value_position) return error.CapacityException;
        const key_offset = std.math.sub(usize, key_position, key_area) catch
            return error.CapacityException;
        const value_offset = end - value_position;
        if (key_offset > std.math.maxInt(u16) or value_offset > std.math.maxInt(u16))
            return error.CapacityException;
        @memcpy(bytes[key_position..][0..pair.key.len], pair.key);
        @memcpy(bytes[value_position..][0..pair.value.len], pair.value);
        layout.writeU16(bytes, toc, @intCast(key_offset));
        layout.writeU16(bytes, toc + 2, if (spec.fixed) @intCast(value_offset) else @intCast(pair.key.len));
        if (!spec.fixed) {
            layout.writeU16(bytes, toc + 4, @intCast(value_offset));
            layout.writeU16(bytes, toc + 6, @intCast(pair.value.len));
        }
        key_position = key_end;
        toc += entry_size;
    }

    const flags = (if (spec.root) layout.node.root_flag else 0) |
        (if (is_leaf) layout.node.leaf_flag else 0) |
        (if (spec.fixed) layout.node.fixed_flag else 0);
    (block.Header{
        .oid = spec.oid,
        .xid = spec.xid,
        .kind = if (spec.root) .btree else .btree_node,
        .subtype = spec.subtype,
        .storage = spec.storage,
    }).write(bytes);
    layout.writeU16(bytes, layout.node.flags, flags);
    layout.writeU16(bytes, layout.node.level, spec.level);
    layout.writeU32(bytes, layout.node.key_count, @intCast(pairs.len));
    layout.writeU16(bytes, layout.node.table_offset, 0);
    layout.writeU16(bytes, layout.node.table_length, @intCast(table_length));

    if (spec.root) {
        const base = bytes.len - layout.node.info_size;
        layout.writeU32(bytes, base, spec.tree_flags);
        layout.writeU32(bytes, base + 4, @intCast(bytes.len));
        layout.writeU32(bytes, base + 8, spec.key_size);
        layout.writeU32(bytes, base + 12, spec.val_size);
        layout.writeU32(bytes, base + 16, spec.key_size);
        layout.writeU32(bytes, base + 20, spec.val_size);
        layout.writeU64(bytes, base + 24, spec.key_count);
        layout.writeU64(bytes, base + 32, spec.node_count);
    }
    layout.seal(bytes);
}

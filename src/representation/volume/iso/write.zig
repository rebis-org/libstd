const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const tree = @import("../tree.zig");
const wire = @import("wire.zig");

const Entry = entry_prim.Entry;
const Exception = exception_prim.Exception;

pub const dir_lba: u32 = 20;
const path_table_lba: u32 = 18;
const minimum_sectors: u32 = 32;
const max_nodes: usize = 128;
const name_capacity: usize = 250;

const Index = u16;

const Kind = enum { dir, file };

const Node = struct {
    name: []const u8,
    data: []const u8 = &.{},
    kind: Kind,
    parent: Index,
    dir_rank: Index = 0,
    first_child: Index = 0,
    child_count: Index = 0,
    lba: u32 = 0,
    size: u32 = 0,
};

const Plan = struct {
    nodes: [max_nodes]Node = undefined,
    node_count: usize = 0,
    dir_order: [max_nodes]Index = undefined,
    dir_count: usize = 0,
    file_order: [max_nodes]Index = undefined,
    file_count: usize = 0,
    kids: [max_nodes]Index = undefined,
    path_table_size: u32 = 0,
    total: u64 = 0,
};

const Frame = struct { next: Index, end: Index };

fn validateName(name: []const u8) Exception!void {
    if (name.len == 0 or name.len > name_capacity) return error.CallException;
    var parts = std.mem.splitScalar(u8, name, '/');
    while (parts.next()) |part| {
        if (!entry_prim.isSafeComponent(part)) return error.CallException;
        if (part.len == 1 and part[0] <= 1) return error.CallException;
        if (std.mem.findScalar(u8, part, ';') != null) return error.CallException;
    }
}

fn identifierByte(name: []const u8, is_file: bool, at: usize) ?u8 {
    if (at < name.len) return name[at];
    if (!is_file) return null;
    return switch (at - name.len) {
        0 => ';',
        1 => '1',
        else => null,
    };
}

fn identifierOrder(left_name: []const u8, left_file: bool, right_name: []const u8, right_file: bool) std.math.Order {
    var at: usize = 0;
    while (true) : (at += 1) {
        const a = identifierByte(left_name, left_file, at);
        const b = identifierByte(right_name, right_file, at);
        if (a == null and b == null) return .eq;
        if (a == null) return .lt;
        if (b == null) return .gt;
        if (a.? != b.?) return if (a.? < b.?) .lt else .gt;
    }
}

fn forestIdentifierLess(nodes: []const tree.Node, left: u32, right: u32) bool {
    return identifierOrder(nodes[left].name, nodes[left].kind == .file, nodes[right].name, nodes[right].kind == .file) == .lt;
}

fn build(entries: []const Entry) Exception!Plan {
    if (entries.len == 0 or entries.len > max_nodes) return error.UnsupportedException;
    for (entries) |entry| if (entry.data.len > std.math.maxInt(u32)) return error.UnsupportedException;
    var storage: [32 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&storage);
    const alloc = fba.allocator();
    const rules = tree.Rules{
        .max_nodes = max_nodes,
        .max_depth = tree.max_path_components,
        .kid_less = forestIdentifierLess,
        .validate = validateName,
        .duplicates = .append,
    };
    const forest = try tree.build(entries, alloc, rules);
    var plan = Plan{};
    plan.node_count = forest.nodes.len;
    for (forest.nodes, 0..) |source, index| {
        plan.nodes[index] = .{
            .kind = if (source.kind == .dir) .dir else .file,
            .name = source.name,
            .parent = @intCast(source.parent),
            .data = source.data,
            .first_child = @intCast(source.first_child),
            .child_count = @intCast(source.child_count),
            .size = if (source.kind == .file) @intCast(source.data.len) else 0,
        };
    }
    for (forest.kids, 0..) |kid, index| plan.kids[index] = @intCast(kid);
    for (forest.dirs, 0..) |node_index, index| {
        plan.nodes[node_index].dir_rank = @intCast(index);
        plan.dir_order[index] = @intCast(node_index);
    }
    plan.dir_count = forest.dirs.len;
    for (forest.files, 0..) |node_index, index| plan.file_order[index] = @intCast(node_index);
    plan.file_count = forest.files.len;
    try layout(&plan);
    return plan;
}

fn layout(plan: *Plan) Exception!void {
    for (plan.dir_order[0..plan.dir_count], 0..) |node_index, rank| {
        const node = &plan.nodes[node_index];
        var content_len: usize = if (rank == 0)
            wire.root_dot_record_size + wire.dot_record_size
        else
            2 * wire.dot_record_size;
        for (plan.kids[node.first_child .. node.first_child + node.child_count]) |child_index| {
            const child = &plan.nodes[child_index];
            const record_size = wire.dirRecordSize(child.name.len, child.kind == .file);
            if (record_size > 255) return error.UnsupportedException;
            content_len += record_size;
        }
        if (content_len > wire.sector_size) return error.UnsupportedException;
        node.size = @intCast(std.mem.alignForward(usize, content_len, wire.sector_size));
        node.lba = dir_lba + @as(u32, @intCast(rank));
    }
    var lba: u32 = dir_lba + @as(u32, @intCast(plan.dir_count));
    for (plan.file_order[0..plan.file_count]) |node_index| {
        const node = &plan.nodes[node_index];
        node.lba = lba;
        const whole: u32 = @intCast(node.data.len / wire.sector_size);
        const partial: u32 = @intFromBool(node.data.len % wire.sector_size != 0);
        lba += whole + partial;
    }
    var path_table_size: u32 = 0;
    for (plan.dir_order[0..plan.dir_count]) |node_index| {
        const name_len: u32 = if (plan.nodes[node_index].name.len == 0)
            1
        else
            @intCast(plan.nodes[node_index].name.len);
        path_table_size += 8 + name_len + (name_len & 1);
    }
    if (path_table_size > wire.sector_size) return error.UnsupportedException;
    plan.path_table_size = path_table_size;
    plan.total = @as(u64, @max(lba, minimum_sectors)) * wire.sector_size;
}

pub fn archiveSize(entries: []const Entry) Exception!u64 {
    const plan = try build(entries);
    _ = std.math.cast(usize, plan.total) orelse return error.UnsupportedException;
    return plan.total;
}

pub fn encode(entries: []const Entry, output: []u8) Exception!usize {
    const plan = try build(entries);
    const total = std.math.cast(usize, plan.total) orelse return error.UnsupportedException;
    if (output.len < total) return error.CapacityException;
    @memset(output[0..total], 0);
    const pvd_at: usize = @intCast(wire.pvd_sector * wire.sector_size);
    writePvd(output[pvd_at..][0..wire.sector_size], &plan);
    writeTerminator(output[pvd_at + wire.sector_size ..][0..wire.sector_size]);
    const path_table_at: usize = @as(usize, path_table_lba) * wire.sector_size;
    writePathTable(output[path_table_at..][0..wire.sector_size], &plan, .little);
    writePathTable(output[path_table_at + wire.sector_size ..][0..wire.sector_size], &plan, .big);
    var serial: u32 = 2;
    for (plan.dir_order[0..plan.dir_count], 0..) |node_index, rank| {
        const node = &plan.nodes[node_index];
        const parent = &plan.nodes[node.parent];
        const block = output[try offsetOf(node.lba)..][0..wire.sector_size];
        var pos: usize = 0;
        const dot_serial: u32 = if (rank == 0) 0 else 1;
        try emitRecord(block, &pos, node.lba, node.size, true, "\x00", null, dot_serial);
        try emitRecord(block, &pos, parent.lba, parent.size, true, "\x01", null, dot_serial);
        for (plan.kids[node.first_child .. node.first_child + node.child_count]) |child_index| {
            const child = &plan.nodes[child_index];
            if (child.kind == .dir) {
                try emitRecord(block, &pos, child.lba, child.size, true, child.name, child.name, serial);
            } else {
                var stored: [name_capacity + 2]u8 = undefined;
                @memcpy(stored[0..child.name.len], child.name);
                stored[child.name.len] = ';';
                stored[child.name.len + 1] = '1';
                try emitRecord(block, &pos, child.lba, child.size, false, stored[0 .. child.name.len + 2], child.name, serial);
            }
            serial += 1;
        }
    }
    for (plan.file_order[0..plan.file_count]) |node_index| {
        const node = &plan.nodes[node_index];
        if (node.data.len == 0) continue;
        @memcpy(output[try offsetOf(node.lba)..][0..node.data.len], node.data);
    }
    return total;
}

fn offsetOf(lba: u32) Exception!usize {
    const offset = std.math.mul(u64, lba, wire.sector_size) catch return error.DataException;
    return std.math.cast(usize, offset) orelse return error.DataException;
}

fn blank(out: []u8) void {
    @memset(out, ' ');
}

fn writeTimestamp(out: []u8) void {
    @memcpy(out[0..16], "2026010100000000");
    out[16] = 0;
}

fn writePvd(sector: []u8, plan: *const Plan) void {
    @memset(sector, 0);
    sector[0] = wire.descriptor_primary;
    @memcpy(sector[1..6], wire.volume_descriptor_magic);
    sector[6] = 1;
    blank(sector[8..40]);
    blank(sector[40..72]);
    @memcpy(sector[40..48], "LIBSTD10");
    const total_sectors: u32 = @intCast(plan.total / wire.sector_size);
    wire.writeU32Both(sector[80..88], total_sectors);
    wire.writeU16Both(sector[120..124], 1);
    wire.writeU16Both(sector[124..128], 1);
    wire.writeU16Both(sector[128..132], @intCast(wire.sector_size));
    wire.writeU32Both(sector[132..140], plan.path_table_size);
    std.mem.writeInt(u32, sector[140..144], path_table_lba, .little);
    std.mem.writeInt(u32, sector[144..148], 0, .little);
    std.mem.writeInt(u32, sector[148..152], path_table_lba + 1, .big);
    std.mem.writeInt(u32, sector[152..156], 0, .big);
    wire.writeBaseRecord(sector[156..190], dir_lba, plan.nodes[0].size, true, 1, 0);
    for ([_][2]usize{ .{ 190, 318 }, .{ 318, 446 }, .{ 446, 574 }, .{ 574, 702 }, .{ 702, 739 }, .{ 739, 776 }, .{ 776, 813 } }) |range| {
        blank(sector[range[0]..range[1]]);
    }
    for ([_][2]usize{ .{ 813, 830 }, .{ 830, 847 }, .{ 847, 864 }, .{ 864, 881 } }) |range| {
        writeTimestamp(sector[range[0]..range[1]]);
    }
    sector[881] = 1;
}

fn writeTerminator(sector: []u8) void {
    @memset(sector, 0);
    sector[0] = wire.descriptor_terminator;
    @memcpy(sector[1..6], wire.volume_descriptor_magic);
    sector[6] = 1;
}

fn writePathTable(sector: []u8, plan: *const Plan, comptime endian: std.lang.Endian) void {
    @memset(sector, 0);
    var pos: usize = 0;
    for (plan.dir_order[0..plan.dir_count]) |node_index| {
        const node = &plan.nodes[node_index];
        const name_len: u8 = if (node.name.len == 0) 1 else @intCast(node.name.len);
        const parent_rank: u16 = @intCast(plan.nodes[node.parent].dir_rank + 1);
        sector[pos] = name_len;
        sector[pos + 1] = 0;
        std.mem.writeInt(u32, sector[pos + 2 ..][0..4], node.lba, endian);
        std.mem.writeInt(u16, sector[pos + 6 ..][0..2], parent_rank, endian);
        if (node.name.len == 0) {
            sector[pos + 8] = 0;
        } else {
            @memcpy(sector[pos + 8 ..][0..node.name.len], node.name);
        }
        pos += 8 + @as(usize, name_len) + (name_len & 1);
    }
    std.debug.assert(pos == plan.path_table_size);
}

fn emitRecord(
    block: []u8,
    pos: *usize,
    extent: u32,
    byte_len: u32,
    directory: bool,
    stored_name: []const u8,
    rr_name: ?[]const u8,
    serial: u32,
) Exception!void {
    var sua: [320]u8 = undefined;
    var sua_len: usize = 0;
    const is_dot = stored_name.len == 1 and stored_name[0] == 0;
    const is_dotdot = stored_name.len == 1 and stored_name[0] == 1;
    if (directory and is_dot and serial == 0) {
        sua_len += wire.writeRrSp(&sua);
        sua_len += wire.writeRrEr(sua[sua_len..]);
    } else if (!(directory and (is_dot or is_dotdot))) {
        sua_len += wire.writeRrPx(sua[sua_len..], if (directory) 0o40755 else 0o100644, serial);
        if (rr_name) |name| sua_len += wire.writeRrNm(sua[sua_len..], name);
    }
    if (sua_len & 1 != 0) {
        sua[sua_len] = 0;
        sua_len += 1;
    }
    const pad: usize = if (stored_name.len & 1 == 0) 1 else 0;
    const length = wire.recordLength(stored_name.len, sua_len);
    if (length > 255) return error.UnsupportedException;
    const at = pos.*;
    std.debug.assert(at + length <= block.len);
    wire.writeBaseRecord(
        block[at..][0..34],
        extent,
        byte_len,
        directory,
        @intCast(stored_name.len),
        stored_name[0],
    );
    block[at] = @intCast(length);
    var off = at + 33;
    @memcpy(block[off..][0..stored_name.len], stored_name);
    off += stored_name.len;
    if (pad != 0) {
        block[off] = 0;
        off += 1;
    }
    @memcpy(block[off..][0..sua_len], sua[0..sua_len]);
    pos.* = at + length;
}

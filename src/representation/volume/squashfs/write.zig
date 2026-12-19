const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const tree = @import("../tree.zig");
const codec = @import("codec.zig");
const wire = @import("wire.zig");
const workspace = @import("workspace.zig");

const Entry = entry_prim.Entry;
const Exception = exception_prim.Exception;

const Node = struct {
    kind: enum { dir, file },
    name: []const u8,
    parent: u32 = 0,
    data: []const u8 = &.{},
    number: u32 = 0,
    first_child: u32 = 0,
    child_count: u32 = 0,
    subdir_count: u32 = 0,
    block_count: u32 = 0,
    block_base: u32 = 0,
    data_offset: u64 = 0,
    inode_rel: u64 = 0,
    inode_off: u16 = 0,
    dir_start: u32 = 0,
    dir_offset: u16 = 0,
    dir_size: u32 = 0,
};

pub const Plan = struct {
    nodes: []Node,
    order: []u32,
    write_order: []u32,
    kids: []u32,
    block_heads: []u32,
    data_total: u64 = 0,
    inode_disk: u64 = 0,
    dir_disk: u64 = 0,
    inode_table_start: u64 = 0,
    dir_table_start: u64 = 0,
    id_start: u64 = 0,
    id_table_start: u64 = 0,
    total: u64 = 0,
    root_ref: u64 = 0,
};

const NullSink = struct {
    fn write(_: *NullSink, _: []const u8) Exception!void {
        return;
    }
};

const Store = struct {
    bytes: []u8,
    pos: usize = 0,

    fn write(self: *Store, bytes: []const u8) Exception!void {
        if (bytes.len > self.bytes.len - self.pos) return error.CapacityException;
        @memcpy(self.bytes[self.pos..][0..bytes.len], bytes);
        self.pos += bytes.len;
    }
};

const Block = struct {
    head: u32,
    bytes: []const u8,
    disk: u64,
};

fn blockFrame(storage: *workspace.WriterStorage, raw: []const u8) Exception!Block {
    if (codec.compressFrame(storage.stage[0..raw.len], raw, storage.zstd_ws[0..])) |compressed| {
        return .{
            .head = @intCast(compressed.len),
            .bytes = compressed,
            .disk = compressed.len,
        };
    }
    return .{
        .head = @as(u32, @intCast(raw.len)) | wire.data_uncompressed_bit,
        .bytes = raw,
        .disk = raw.len,
    };
}

const Place = struct {
    rel: u64,
    off: u16,
};

fn MetaWriter(comptime Sink: type) type {
    return struct {
        const Self = @This();

        buf: []u8,
        stage: []u8,
        zstd_ws: []u32,
        sink: *Sink,
        used: usize = 0,
        disk: u64 = 0,

        fn init(buf: []u8, stage: []u8, zstd_ws: []u32, sink: *Sink) Self {
            return .{ .buf = buf, .stage = stage, .zstd_ws = zstd_ws, .sink = sink };
        }

        fn place(self: *Self) Exception!Place {
            if (self.used == self.buf.len) try self.flush();
            return .{ .rel = self.disk, .off = @intCast(self.used) };
        }

        fn append(self: *Self, bytes: []const u8) Exception!void {
            var rest = bytes;
            while (rest.len > 0) {
                if (self.used == self.buf.len) try self.flush();
                const take = @min(rest.len, self.buf.len - self.used);
                @memcpy(self.buf[self.used..][0..take], rest[0..take]);
                self.used += take;
                rest = rest[take..];
            }
        }

        fn flush(self: *Self) Exception!void {
            if (self.used == 0) return;
            const raw = self.buf[0..self.used];
            if (codec.compressFrame(self.stage, raw, self.zstd_ws)) |compressed| {
                var head: [2]u8 = undefined;
                wire.putU16(&head, 0, @intCast(compressed.len));
                try self.sink.write(&head);
                try self.sink.write(compressed);
                self.disk = try bounds.addU64(self.disk, @as(u64, 2 + compressed.len));
            } else {
                var head: [2]u8 = undefined;
                wire.putU16(&head, 0, wire.flag_uncompressed_metadata | @as(u16, @intCast(raw.len)));
                try self.sink.write(&head);
                try self.sink.write(raw);
                self.disk = try bounds.addU64(self.disk, @as(u64, 2 + raw.len));
            }
            self.used = 0;
        }

        fn finish(self: *Self) Exception!void {
            try self.flush();
        }
    };
}

const PostFrame = struct {
    node: u32,
    next: usize,
};

fn postOrder(nodes: []const Node, kids: []const u32, root: u32, out: *std.ArrayList(u32), alloc: std.mem.Allocator) Exception!void {
    var stack: std.ArrayList(PostFrame) = .empty;
    stack.ensureTotalCapacity(alloc, nodes.len) catch return error.ResourceException;
    defer stack.deinit(alloc);
    stack.append(alloc, .{ .node = root, .next = nodes[root].first_child }) catch return error.ResourceException;
    while (stack.items.len > 0) {
        const top = &stack.items[stack.items.len - 1];
        const end = @as(usize, nodes[top.node].first_child) + nodes[top.node].child_count;
        if (top.next < end) {
            const child = kids[top.next];
            top.next += 1;
            stack.append(alloc, .{ .node = child, .next = nodes[child].first_child }) catch return error.ResourceException;
        } else {
            out.append(alloc, top.node) catch return error.ResourceException;
            _ = stack.pop();
        }
    }
}

fn validateName(name: []const u8) Exception!void {
    try tree.validateName(name);
}

fn appendDir(meta: anytype, node: *const Node, plan: *const Plan) Exception!usize {
    var payload: usize = 0;
    const count: usize = node.child_count;
    const start: usize = node.first_child;
    var index: usize = 0;
    while (index < count) {
        const first = &plan.nodes[plan.kids[start + index]];
        const rel = first.inode_rel;
        const block_ref = std.math.cast(u32, rel) orelse return error.UnsupportedException;
        const max_entries: usize = wire.max_entries;
        var run: usize = 0;
        while (run < max_entries and index + run < count and plan.nodes[plan.kids[start + index + run]].inode_rel == rel) {
            run += 1;
        }
        if (run == 0) return error.InternalException;
        var header: [12]u8 = undefined;
        wire.putU32(&header, 0, @intCast(run - 1));
        wire.putU32(&header, 4, block_ref);
        wire.putU32(&header, 8, first.number);
        try meta.append(&header);
        payload += 12;
        var previous: i64 = first.number;
        for (0..run) |step| {
            const child = &plan.nodes[plan.kids[start + index + step]];
            const name_length = child.name.len;
            if (name_length == 0 or name_length > wire.max_component) return error.UnsupportedException;
            const delta = @as(i64, child.number) - previous;
            if (delta < std.math.minInt(i16) or delta > std.math.maxInt(i16)) return error.UnsupportedException;
            var entry: [8]u8 = undefined;
            wire.putU16(&entry, 0, child.inode_off);
            wire.putU16(&entry, 2, @bitCast(@as(i16, @intCast(delta))));
            wire.putU16(&entry, 4, if (child.kind == .dir) wire.inode_type_dir else wire.inode_type_reg);
            wire.putU16(&entry, 6, @intCast(name_length - 1));
            try meta.append(&entry);
            try meta.append(child.name);
            payload += 8 + name_length;
            previous = child.number;
        }
        index += run;
    }
    if (payload + 3 > std.math.maxInt(u16)) return error.UnsupportedException;
    return payload;
}

fn appendInode(meta: anytype, node: *const Node, plan: *const Plan) Exception!void {
    var header: [56]u8 = @splat(0);
    wire.putU16(header[0..], 2, if (node.kind == .dir) wire.mode_dir else wire.mode_file);
    wire.putU16(header[0..], 4, wire.uid_index);
    wire.putU16(header[0..], 6, wire.gid_index);
    wire.putU32(header[0..], 12, node.number);
    if (node.kind == .file) {
        wire.putU16(header[0..], 0, wire.inode_type_reg);
        wire.putU32(header[0..], 16, std.math.cast(u32, node.data_offset) orelse return error.UnsupportedException);
        wire.putU32(header[0..], 20, wire.invalid32);
        wire.putU32(header[0..], 24, 0);
        wire.putU32(header[0..], 28, @intCast(node.data.len));
        try meta.append(header[0..32]);
        var index: usize = 0;
        const count: usize = node.block_count;
        while (index < count) {
            const take = @min(@as(usize, 64), count - index);
            var chunk: [64 * 4]u8 = undefined;
            for (0..take) |step| {
                wire.putU32(&chunk, step * 4, plan.block_heads[node.block_base + index + step]);
            }
            try meta.append(chunk[0 .. @as(usize, take) * 4]);
            index += take;
        }
    } else {
        wire.putU16(header[0..], 0, wire.inode_type_dir);
        wire.putU32(header[0..], 16, node.dir_start);
        wire.putU32(header[0..], 20, 2 + node.subdir_count);
        if (node.dir_size + 3 > std.math.maxInt(u16)) return error.UnsupportedException;
        wire.putU16(header[0..], 24, @intCast(node.dir_size + 3));
        wire.putU16(header[0..], 26, node.dir_offset);
        const parent_number = if (node.number == 1) 1 else plan.nodes[node.parent].number;
        wire.putU32(header[0..], 28, parent_number);
        try meta.append(header[0..32]);
    }
}

const TraverseMode = enum { measure, emit };

fn traverse(comptime mode: TraverseMode, plan: anytype, storage: *workspace.WriterStorage, sink: anytype) Exception!void {
    var data_pos: u64 = wire.super_size;
    for (plan.order) |ni| {
        const node = &plan.nodes[ni];
        if (node.kind != .file) continue;
        if (comptime mode == .emit) {
            if (node.data_offset != data_pos) return error.InternalException;
        } else {
            node.data_offset = data_pos;
        }
        var index: usize = 0;
        const count: usize = node.block_count;
        for (0..count) |block_index| {
            const take = @min(@as(usize, wire.block_size_default), node.data.len - index);
            const raw = node.data[index..][0..take];
            const block = try blockFrame(storage, raw);
            if (comptime mode == .emit) {
                if (block.head != plan.block_heads[node.block_base + block_index]) return error.InternalException;
            } else {
                plan.block_heads[node.block_base + block_index] = block.head;
            }
            try sink.write(block.bytes);
            data_pos = try bounds.addU64(data_pos, block.disk);
            index += take;
        }
    }
    plan.data_total = data_pos - wire.super_size;

    {
        var null_sink = NullSink{};
        var inode_meta = MetaWriter(NullSink).init(
            storage.inode_buf[0..],
            storage.stage[0..wire.metadata_size],
            storage.zstd_ws[0..],
            &null_sink,
        );
        var dir_meta = MetaWriter(NullSink).init(
            storage.dir_buf[0..],
            storage.stage[0..wire.metadata_size],
            storage.zstd_ws[0..],
            &null_sink,
        );
        for (plan.write_order) |ni| {
            const node = &plan.nodes[ni];
            if (node.kind == .dir) {
                if (node.child_count == 0) {
                    node.dir_start = std.math.cast(u32, dir_meta.disk) orelse return error.UnsupportedException;
                    node.dir_offset = 0;
                    node.dir_size = 0;
                } else {
                    const place = try dir_meta.place();
                    node.dir_start = std.math.cast(u32, place.rel) orelse return error.UnsupportedException;
                    node.dir_offset = place.off;
                    const written = try appendDir(&dir_meta, node, plan);
                    node.dir_size = @intCast(written);
                }
            }
            const place = try inode_meta.place();
            node.inode_rel = place.rel;
            node.inode_off = place.off;
            try appendInode(&inode_meta, node, plan);
        }
        try inode_meta.finish();
        try dir_meta.finish();
        plan.inode_disk = inode_meta.disk;
        plan.dir_disk = dir_meta.disk;
        plan.inode_table_start = try bounds.addU64(wire.super_size, plan.data_total);
        plan.dir_table_start = try bounds.addU64(plan.inode_table_start, plan.inode_disk);
        plan.id_start = try bounds.addU64(plan.dir_table_start, plan.dir_disk);
        plan.id_table_start = try bounds.addU64(plan.id_start, 10);
        plan.total = try bounds.addU64(plan.id_start, 18);
        const high = std.math.mul(u64, plan.nodes[0].inode_rel, 1 << 16) catch return error.UnsupportedException;
        plan.root_ref = high | plan.nodes[0].inode_off;
    }
    if (comptime mode == .measure) return;
    const Sink = @TypeOf(sink.*);
    var inode_meta = MetaWriter(Sink).init(
        storage.inode_buf[0..],
        storage.stage[0..wire.metadata_size],
        storage.zstd_ws[0..],
        sink,
    );
    for (plan.write_order) |ni| {
        const node = &plan.nodes[ni];
        const place = try inode_meta.place();
        if (place.rel != node.inode_rel or place.off != node.inode_off) return error.InternalException;
        try appendInode(&inode_meta, node, plan);
    }
    try inode_meta.finish();
    if (inode_meta.disk != plan.inode_disk) return error.InternalException;
    if (@as(u64, sink.pos) != plan.dir_table_start) return error.InternalException;
    var dir_meta = MetaWriter(Sink).init(
        storage.dir_buf[0..],
        storage.stage[0..wire.metadata_size],
        storage.zstd_ws[0..],
        sink,
    );
    for (plan.write_order) |ni| {
        const node = &plan.nodes[ni];
        if (node.kind != .dir) continue;
        if (node.child_count != 0) {
            const place = try dir_meta.place();
            if (place.rel != node.dir_start or place.off != node.dir_offset) return error.InternalException;
        }
        const written = try appendDir(&dir_meta, node, plan);
        if (written != node.dir_size) return error.InternalException;
    }
    try dir_meta.finish();
    if (dir_meta.disk != plan.dir_disk) return error.InternalException;
    if (@as(u64, sink.pos) != plan.id_start) return error.InternalException;
}

fn build(entries: []const Entry, alloc: std.mem.Allocator) Exception!Plan {
    for (entries) |entry| if (entry.data.len > std.math.maxInt(u32)) return error.UnsupportedException;
    const rules = tree.Rules{
        .max_nodes = wire.max_nodes,
        .max_depth = tree.max_path_components,
        .kid_less = tree.lessByName,
        .validate = validateName,
        .precreate_dirs = true,
    };
    const forest = try tree.build(entries, alloc, rules);
    const nodes = alloc.alloc(Node, forest.nodes.len) catch return error.ResourceException;
    for (forest.nodes, 0..) |source, index| {
        nodes[index] = .{
            .kind = if (source.kind == .dir) .dir else .file,
            .name = source.name,
            .parent = source.parent,
            .data = source.data,
            .first_child = source.first_child,
            .child_count = source.child_count,
        };
    }
    for (nodes) |*node| {
        if (node.kind == .dir) node.subdir_count = 0;
    }
    for (nodes[1..]) |node| {
        if (node.kind == .dir) nodes[node.parent].subdir_count += 1;
    }
    for (forest.order, 0..) |node_index, rank| nodes[node_index].number = @intCast(rank + 1);

    var write_order: std.ArrayList(u32) = .empty;
    try postOrder(nodes, forest.kids, 0, &write_order, alloc);

    var total_blocks: usize = 0;
    for (forest.order) |node_index| {
        const node = &nodes[node_index];
        if (node.kind != .file) continue;
        const count = node.data.len / wire.block_size_default + @intFromBool(node.data.len % wire.block_size_default != 0);
        if (count > std.math.maxInt(u32)) return error.UnsupportedException;
        node.block_count = @intCast(count);
        node.block_base = std.math.cast(u32, total_blocks) orelse return error.UnsupportedException;
        total_blocks = try bounds.addUsize(total_blocks, count);
    }
    const block_heads = alloc.alloc(u32, total_blocks) catch return error.ResourceException;

    return .{
        .nodes = nodes,
        .order = forest.order,
        .write_order = write_order.items,
        .kids = forest.kids,
        .block_heads = block_heads,
    };
}

pub fn prepare(entries: []const Entry, storage: *workspace.WriterStorage) Exception!Plan {
    var fba = std.heap.FixedBufferAllocator.init(storage.plan[0..]);
    const alloc = fba.allocator();
    var built = try build(entries, alloc);
    var null_sink = NullSink{};
    try traverse(.measure, &built, storage, &null_sink);
    return built;
}

fn writeIdTable(sink: anytype, built: *const Plan) Exception!void {
    if (@as(u64, sink.pos) != built.id_start) return error.InternalException;
    var header: [2]u8 = undefined;
    wire.putU16(&header, 0, wire.flag_uncompressed_metadata | 8);
    try sink.write(&header);
    var ids: [8]u8 = undefined;
    wire.putU32(&ids, 0, wire.uid_index);
    wire.putU32(&ids, 4, wire.gid_index);
    try sink.write(&ids);
    var index: [8]u8 = undefined;
    wire.putU64(&index, 0, built.id_start);
    try sink.write(&index);
}

pub fn encode(entries: []const Entry, output: []u8, storage: *workspace.WriterStorage) Exception!usize {
    var fba = std.heap.FixedBufferAllocator.init(storage.plan[0..]);
    const alloc = fba.allocator();
    var built = try build(entries, alloc);
    var null_sink = NullSink{};
    try traverse(.measure, &built, storage, &null_sink);
    const total = std.math.cast(usize, built.total) orelse return error.CapacityException;
    if (output.len < total) return error.CapacityException;
    const super = wire.Super{
        .inode_count = @intCast(built.nodes.len),
        .block_size = wire.block_size_default,
        .fragments = 0,
        .compression = wire.compression_zstd,
        .root_ref = built.root_ref,
        .bytes_used = built.total,
        .id_table_start = built.id_table_start,
        .inode_table_start = built.inode_table_start,
        .dir_table_start = built.dir_table_start,
        .fragment_table_start = built.total,
        .lookup_table_start = wire.invalid64,
    };
    super.write(output[0..wire.super_size]);
    var sink = Store{ .bytes = output };
    sink.pos = @intCast(wire.super_size);
    try traverse(.emit, &built, storage, &sink);
    try writeIdTable(&sink, &built);
    if (sink.pos != total) return error.InternalException;
    return total;
}

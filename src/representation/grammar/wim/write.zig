const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const codec = @import("codec.zig");
const metadata = @import("metadata.zig");
const resource = @import("resource.zig");

const isSafeComponent = entry_prim.isSafeComponent;
const leafName = entry_prim.leafName;
const Exception = exception_prim.Exception;
pub const Compression = codec.Codec;
const Entry = metadata.Entry;

pub const EncodeOptions = struct {
    compression: codec.Codec = .store,
    chunk_size: u32 = 0,
    solid: bool = false,
    references: []const []const u8 = &.{},
};

const Node = struct {
    name: []const u8,
    hash: [resource.sha1_len]u8 = @splat(0),
    first_child: u32 = none,
    last_child: u32 = none,
    next_sibling: u32 = none,
    list_off: u64 = 0,
    is_dir: bool = false,

    const none = std.math.maxInt(u32);
};

const Piece = struct {
    hash: [resource.sha1_len]u8,
    table_flags: u8,
    size: u64,
    unpacked: u64,
    offset: ?u64 = null,
    payload: []const u8 = &.{},
};

const Tree = struct {
    nodes: []Node,
    entry_nodes: []u32,
    queue: []u32,
    pieces: []Piece,
    backed: []bool,
    front: usize,
    used: usize = 1,

    const Regions = struct {
        entry_nodes: usize,
        queue: usize,
        pieces: usize,
        backed: usize,
        total: usize,

        fn of(entry_count: usize, node_count: usize) Regions {
            const nodes_bytes = node_count *| @sizeOf(Node);
            const queue = std.mem.alignForward(usize, nodes_bytes +| entry_count * @sizeOf(u32), 8);
            const pieces = std.mem.alignForward(usize, queue +| node_count * @sizeOf(u32), 8);
            const backed = std.mem.alignForward(usize, pieces +| (entry_count + 1) * @sizeOf(Piece), 8);
            return .{
                .entry_nodes = nodes_bytes,
                .queue = queue,
                .pieces = pieces,
                .backed = backed,
                .total = backed +| entry_count,
            };
        }
    };

    fn init(scratch: []u8, entry_count: usize, node_count: usize) Exception!Tree {
        const regions = Regions.of(entry_count, node_count);
        const area = try alignedTail(scratch, regions.total, @alignOf(Node));
        const count = entry_count;
        return .{
            .nodes = @alignCast(std.mem.bytesAsSlice(Node, area[0 .. node_count * @sizeOf(Node)])),
            .entry_nodes = @alignCast(std.mem.bytesAsSlice(u32, area[regions.entry_nodes..][0 .. count * @sizeOf(u32)])),
            .queue = @alignCast(std.mem.bytesAsSlice(u32, area[regions.queue..][0 .. node_count * @sizeOf(u32)])),
            .pieces = @alignCast(std.mem.bytesAsSlice(Piece, area[regions.pieces..][0 .. (count + 1) * @sizeOf(Piece)])),
            .backed = @alignCast(std.mem.bytesAsSlice(bool, area[regions.backed..][0..count])),
            .front = @intFromPtr(area.ptr) - @intFromPtr(scratch.ptr),
        };
    }

    fn build(self: *Tree, entries: []const Entry) Exception!void {
        self.nodes[0] = .{ .name = "", .is_dir = true };
        @memset(self.backed, false);
        for (entries, 0..) |entry, index| {
            if (std.mem.findScalar(u8, entry.name, 0) != null) return error.CallException;
            self.entry_nodes[index] = try self.resolveParent(entry.name);
        }
        for (entries, 0..) |entry, index| {
            const parent = self.entry_nodes[index];
            const leaf = leafName(entry.name) orelse return error.CallException;
            if (!isSafeComponent(leaf)) return error.CallException;
            if (entry.is_dir) {
                if (entry.data.len != 0) return error.CallException;
                if (self.find(parent, leaf)) |existing| {
                    if (!self.nodes[existing].is_dir) return error.CallException;
                    self.entry_nodes[index] = existing;
                    continue;
                }
                const dir_node = try self.add(parent, leaf, true);
                self.entry_nodes[index] = dir_node;
                continue;
            }
            if (self.find(parent, leaf)) |existing| {
                if (!self.nodes[existing].is_dir or entry.data.len != 0) return error.CallException;
                self.entry_nodes[index] = existing;
                continue;
            }
            const node = try self.add(parent, leaf, false);
            if (entry.data.len != 0) std.crypto.hash.Sha1.hash(entry.data, &self.nodes[node].hash, .{});
            self.entry_nodes[index] = node;
        }
    }

    fn markBacked(self: *Tree, refs: []const []const u8, region: []u8) Exception!void {
        for (refs) |ref| {
            const table = try resource.decodedTable(ref, region);
            for (self.entry_nodes, 0..) |node_index, index| {
                if (self.backed[index]) continue;
                if (self.nodes[node_index].is_dir) continue;
                if (resource.isZeroHash(&self.nodes[node_index].hash)) continue;
                if (resource.tableHas(table, &self.nodes[node_index].hash)) self.backed[index] = true;
            }
        }
    }

    fn resolveParent(self: *Tree, name: []const u8) Exception!u32 {
        var parent: u32 = 0;
        var components = std.mem.splitScalar(u8, name, '/');
        var current = components.next() orelse return error.CallException;
        while (components.next()) |next| {
            if (!isSafeComponent(current)) return error.CallException;
            parent = try self.directory(parent, current);
            current = next;
        }
        if (!isSafeComponent(current)) return error.CallException;
        return parent;
    }

    fn add(self: *Tree, parent: u32, name: []const u8, is_dir: bool) Exception!u32 {
        if (self.used == self.nodes.len) return error.ResourceException;
        const index: u32 = @intCast(self.used);
        self.used += 1;
        self.nodes[index] = .{ .name = name, .is_dir = is_dir };
        const holder = &self.nodes[parent];
        if (holder.last_child == Node.none) holder.first_child = index else self.nodes[holder.last_child].next_sibling = index;
        holder.last_child = index;
        return index;
    }

    fn find(self: *const Tree, parent: u32, name: []const u8) ?u32 {
        var cursor = self.nodes[parent].first_child;
        while (cursor != Node.none) : (cursor = self.nodes[cursor].next_sibling) {
            if (std.mem.eql(u8, self.nodes[cursor].name, name)) return cursor;
        }
        return null;
    }

    fn directory(self: *Tree, parent: u32, name: []const u8) Exception!u32 {
        if (self.find(parent, name)) |existing| {
            if (!self.nodes[existing].is_dir) return error.CallException;
            return existing;
        }
        return self.add(parent, name, true);
    }

    fn listLen(self: *const Tree, dir: u32) Exception!u64 {
        var total: u64 = 8;
        var cursor = self.nodes[dir].first_child;
        while (cursor != Node.none) : (cursor = self.nodes[cursor].next_sibling) {
            total = try bounds.addU64(total, try metadata.recordLen(self.nodes[cursor].name));
        }
        return total;
    }

    fn layout(self: *Tree) Exception!u64 {
        var cursor = try bounds.addU64(metadata.security_len + metadata.root_record_len, 8);
        self.nodes[0].list_off = cursor;
        cursor = try bounds.addU64(cursor, try self.listLen(0));
        var head: usize = 0;
        var tail: usize = 0;
        self.queue[tail] = 0;
        tail += 1;
        while (head < tail) : (head += 1) {
            var child = self.nodes[self.queue[head]].first_child;
            while (child != Node.none) : (child = self.nodes[child].next_sibling) {
                if (!self.nodes[child].is_dir) continue;
                if (tail == self.queue.len) return error.ResourceException;
                self.nodes[child].list_off = cursor;
                cursor = try bounds.addU64(cursor, try self.listLen(child));
                self.queue[tail] = child;
                tail += 1;
            }
        }
        return cursor;
    }

    fn write(self: *const Tree, metadata_image: []u8) Exception!void {
        @memset(metadata_image, 0);
        std.mem.writeInt(u32, metadata_image[0..4], metadata.security_len, .little);
        const no_hash: [resource.sha1_len]u8 = @splat(0);
        _ = try metadata.writeDentry(metadata_image[metadata.security_len..], "", &no_hash, self.nodes[0].list_off, true);
        var index: u32 = 0;
        while (index < self.used) : (index += 1) {
            if (!self.nodes[index].is_dir) continue;
            var at: usize = std.math.cast(usize, self.nodes[index].list_off) orelse return error.ResourceException;
            var child = self.nodes[index].first_child;
            while (child != Node.none) : (child = self.nodes[child].next_sibling) {
                const node = self.nodes[child];
                at += try metadata.writeDentry(metadata_image[at..], node.name, &node.hash, if (node.is_dir) node.list_off else 0, node.is_dir);
            }
        }
    }

    fn fileCount(self: *const Tree) usize {
        var count: usize = 0;
        var index: u32 = 0;
        while (index < self.used) : (index += 1) {
            if (!self.nodes[index].is_dir) count += 1;
        }
        return count;
    }
};

pub fn alignedTail(scratch: []u8, bytes: usize, alignment: usize) Exception![]u8 {
    if (bytes > scratch.len) return error.ResourceException;
    const base = @intFromPtr(scratch.ptr);
    const start = ((base + scratch.len - bytes) & ~(alignment - 1));
    if (start < base) return error.ResourceException;
    return scratch[start - base ..][0..bytes];
}

fn blobTableLen(piece_count: usize) u64 {
    return @as(u64, piece_count + 2) * resource.blob_row_size;
}

fn xmlLen(file_count: usize, base: u64) Exception!u64 {
    var total = base;
    var iter: usize = 0;
    while (iter < 8) : (iter += 1) {
        var counter = CountSink{};
        try writeTocXml(&counter, file_count, total);
        const next = try bounds.addU64(base, counter.pos);
        if (next == total) return counter.pos;
        total = next;
    }
    var counter = CountSink{};
    try writeTocXml(&counter, file_count, total);
    return counter.pos;
}

fn writeAscii16(sink: anytype, byte: u8) Exception!void {
    var pair: [2]u8 = .{ byte, 0 };
    try sink.write(&pair);
}

fn writeTocXml(sink: anytype, file_count: usize, total: u64) Exception!void {
    const text_parts = [_][]const u8{
        "<WIM><IMAGE INDEX=\"1\"><NAME>image</NAME><DIRCOUNT>0</DIRCOUNT><FILECOUNT>",
        "</FILECOUNT><TOTALBYTES>",
        "</TOTALBYTES><HARDLINKBYTES>0</HARDLINKBYTES></IMAGE><TOTALBYTES>",
        "</TOTALBYTES></WIM>",
    };
    var total_buf: [24]u8 = undefined;
    var file_buf: [24]u8 = undefined;
    const total_text = std.mem.print(&total_buf, "{d}", .{total}) catch return error.CapacityException;
    const file_text = std.mem.print(&file_buf, "{d}", .{file_count}) catch return error.CapacityException;
    try sink.write(&[_]u8{ 0xFF, 0xFE });
    for (text_parts[0]) |byte| try writeAscii16(sink, byte);
    for (file_text) |byte| try writeAscii16(sink, byte);
    for (text_parts[1]) |byte| try writeAscii16(sink, byte);
    for (total_text) |byte| try writeAscii16(sink, byte);
    for (text_parts[2]) |byte| try writeAscii16(sink, byte);
    for (total_text) |byte| try writeAscii16(sink, byte);
    for (text_parts[3]) |byte| try writeAscii16(sink, byte);
}

const CountSink = struct {
    pos: u64 = 0,

    fn write(self: *CountSink, bytes: []const u8) Exception!void {
        self.pos = try bounds.addU64(self.pos, bytes.len);
    }
};

const HeaderSpec = struct {
    version: u32 = resource.version,
    flags: u32 = 0,
    chunk_size: u32 = 0,
};

const Layout = struct {
    table_off: u64,
    xml_off: u64,
    xml_len: u64,
    total: u64,
};

fn layoutFor(file_count: usize, metadata_len: u64, piece_count: usize, payload_len: u64) Exception!Layout {
    const table_len = blobTableLen(piece_count);
    const table_off = try bounds.addU64(try bounds.addU64(resource.header_size, metadata_len), payload_len);
    const xml_off = try bounds.addU64(table_off, table_len);
    const table_xml_len = try xmlLen(file_count, xml_off);
    return .{
        .table_off = table_off,
        .xml_off = xml_off,
        .xml_len = table_xml_len,
        .total = try bounds.addU64(xml_off, table_xml_len),
    };
}

fn emit(file_count: usize, metadata_image: []const u8, pieces: []const Piece, output: []u8, fields: HeaderSpec) Exception!usize {
    var payload_len: u64 = 0;
    for (pieces) |piece| payload_len = try bounds.addU64(payload_len, piece.payload.len);
    const layout = try layoutFor(file_count, metadata_image.len, pieces.len, payload_len);
    const table_len = blobTableLen(pieces.len);

    var guid: [16]u8 = undefined;
    for (&guid, 0..) |*byte, i| byte.* = @intCast(0x5A + i);
    const compression = try codec.fromHeader(fields.flags);
    const header = resource.Header{
        .version = fields.version,
        .flags = fields.flags,
        .chunk_size = fields.chunk_size,
        .guid = guid,
        .part = 1,
        .total = 1,
        .image_count = 1,
        .blob_table = .{ .size_in_wim = table_len, .flags = 0, .offset = layout.table_off, .uncompressed_size = table_len },
        .xml = .{ .size_in_wim = layout.xml_len, .flags = 0, .offset = layout.xml_off, .uncompressed_size = layout.xml_len },
        .boot = resource.Reshdr.zero,
        .integrity = resource.Reshdr.zero,
        .boot_index = 0,
        .compression = compression,
    };
    var header_bytes: [resource.header_size]u8 = undefined;
    header.write(&header_bytes);

    var sink = binary.WriteCursor{ .buffer = output };
    sink.write(&header_bytes) catch return error.CapacityException;
    sink.write(metadata_image) catch return error.CapacityException;
    for (pieces) |piece| sink.write(piece.payload) catch return error.CapacityException;

    var row: [resource.blob_row_size]u8 = undefined;
    var cursor = try bounds.addU64(resource.header_size, metadata_image.len);
    for (pieces) |piece| {
        resource.Row.write(&row, .{
            .res = .{ .size_in_wim = piece.size, .flags = piece.table_flags, .offset = piece.offset orelse cursor, .uncompressed_size = piece.unpacked },
            .part = 1,
            .refcnt = 1,
            .hash = piece.hash,
        });
        sink.write(&row) catch return error.CapacityException;
        cursor = try bounds.addU64(cursor, piece.payload.len);
    }
    var metadata_hash: [resource.sha1_len]u8 = undefined;
    std.crypto.hash.Sha1.hash(metadata_image, &metadata_hash, .{});
    resource.Row.write(&row, .{
        .res = .{ .size_in_wim = metadata_image.len, .flags = resource.reshdr_metadata, .offset = resource.header_size, .uncompressed_size = metadata_image.len },
        .part = 1,
        .refcnt = 1,
        .hash = metadata_hash,
    });
    sink.write(&row) catch return error.CapacityException;
    const zeros: [resource.blob_row_size]u8 = @splat(0);
    sink.write(&zeros) catch return error.CapacityException;

    try writeTocXml(&sink, file_count, layout.total);
    return sink.pos;
}

fn storedPieces(entries: []const Entry, tree: *const Tree, out: []Piece) usize {
    var count: usize = 0;
    for (entries, 0..) |entry, index| {
        const node = tree.nodes[tree.entry_nodes[index]];
        if (node.is_dir) continue;
        if (tree.backed[index]) continue;
        if (entry.data.len == 0) continue;
        out[count] = .{ .hash = node.hash, .table_flags = 0, .size = entry.data.len, .unpacked = entry.data.len, .payload = entry.data };
        count += 1;
    }
    return count;
}

fn worstCaseNodes(entries: []const Entry) Exception!u64 {
    var total: u64 = 1;
    for (entries) |entry| {
        total = try bounds.addU64(total, 1);
        total = try bounds.addU64(total, std.mem.count(u8, entry.name, "/"));
    }
    return total;
}

fn treeOf(entries: []const Entry, scratch: []u8) Exception!Tree {
    const node_count = std.math.cast(usize, try worstCaseNodes(entries)) orelse return error.ResourceException;
    return Tree.init(scratch, entries.len, node_count);
}

pub fn archiveSize(entries: []const Entry, scratch: []u8) Exception!u64 {
    var tree = try treeOf(entries, scratch);
    try tree.build(entries);
    const metadata_len = try tree.layout();
    var payload_len: u64 = 0;
    var file_count: usize = 0;
    var piece_count: usize = 0;
    for (entries, 0..) |entry, index| {
        if (tree.nodes[tree.entry_nodes[index]].is_dir) continue;
        file_count += 1;
        if (entry.data.len != 0) {
            payload_len = try bounds.addU64(payload_len, entry.data.len);
            piece_count += 1;
        }
    }
    return (try layoutFor(file_count, metadata_len, piece_count, payload_len)).total;
}

pub fn writeScratchLen(entries: []const Entry) Exception!usize {
    var needed: u64 = metadata.security_len + 8 + metadata.root_record_len;
    var max_name_len: usize = 0;
    for (entries) |entry| {
        const leaf = leafName(entry.name) orelse return error.CallException;
        needed = try bounds.addU64(needed, metadata.dentryWireLen(try metadata.utf16Len(leaf)));
        max_name_len = @max(max_name_len, entry.name.len);
    }
    const node_count = try worstCaseNodes(entries);
    const max_rec: u64 = metadata.dentryWireLen(max_name_len);
    const per_node = std.math.add(u64, 8, max_rec) catch return error.ResourceException;
    const records = std.math.mul(u64, node_count, per_node) catch return error.ResourceException;
    needed = try bounds.addU64(needed, records);
    const regions = Tree.Regions.of(entries.len, std.math.cast(usize, node_count) orelse return error.ResourceException);
    needed = try bounds.addU64(needed, @as(u64, regions.total) + @alignOf(Node) - 1);
    return std.math.cast(usize, needed) orelse return error.ResourceException;
}

fn metadataUpperBound(entries: []const Entry) Exception!u64 {
    var total: u64 = metadata.security_len + metadata.root_record_len + 16;
    for (entries) |entry| {
        total = try bounds.addU64(total, try metadata.recordLen(entry.name));
        for (entry.name) |byte| {
            if (byte == '/') total = try bounds.addU64(total, 8);
        }
    }
    return total;
}

fn validateOptions(options: EncodeOptions) Exception!void {
    if (options.compression == .store) {
        if (options.solid or options.chunk_size != 0) return error.CallException;
        return;
    }
    const cs: u32 = if (options.chunk_size == 0) codec.spec(options.compression).default_chunk else options.chunk_size;
    codec.validateChunk(options.compression, cs) catch return error.CallException;
    if (options.solid and options.references.len != 0) return error.UnsupportedException;
}

fn chunkSizeFor(options: EncodeOptions) u32 {
    return if (options.chunk_size == 0) codec.spec(options.compression).default_chunk else options.chunk_size;
}

fn storeChunk(c: codec.Codec, chunk_size: u32, input: []const u8, out: []u8, ws: []u8, dest: []u8) Exception!usize {
    const packed_len = codec.spec(c).encode(chunk_size, input, out, ws) catch |err| switch (err) {
        error.CapacityException => {
            @memcpy(dest[0..input.len], input);
            return input.len;
        },
        else => return err,
    };
    if (packed_len >= input.len) {
        @memcpy(dest[0..input.len], input);
        return input.len;
    }
    @memcpy(dest[0..packed_len], out[0..packed_len]);
    return packed_len;
}

pub fn encode(entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    return encodeStored(entries, output, scratch, &.{});
}

fn encodeStored(entries: []const Entry, output: []u8, scratch: []u8, refs: []const []const u8) Exception!usize {
    var tree = try treeOf(entries, scratch);
    try tree.build(entries);
    if (refs.len != 0) try tree.markBacked(refs, scratch[0..tree.front]);
    const metadata_len = try tree.layout();
    if (metadata_len > tree.front) return error.ResourceException;
    const metadata_image = scratch[0..@intCast(metadata_len)];
    try tree.write(metadata_image);
    const count = storedPieces(entries, &tree, tree.pieces);
    return emit(tree.fileCount(), metadata_image, tree.pieces[0..count], output, .{});
}

pub fn encodeWorkspaceSize(entries: []const Entry, options: EncodeOptions) Exception!usize {
    try validateOptions(options);
    if (options.compression == .store) return 0;
    const cs = chunkSizeFor(options);
    const cs64: u64 = cs;
    var staged: u64 = 0;
    var total: u64 = 0;
    for (entries) |entry| {
        const chunks = codec.chunkCount(entry.data.len, cs64);
        staged = try bounds.addU64(staged, try bounds.addU64((chunks -| 1) * 4, entry.data.len));
        total = try bounds.addU64(total, entry.data.len);
    }
    if (options.solid) {
        const chunks = codec.chunkCount(total, cs64);
        staged = try bounds.addU64(staged, try bounds.addU64(16, try bounds.addU64(chunks * 4, total)));
    }
    const codec_ws: u64 = codec.spec(options.compression).workspace(cs);
    const chunk_room: u64 = 3 * (@as(u64, cs) + 16);
    const room = try bounds.addU64(try metadataUpperBound(entries), try bounds.addU64(codec_ws, chunk_room));
    const nodes: usize = std.math.cast(usize, try worstCaseNodes(entries)) orelse return error.ResourceException;
    const tree_room: u64 = Tree.Regions.of(entries.len, nodes).total;
    return std.math.cast(usize, try bounds.addU64(room, try bounds.addU64(staged, try bounds.addU64(tree_room, @alignOf(Node))))) orelse error.ResourceException;
}

pub fn encodeEx(entries: []const Entry, output: []u8, scratch: []u8, options: EncodeOptions) Exception!usize {
    try validateOptions(options);
    if (options.compression == .store) return encodeStored(entries, output, scratch, options.references);

    const c = options.compression;
    const cs = chunkSizeFor(options);
    const cs64: u64 = cs;
    const spec = codec.spec(c);
    const codec_ws: usize = spec.workspace(cs);

    var tree = try treeOf(entries, scratch);
    try tree.build(entries);
    if (options.references.len != 0) try tree.markBacked(options.references, scratch[0..tree.front]);
    const metadata_len = try tree.layout();
    const metadata_usize = std.math.cast(usize, metadata_len) orelse return error.ResourceException;

    const input_room: usize = @as(usize, cs) + 16;
    const out_room: usize = 2 * (@as(usize, cs) + 16);
    const chunk_room = try bounds.addUsize(input_room, out_room);
    const room = try bounds.addUsize(codec_ws, chunk_room);
    if (metadata_usize > tree.front or tree.front - metadata_usize < room) return error.ResourceException;
    const stage_end = tree.front - room;
    const chunk_buf = scratch[tree.front - chunk_room .. tree.front];
    const gather = chunk_buf[0..input_room];
    const out_buf = chunk_buf[input_room..];
    const ws = scratch[stage_end..][0..codec_ws];
    const stage = scratch[metadata_usize..stage_end];
    const metadata_image = scratch[0..metadata_usize];
    try tree.write(metadata_image);
    var staged_len: usize = 0;
    var count: usize = 0;

    if (!options.solid) {
        for (entries, 0..) |entry, index| {
            const node = tree.nodes[tree.entry_nodes[index]];
            if (node.is_dir) continue;
            if (tree.backed[index]) continue;
            if (entry.data.len == 0) continue;
            const chunks = codec.chunkCount(entry.data.len, cs64);
            const table_bytes = std.math.cast(usize, (chunks -| 1) * 4) orelse return error.ResourceException;
            const blob_len = try bounds.addUsize(table_bytes, entry.data.len);
            const block_len = try bounds.addUsize(staged_len, blob_len);
            if (block_len > stage.len) return error.ResourceException;
            const blob = stage[staged_len..][0..blob_len];
            var cursor: usize = table_bytes;
            var end: u32 = 0;
            var i: u64 = 0;
            while (i < chunks) : (i += 1) {
                const start: usize = std.math.cast(usize, i * cs64) orelse return error.ResourceException;
                const remaining: u64 = entry.data.len - start;
                const take: usize = @intCast(@min(cs64, remaining));
                const n = try storeChunk(c, cs, entry.data[start..][0..take], out_buf, ws, blob[cursor..]);
                if (i + 1 != chunks) {
                    end = std.math.add(u32, end, std.math.cast(u32, n) orelse return error.ResourceException) catch return error.ResourceException;
                    std.mem.writeInt(u32, blob[@intCast(i * 4)..][0..4], end, .little);
                }
                cursor += n;
            }
            tree.pieces[count] = .{
                .hash = node.hash,
                .table_flags = resource.reshdr_compressed,
                .size = cursor,
                .unpacked = entry.data.len,
                .payload = blob[0..cursor],
            };
            count += 1;
            staged_len += cursor;
        }
    } else {
        var total: u64 = 0;
        for (entries) |entry| total = try bounds.addU64(total, entry.data.len);
        const chunks = codec.chunkCount(total, cs64);
        const table_bytes: u64 = chunks * 4;
        const need: u64 = try bounds.addU64(try bounds.addU64(16, table_bytes), total);
        const need_usize = std.math.cast(usize, need) orelse return error.ResourceException;
        if (need_usize > stage.len - staged_len) return error.ResourceException;
        const blob = stage[staged_len..][0..need_usize];
        std.mem.writeInt(u64, blob[0..8], total, .little);
        std.mem.writeInt(u32, blob[8..12], cs, .little);
        std.mem.writeInt(u32, blob[12..16], spec.format, .little);
        var cursor: usize = 16 + @as(usize, @intCast(table_bytes));
        var uoff: u64 = 0;
        var i: u64 = 0;
        while (i < chunks) : (i += 1) {
            const want: usize = @intCast(@min(cs64, total - uoff));
            var gathered: usize = 0;
            var src_off: u64 = uoff;
            while (gathered < want) {
                var e: usize = 0;
                var base: u64 = 0;
                while (e < entries.len) : (e += 1) {
                    const next = try bounds.addU64(base, entries[e].data.len);
                    if (src_off < next) break;
                    base = next;
                }
                if (e == entries.len) return error.InternalException;
                const avail: usize = @intCast(try bounds.addU64(base, entries[e].data.len) - src_off);
                const take = @min(avail, want - gathered);
                @memcpy(gather[gathered..][0..take], entries[e].data[@intCast(src_off - base)..][0..take]);
                gathered += take;
                src_off = try bounds.addU64(src_off, take);
            }
            const n = try storeChunk(c, cs, gather[0..want], out_buf, ws, blob[cursor..]);
            std.mem.writeInt(u32, blob[16 + @as(usize, @intCast(i * 4)) ..][0..4], std.math.cast(u32, n) orelse return error.ResourceException, .little);
            cursor += n;
            uoff += want;
        }
        tree.pieces[count] = .{
            .hash = @splat(0),
            .table_flags = resource.reshdr_solid | resource.reshdr_compressed,
            .size = cursor,
            .unpacked = resource.solid_magic,
            .payload = blob[0..cursor],
        };
        count += 1;
        var run_off: u64 = 0;
        for (entries, 0..) |entry, index| {
            const node = tree.nodes[tree.entry_nodes[index]];
            if (node.is_dir) continue;
            if (entry.data.len == 0) continue;
            tree.pieces[count] = .{
                .hash = node.hash,
                .table_flags = resource.reshdr_solid,
                .size = entry.data.len,
                .unpacked = entry.data.len,
                .offset = run_off,
            };
            count += 1;
            run_off = try bounds.addU64(run_off, entry.data.len);
        }
    }

    return emit(tree.fileCount(), metadata_image, tree.pieces[0..count], output, .{
        .version = if (options.solid) resource.version_solid else resource.version,
        .flags = codec.flag_compression | spec.header_flag,
        .chunk_size = cs,
    });
}

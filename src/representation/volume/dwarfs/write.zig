const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const tree = @import("../tree.zig");
const image = @import("image.zig");
const metadata_mod = @import("metadata.zig");
const schema_mod = @import("schema.zig");

const Entry = entry_prim.Entry;
const Exception = exception_prim.Exception;
const Field = schema_mod.Field;
const Layout = schema_mod.Layout;

const block_size: u32 = 16 * 1024 * 1024;
const data_cap: usize = 512 * 1024;
const max_entries: usize = 4096;
const max_nodes: usize = 512;

const l_u32: i16 = 0;
const l_u64: i16 = 1;
const l_bool: i16 = 2;
const l_vec_u32: i16 = 3;
const l_chunk: i16 = 4;
const l_vec_chunk: i16 = 5;
const l_directory: i16 = 6;
const l_vec_directory: i16 = 7;
const l_inode: i16 = 8;
const l_vec_inode: i16 = 9;
const l_dirent: i16 = 10;
const l_vec_dirent: i16 = 11;
const l_opt_dirent: i16 = 12;
const l_string: i16 = 13;
const l_names: i16 = 14;
const l_opt_names: i16 = 15;
const l_root: i16 = 16;

const vec_u32_fields = [_]Field{
    .{ .id = 2, .layout = l_u32, .offset = 0 },
    .{ .id = 1, .layout = l_u32, .offset = -32 },
    .{ .id = 3, .layout = l_u32, .offset = 0 },
};
const chunk_fields = [_]Field{
    .{ .id = 1, .layout = l_u32, .offset = 0 },
    .{ .id = 2, .layout = l_u32, .offset = -32 },
    .{ .id = 3, .layout = l_u32, .offset = -64 },
};
const vec_chunk_fields = [_]Field{
    .{ .id = 2, .layout = l_u32, .offset = 0 },
    .{ .id = 1, .layout = l_u32, .offset = -32 },
    .{ .id = 3, .layout = l_chunk, .offset = 0 },
};
const directory_fields = [_]Field{
    .{ .id = 1, .layout = l_u32, .offset = 0 },
    .{ .id = 2, .layout = l_u32, .offset = -32 },
    .{ .id = 3, .layout = l_u32, .offset = -64 },
};
const vec_directory_fields = [_]Field{
    .{ .id = 2, .layout = l_u32, .offset = 0 },
    .{ .id = 1, .layout = l_u32, .offset = -32 },
    .{ .id = 3, .layout = l_directory, .offset = 0 },
};
const inode_fields = [_]Field{
    .{ .id = 1, .layout = l_u32, .offset = 0 },
    .{ .id = 2, .layout = l_u32, .offset = -32 },
    .{ .id = 3, .layout = l_u32, .offset = -64 },
    .{ .id = 4, .layout = l_u32, .offset = -96 },
    .{ .id = 5, .layout = l_u32, .offset = -128 },
    .{ .id = 14, .layout = l_u32, .offset = -160 },
};
const vec_inode_fields = [_]Field{
    .{ .id = 2, .layout = l_u32, .offset = 0 },
    .{ .id = 1, .layout = l_u32, .offset = -32 },
    .{ .id = 3, .layout = l_inode, .offset = 0 },
};
const dirent_fields = [_]Field{
    .{ .id = 1, .layout = l_u32, .offset = 0 },
    .{ .id = 2, .layout = l_u32, .offset = -32 },
};
const vec_dirent_fields = [_]Field{
    .{ .id = 2, .layout = l_u32, .offset = 0 },
    .{ .id = 1, .layout = l_u32, .offset = -32 },
    .{ .id = 3, .layout = l_dirent, .offset = 0 },
};
const opt_dirent_fields = [_]Field{
    .{ .id = 1, .layout = l_bool, .offset = 0 },
    .{ .id = 2, .layout = l_vec_dirent, .offset = -1 },
};
const string_fields = [_]Field{
    .{ .id = 1, .layout = l_u32, .offset = 0 },
    .{ .id = 2, .layout = l_u32, .offset = -32 },
};
const names_fields = [_]Field{
    .{ .id = 1, .layout = l_string, .offset = 0 },
    .{ .id = 3, .layout = l_vec_u32, .offset = -64 },
};
const opt_names_fields = [_]Field{
    .{ .id = 1, .layout = l_bool, .offset = 0 },
    .{ .id = 2, .layout = l_names, .offset = -1 },
};
const root_fields = [_]Field{
    .{ .id = 1, .layout = l_vec_chunk, .offset = 0 },
    .{ .id = 2, .layout = l_vec_directory, .offset = -64 },
    .{ .id = 3, .layout = l_vec_inode, .offset = -128 },
    .{ .id = 4, .layout = l_vec_u32, .offset = -192 },
    .{ .id = 7, .layout = l_vec_u32, .offset = -256 },
    .{ .id = 8, .layout = l_vec_u32, .offset = -320 },
    .{ .id = 9, .layout = l_vec_u32, .offset = -384 },
    .{ .id = 12, .layout = l_u64, .offset = -448 },
    .{ .id = 15, .layout = l_u32, .offset = -512 },
    .{ .id = 16, .layout = l_u64, .offset = -544 },
    .{ .id = 19, .layout = l_opt_dirent, .offset = -608 },
    .{ .id = 24, .layout = l_opt_names, .offset = -673 },
};

const canonical_layouts = [_]Layout{
    .{ .size = 0, .bits = 32, .fields = &.{} },
    .{ .size = 0, .bits = 64, .fields = &.{} },
    .{ .size = 0, .bits = 1, .fields = &.{} },
    .{ .size = 0, .bits = 64, .fields = &vec_u32_fields },
    .{ .size = 0, .bits = 96, .fields = &chunk_fields },
    .{ .size = 0, .bits = 64, .fields = &vec_chunk_fields },
    .{ .size = 0, .bits = 96, .fields = &directory_fields },
    .{ .size = 0, .bits = 64, .fields = &vec_directory_fields },
    .{ .size = 0, .bits = 192, .fields = &inode_fields },
    .{ .size = 0, .bits = 64, .fields = &vec_inode_fields },
    .{ .size = 0, .bits = 64, .fields = &dirent_fields },
    .{ .size = 0, .bits = 64, .fields = &vec_dirent_fields },
    .{ .size = 0, .bits = 65, .fields = &opt_dirent_fields },
    .{ .size = 0, .bits = 64, .fields = &string_fields },
    .{ .size = 0, .bits = 128, .fields = &names_fields },
    .{ .size = 0, .bits = 129, .fields = &opt_names_fields },
    .{ .size = 101, .bits = 802, .fields = &root_fields },
};

pub const canonical: schema_mod.Schema = .{ .layouts = &canonical_layouts, .root = l_root };

const Kind = enum { dir, file };

const Node = struct {
    kind: Kind,
    name: []const u8,
    parent: u32,
    data: []const u8 = &.{},
    number: u32 = 0,
    first_child: u32 = 0,
    child_count: u32 = 0,
};

pub const Model = struct {
    nodes: []const Node,
    kids: []const u32,
    dir_order: []const u32,
    file_order: []const u32,
    directory_count: u64,
    file_count: u64,
    names_len: u64,
};

fn validateName(name: []const u8) Exception!void {
    try tree.validateName(name);
}

pub fn buildModel(arena: std.mem.Allocator, entries: []const Entry) Exception!Model {
    if (entries.len == 0 or entries.len > max_entries) return error.UnsupportedException;
    for (entries) |entry| if (entry.data.len > @as(usize, block_size)) return error.UnsupportedException;
    const rules = tree.Rules{
        .max_nodes = max_nodes,
        .max_depth = tree.max_path_components,
        .kid_less = tree.lessByName,
        .validate = validateName,
        .precreate_dirs = true,
    };
    const forest = try tree.build(entries, arena, rules);
    const nodes = arena.alloc(Node, forest.nodes.len) catch return error.ResourceException;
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
    for (forest.dirs, 0..) |node_index, rank| nodes[node_index].number = @intCast(rank);
    const directory_count: u32 = @intCast(forest.dirs.len);
    for (forest.files, 0..) |node_index, rank| nodes[node_index].number = directory_count + @as(u32, @intCast(rank));

    var names_len: u64 = 0;
    for (nodes) |node| {
        names_len = try bounds.addU64(names_len, node.name.len);
    }
    return .{
        .nodes = nodes,
        .kids = forest.kids,
        .dir_order = forest.dirs,
        .file_order = forest.files,
        .directory_count = directory_count,
        .file_count = @intCast(forest.files.len),
        .names_len = names_len,
    };
}

fn dataLength(model: Model) Exception!u64 {
    var total: u64 = 0;
    for (model.file_order) |node_index| {
        total = try bounds.addU64(total, model.nodes[node_index].data.len);
    }
    return total;
}

fn assemble(arena: std.mem.Allocator, model: Model) Exception!metadata_mod.Metadata {
    const dirs: usize = @intCast(model.directory_count);
    const files: usize = @intCast(model.file_count);
    const records = files + dirs;

    const chunks = arena.alloc(metadata_mod.Chunk, files) catch return error.ResourceException;
    const chunk_table = arena.alloc(u32, files + 1) catch return error.ResourceException;
    const directories = arena.alloc(u32, (dirs + 1) * 3) catch return error.ResourceException;
    const inodes = arena.alloc(u32, (dirs + files) * 6) catch return error.ResourceException;
    const entries = arena.alloc(metadata_mod.DirEntry, records) catch return error.ResourceException;
    const names = arena.alloc(u8, @intCast(model.names_len)) catch return error.ResourceException;
    const names_index = arena.alloc(u32, records + 1) catch return error.ResourceException;

    var total_size: u64 = 0;
    var chunk_offset: u32 = 0;
    chunk_table[0] = 0;
    for (model.file_order, 0..) |node_index, index| {
        const node = model.nodes[node_index];
        const size: u32 = @intCast(node.data.len);
        chunks[index] = .{ .block = 0, .offset = chunk_offset, .size = size };
        chunk_offset = std.math.add(u32, chunk_offset, size) catch return error.UnsupportedException;
        chunk_table[index + 1] = @intCast(index + 1);
        total_size = try bounds.addU64(total_size, node.data.len);
    }
    if (total_size > data_cap) return error.UnsupportedException;

    @memset(inodes, 0);
    for (model.file_order, 0..) |_, index| {
        inodes[6 * (dirs + index) + 1] = 1;
    }

    const first_record = arena.alloc(u32, dirs) catch return error.ResourceException;
    var record: u32 = 1;
    for (model.dir_order, 0..) |node_index, index| {
        first_record[index] = record;
        record += model.nodes[node_index].child_count;
    }

    const record_of = arena.alloc(u32, model.nodes.len) catch return error.ResourceException;
    @memset(record_of, 0);
    for (model.dir_order, 0..) |node_index, index| {
        const node = model.nodes[node_index];
        const start: usize = node.first_child;
        const count: usize = node.child_count;
        for (model.kids[start..][0..count], 0..) |child, offset| {
            record_of[child] = first_record[index] + @as(u32, @intCast(offset));
        }
    }

    for (model.dir_order, 0..) |node_index, index| {
        const node = model.nodes[node_index];
        const self_entry: u32 = if (index == 0) 0 else record_of[node_index];
        const parent_entry: u32 = if (index == 0) 0 else record_of[node.parent];
        directories[3 * index] = parent_entry;
        directories[3 * index + 1] = first_record[index];
        directories[3 * index + 2] = self_entry;
    }
    directories[3 * dirs] = 0;
    directories[3 * dirs + 1] = @intCast(records);
    directories[3 * dirs + 2] = 0;

    entries[0] = .{ .name_index = 0, .inode_num = 0 };
    names_index[0] = 0;
    var name_at: usize = 0;
    record = 1;
    for (model.dir_order) |node_index| {
        const node = model.nodes[node_index];
        const start: usize = node.first_child;
        const count: usize = node.child_count;
        for (model.kids[start..][0..count]) |child_index| {
            const child = model.nodes[child_index];
            names_index[record] = @intCast(name_at);
            @memcpy(names[name_at..][0..child.name.len], child.name);
            name_at += child.name.len;
            entries[record] = .{ .name_index = record, .inode_num = child.number };
            record += 1;
        }
    }
    names_index[records] = @intCast(name_at);
    if (record != @as(u32, @intCast(records)) or name_at != names.len) return error.InternalException;

    const modes = arena.alloc(u32, 2) catch return error.ResourceException;
    modes[0] = 0o40755;
    modes[1] = 0o100644;
    return .{
        .chunks = chunks,
        .chunk_table = chunk_table,
        .directories = directories,
        .inodes = inodes,
        .modes = modes,
        .dir_entries = entries,
        .names = names,
        .names_index = names_index,
        .block_size = block_size,
        .total_size = total_size,
    };
}

fn add(value: u64, amount: u64) Exception!u64 {
    return std.math.add(u64, value, amount) catch error.ResourceException;
}

fn archiveBytes(data_len: u64, schema_len: u64, blob_len: u64) Exception!u64 {
    var total = try add(4 * @as(u64, image.header_size), data_len);
    total = try add(total, schema_len);
    total = try add(total, blob_len);
    total = try add(total, 8 * 4);
    return add(total, 8);
}

pub fn archiveSize(entries: []const Entry, scratch: []u8) Exception!u64 {
    var arena_state = std.heap.FixedBufferAllocator.init(scratch);
    const arena = arena_state.allocator();
    const model = try buildModel(arena, entries);
    const data_len = try dataLength(model);
    if (data_len > data_cap) return error.UnsupportedException;
    const schema_bytes = try schema_mod.author(canonical, arena);
    const root_size = (try canonical.layout(canonical.root)).size;
    const layout = try metadata_mod.plan(root_size, model.file_count, model.directory_count, model.file_count + model.directory_count, model.names_len);
    return archiveBytes(data_len, schema_bytes.len, layout.total);
}

pub fn encode(entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    var arena_state = std.heap.FixedBufferAllocator.init(scratch);
    const arena = arena_state.allocator();
    const model = try buildModel(arena, entries);
    const data_len = try dataLength(model);
    if (data_len > data_cap) return error.UnsupportedException;
    const metadata = try assemble(arena, model);
    const schema_bytes = try schema_mod.author(canonical, arena);
    const blob = try metadata_mod.encode(metadata, canonical, arena);
    const root_size = (try canonical.layout(canonical.root)).size;
    const layout = try metadata_mod.plan(root_size, model.file_count, model.directory_count, model.file_count + model.directory_count, model.names_len);
    if (blob.len != layout.total) return error.InternalException;

    const total = try archiveBytes(data_len, schema_bytes.len, blob.len);
    if (total > @as(u64, @intCast(output.len))) return error.CapacityException;
    const total_usize: usize = @intCast(total);

    const block_at: usize = 0;
    const block_payload = block_at + image.header_size;
    const schema_at = block_payload + @as(usize, @intCast(data_len));
    const schema_payload = schema_at + image.header_size;
    const metadata_at = schema_payload + schema_bytes.len;
    const metadata_payload = metadata_at + image.header_size;
    const index_at = metadata_payload + blob.len;
    const index_payload = index_at + image.header_size;
    if (index_payload + 8 * 4 + 8 != total_usize) return error.InternalException;

    var at = block_payload;
    for (model.file_order) |node_index| {
        const data = model.nodes[node_index].data;
        @memcpy(output[at..][0..data.len], data);
        at += data.len;
    }
    image.emitHeader(output[block_at..], 0, image.section_block, image.compression_none, output[block_payload..][0..@intCast(data_len)]);
    @memcpy(output[schema_payload..][0..schema_bytes.len], schema_bytes);
    image.emitHeader(output[schema_at..], 1, image.section_schema, image.compression_none, output[schema_payload..][0..schema_bytes.len]);
    @memcpy(output[metadata_payload..][0..blob.len], blob);
    image.emitHeader(output[metadata_at..], 2, image.section_metadata, image.compression_none, output[metadata_payload..][0..blob.len]);

    const kinds = [_]u16{ image.section_block, image.section_schema, image.section_metadata, image.section_index };
    const offsets = [_]u64{ block_at, schema_at, metadata_at, index_at };
    for (kinds, offsets, 0..) |kind, offset, index| {
        const value = (@as(u64, kind) << 48) | (offset & image.section_offset_mask);
        std.mem.writeInt(u64, output[index_payload + 8 * index ..][0..8], value, .little);
    }
    image.emitHeader(output[index_at..], 3, image.section_index, image.compression_none, output[index_payload..][0 .. 8 * 4]);
    const tail = (@as(u64, image.section_index) << 48) | (index_at & image.section_offset_mask);
    std.mem.writeInt(u64, output[index_payload + 8 * 4 ..][0..8], tail, .little);
    return total_usize;
}

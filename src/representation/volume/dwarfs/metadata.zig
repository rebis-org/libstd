const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const schema_mod = @import("schema.zig");

const Exception = exception_prim.Exception;
const Schema = schema_mod.Schema;

pub const Chunk = struct {
    block: u32,
    offset: u32,
    size: u32,
};

pub const DirEntry = struct {
    name_index: u32,
    inode_num: u32,
};

pub const Metadata = struct {
    chunks: []const Chunk = &.{},
    chunk_table: []const u32 = &.{},
    directories: []const u32 = &.{},
    inodes: []const u32 = &.{},
    modes: []const u32 = &.{},
    dir_entries: []const DirEntry = &.{},
    names: []const u8 = &.{},
    names_index: []const u32 = &.{},
    block_size: u32 = 0,
    total_size: u64 = 0,

    pub fn validate(self: Metadata) Exception!void {
        if (self.block_size == 0 or !std.math.isPowerOfTwo(self.block_size)) return error.DataException;
        if (self.directories.len % 3 != 0 or self.directories.len < 6) return error.DataException;
        if (self.names_index.len == 0) return error.DataException;
    }
};

pub const Plan = struct {
    chunks_at: u64,
    chunk_table_at: u64,
    directories_at: u64,
    inodes_at: u64,
    modes_at: u64,
    uids_at: u64,
    gids_at: u64,
    dir_entries_at: u64,
    names_at: u64,
    names_index_at: u64,
    total: u64,
};

fn add(value: u64, amount: u64) Exception!u64 {
    return std.math.add(u64, value, amount) catch error.ResourceException;
}

fn mul(value: u64, scale: u64) Exception!u64 {
    return std.math.mul(u64, value, scale) catch error.ResourceException;
}

pub fn plan(root_size: u64, files: u64, dirs: u64, records: u64, names_len: u64) Exception!Plan {
    var at = root_size;
    const chunks_at = at;
    at = try add(at, try mul(files, 12));
    const chunk_table_at = at;
    at = try add(at, try mul(try add(files, 1), 4));
    const directories_at = at;
    at = try add(at, try mul(try add(dirs, 1), 12));
    const inodes_at = at;
    at = try add(at, try mul(try add(dirs, files), 24));
    const modes_at = at;
    at = try add(at, 8);
    const uids_at = at;
    at = try add(at, 4);
    const gids_at = at;
    at = try add(at, 4);
    const dir_entries_at = at;
    at = try add(at, try mul(records, 8));
    const names_at = at;
    at = try add(at, names_len);
    const names_index_at = at;
    at = try add(at, try mul(try add(records, 1), 4));
    return .{
        .chunks_at = chunks_at,
        .chunk_table_at = chunk_table_at,
        .directories_at = directories_at,
        .inodes_at = inodes_at,
        .modes_at = modes_at,
        .uids_at = uids_at,
        .gids_at = gids_at,
        .dir_entries_at = dir_entries_at,
        .names_at = names_at,
        .names_index_at = names_index_at,
        .total = at,
    };
}

const Table = struct {
    buffer: []const u8,
    index: []const u32,
    count: usize,
};

const Decoder = struct {
    bits: schema_mod.Bits,
    schema: Schema,
    arena: std.mem.Allocator,

    fn layoutAt(self: *Decoder, id: i16) Exception!schema_mod.Layout {
        return self.schema.layout(id);
    }

    fn integral(self: *Decoder, layout_id: i16, pos: usize) Exception!u64 {
        const width = try self.schema.width(layout_id);
        return self.bits.read(pos, width);
    }

    fn u32At(self: *Decoder, layout_id: i16, pos: usize) Exception!u32 {
        return std.math.cast(u32, try self.integral(layout_id, pos)) orelse error.DataException;
    }

    fn vector(self: *Decoder, layout_id: i16, pos: usize) Exception!struct { count: usize, dist: u64, item: ?schema_mod.Field } {
        const layout = try self.layoutAt(layout_id);
        const count_field = schema_mod.findField(layout, schema_mod.vector.count) orelse return error.DataException;
        const count = std.math.cast(usize, try self.integral(count_field.layout, try schema_mod.at(pos, count_field.offset))) orelse return error.DataException;
        var dist: u64 = 0;
        if (schema_mod.findField(layout, schema_mod.vector.dist)) |dist_field| {
            dist = try self.integral(dist_field.layout, try schema_mod.at(pos, dist_field.offset));
        }
        return .{ .count = count, .dist = dist, .item = schema_mod.findField(layout, schema_mod.vector.item) };
    }

    fn room(self: *Decoder, count: usize, dist: u64, stride: u16) Exception!void {
        if (count == 0) return;
        const total = std.math.mul(usize, self.bits.data.len, 8) catch return error.DataException;
        const start = std.math.mul(usize, std.math.cast(usize, dist) orelse return error.DataException, 8) catch return error.DataException;
        if (start > total) return error.DataException;
        if (stride == 0) return;
        if (count > (total - start) / stride) return error.DataException;
    }

    fn filled(self: *Decoder, count: usize) Exception![]u32 {
        const out = self.arena.alloc(u32, count) catch return error.ResourceException;
        @memset(out, 0);
        return out;
    }

    fn scalarVector(self: *Decoder, layout_id: i16, pos: usize) Exception![]const u32 {
        const head = try self.vector(layout_id, pos);
        const item = head.item orelse return self.filled(head.count);
        const stride = try self.schema.width(item.layout);
        try self.room(head.count, head.dist, stride);
        const out = self.arena.alloc(u32, head.count) catch return error.ResourceException;
        for (out, 0..) |*value, index| {
            value.* = try self.u32At(item.layout, try schema_mod.strided(head.dist, index, stride));
        }
        return out;
    }

    fn structFieldVector(self: *Decoder, layout_id: i16, pos: usize, field_id: i16) Exception![]const u32 {
        const head = try self.vector(layout_id, pos);
        const item = head.item orelse return error.DataException;
        const inner = try self.layoutAt(item.layout);
        const chosen = schema_mod.findField(inner, field_id) orelse return error.DataException;
        try self.room(head.count, head.dist, inner.bits);
        const out = self.arena.alloc(u32, head.count) catch return error.ResourceException;
        for (out, 0..) |*value, index| {
            const base = try schema_mod.strided(head.dist, index, inner.bits);
            value.* = try self.u32At(chosen.layout, try schema_mod.at(base, chosen.offset));
        }
        return out;
    }

    fn directoryVector(self: *Decoder, layout_id: i16, pos: usize) Exception![]const u32 {
        const head = try self.vector(layout_id, pos);
        const item = head.item orelse return error.DataException;
        const inner = try self.layoutAt(item.layout);
        try self.room(head.count, head.dist, inner.bits);
        const width = std.math.mul(usize, head.count, 3) catch return error.ResourceException;
        const out = self.arena.alloc(u32, width) catch return error.ResourceException;
        @memset(out, 0);
        for (0..head.count) |index| {
            const base = try schema_mod.strided(head.dist, index, inner.bits);
            if (schema_mod.findField(inner, schema_mod.directory.parent_entry)) |field| {
                out[3 * index] = try self.u32At(field.layout, try schema_mod.at(base, field.offset));
            }
            if (schema_mod.findField(inner, schema_mod.directory.first_entry)) |field| {
                out[3 * index + 1] = try self.u32At(field.layout, try schema_mod.at(base, field.offset));
            }
            if (schema_mod.findField(inner, schema_mod.directory.self_entry)) |field| {
                out[3 * index + 2] = try self.u32At(field.layout, try schema_mod.at(base, field.offset));
            }
        }
        return out;
    }

    fn chunkVector(self: *Decoder, layout_id: i16, pos: usize) Exception![]const Chunk {
        const head = try self.vector(layout_id, pos);
        const item = head.item orelse return error.DataException;
        const inner = try self.layoutAt(item.layout);
        try self.room(head.count, head.dist, inner.bits);
        const out = self.arena.alloc(Chunk, head.count) catch return error.ResourceException;
        for (out, 0..) |*value, index| {
            const base = try schema_mod.strided(head.dist, index, inner.bits);
            value.* = .{ .block = 0, .offset = 0, .size = 0 };
            if (schema_mod.findField(inner, schema_mod.chunk.block)) |field| {
                value.block = try self.u32At(field.layout, try schema_mod.at(base, field.offset));
            }
            if (schema_mod.findField(inner, schema_mod.chunk.offset)) |field| {
                value.offset = try self.u32At(field.layout, try schema_mod.at(base, field.offset));
            }
            if (schema_mod.findField(inner, schema_mod.chunk.size)) |field| {
                value.size = try self.u32At(field.layout, try schema_mod.at(base, field.offset));
            }
        }
        return out;
    }

    fn dirEntryVector(self: *Decoder, layout_id: i16, pos: usize) Exception![]const DirEntry {
        const head = try self.vector(layout_id, pos);
        const item = head.item orelse return error.DataException;
        const inner = try self.layoutAt(item.layout);
        try self.room(head.count, head.dist, inner.bits);
        const out = self.arena.alloc(DirEntry, head.count) catch return error.ResourceException;
        for (out, 0..) |*value, index| {
            const base = try schema_mod.strided(head.dist, index, inner.bits);
            value.* = .{ .name_index = 0, .inode_num = 0 };
            if (schema_mod.findField(inner, schema_mod.dirent.name_index)) |field| {
                value.name_index = try self.u32At(field.layout, try schema_mod.at(base, field.offset));
            }
            if (schema_mod.findField(inner, schema_mod.dirent.inode_num)) |field| {
                value.inode_num = try self.u32At(field.layout, try schema_mod.at(base, field.offset));
            }
        }
        return out;
    }

    fn frozenString(self: *Decoder, layout_id: i16, pos: usize) Exception![]const u8 {
        const layout = try self.layoutAt(layout_id);
        const dist_field = schema_mod.findField(layout, 1) orelse return error.DataException;
        const count_field = schema_mod.findField(layout, 2) orelse return error.DataException;
        const dist = try self.integral(dist_field.layout, try schema_mod.at(pos, dist_field.offset));
        const count = try self.integral(count_field.layout, try schema_mod.at(pos, count_field.offset));
        return bounds.slice(self.bits.data, dist, count);
    }

    fn present(self: *Decoder, layout_id: i16, pos: usize) Exception!?schema_mod.Field {
        const layout = try self.layoutAt(layout_id);
        const flag = schema_mod.findField(layout, 1) orelse return error.DataException;
        const on = (try self.integral(flag.layout, try schema_mod.at(pos, flag.offset))) != 0;
        if (!on) return null;
        return schema_mod.findField(layout, 2);
    }

    fn flagAt(self: *Decoder, layout_id: i16, pos: usize, id: i16) Exception!bool {
        const layout = try self.layoutAt(layout_id);
        const field = schema_mod.findField(layout, id) orelse return false;
        return (try self.integral(field.layout, try schema_mod.at(pos, field.offset))) != 0;
    }

    fn optionalU32(self: *Decoder, layout_id: i16, pos: usize) Exception!?u32 {
        const layout = try self.layoutAt(layout_id);
        if (schema_mod.findField(layout, 1)) |flag| {
            if ((try self.integral(flag.layout, try schema_mod.at(pos, flag.offset))) == 0) return null;
            const value = schema_mod.findField(layout, 2) orelse return error.DataException;
            return try self.u32At(value.layout, try schema_mod.at(pos, value.offset));
        }
        return try self.u32At(layout_id, pos);
    }

    fn countAt(self: *Decoder, layout_id: i16, pos: usize) Exception!usize {
        return (try self.vector(layout_id, pos)).count;
    }

    fn stringTable(self: *Decoder, layout_id: i16, pos: usize) Exception!Table {
        const layout = try self.layoutAt(layout_id);
        const buffer = if (schema_mod.findField(layout, schema_mod.string_table.buffer)) |field|
            try self.frozenString(field.layout, try schema_mod.at(pos, field.offset))
        else
            &.{};
        if (schema_mod.findField(layout, schema_mod.string_table.symtab)) |field| {
            const value = try self.present(field.layout, try schema_mod.at(pos, field.offset));
            if (value != null) return error.UnsupportedException;
        }
        var index = if (schema_mod.findField(layout, schema_mod.string_table.index)) |field|
            try self.scalarVector(field.layout, try schema_mod.at(pos, field.offset))
        else
            &.{};
        const index_is_packed = if (schema_mod.findField(layout, schema_mod.string_table.packed_index)) |field|
            (try self.integral(field.layout, try schema_mod.at(pos, field.offset))) != 0
        else
            false;
        var count: usize = 0;
        if (index_is_packed) {
            count = index.len;
            index = try unpackIndex(index, buffer.len, self.arena);
        } else if (index.len != 0) {
            count = index.len - 1;
        }
        return .{ .buffer = buffer, .index = index, .count = count };
    }
};

fn unpackIndex(lengths: []const u32, buffer_len: usize, arena: std.mem.Allocator) Exception![]const u32 {
    const count = std.math.add(usize, lengths.len, 1) catch return error.ResourceException;
    const out = arena.alloc(u32, count) catch return error.ResourceException;
    var offset: u64 = 0;
    for (lengths, 0..) |length, index| {
        out[index] = std.math.cast(u32, offset) orelse return error.DataException;
        offset = std.math.add(u64, offset, length) catch return error.DataException;
    }
    out[lengths.len] = std.math.cast(u32, offset) orelse return error.DataException;
    if (offset > buffer_len) return error.DataException;
    return out;
}

fn unpackRunning(values: []u32) Exception!void {
    var index: usize = 1;
    while (index < values.len) : (index += 1) {
        values[index] = std.math.add(u32, values[index], values[index - 1]) catch
            return error.DataException;
    }
}

fn unpackDirectories(values: []u32) Exception!void {
    var index: usize = 1;
    while (3 * index + 1 < values.len) : (index += 1) {
        values[3 * index + 1] = std.math.add(u32, values[3 * index + 1], values[3 * (index - 1) + 1]) catch
            return error.DataException;
    }
}

pub fn decode(raw: []const u8, schema: Schema, arena: std.mem.Allocator) Exception!Metadata {
    const root_layout = try schema.layout(schema.root);
    var decoder = Decoder{ .bits = .{ .data = raw }, .schema = schema, .arena = arena };
    var metadata: Metadata = .{};
    var packed_chunk_table = false;
    var packed_directories = false;
    var legacy_names = false;
    for (root_layout.fields) |field| {
        const pos = try schema_mod.at(0, field.offset);
        switch (field.id) {
            schema_mod.root.chunks => metadata.chunks = try decoder.chunkVector(field.layout, pos),
            schema_mod.root.directories => metadata.directories = try decoder.directoryVector(field.layout, pos),
            schema_mod.root.inodes => metadata.inodes = try decoder.structFieldVector(field.layout, pos, schema_mod.inode.mode_index),
            schema_mod.root.chunk_table => metadata.chunk_table = try decoder.scalarVector(field.layout, pos),
            schema_mod.root.symlink_table => {
                if ((try decoder.countAt(field.layout, pos)) != 0) return error.UnsupportedException;
            },
            schema_mod.root.modes => metadata.modes = try decoder.scalarVector(field.layout, pos),
            schema_mod.root.names => legacy_names = (try decoder.countAt(field.layout, pos)) != 0,
            schema_mod.root.symlinks => {
                if ((try decoder.countAt(field.layout, pos)) != 0) return error.UnsupportedException;
            },
            schema_mod.root.block_size => metadata.block_size = try decoder.u32At(field.layout, pos),
            schema_mod.root.total_size => metadata.total_size = try decoder.integral(field.layout, pos),
            schema_mod.root.options => {
                const value = try decoder.present(field.layout, pos);
                if (value) |option| {
                    const base = try schema_mod.at(pos, option.offset);
                    packed_chunk_table = try decoder.flagAt(option.layout, base, schema_mod.options.packed_chunk_table);
                    packed_directories = try decoder.flagAt(option.layout, base, schema_mod.options.packed_directories);
                }
            },
            schema_mod.root.dir_entries => {
                const value = try decoder.present(field.layout, pos);
                if (value) |entries| {
                    metadata.dir_entries = try decoder.dirEntryVector(entries.layout, try schema_mod.at(pos, entries.offset));
                }
            },
            schema_mod.root.shared_files => {
                const value = try decoder.present(field.layout, pos);
                if (value) |shared| {
                    if ((try decoder.countAt(shared.layout, try schema_mod.at(pos, shared.offset))) != 0) return error.UnsupportedException;
                }
            },
            schema_mod.root.compact_names => {
                const value = try decoder.present(field.layout, pos);
                if (value) |names| {
                    const table = try decoder.stringTable(names.layout, try schema_mod.at(pos, names.offset));
                    metadata.names = table.buffer;
                    metadata.names_index = table.index;
                }
            },
            schema_mod.root.compact_symlinks => {
                const value = try decoder.present(field.layout, pos);
                if (value) |links| {
                    const table = try decoder.stringTable(links.layout, try schema_mod.at(pos, links.offset));
                    if (table.count != 0 or table.buffer.len != 0) return error.UnsupportedException;
                }
            },
            schema_mod.root.hole_block_index => {
                if ((try decoder.optionalU32(field.layout, pos)) != null) return error.UnsupportedException;
            },
            else => {},
        }
    }
    if (legacy_names and metadata.names_index.len == 0) return error.UnsupportedException;
    if (packed_directories) try unpackDirectories(@constCast(metadata.directories));
    if (packed_chunk_table) try unpackRunning(@constCast(metadata.chunk_table));
    return metadata;
}

fn writeU32(blob: []u8, at: usize, value: u32) void {
    std.mem.writeInt(u32, blob[at..][0..4], value, .little);
}

fn writeAt(packer: schema_mod.Packer, schema: Schema, layout_id: i16, pos: usize, value: u64) Exception!void {
    try packer.write(pos, value, try schema.width(layout_id));
}

fn writeField(packer: schema_mod.Packer, schema: Schema, parent: schema_mod.Layout, id: i16, base: usize, value: u64) Exception!void {
    const field = schema_mod.findField(parent, id) orelse return error.InternalException;
    try writeAt(packer, schema, field.layout, try schema_mod.at(base, field.offset), value);
}

fn writeVector(packer: schema_mod.Packer, schema: Schema, root_layout: schema_mod.Layout, id: i16, count: u64, dist: u64) Exception!void {
    const field = schema_mod.findField(root_layout, id) orelse return error.InternalException;
    const vector = try schema.layout(field.layout);
    const base = try schema_mod.at(0, field.offset);
    try writeField(packer, schema, vector, schema_mod.vector.count, base, count);
    try writeField(packer, schema, vector, schema_mod.vector.dist, base, dist);
}

fn writeOptionalVector(packer: schema_mod.Packer, schema: Schema, root_layout: schema_mod.Layout, id: i16, count: u64, dist: u64) Exception!void {
    const field = schema_mod.findField(root_layout, id) orelse return error.InternalException;
    const optional = try schema.layout(field.layout);
    const base = try schema_mod.at(0, field.offset);
    try writeField(packer, schema, optional, 1, base, 1);
    const value = schema_mod.findField(optional, 2) orelse return error.InternalException;
    const vector = try schema.layout(value.layout);
    const inner = try schema_mod.at(base, value.offset);
    try writeField(packer, schema, vector, schema_mod.vector.count, inner, count);
    try writeField(packer, schema, vector, schema_mod.vector.dist, inner, dist);
}

fn writeNames(packer: schema_mod.Packer, schema: Schema, root_layout: schema_mod.Layout, names_len: u64, names_at: u64, index_len: u64, index_at: u64) Exception!void {
    const field = schema_mod.findField(root_layout, schema_mod.root.compact_names) orelse return error.InternalException;
    const optional = try schema.layout(field.layout);
    const base = try schema_mod.at(0, field.offset);
    try writeField(packer, schema, optional, 1, base, 1);
    const value = schema_mod.findField(optional, 2) orelse return error.InternalException;
    const table = try schema.layout(value.layout);
    const inner = try schema_mod.at(base, value.offset);
    const buffer = schema_mod.findField(table, schema_mod.string_table.buffer) orelse return error.InternalException;
    const frozen = try schema.layout(buffer.layout);
    const frozen_at = try schema_mod.at(inner, buffer.offset);
    try writeField(packer, schema, frozen, 1, frozen_at, names_at);
    try writeField(packer, schema, frozen, 2, frozen_at, names_len);
    const index_field = schema_mod.findField(table, schema_mod.string_table.index) orelse return error.InternalException;
    const index_vector = try schema.layout(index_field.layout);
    const index_base = try schema_mod.at(inner, index_field.offset);
    try writeField(packer, schema, index_vector, schema_mod.vector.count, index_base, index_len);
    try writeField(packer, schema, index_vector, schema_mod.vector.dist, index_base, index_at);
}

pub fn encode(metadata: Metadata, schema: Schema, alloc: std.mem.Allocator) Exception![]const u8 {
    if (metadata.directories.len % 3 != 0 or metadata.directories.len < 6) return error.InternalException;
    if (metadata.modes.len > 2) return error.InternalException;
    const files: u64 = @intCast(metadata.chunks.len);
    const dirs: u64 = @intCast(metadata.directories.len / 3 - 1);
    const records: u64 = @intCast(metadata.dir_entries.len);
    if (@as(u64, @intCast(metadata.chunk_table.len)) != files + 1) return error.InternalException;
    if (@as(u64, @intCast(metadata.inodes.len)) != (dirs + files) * 6) return error.InternalException;
    if (@as(u64, @intCast(metadata.names_index.len)) != records + 1) return error.InternalException;
    const layout = try plan((try schema.layout(schema.root)).size, files, dirs, records, metadata.names.len);
    if (layout.total > std.math.maxInt(usize)) return error.ResourceException;
    const blob = alloc.alloc(u8, @intCast(layout.total)) catch return error.ResourceException;
    @memset(blob, 0);
    for (metadata.chunks, 0..) |chunk, index| {
        const at: usize = @intCast(layout.chunks_at + 12 * index);
        writeU32(blob, at, chunk.block);
        writeU32(blob, at + 4, chunk.offset);
        writeU32(blob, at + 8, chunk.size);
    }
    for (metadata.chunk_table, 0..) |value, index| {
        writeU32(blob, @intCast(layout.chunk_table_at + 4 * index), value);
    }
    for (metadata.directories, 0..) |value, index| {
        writeU32(blob, @intCast(layout.directories_at + 4 * index), value);
    }
    for (metadata.inodes, 0..) |value, index| {
        writeU32(blob, @intCast(layout.inodes_at + 4 * index), value);
    }
    for (metadata.modes, 0..) |value, index| {
        writeU32(blob, @intCast(layout.modes_at + 4 * index), value);
    }
    writeU32(blob, @intCast(layout.uids_at), 0);
    writeU32(blob, @intCast(layout.gids_at), 0);
    for (metadata.dir_entries, 0..) |entry, index| {
        const at: usize = @intCast(layout.dir_entries_at + 8 * index);
        writeU32(blob, at, entry.name_index);
        writeU32(blob, at + 4, entry.inode_num);
    }
    @memcpy(blob[@intCast(layout.names_at)..][0..metadata.names.len], metadata.names);
    for (metadata.names_index, 0..) |value, index| {
        writeU32(blob, @intCast(layout.names_index_at + 4 * index), value);
    }

    const root_layout = try schema.layout(schema.root);
    const packer = schema_mod.Packer{ .data = blob };
    try writeVector(packer, schema, root_layout, schema_mod.root.chunks, files, layout.chunks_at);
    try writeVector(packer, schema, root_layout, schema_mod.root.directories, dirs + 1, layout.directories_at);
    try writeVector(packer, schema, root_layout, schema_mod.root.inodes, dirs + files, layout.inodes_at);
    try writeVector(packer, schema, root_layout, schema_mod.root.chunk_table, files + 1, layout.chunk_table_at);
    try writeVector(packer, schema, root_layout, schema_mod.root.uids, 1, layout.uids_at);
    try writeVector(packer, schema, root_layout, schema_mod.root.gids, 1, layout.gids_at);
    try writeVector(packer, schema, root_layout, schema_mod.root.modes, metadata.modes.len, layout.modes_at);
    try writeOptionalVector(packer, schema, root_layout, schema_mod.root.dir_entries, records, layout.dir_entries_at);
    try writeNames(packer, schema, root_layout, metadata.names.len, layout.names_at, metadata.names_index.len, layout.names_index_at);
    try writeField(packer, schema, root_layout, schema_mod.root.timestamp_base, 0, 0);
    try writeField(packer, schema, root_layout, schema_mod.root.block_size, 0, metadata.block_size);
    try writeField(packer, schema, root_layout, schema_mod.root.total_size, 0, metadata.total_size);
    return blob;
}

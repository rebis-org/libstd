const std = @import("std");

const tree = @import("../tree.zig");
const layout = @import("layout.zig");

pub const Exception = layout.Exception;
pub const value_capacity = layout.inode.file_value_size;

pub const key_capacity = 11 + tree.max_component_bytes;

pub const Record = union(enum) {
    directory: struct { id: u64, children: u32 },
    file: struct { id: u64, size: u64 },
    entry: struct { directory: u64, name: []const u8, file: u64 },
    extent: struct { file: u64, logical: u64, size: u64, physical: u64 },
};

pub const Inode = struct {
    id: u64,
    mode: u16,
    size: u64,
    nchildren: u32 = 0,

    pub fn parse(value: []const u8) Exception!Inode {
        if (value.len < layout.inode.header_size) return error.DataException;
        const count = layout.readU16(value, layout.inode.extension_count);
        const table_end = std.math.add(
            usize,
            layout.inode.extensions,
            std.math.mul(usize, count, layout.inode.extension_entry_size) catch
                return error.DataException,
        ) catch return error.DataException;
        if (table_end > value.len) return error.DataException;
        var size: u64 = 0;
        var position = table_end;
        var extension: usize = layout.inode.extensions;
        while (extension < table_end) : (extension += layout.inode.extension_entry_size) {
            const extension_type = value[extension + layout.inode.extension_type_offset];
            const extension_size = layout.readU16(value, extension + layout.inode.extension_size_offset);
            if (extension_size > value.len - position) return error.DataException;
            if (extension_type == layout.inode.dstream_type and extension_size >= 8)
                size = layout.readU64(value, position + layout.inode.dstream_size);
            position += extension_size;
        }
        return .{
            .id = layout.readU64(value, layout.inode.private_id),
            .mode = layout.readU16(value, layout.inode.mode),
            .size = size,
            .nchildren = layout.readU32(value, layout.inode.children),
        };
    }

    pub fn encode(self: Inode, output: []u8) Exception!usize {
        if (output.len < layout.inode.file_value_size) return error.CapacityException;
        @memset(output[0..layout.inode.file_value_size], 0);
        layout.writeU64(output, layout.inode.parent_id, 1);
        layout.writeU64(output, layout.inode.private_id, self.id);
        layout.writeU32(output, layout.inode.children, self.nchildren);
        layout.writeU16(output, layout.inode.mode, self.mode);
        if (self.mode & layout.mode.format_mask != layout.mode.regular)
            return layout.inode.directory_value_size;
        layout.writeU16(output, layout.inode.extension_count, 1);
        layout.writeU16(output, layout.inode.extension_count + 2, layout.inode.dstream_extension_len);
        output[layout.inode.extensions + layout.inode.extension_type_offset] = layout.inode.dstream_type;
        layout.writeU16(
            output,
            layout.inode.extensions + layout.inode.extension_size_offset,
            layout.inode.dstream_extension_len,
        );
        const data = layout.inode.extensions + layout.inode.extension_entry_size;
        layout.writeU64(output, data + layout.inode.dstream_size, self.size);
        layout.writeU64(output, data + layout.inode.dstream_allocated, self.size);
        return layout.inode.file_value_size;
    }

    pub fn isDirectory(self: Inode) bool {
        return self.mode & layout.mode.format_mask == layout.mode.directory;
    }

    pub fn isFile(self: Inode) bool {
        return self.mode & layout.mode.format_mask == layout.mode.regular;
    }
};

pub const Extent = struct {
    logical: u64,
    length: u64,
    physical: u64,

    pub fn parse(key: []const u8, value: []const u8) Exception!Extent {
        if (key.len < 16 or value.len < layout.extent.value_size) return error.DataException;
        return .{
            .logical = layout.readU64(key, layout.extent.logical),
            .length = layout.readU64(value, layout.extent.length) & layout.extent.length_mask,
            .physical = layout.readU64(value, layout.extent.physical),
        };
    }
};

pub const DirectoryEntry = struct {
    file: u64,

    pub fn parse(value: []const u8) Exception!DirectoryEntry {
        if (value.len < 8) return error.DataException;
        return .{ .file = layout.readU64(value, 0) };
    }
};

pub fn recordType(record: Record) u64 {
    return switch (record) {
        .directory, .file => layout.record.inode,
        .entry => layout.record.directory,
        .extent => layout.record.file_extent,
    };
}

pub fn recordId(record: Record) u64 {
    return switch (record) {
        .directory => |item| item.id,
        .file => |item| item.id,
        .entry => |item| item.directory,
        .extent => |item| item.file,
    };
}

pub fn keyLength(record: Record) usize {
    return switch (record) {
        .directory, .file => 8,
        .entry => |item| 11 + item.name.len,
        .extent => 16,
    };
}

pub fn valueLength(record: Record) usize {
    return switch (record) {
        .directory => layout.inode.directory_value_size,
        .file => layout.inode.file_value_size,
        .entry => layout.directory.value_size,
        .extent => layout.extent.value_size,
    };
}

pub fn encodeKey(record: Record, output: []u8) Exception![]const u8 {
    const length = keyLength(record);
    if (output.len < length) return error.CapacityException;
    layout.writeU64(output, 0, layout.packedKey(recordId(record), recordType(record)));
    switch (record) {
        .directory, .file => return output[0..8],
        .entry => |item| {
            if (item.name.len > tree.max_component_bytes or item.name.len + 1 > std.math.maxInt(u16))
                return error.UnsupportedException;
            layout.writeU16(output, layout.directory.plain_length, @intCast(item.name.len + 1));
            @memcpy(output[layout.directory.plain_name..][0..item.name.len], item.name);
            output[layout.directory.plain_name + item.name.len] = 0;
            return output[0..length];
        },
        .extent => |item| {
            layout.writeU64(output, layout.extent.logical, item.logical);
            return output[0..length];
        },
    }
}

pub fn encodeValue(record: Record, output: []u8) Exception![]const u8 {
    const length = valueLength(record);
    if (output.len < length) return error.CapacityException;
    switch (record) {
        .directory => |item| {
            const inode = Inode{
                .id = item.id,
                .mode = layout.mode.directory | layout.mode.directory_perm,
                .size = 0,
                .nchildren = item.children,
            };
            _ = try inode.encode(output);
        },
        .file => |item| {
            const inode = Inode{
                .id = item.id,
                .mode = layout.mode.regular | layout.mode.regular_perm,
                .size = item.size,
                .nchildren = 1,
            };
            _ = try inode.encode(output);
        },
        .entry => |item| {
            layout.writeU64(output, 0, item.file);
            layout.writeU64(output, 8, 0);
            layout.writeU16(output, 16, 0);
        },
        .extent => |item| {
            if (item.size > layout.extent.length_mask) return error.UnsupportedException;
            layout.writeU64(output, layout.extent.length, item.size);
            layout.writeU64(output, layout.extent.physical, item.physical);
            layout.writeU64(output, 16, 0);
        },
    }
    return output[0..length];
}

pub fn order(left: []const u8, right: []const u8, hashed: bool) std.math.Order {
    if (left.len < 8 or right.len < 8) return std.mem.order(u8, left, right);
    const left_header = layout.readU64(left, 0);
    const right_header = layout.readU64(right, 0);
    const left_id = layout.keyId(left_header);
    const right_id = layout.keyId(right_header);
    if (left_id != right_id) return std.math.order(left_id, right_id);
    const left_type = layout.keyType(left_header);
    const right_type = layout.keyType(right_header);
    if (left_type != right_type) return std.math.order(left_type, right_type);
    return switch (left_type) {
        layout.record.directory => {
            if (hashed) {
                const left_hash = if (left.len >= layout.directory.hashed_name)
                    layout.readU32(left, layout.directory.length_and_hash) & ~layout.directory.name_length_mask
                else
                    0;
                const right_hash = if (right.len >= layout.directory.hashed_name)
                    layout.readU32(right, layout.directory.length_and_hash) & ~layout.directory.name_length_mask
                else
                    0;
                if (left_hash != right_hash) return std.math.order(left_hash, right_hash);
                const left_name = left[@min(left.len, layout.directory.hashed_name)..];
                const right_name = right[@min(right.len, layout.directory.hashed_name)..];
                return std.mem.order(u8, left_name, right_name);
            }
            const left_name = left[@min(left.len, layout.directory.plain_name)..];
            const right_name = right[@min(right.len, layout.directory.plain_name)..];
            return std.mem.order(u8, left_name, right_name);
        },
        layout.record.file_extent => {
            const left_logical = if (left.len >= 16) layout.readU64(left, layout.extent.logical) else 0;
            const right_logical = if (right.len >= 16) layout.readU64(right, layout.extent.logical) else 0;
            return std.math.order(left_logical, right_logical);
        },
        else => return std.mem.order(u8, left[8..], right[8..]),
    };
}

pub fn directoryName(key: []const u8, hashed: bool) Exception![]const u8 {
    if (key.len < 8) return error.DataException;
    var name: []const u8 = undefined;
    if (hashed) {
        if (key.len < layout.directory.hashed_name) return error.DataException;
        const name_length = layout.readU32(key, layout.directory.length_and_hash) &
            layout.directory.name_length_mask;
        if (name_length > key.len - layout.directory.hashed_name) return error.DataException;
        name = key[layout.directory.hashed_name..][0..name_length];
    } else {
        if (key.len < layout.directory.plain_name) return error.DataException;
        const name_length = layout.readU16(key, layout.directory.plain_length);
        if (name_length > key.len - layout.directory.plain_name) return error.DataException;
        name = key[layout.directory.plain_name..][0..name_length];
    }
    if (name.len == 0 or name[name.len - 1] != 0) return error.DataException;
    return name[0 .. name.len - 1];
}

pub fn lowerKey(buffer: *[16]u8, id: u64, record_type: u64) []const u8 {
    layout.writeU64(buffer, 0, layout.packedKey(id, record_type));
    @memset(buffer[8..], 0);
    return buffer[0..8];
}

pub fn upperKey(buffer: *[16]u8, id: u64, record_type: u64) []const u8 {
    const masked = id & layout.key.id_mask;
    if (record_type == layout.key.type_max) {
        layout.writeU64(buffer, 0, if (masked == layout.key.id_mask) std.math.maxInt(u64) else masked + 1);
    } else {
        layout.writeU64(buffer, 0, layout.packedKey(masked, record_type + 1));
    }
    @memset(buffer[8..], 0);
    return buffer[0..8];
}

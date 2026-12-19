const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const tree = @import("../tree.zig");
const image = @import("image.zig");
const metadata_mod = @import("metadata.zig");
const schema_mod = @import("schema.zig");

const Exception = exception_prim.Exception;
const max_dir_depth: u32 = tree.max_directory_depth;

pub const scratch_size: usize = 2 * 1024 * 1024 + 16 * 1024;

const path_size: usize = tree.max_path_components * (tree.max_component_bytes + 1);

const Walk = tree.WalkState(max_dir_depth);

pub const Info = struct {
    name: []const u8,
    size: u64,
    ordinal: u64,
};

const Frame = struct {
    cursor: usize,
    end: usize,
    depth: u32,
    directory: usize,
};

pub const Member = struct {
    walk: *Walk,
    entry_name: []const u8,
    chunks: []const metadata_mod.Chunk,
    ordinal: u64,

    pub fn name(self: Member) Exception![]const u8 {
        return self.walk.joined(self.entry_name);
    }

    pub fn size(self: Member) Exception!u64 {
        var total: u64 = 0;
        for (self.chunks) |chunk| {
            total = try bounds.addU64(total, chunk.size);
        }
        return total;
    }
};

const Cursor = struct {
    metadata: *const metadata_mod.Metadata,
    walk: *Walk,
    frames: []Frame,
    file_offset: usize,
    depth: usize = 0,
    ordinal: u64 = 0,
    visits: usize = 0,

    fn init(image_metadata: *const metadata_mod.Metadata, walk: *Walk, frames: []Frame) Exception!Cursor {
        if (image_metadata.directories.len % 3 != 0 or image_metadata.directories.len < 6) return error.DataException;
        return .{
            .metadata = image_metadata,
            .walk = walk,
            .frames = frames,
            .file_offset = image_metadata.directories.len / 3 - 1,
        };
    }

    fn openRoot(self: *Cursor) Exception!void {
        const start: usize = self.metadata.directories[1];
        const end: usize = self.metadata.directories[4];
        if (end < start or end > self.metadata.dir_entries.len) return error.DataException;
        self.frames[0] = .{ .cursor = start, .end = end, .depth = 0, .directory = 0 };
        self.depth = 1;
    }

    fn next(self: *Cursor) Exception!?Member {
        if (self.depth == 0) try self.openRoot();
        while (self.depth > 0) {
            const frame = &self.frames[self.depth - 1];
            if (frame.cursor >= frame.end) {
                if (frame.depth > 0) self.walk.pop(frame.depth - 1);
                self.depth -= 1;
                continue;
            }
            const index = frame.cursor;
            const entry = self.metadata.dir_entries[index];
            self.visits += 1;
            if (self.visits > self.metadata.dir_entries.len) return error.DataException;
            if (@as(usize, entry.inode_num) < self.file_offset) {
                const child: usize = @intCast(entry.inode_num);
                const child_depth = frame.depth + 1;
                if (child_depth > max_dir_depth) return error.DataException;
                var ancestor: usize = 0;
                while (ancestor < self.depth) : (ancestor += 1) {
                    if (self.frames[ancestor].directory == child) return error.DataException;
                }
                const directory_count = self.metadata.directories.len / 3;
                if (child + 1 >= directory_count) return error.DataException;
                const child_start: usize = self.metadata.directories[3 * child + 1];
                const child_end: usize = self.metadata.directories[3 * (child + 1) + 1];
                if (child_end < child_start or child_end > self.metadata.dir_entries.len) return error.DataException;
                try self.walk.push(try dirEntryName(self.metadata.*, index), frame.depth);
                frame.cursor = index + 1;
                self.frames[self.depth] = .{
                    .cursor = child_start,
                    .end = child_end,
                    .depth = child_depth,
                    .directory = child,
                };
                self.depth += 1;
                continue;
            }
            if (@as(usize, entry.inode_num) >= self.metadata.inodes.len) return error.DataException;
            const mode_index = self.metadata.inodes[entry.inode_num];
            if (mode_index >= self.metadata.modes.len) return error.DataException;
            if (self.metadata.modes[mode_index] & 0o170000 != 0o100000) return error.UnsupportedException;
            const file_index = @as(usize, entry.inode_num) - self.file_offset;
            if (file_index + 1 >= self.metadata.chunk_table.len) return error.DataException;
            const first = self.metadata.chunk_table[file_index];
            const end = self.metadata.chunk_table[file_index + 1];
            if (end < first or end > self.metadata.chunks.len) return error.DataException;
            const name = try dirEntryName(self.metadata.*, index);
            frame.cursor = index + 1;
            const ordinal = self.ordinal;
            self.ordinal += 1;
            return .{
                .walk = self.walk,
                .entry_name = name,
                .chunks = self.metadata.chunks[first..end],
                .ordinal = ordinal,
            };
        }
        return null;
    }
};

pub const Session = struct {
    codec: image.Codec,
    store: image.Store,
    metadata: metadata_mod.Metadata,
    walk: Walk,
    frames: []Frame,

    pub fn open(self: *Session, archive: []const u8, arena: std.mem.Allocator) Exception!void {
        const sections = try image.parseSections(archive, arena);
        self.codec = .{};
        try self.codec.prime(archive, &.{ sections.schema, sections.metadata }, arena);
        const schema_raw = try image.sectionPayload(archive, arena, &self.codec, sections.schema);
        const schema = try schema_mod.parse(schema_raw, arena);
        const metadata_raw = try image.sectionPayload(archive, arena, &self.codec, sections.metadata);
        const metadata = try metadata_mod.decode(metadata_raw, schema, arena);
        try metadata.validate();

        const reach = arena.alloc(u32, sections.blocks.len) catch return error.ResourceException;
        @memset(reach, 0);
        for (metadata.chunks) |chunk| {
            if (chunk.block >= sections.blocks.len) return error.DataException;
            if (chunk.offset >= metadata.block_size) return error.DataException;
            if (chunk.size > metadata.block_size) return error.DataException;
            const end = @as(u64, chunk.offset) + chunk.size;
            if (end > metadata.block_size) return error.DataException;
            if (end > reach[chunk.block]) reach[chunk.block] = @intCast(end);
        }

        const path = arena.alloc(u8, path_size) catch return error.ResourceException;
        const frames = arena.alloc(Frame, max_dir_depth + 2) catch return error.ResourceException;
        self.store = try image.Store.init(archive, sections.blocks, reach, metadata.block_size, &self.codec, arena);
        self.metadata = metadata;
        self.walk = .{ .path = path };
        self.frames = frames;
    }

    fn makeCursor(self: *Session) Exception!Cursor {
        return Cursor.init(&self.metadata, &self.walk, self.frames);
    }

    pub fn count(self: *Session) Exception!u64 {
        var walker = try self.makeCursor();
        var total: u64 = 0;
        while (try walker.next()) |_| total += 1;
        return total;
    }

    pub fn locate(self: *Session, ordinal: u64) Exception!Info {
        var walker = try self.makeCursor();
        while (try walker.next()) |member| {
            if (member.ordinal != ordinal) continue;
            return .{
                .name = try member.name(),
                .size = try member.size(),
                .ordinal = member.ordinal,
            };
        }
        return error.DataException;
    }

    pub fn decode(self: *Session, ordinal: u64, output: []u8) Exception!usize {
        var walker = try self.makeCursor();
        while (try walker.next()) |member| {
            if (member.ordinal != ordinal) continue;
            const size = std.math.cast(usize, try member.size()) orelse return error.CapacityException;
            if (size > output.len) return error.CapacityException;
            var written: usize = 0;
            for (member.chunks) |chunk| {
                if (chunk.size == 0) continue;
                const payload = try self.store.payload(chunk.block);
                const data = try bounds.slice(payload, chunk.offset, chunk.size);
                @memcpy(output[written..][0..@as(usize, chunk.size)], data);
                written += @as(usize, chunk.size);
            }
            if (written != size) return error.InternalException;
            return written;
        }
        return error.DataException;
    }
};

fn dirEntryName(metadata: metadata_mod.Metadata, entry_index: usize) Exception![]const u8 {
    if (entry_index >= metadata.dir_entries.len) return error.DataException;
    const name_index = metadata.dir_entries[entry_index].name_index;
    if (@as(u64, name_index) + 1 >= @as(u64, @intCast(metadata.names_index.len))) return error.DataException;
    const index: usize = @intCast(name_index);
    const start = metadata.names_index[index];
    const end = metadata.names_index[index + 1];
    if (end < start or @as(usize, end) > metadata.names.len) return error.DataException;
    return metadata.names[start..end];
}

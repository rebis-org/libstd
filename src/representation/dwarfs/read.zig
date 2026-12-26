const std = @import("std");

const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const tree = @import("../tree.zig");
const walker_mod = @import("../walker.zig");
const image = @import("image.zig");
const metadata_mod = @import("metadata.zig");
const schema_mod = @import("schema.zig");

const Exception = exception_prim.Exception;

pub const scratch_size: usize = 2 * 1024 * 1024 + 16 * 1024;

const path_size: usize = tree.max_path_components * (tree.max_component_bytes + 1);

const DirCursor = struct {
    at: usize,
    end: usize,
};

const DirEntry = struct {
    kind: walker_mod.Kind,
    name: []const u8,
    chunks: []const metadata_mod.Chunk = &.{},
    directory: usize = 0,
};

const DirOpened = struct { cursor: DirCursor, identity: u64 };

const ReadOps = struct {
    metadata: *const metadata_mod.Metadata,
    file_offset: usize,

    pub const max_depth: u32 = tree.max_directory_depth;
    pub const Cursor = DirCursor;
    pub const Entry = DirEntry;
    pub const Opened = DirOpened;

    pub fn openRoot(self: *ReadOps) Exception!Opened {
        const directories = self.metadata.directories;
        const start: usize = directories[1];
        const end: usize = directories[4];
        if (end < start or end > self.metadata.dir_entries.len) return error.DataException;
        return .{ .cursor = .{ .at = start, .end = end }, .identity = 0 };
    }

    pub fn openDir(self: *ReadOps, entry: DirEntry, frame_index: usize) Exception!DirOpened {
        _ = frame_index;
        const child = entry.directory;
        const directories = self.metadata.directories;
        const directory_count = directories.len / 3;
        if (child + 1 >= directory_count) return error.DataException;
        const child_start: usize = directories[3 * child + 1];
        const child_end: usize = directories[3 * (child + 1) + 1];
        if (child_end < child_start or child_end > self.metadata.dir_entries.len) return error.DataException;
        return .{ .cursor = .{ .at = child_start, .end = child_end }, .identity = child };
    }

    pub fn nextEntry(self: *ReadOps, cursor: *DirCursor) Exception!?DirEntry {
        if (cursor.at >= cursor.end) return null;
        const index = cursor.at;
        cursor.at = index + 1;
        const entry = self.metadata.dir_entries[index];
        if (@as(usize, entry.inode_num) < self.file_offset) {
            const child: usize = @intCast(entry.inode_num);
            return .{
                .kind = .dir,
                .name = try dirEntryName(self.metadata.*, index),
                .directory = child,
            };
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
        return .{
            .kind = .file,
            .name = try dirEntryName(self.metadata.*, index),
            .chunks = self.metadata.chunks[first..end],
        };
    }
};

const DwarfsWalker = walker_mod.Walker(ReadOps);

pub const Session = struct {
    codec: image.Codec,
    store: image.Store,
    metadata: metadata_mod.Metadata,
    path: []u8,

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
        self.store = try image.Store.init(archive, sections.blocks, reach, metadata.block_size, &self.codec, arena);
        self.metadata = metadata;
        self.path = path;
    }

    fn makeOps(self: *Session) Exception!ReadOps {
        const directories = self.metadata.directories;
        if (directories.len % 3 != 0 or directories.len < 6) return error.DataException;
        return .{
            .metadata = &self.metadata,
            .file_offset = directories.len / 3 - 1,
        };
    }

    pub fn count(self: *Session) Exception!u64 {
        var ops = try self.makeOps();
        var frames: [DwarfsWalker.max_depth + 1]DwarfsWalker.Frame = undefined;
        var walk = try DwarfsWalker.init(&ops, &frames, self.path, self.metadata.dir_entries.len);
        return walk.count();
    }

    pub fn locate(self: *Session, ordinal: u64) Exception!entry_mod.Info {
        var ops = try self.makeOps();
        var frames: [DwarfsWalker.max_depth + 1]DwarfsWalker.Frame = undefined;
        var walk = try DwarfsWalker.init(&ops, &frames, self.path, self.metadata.dir_entries.len);
        const found = try walk.locate(ordinal);
        return .{
            .name = found.name,
            .size = try chunkSize(found.entry.chunks),
            .method = try chunkMethod(self, found.entry.chunks),
            .encrypted = false,
            .encoding = entry_mod.nameEncoding(found.name),
        };
    }

    pub fn decode(self: *Session, ordinal: u64, output: []u8) Exception!usize {
        var ops = try self.makeOps();
        var frames: [DwarfsWalker.max_depth + 1]DwarfsWalker.Frame = undefined;
        var walk = try DwarfsWalker.init(&ops, &frames, self.path, self.metadata.dir_entries.len);
        const found = try walk.locate(ordinal);
        const size = std.math.cast(usize, try chunkSize(found.entry.chunks)) orelse return error.CapacityException;
        if (size > output.len) return error.CapacityException;
        var written: usize = 0;
        for (found.entry.chunks) |chunk| {
            if (chunk.size == 0) continue;
            const payload = try self.store.payload(chunk.block);
            const data = try bounds.slice(payload, chunk.offset, chunk.size);
            @memcpy(output[written..][0..@as(usize, chunk.size)], data);
            written += @as(usize, chunk.size);
        }
        if (written != size) return error.InternalException;
        return written;
    }
};

fn chunkSize(chunks: []const metadata_mod.Chunk) Exception!u64 {
    var total: u64 = 0;
    for (chunks) |chunk| total = try bounds.addU64(total, chunk.size);
    return total;
}

fn chunkMethod(session: *Session, chunks: []const metadata_mod.Chunk) Exception!?entry_mod.Method {
    var selected: ?entry_mod.Method = null;
    var saw_data = false;
    for (chunks) |chunk| {
        if (chunk.size == 0) continue;
        saw_data = true;
        if (chunk.block >= session.store.blocks.len) return error.DataException;
        const mapped: ?entry_mod.Method = switch (session.store.blocks[chunk.block].compression) {
            image.compression_none => .store,
            image.compression_zstd => .zstd,
            image.compression_lz4 => .lz4,
            else => null,
        };
        const value = mapped orelse return null;
        if (selected) |current| {
            if (current != value) return null;
        } else {
            selected = value;
        }
    }
    return if (saw_data) selected else .store;
}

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

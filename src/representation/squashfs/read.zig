const std = @import("std");

const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const tree = @import("../tree.zig");
const walker_mod = @import("../walker.zig");
const codec = @import("codec.zig");
const wire = @import("wire.zig");
const workspace = @import("workspace.zig");

const Exception = exception_prim.Exception;

const Locate = struct {
    ordinal: u64,
    output: ?[]u8,
};

const Target = union(enum) {
    count,
    locate: Locate,
};

const Outcome = union(enum) {
    count: u64,
    found: entry_mod.Info,
};

const MetaReader = struct {
    archive: []const u8,
    compression: u16,
    disk: u64,
    len: usize = 0,
    pos: usize = 0,
    buf: []u8,
    history: []u8,
    aux: []u8,

    fn refill(self: *MetaReader) Exception!void {
        const block = try codec.inflateMeta(self.compression, self.archive, self.disk, self.buf, self.history, self.aux);
        if (block.len == 0) return error.DataException;
        self.disk = try bounds.addU64(self.disk, block.disk_size);
        self.len = block.len;
        self.pos = 0;
    }

    fn start(self: *MetaReader, offset: usize) Exception!void {
        try self.refill();
        if (offset > self.len) return error.DataException;
        self.pos = offset;
    }

    fn read(self: *MetaReader, dest: []u8) Exception!void {
        var filled: usize = 0;
        while (filled < dest.len) {
            if (self.pos == self.len) try self.refill();
            const take = @min(dest.len - filled, self.len - self.pos);
            @memcpy(dest[filled..][0..take], self.buf[self.pos..][0..take]);
            filled += take;
            self.pos += take;
        }
    }
};

const DirEntry = struct {
    ref: u64,
    kind: u16,
    name: []const u8,
};

const DirCursor = struct {
    reader: MetaReader,
    remaining: usize,
    entries_left: u64 = 0,
    prev_inode: u32 = 0,
    header_block: u32 = 0,

    fn init(
        dir: wire.Inode,
        super: wire.Super,
        archive: []const u8,
        buf: []u8,
        history: []u8,
        aux: []u8,
    ) Exception!DirCursor {
        var cursor = DirCursor{
            .reader = .{
                .archive = archive,
                .compression = super.compression,
                .disk = try bounds.addU64(super.dir_table_start, dir.dir_start),
                .buf = buf,
                .history = history,
                .aux = aux,
            },
            .remaining = dir.dir_size,
        };
        if (cursor.remaining == 0) return cursor;
        try cursor.reader.start(dir.dir_offset);
        return cursor;
    }

    fn next(self: *DirCursor, name_out: []u8) Exception!?DirEntry {
        if (self.remaining == 0) return null;
        if (self.entries_left == 0) {
            if (self.remaining < 12) return error.DataException;
            var header: [12]u8 = undefined;
            try self.reader.read(&header);
            self.remaining -= 12;
            self.entries_left = @as(u64, wire.getU32(header[0..], 0)) + 1;
            self.header_block = wire.getU32(header[0..], 4);
            self.prev_inode = wire.getU32(header[0..], 8);
        }
        if (self.remaining < 8) return error.DataException;
        var raw: [8]u8 = undefined;
        try self.reader.read(&raw);
        self.remaining -= 8;
        const name_len = @as(usize, wire.getU16(raw[0..], 6)) + 1;
        if (name_len > wire.max_component or self.remaining < name_len or name_len > name_out.len) {
            return error.DataException;
        }
        try self.reader.read(name_out[0..name_len]);
        self.remaining -= name_len;
        const delta = @as(i16, @bitCast(wire.getU16(raw[0..], 2)));
        const next_inode = @as(i64, self.prev_inode) + delta;
        if (next_inode < 1 or next_inode > std.math.maxInt(u32)) return error.DataException;
        self.prev_inode = @intCast(next_inode);
        const offset = wire.getU16(raw[0..], 0);
        if (offset >= wire.metadata_size) return error.DataException;
        self.entries_left -= 1;
        return .{
            .ref = (@as(u64, self.header_block) << 16) | offset,
            .kind = wire.getU16(raw[0..], 4),
            .name = name_out[0..name_len],
        };
    }
};

fn readInode(
    archive: []const u8,
    super: wire.Super,
    ref: u64,
    storage: *workspace.ReaderStorage,
) Exception!wire.Inode {
    const rel = ref >> 16;
    const offset: usize = @intCast(ref & 0xffff);
    if (offset >= wire.metadata_size) return error.DataException;
    var reader = MetaReader{
        .archive = archive,
        .compression = super.compression,
        .disk = try bounds.addU64(super.inode_table_start, rel),
        .buf = &storage.inode_buf,
        .history = workspace.history(storage),
        .aux = workspace.aux(storage),
    };
    try reader.start(offset);
    var raw: [56]u8 = undefined;
    try reader.read(raw[0..32]);
    const kind = wire.getU16(raw[0..], 0);
    const number = wire.getU32(raw[0..], 12);
    if (number == 0 or number > super.inode_count) return error.DataException;
    switch (kind) {
        wire.inode_type_dir => {
            const file_size = wire.getU16(raw[0..], 24);
            if (file_size < 3) return error.DataException;
            return .{
                .kind = .dir,
                .number = number,
                .dir_start = wire.getU32(raw[0..], 16),
                .dir_offset = wire.getU16(raw[0..], 26),
                .dir_size = file_size - 3,
            };
        },
        wire.inode_type_reg => {
            const file_size = wire.getU32(raw[0..], 28);
            const fragment = wire.getU32(raw[0..], 20);
            const block_count = try wire.blockCount(file_size, super.block_size, fragment);
            if (block_count > wire.max_file_blocks) return error.UnsupportedException;
            try reader.read(storage.block_list[0 .. block_count * 4]);
            return .{
                .kind = .file,
                .number = number,
                .file_size = file_size,
                .start_block = wire.getU32(raw[0..], 16),
                .fragment = fragment,
                .fragment_offset = wire.getU32(raw[0..], 24),
                .block_list = storage.block_list[0 .. block_count * 4],
            };
        },
        wire.inode_type_lreg => {
            try reader.read(raw[32..56]);
            const file_size = wire.getU64(raw[0..], 24);
            const fragment = wire.getU32(raw[0..], 44);
            const block_count = try wire.blockCount(file_size, super.block_size, fragment);
            if (block_count > wire.max_file_blocks) return error.UnsupportedException;
            try reader.read(storage.block_list[0 .. block_count * 4]);
            return .{
                .kind = .file,
                .number = number,
                .file_size = file_size,
                .start_block = wire.getU64(raw[0..], 16),
                .fragment = fragment,
                .fragment_offset = wire.getU32(raw[0..], 48),
                .block_list = storage.block_list[0 .. block_count * 4],
            };
        },
        else => return error.UnsupportedException,
    }
}

const FragmentEntry = struct {
    start_block: u64,
    size: u32,
};

fn readFragmentEntry(
    archive: []const u8,
    super: wire.Super,
    index: u32,
    storage: *workspace.ReaderStorage,
) Exception!FragmentEntry {
    if (super.fragments == 0 or index >= super.fragments) return error.DataException;
    const table_bytes = std.math.mul(u64, super.fragments, 16) catch return error.DataException;
    const blocks = (table_bytes + wire.metadata_size - 1) / wire.metadata_size;
    const index_bytes = std.math.mul(u64, blocks, 8) catch return error.ResourceException;
    const table = try bounds.slice(archive, super.fragment_table_start, index_bytes);
    const slot = std.math.mul(u64, index, 16) catch return error.DataException;
    const entry_block = wire.getU64(table, @intCast((slot / wire.metadata_size) * 8));
    const block = try codec.inflateMeta(
        super.compression,
        archive,
        entry_block,
        storage.frag[0..wire.metadata_size],
        workspace.history(storage),
        workspace.aux(storage),
    );
    const offset: usize = @intCast(slot % wire.metadata_size);
    if (offset + 16 > block.len) return error.DataException;
    return .{
        .start_block = wire.getU64(storage.frag[0..], offset),
        .size = wire.getU32(storage.frag[0..], offset + 8),
    };
}

fn readFile(
    archive: []const u8,
    super: wire.Super,
    inode: wire.Inode,
    output: []u8,
    storage: *workspace.ReaderStorage,
) Exception!void {
    var written: u64 = 0;
    var data_pos = inode.start_block;
    for (0..inode.block_list.len / 4) |index| {
        if (written > inode.file_size) return error.DataException;
        const head = wire.getU32(inode.block_list, index * 4);
        const take = @min(@as(u64, super.block_size), inode.file_size - written);
        const at = std.math.cast(usize, written) orelse return error.CapacityException;
        const count = std.math.cast(usize, take) orelse return error.CapacityException;
        if (head == 0) {
            @memset(output[at..][0..count], 0);
        } else {
            const compressed = head & wire.data_size_mask;
            const payload = try bounds.slice(archive, data_pos, compressed);
            if (head & wire.data_uncompressed_bit != 0) {
                if (@as(usize, compressed) != count) return error.DataException;
                @memcpy(output[at..][0..count], payload);
            } else {
                try codec.inflateData(
                    super.compression,
                    payload,
                    output[at..][0..count],
                    workspace.history(storage),
                    workspace.aux(storage),
                );
            }
            data_pos = try bounds.addU64(data_pos, compressed);
        }
        written += take;
    }
    if (inode.fragment != wire.invalid32) {
        if (written > inode.file_size) return error.DataException;
        const tail = inode.file_size - written;
        if (tail > 0) {
            if (inode.fragment_offset >= super.block_size) return error.DataException;
            const at = std.math.cast(usize, written) orelse return error.CapacityException;
            const count = std.math.cast(usize, tail) orelse return error.CapacityException;
            const entry = try readFragmentEntry(archive, super, inode.fragment, storage);
            const compressed = entry.size & wire.data_size_mask;
            const payload = try bounds.slice(archive, entry.start_block, compressed);
            const offset: u64 = inode.fragment_offset;
            const end = try bounds.addU64(offset, tail);
            if (entry.size & wire.data_uncompressed_bit != 0) {
                if (end > @as(u64, compressed)) return error.DataException;
                @memcpy(output[at..][0..count], payload[@intCast(offset)..][0..count]);
            } else {
                if (super.block_size > storage.frag.len) return error.UnsupportedException;
                const produced = try codec.inflateBlock(
                    super.compression,
                    payload,
                    storage.frag[0..super.block_size],
                    workspace.history(storage),
                    workspace.aux(storage),
                );
                if (end > @as(u64, produced)) return error.DataException;
                @memcpy(output[at..][0..count], storage.frag[@intCast(offset)..][0..count]);
            }
            written += tail;
        }
    }
    if (written != @as(u64, output.len)) return error.DataException;
}

const DirItem = struct {
    kind: walker_mod.Kind,
    name: []const u8,
    ref: u64,
};

const SquashOpened = struct { cursor: DirCursor, identity: u64 };

const SquashOps = struct {
    super: wire.Super,
    bounded: []const u8,
    storage: *workspace.ReaderStorage,
    visited_used: usize = 0,
    visited_saturated: bool = false,

    pub const max_depth: u32 = wire.max_dir_depth;
    pub const Cursor = DirCursor;
    pub const Entry = DirItem;
    pub const Opened = SquashOpened;

    pub fn openRoot(self: *SquashOps) Exception!SquashOpened {
        const root = try readInode(self.bounded, self.super, self.super.root_ref, self.storage);
        if (root.kind != .dir) return error.DataException;
        @memset(self.storage.visited[0..], 0);
        self.visited_used = 0;
        self.visited_saturated = false;
        self.visitedInsert(root.number);
        const cursor = try DirCursor.init(
            root,
            self.super,
            self.bounded,
            self.storage.dir_buf[0][0..],
            workspace.history(self.storage),
            workspace.aux(self.storage),
        );
        return .{ .cursor = cursor, .identity = root.number };
    }

    pub fn openDir(self: *SquashOps, entry: DirItem, frame_index: usize) Exception!SquashOpened {
        const child = try readInode(self.bounded, self.super, entry.ref, self.storage);
        if (child.kind != .dir) return error.DataException;
        if (self.visitedContains(child.number)) return error.DataException;
        self.visitedInsert(child.number);
        const cursor = try DirCursor.init(
            child,
            self.super,
            self.bounded,
            self.storage.dir_buf[frame_index][0..],
            workspace.history(self.storage),
            workspace.aux(self.storage),
        );
        return .{ .cursor = cursor, .identity = child.number };
    }

    pub fn nextEntry(self: *SquashOps, cursor: *DirCursor) Exception!?DirItem {
        const maybe = try cursor.next(self.storage.name[0..]);
        const entry = maybe orelse return null;
        return switch (entry.kind) {
            wire.inode_type_dir => .{ .kind = .dir, .name = entry.name, .ref = entry.ref },
            wire.inode_type_reg, wire.inode_type_lreg => .{ .kind = .file, .name = entry.name, .ref = entry.ref },
            else => error.UnsupportedException,
        };
    }

    fn visitedContains(self: *SquashOps, number: u32) bool {
        const slots = self.storage.visited[0..];
        var index = (number *% 2654435761) & (slots.len - 1);
        while (slots[index] != 0) : (index = (index + 1) & (slots.len - 1)) {
            if (slots[index] == number) return true;
        }
        return false;
    }

    fn visitedInsert(self: *SquashOps, number: u32) void {
        if (self.visited_saturated) return;
        const slots = self.storage.visited[0..];
        var index = (number *% 2654435761) & (slots.len - 1);
        while (slots[index] != 0) : (index = (index + 1) & (slots.len - 1)) {
            if (slots[index] == number) return;
        }
        slots[index] = number;
        self.visited_used += 1;
        if (self.visited_used * 2 >= slots.len) self.visited_saturated = true;
    }
};

const SquashWalker = walker_mod.Walker(SquashOps);

fn methodForCompression(compression: u16) ?entry_mod.Method {
    return switch (compression) {
        wire.compression_gzip => .deflate,
        wire.compression_lzma => .lzma,
        wire.compression_lzo => .lzo,
        wire.compression_xz => .xz,
        wire.compression_lz4 => .lz4,
        wire.compression_zstd => .zstd,
        else => null,
    };
}

fn fileMethod(archive: []const u8, super: wire.Super, inode: wire.Inode, storage: *workspace.ReaderStorage) Exception!?entry_mod.Method {
    var compressed = false;
    const block_count = inode.block_list.len / 4;
    for (0..block_count) |index| {
        const head = wire.getU32(inode.block_list, index * 4);
        if (head == 0) continue;
        if (head & wire.data_uncompressed_bit == 0) compressed = true;
    }
    if (inode.fragment != wire.invalid32) {
        const covered = @as(u64, @intCast(block_count)) * super.block_size;
        if (inode.file_size > covered) {
            const tail = try readFragmentEntry(archive, super, inode.fragment, storage);
            if (tail.size & wire.data_uncompressed_bit == 0) compressed = true;
        }
    }
    if (!compressed) return .store;
    return methodForCompression(super.compression);
}

fn walk(archive: []const u8, scratch: []u8, target: Target) Exception!Outcome {
    const storage = try workspace.reader(scratch);
    const super = try wire.Super.parse(archive);
    const bounded = archive[0..@intCast(super.bytes_used)];
    var ops = SquashOps{ .super = super, .bounded = bounded, .storage = storage };
    var frames: [SquashWalker.max_depth + 1]SquashWalker.Frame = undefined;
    const budget: u64 = @as(u64, @intCast(bounded.len)) *| 512 +| 64;
    var walker = try SquashWalker.init(&ops, &frames, storage.path[0..], budget);
    switch (target) {
        .count => return .{ .count = try walker.count() },
        .locate => |request| {
            const found = try walker.locate(request.ordinal);
            const inode = try readInode(bounded, super, found.entry.ref, storage);
            if (inode.kind != .file) return error.DataException;
            const info = entry_mod.Info{
                .name = found.name,
                .size = inode.file_size,
                .method = if (request.output == null) try fileMethod(bounded, super, inode, storage) else null,
                .encrypted = false,
                .encoding = entry_mod.nameEncoding(found.name),
            };
            if (request.output) |output| {
                const size = std.math.cast(usize, inode.file_size) orelse return error.CapacityException;
                if (output.len < size) return error.CapacityException;
                try readFile(bounded, super, inode, output[0..size], storage);
            }
            return .{ .found = info };
        },
    }
}

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    return switch (try walk(archive, scratch, .count)) {
        .count => |count| count,
        .found => unreachable,
    };
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!entry_mod.Info {
    return switch (try walk(archive, scratch, .{ .locate = .{ .ordinal = ordinal, .output = null } })) {
        .found => |info| info,
        .count => unreachable,
    };
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    const outcome = try walk(archive, scratch, .{ .locate = .{ .ordinal = ordinal, .output = output } });
    return switch (outcome) {
        .found => |info| std.math.cast(usize, info.size) orelse return error.CapacityException,
        .count => unreachable,
    };
}

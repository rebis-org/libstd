const std = @import("std");

const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const tree = @import("../tree.zig");
const walker_mod = @import("../walker.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;

const joliet_escape_1 = [3]u8{ '%', '/', '@' };
const joliet_escape_2 = [3]u8{ '%', '/', 'C' };
const joliet_escape_3 = [3]u8{ '%', '/', 'E' };

pub const path_size: usize = tree.max_path_components * (tree.max_component_bytes + 1);

const Descriptor = struct {
    root_extent: u32,
    root_size: u32,
    joliet: bool,
};

fn sliceArchive(archive: []const u8, offset: u64, length: u64) Exception![]const u8 {
    return bounds.slice(archive, offset, length) catch |err| switch (err) {
        error.ResourceException => error.DataException,
        else => err,
    };
}

fn findDescriptor(archive: []const u8, wanted: u8) Exception!?Descriptor {
    var sector: u64 = wire.pvd_sector;
    while (true) {
        const offset = std.math.mul(u64, sector, wire.sector_size) catch
            return error.DataException;
        const block = try sliceArchive(archive, offset, wire.sector_size);
        const kind = block[0];
        if (!std.mem.eql(u8, block[1..6], wire.volume_descriptor_magic)) return error.DataException;
        if (kind == wire.descriptor_terminator) return null;
        if (kind == wanted) {
            const block_size = try wire.readU16Both(block[128..132]);
            if (block_size != wire.sector_size) return error.UnsupportedException;
            const escape = block[88..91];
            const joliet = std.mem.eql(u8, escape, &joliet_escape_1) or
                std.mem.eql(u8, escape, &joliet_escape_2) or
                std.mem.eql(u8, escape, &joliet_escape_3);
            const root = block[156..190];
            if (root[0] == 0) return error.DataException;
            return .{
                .root_extent = try wire.readU32Both(root[2..10]),
                .root_size = try wire.readU32Both(root[10..18]),
                .joliet = joliet,
            };
        }
        sector += 1;
        if (sector > wire.pvd_sector + 16) return error.DataException;
    }
}

fn chosenDescriptor(archive: []const u8) Exception!Descriptor {
    if (try findDescriptor(archive, wire.descriptor_supplementary)) |supplementary| {
        if (supplementary.joliet) return supplementary;
    }
    return (try findDescriptor(archive, wire.descriptor_primary)) orelse error.DataException;
}

const IsoCursor = struct {
    dir: []const u8,
    pos: usize,
    extent: u32,
    size: u32,
};

const IsoEntry = struct {
    kind: walker_mod.Kind,
    name: []const u8 = &.{},
    extent: u32,
    size: u32,
    encoding: entry_mod.NameEncoding = .utf8,
};

const IsoOpened = struct { cursor: IsoCursor, identity: u64 };

fn identityOf(extent: u32, size: u32) u64 {
    return (@as(u64, extent) << 32) | @as(u64, size);
}

fn trimIsoName(name: []const u8) []const u8 {
    var end = name.len;
    while (end > 0 and name[end - 1] >= '0' and name[end - 1] <= '9') end -= 1;
    if (end > 0 and end < name.len and name[end - 1] == ';') {
        end -= 1;
    } else {
        end = name.len;
    }
    while (end > 0 and name[end - 1] == '.') end -= 1;
    return name[0..end];
}

fn decodeJolietName(self: *IsoOps, raw: []const u8) Exception![]const u8 {
    if (raw.len % 2 != 0) return error.DataException;
    var out: usize = 0;
    var index: usize = 0;
    while (index < raw.len) : (index += 2) {
        const unit: u16 = (@as(u16, raw[index]) << 8) | raw[index + 1];
        if (unit == 0) return error.DataException;
        if (unit >= 0xD800 and unit <= 0xDFFF) return error.DataException;
        const encoded = std.unicode.utf8Encode(@intCast(unit), self.name_buf[out..]) catch return error.DataException;
        out += encoded;
    }
    return trimIsoName(self.name_buf[0..out]);
}

const IsoOps = struct {
    archive: []const u8,
    descriptor: Descriptor,
    name_buf: [tree.max_name_bytes]u8 = undefined,

    pub const max_depth: u32 = wire.max_dir_depth;
    pub const Cursor = IsoCursor;
    pub const Entry = IsoEntry;
    pub const Opened = IsoOpened;

    pub fn openRoot(self: *IsoOps) Exception!IsoOpened {
        const root = try openDirectory(self.archive, self.descriptor.root_extent, self.descriptor.root_size);
        return .{ .cursor = root, .identity = identityOf(root.extent, root.size) };
    }

    pub fn openDir(self: *IsoOps, entry: IsoEntry, frame_index: usize) Exception!IsoOpened {
        _ = frame_index;
        const child = try openDirectory(self.archive, entry.extent, entry.size);
        return .{ .cursor = child, .identity = identityOf(child.extent, child.size) };
    }

    pub fn nextEntry(self: *IsoOps, cursor: *IsoCursor) Exception!?IsoEntry {
        while (true) {
            if (cursor.pos >= cursor.dir.len) return null;
            const remaining = wire.sector_size - cursor.pos % wire.sector_size;
            const length = cursor.dir[cursor.pos];
            if (length == 0 or length > remaining) {
                cursor.pos += @min(remaining, cursor.dir.len - cursor.pos);
                continue;
            }
            const record = try wire.parseRecord(cursor.dir, cursor.pos);
            cursor.pos += record.skip;
            if (record.is_dot or record.is_dotdot) continue;
            const layout_flags = wire.flag_multi_extent | wire.flag_associated;
            if (record.flags & layout_flags != 0) return error.UnsupportedException;
            if (record.is_interleaved or record.has_extended_attributes) return error.UnsupportedException;
            const rock = record.rr_name;
            const name = if (rock) |rock_ridge| rock_ridge else if (self.descriptor.joliet) try decodeJolietName(self, record.name) else trimIsoName(record.name);
            const encoding: entry_mod.NameEncoding = if (rock) |rock_ridge| entry_mod.nameEncoding(rock_ridge) else .utf8;
            if (name.len == 0) return error.DataException;
            if (record.flags & wire.flag_directory != 0) {
                return .{ .kind = .dir, .name = name, .extent = record.extent, .size = record.size, .encoding = encoding };
            }
            return .{ .kind = .file, .name = name, .extent = record.extent, .size = record.size, .encoding = encoding };
        }
    }
};

const IsoWalker = walker_mod.Walker(IsoOps);

fn makeOps(archive: []const u8) Exception!IsoOps {
    return .{ .archive = archive, .descriptor = try chosenDescriptor(archive) };
}

fn openDirectory(archive: []const u8, extent: u32, size: u32) Exception!IsoCursor {
    const offset = std.math.mul(u64, extent, wire.sector_size) catch return error.DataException;
    const dir = try sliceArchive(archive, offset, size);
    const dot = try wire.parseRecord(dir, 0);
    if (!dot.is_dot) return error.DataException;
    const dotdot = try wire.parseRecord(dir, dot.skip);
    if (!dotdot.is_dotdot) return error.DataException;
    return .{ .dir = dir, .pos = dot.skip + dotdot.skip, .extent = extent, .size = size };
}

fn startWalker(ops: *IsoOps, frames: []IsoWalker.Frame, archive_len: usize, path_buf: []u8) Exception!IsoWalker {
    if (path_buf.len < path_size) return error.CapacityException;
    const budget: u64 = @as(u64, @intCast(archive_len)) / 34 + 64;
    var walk = try IsoWalker.init(ops, frames, path_buf[0..path_size], budget);
    walk.include_dirs = true;
    return walk;
}

pub fn count(archive: []const u8, scratch: []u8) Exception!u64 {
    var ops = try makeOps(archive);
    var frames: [IsoWalker.max_depth + 1]IsoWalker.Frame = undefined;
    var walk = try startWalker(&ops, &frames, archive.len, scratch);
    return walk.count();
}

pub fn info(archive: []const u8, ordinal: u64, scratch: []u8) Exception!entry_mod.Info {
    var ops = try makeOps(archive);
    var frames: [IsoWalker.max_depth + 1]IsoWalker.Frame = undefined;
    var walk = try startWalker(&ops, &frames, archive.len, scratch);
    const found = try walk.locate(ordinal);
    const directory = found.entry.kind == .dir;
    return .{
        .size = if (directory) 0 else found.entry.size,
        .name = found.name,
        .typeflag = if (directory) @as(u64, '5') else @as(u64, '0'),
        .method = .store,
        .encrypted = false,
        .encoding = found.entry.encoding,
    };
}

pub fn decode(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    var ops = try makeOps(archive);
    var frames: [IsoWalker.max_depth + 1]IsoWalker.Frame = undefined;
    var walk = try startWalker(&ops, &frames, archive.len, scratch);
    const found = try walk.locate(ordinal);
    if (found.entry.kind == .dir) return error.CallException;
    const size = std.math.cast(usize, found.entry.size) orelse return error.DataException;
    if (output.len < size) return error.CapacityException;
    const offset = std.math.mul(u64, found.entry.extent, wire.sector_size) catch return error.DataException;
    const data = try sliceArchive(archive, offset, found.entry.size);
    @memcpy(output[0..size], data);
    return size;
}

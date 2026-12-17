const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const wire = @import("wire.zig");

pub const EntryInfo = entry_prim.Sized;
const Exception = exception_prim.Exception;

const joliet_escape_1 = [3]u8{ '%', '/', '@' };
const joliet_escape_2 = [3]u8{ '%', '/', 'C' };
const joliet_escape_3 = [3]u8{ '%', '/', 'E' };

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

const Frame = struct { dir: []const u8, pos: usize, extent: u32, size: u32 };

pub const Found = struct {
    extent: u32,
    size: u32,
    ordinal: u64,
};

pub const Cursor = struct {
    archive: []const u8,
    stack: [wire.max_dir_depth + 1]Frame = undefined,
    depth: usize = 0,
    ordinal: u64 = 0,
    steps: u64 = 0,
    max_steps: u64 = 0,

    pub fn init(archive: []const u8) Exception!Cursor {
        const descriptor = try chosenDescriptor(archive);
        var cursor = Cursor{
            .archive = archive,
            .max_steps = @as(u64, @intCast(archive.len)) / 34 + 64,
        };
        cursor.stack[0] = try openDir(archive, descriptor.root_extent, descriptor.root_size);
        return cursor;
    }

    pub fn next(self: *Cursor) Exception!?Found {
        while (true) {
            const frame = &self.stack[self.depth];
            if (frame.pos >= frame.dir.len) {
                if (self.depth == 0) return null;
                self.depth -= 1;
                continue;
            }
            const remaining = wire.sector_size - frame.pos % wire.sector_size;
            const length = frame.dir[frame.pos];
            if (length == 0 or length > remaining) {
                frame.pos += @min(remaining, frame.dir.len - frame.pos);
                continue;
            }
            const record = try wire.parseRecord(frame.dir, frame.pos);
            frame.pos += record.skip;
            if (record.is_dot or record.is_dotdot) continue;
            self.steps = std.math.add(u64, self.steps, 1) catch return error.DataException;
            if (self.steps > self.max_steps) return error.DataException;
            const layout_flags = wire.flag_multi_extent | wire.flag_associated;
            if (record.flags & layout_flags != 0) return error.UnsupportedException;
            if (record.is_interleaved or record.has_extended_attributes) return error.UnsupportedException;
            if (record.flags & wire.flag_directory != 0) {
                if (self.depth == wire.max_dir_depth) return error.DataException;
                var ancestor: usize = 0;
                while (ancestor <= self.depth) : (ancestor += 1) {
                    if (self.stack[ancestor].extent == record.extent and
                        self.stack[ancestor].size == record.size) return error.DataException;
                }
                self.depth += 1;
                self.stack[self.depth] = try openDir(self.archive, record.extent, record.size);
                continue;
            }
            const found = Found{ .extent = record.extent, .size = record.size, .ordinal = self.ordinal };
            self.ordinal += 1;
            return found;
        }
    }
};

fn openDir(archive: []const u8, extent: u32, size: u32) Exception!Frame {
    const offset = std.math.mul(u64, extent, wire.sector_size) catch return error.DataException;
    const dir = try sliceArchive(archive, offset, size);
    const dot = try wire.parseRecord(dir, 0);
    if (!dot.is_dot) return error.DataException;
    const dotdot = try wire.parseRecord(dir, dot.skip);
    if (!dotdot.is_dotdot) return error.DataException;
    return .{ .dir = dir, .pos = dot.skip + dotdot.skip, .extent = extent, .size = size };
}

pub fn count(archive: []const u8) Exception!u64 {
    var cursor = try Cursor.init(archive);
    while (try cursor.next()) |_| continue;
    return cursor.ordinal;
}

pub fn info(archive: []const u8, ordinal: u64) Exception!EntryInfo {
    var cursor = try Cursor.init(archive);
    while (try cursor.next()) |found| {
        if (found.ordinal == ordinal) return .{ .size = found.size, .ordinal = found.ordinal };
    }
    return error.DataException;
}

pub fn decode(archive: []const u8, ordinal: u64, output: []u8) Exception!usize {
    var cursor = try Cursor.init(archive);
    while (try cursor.next()) |found| {
        if (found.ordinal != ordinal) continue;
        const size = std.math.cast(usize, found.size) orelse return error.DataException;
        if (output.len < size) return error.CapacityException;
        const offset = std.math.mul(u64, found.extent, wire.sector_size) catch return error.DataException;
        const data = try sliceArchive(archive, offset, found.size);
        @memcpy(output[0..size], data);
        return size;
    }
    return error.DataException;
}

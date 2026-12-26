const std = @import("std");

const bounds = @import("substrate").primitive.bounds;

const entry_mod = @import("../entry.zig");
const tree = @import("../tree.zig");
const walker_mod = @import("../walker.zig");
const catalog = @import("catalog.zig");
const container = @import("container.zig");
const layout = @import("layout.zig");
const scan = @import("scan.zig");
const workspace = @import("workspace.zig");

pub const Exception = layout.Exception;

const scan_frames = layout.max_tree_depth + 2;
const directory_frames = tree.max_directory_depth + 2;

const DirFrame = struct {
    dir_ino: u64,
    depth: u32,
    pushed_at: ?u32 = null,
    resume_key: []const u8 = &.{},
};

const Frames = struct {
    scan: []scan.Frame,
    inner: []scan.Frame,
    dir: []DirFrame,

    fn carve(stack: []u8) Exception!Frames {
        var allocator = std.heap.FixedBufferAllocator.init(stack);
        const alloc = allocator.allocator();
        return .{
            .scan = alloc.alloc(scan.Frame, scan_frames) catch return error.ResourceException,
            .inner = alloc.alloc(scan.Frame, scan_frames) catch return error.ResourceException,
            .dir = alloc.alloc(DirFrame, directory_frames) catch return error.ResourceException,
        };
    }
};

const Mode = enum { count, locate, extract };

const Answer = union(enum) { count: u64, info: entry_mod.Info };

pub fn count(archive: []const u8, scratch: []u8) Exception!u64 {
    return (try walk(.count, archive, 0, null, scratch)).count;
}

pub fn ordinal(archive: []const u8, requested: u64, scratch: []u8) Exception!entry_mod.Info {
    return (try walk(.locate, archive, requested, null, scratch)).info;
}

pub fn decode(archive: []const u8, requested: u64, output: []u8, scratch: []u8) Exception!usize {
    const info = (try walk(.extract, archive, requested, output, scratch)).info;
    return std.math.cast(usize, info.size) orelse error.ResourceException;
}

fn walk(
    comptime mode: Mode,
    archive: []const u8,
    requested: u64,
    output: ?[]u8,
    scratch: []u8,
) Exception!Answer {
    const slices = try workspace.carve(scratch);
    const frames = try Frames.carve(slices.stack);
    const first = try container.Container.open(archive);
    var state = walker_mod.Path(tree.max_directory_depth){ .path = slices.arena };
    var guard = walker_mod.Guard(tree.max_directory_depth){};
    const volume_count = layout.readU32(first.superblock, layout.container.max_file_systems);
    if (volume_count > layout.max_volumes) return error.DataException;

    var found: ?entry_mod.Info = null;
    var index: u32 = 0;
    while (index < volume_count) : (index += 1) {
        const fs_oid = layout.readU64(
            first.superblock,
            layout.container.file_systems + @as(usize, index) * 8,
        );
        if (fs_oid == 0) continue;
        const volume = try container.Volume.open(first, fs_oid);
        if (try walkVolume(mode, &volume, requested, output, &state, &guard, &frames)) |info| {
            found = info;
            break;
        }
    }
    return switch (mode) {
        .count => .{ .count = guard.ordinal },
        else => if (found) |info| .{ .info = info } else error.DataException,
    };
}

fn walkVolume(
    comptime mode: Mode,
    volume: *const container.Volume,
    requested: u64,
    output: ?[]u8,
    state: *walker_mod.Path(tree.max_directory_depth),
    guard: *walker_mod.Guard(tree.max_directory_depth),
    frames: *const Frames,
) Exception!?entry_mod.Info {
    guard.start(layout.root_directory_id, @as(u64, @intCast(volume.container.image.bytes.len)) / 16 + 64);
    var walker = Walker(mode){
        .volume = volume,
        .target = requested,
        .output = output,
        .state = state,
        .guard = guard,
        .frames = frames,
    };
    if (!try walker.run()) return null;
    return walker.info;
}

fn Walker(comptime mode: Mode) type {
    return struct {
        const Self = @This();

        volume: *const container.Volume,
        target: u64,
        output: ?[]u8,
        state: *walker_mod.Path(tree.max_directory_depth),
        guard: *walker_mod.Guard(tree.max_directory_depth),
        frames: *const Frames,
        depth: u32 = 0,
        descend: bool = false,
        found: bool = false,
        info: entry_mod.Info = undefined,
        sp: usize = 0,

        fn run(self: *Self) Exception!bool {
            self.frames.dir[0] = .{ .dir_ino = layout.root_directory_id, .depth = 0 };
            self.sp = 1;
            var lo: [16]u8 = undefined;
            var hi: [16]u8 = undefined;
            while (self.sp > 0) {
                const frame = &self.frames.dir[self.sp - 1];
                self.depth = frame.depth;
                self.descend = false;
                const lower = if (frame.resume_key.len != 0)
                    frame.resume_key
                else
                    catalog.lowerKey(&lo, frame.dir_ino, layout.record.directory);
                try scan.run(
                    Self,
                    self.volume,
                    self.volume.tree_root,
                    lower,
                    catalog.upperKey(&hi, frame.dir_ino, layout.record.directory),
                    self.frames.scan,
                    self,
                    Self.yield,
                );
                if (self.found) {
                    while (self.sp > 0) {
                        self.sp -= 1;
                        const done = &self.frames.dir[self.sp];
                        if (done.pushed_at) |pushed_at| self.state.pop(pushed_at);
                        self.guard.leave();
                    }
                    return true;
                }
                if (self.descend) continue;
                self.sp -= 1;
                if (frame.pushed_at) |pushed_at| self.state.pop(pushed_at);
                self.guard.leave();
            }
            return false;
        }

        fn yield(self: *Self, key: []const u8, value: []const u8) Exception!bool {
            const frame = &self.frames.dir[self.sp - 1];
            if (frame.resume_key.len != 0 and std.mem.eql(u8, key, frame.resume_key)) {
                frame.resume_key = &.{};
                return false;
            }
            try self.guard.visit();
            const name = try catalog.directoryName(key, self.volume.hashed_names);
            const file_id = (try catalog.DirectoryEntry.parse(value)).file;
            const inode = try lookupInode(self.volume, file_id, self.frames.inner);
            if (inode.isDirectory()) {
                if (comptime mode != .count) try self.state.push(name, self.depth);
                try self.guard.enter(file_id);
                frame.resume_key = key;
                const child = &self.frames.dir[self.sp];
                child.* = .{
                    .dir_ino = file_id,
                    .depth = self.depth + 1,
                    .pushed_at = if (comptime mode != .count) self.depth else null,
                };
                self.sp += 1;
                self.descend = true;
                return true;
            }
            if (!inode.isFile()) return false;
            if (self.depth > tree.max_directory_depth) return error.DataException;
            const wanted: ?u64 = if (comptime mode == .count) null else self.target;
            if (!self.guard.accept(wanted)) return false;
            const joined = try self.state.joined(name);
            self.info = .{
                .size = inode.size,
                .name = joined,
                .method = .store,
                .encrypted = false,
                .encoding = entry_mod.nameEncoding(joined),
            };
            if (comptime mode == .extract) {
                if (self.output) |out| {
                    if (out.len < inode.size) return error.CapacityException;
                    try readFile(self.volume, inode.id, inode.size, out, self.frames.inner);
                }
            }
            self.found = true;
            return true;
        }
    };
}

const InodeQuery = struct { result: ?catalog.Inode = null };

fn inodeYield(ctx: *InodeQuery, key: []const u8, value: []const u8) Exception!bool {
    _ = key;
    ctx.result = try catalog.Inode.parse(value);
    return true;
}

fn lookupInode(
    volume: *const container.Volume,
    ino: u64,
    frames: []scan.Frame,
) Exception!catalog.Inode {
    var query = InodeQuery{};
    var lo: [16]u8 = undefined;
    var hi: [16]u8 = undefined;
    try scan.run(
        InodeQuery,
        volume,
        volume.tree_root,
        catalog.lowerKey(&lo, ino, layout.record.inode),
        catalog.upperKey(&hi, ino, layout.record.inode),
        frames,
        &query,
        inodeYield,
    );
    return query.result orelse error.DataException;
}

const FileQuery = struct {
    volume: *const container.Volume,
    size: u64,
    output: []u8,
    written: u64 = 0,
};

fn extentYield(ctx: *FileQuery, key: []const u8, value: []const u8) Exception!bool {
    const extent = try catalog.Extent.parse(key, value);
    if (extent.logical > ctx.size) return false;
    const remaining = ctx.size - extent.logical;
    const take = @min(extent.length, remaining);
    const end = std.math.add(u64, extent.logical, take) catch return error.DataException;
    if (take != 0 and extent.logical < ctx.written) return error.DataException;
    if (end > ctx.output.len) return error.CapacityException;
    if (extent.logical > ctx.written) {
        @memset(ctx.output[@intCast(ctx.written)..@intCast(extent.logical)], 0);
    }
    const block_size = ctx.volume.container.image.geometry.block_size;
    const offset = std.math.mul(u64, extent.physical, block_size) catch return error.DataException;
    const data = try bounds.slice(ctx.volume.container.image.bytes, offset, take);
    @memcpy(ctx.output[@intCast(extent.logical)..@intCast(end)], data);
    ctx.written = @max(ctx.written, end);
    return false;
}

fn readFile(
    volume: *const container.Volume,
    private_id: u64,
    size: u64,
    output: []u8,
    frames: []scan.Frame,
) Exception!void {
    var query = FileQuery{ .volume = volume, .size = size, .output = output };
    var lo: [16]u8 = undefined;
    var hi: [16]u8 = undefined;
    try scan.run(
        FileQuery,
        volume,
        volume.tree_root,
        catalog.lowerKey(&lo, private_id, layout.record.file_extent),
        catalog.upperKey(&hi, private_id, layout.record.file_extent),
        frames,
        &query,
        extentYield,
    );
    if (query.written < size) {
        @memset(output[@intCast(query.written)..@intCast(size)], 0);
    }
}

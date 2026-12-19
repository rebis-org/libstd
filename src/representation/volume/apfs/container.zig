const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const block = @import("block.zig");
const layout = @import("layout.zig");
const omap = @import("omap.zig");

pub const Exception = layout.Exception;
const checkpoint_entry_size = layout.checkpoint_map.entry_size;

pub const CheckpointMap = struct {
    entries: []const u8 = &.{},

    pub fn resolve(self: CheckpointMap, oid: u64) Exception!?u64 {
        var position: usize = 0;
        var previous: u64 = 0;
        var found: ?u64 = null;
        while (position + checkpoint_entry_size <= self.entries.len) : (position += checkpoint_entry_size) {
            const current_oid = layout.readU64(self.entries, position + layout.checkpoint_map.oid);
            if (position != 0 and current_oid <= previous) return error.DataException;
            previous = current_oid;
            if (current_oid == oid) {
                found = layout.readU64(self.entries, position + layout.checkpoint_map.paddr);
            }
        }
        return found;
    }
};

pub const Container = struct {
    image: block.Image,
    xid: u64,
    checkpoint: CheckpointMap,
    superblock: []const u8,
    object_map_root: u64,

    pub fn open(archive: []const u8) Exception!Container {
        const head = try bounds.slice(archive, 0, layout.block_size_min);
        if (layout.readU32(head, layout.superblock.magic) != layout.container_magic)
            return error.DataException;
        const block_size = layout.readU32(head, layout.container.block_size);
        const image = try block.Image.init(archive, block_size);
        const first = try image.block(0);
        if (!layout.checksumMatches(first)) return error.DataException;
        var container = Container{
            .image = image,
            .xid = 0,
            .checkpoint = .{},
            .superblock = first,
            .object_map_root = 0,
        };
        try container.selectCheckpoint();
        container.object_map_root = try omap.rootAt(
            image,
            layout.readU64(container.superblock, layout.container.object_map_oid),
        );
        return container;
    }

    fn selectCheckpoint(self: *Container) Exception!void {
        try checkpointAreasLinear(self.superblock);
        const descriptor_blocks = layout.readU32(self.superblock, layout.container.descriptor_blocks);
        const descriptor_base = layout.readU64(self.superblock, layout.container.descriptor_base);
        if (descriptor_blocks > layout.max_descriptor_blocks) return error.DataException;
        const end = std.math.add(u64, descriptor_base, descriptor_blocks) catch
            return error.DataException;
        if (end > self.image.geometry.block_count) return error.DataException;

        var best_xid = layout.readU64(self.superblock, layout.object.xid);
        var best_block: u64 = 0;
        var index: u64 = 0;
        while (index < descriptor_blocks) : (index += 1) {
            const candidate = try self.image.block(descriptor_base + index);
            const xid = layout.readU64(candidate, layout.object.xid);
            if (layout.readU32(candidate, layout.superblock.magic) == layout.container_magic and
                xid > best_xid and layout.checksumMatches(candidate))
            {
                best_xid = xid;
                best_block = descriptor_base + index;
            }
        }

        var map_xid: u64 = 0;
        var map_entries: []const u8 = &.{};
        index = 0;
        while (index < descriptor_blocks) : (index += 1) {
            const candidate = try self.image.block(descriptor_base + index);
            const kind = layout.readU32(candidate, layout.object.kind);
            const xid = layout.readU64(candidate, layout.object.xid);
            if (kind & 0xffff == layout.kind.checkpoint_map and
                kind & layout.storage_mask == layout.storage_physical and
                xid > map_xid and xid <= best_xid and layout.checksumMatches(candidate))
            {
                map_xid = xid;
                const count = layout.readU32(candidate, layout.checkpoint_map.count);
                const begin: usize = layout.checkpoint_map.entries;
                const avail = candidate.len - begin;
                const need = std.math.mul(usize, count, checkpoint_entry_size) catch
                    return error.DataException;
                if (need > avail) return error.DataException;
                map_entries = candidate[begin..][0..need];
            }
        }

        if (best_block != 0) {
            const checkpoint = try self.image.block(best_block);
            try checkpointAreasLinear(checkpoint);
            self.superblock = checkpoint;
        }
        self.xid = best_xid;
        self.checkpoint = .{ .entries = map_entries };
    }

    pub fn volumeBlock(self: Container, fs_oid: u64) Exception!u64 {
        return (try omap.lookup(self.image, self.object_map_root, fs_oid, self.xid)) orelse
            error.DataException;
    }
};

fn checkpointAreasLinear(superblock: []const u8) Exception!void {
    const descriptor_blocks = layout.readU32(superblock, layout.container.descriptor_blocks);
    const data_blocks = layout.readU32(superblock, layout.container.data_blocks);
    const descriptor_base = layout.readU64(superblock, layout.container.descriptor_base);
    const data_base = layout.readU64(superblock, layout.container.data_base);
    if (descriptor_blocks >> 31 != 0 or data_blocks >> 31 != 0 or
        descriptor_base >> 63 != 0 or data_base >> 63 != 0)
        return error.UnsupportedException;
}

pub const Volume = struct {
    container: Container,
    superblock: []const u8,
    object_map_root: u64,
    tree_root: u64,
    hashed_names: bool,

    pub fn open(container: Container, fs_oid: u64) Exception!Volume {
        const superblock = try container.image.block(try container.volumeBlock(fs_oid));
        const header = try block.Header.parse(superblock);
        if (header.kind != .file_system) return error.DataException;
        if (layout.readU32(superblock, layout.superblock.magic) != layout.volume_magic)
            return error.DataException;

        const incompat = layout.readU64(superblock, layout.volume.incompat);
        const tree_type = layout.readU32(superblock, layout.volume.tree_type);
        if (tree_type & ~layout.storage_mask != layout.kind.btree) return error.DataException;
        const tree_flags: u32 = switch (tree_type & layout.storage_mask) {
            0 => 0,
            layout.storage_physical => layout.tree.physical_flag,
            layout.storage_ephemeral => layout.tree.ephemeral_flag,
            else => return error.DataException,
        };
        var volume = Volume{
            .container = container,
            .superblock = superblock,
            .object_map_root = try omap.rootAt(
                container.image,
                layout.readU64(superblock, layout.volume.object_map_oid),
            ),
            .tree_root = 0,
            .hashed_names = incompat & (layout.volume.incompat_case_insensitive |
                layout.volume.incompat_normalized) != 0,
        };
        volume.tree_root = try volume.resolve(tree_flags, layout.readU64(superblock, layout.volume.tree_oid));
        return volume;
    }

    pub fn resolve(self: *const Volume, tree_flags: u32, oid: u64) Exception!u64 {
        if (tree_flags & layout.tree.physical_flag != 0) return oid;
        if (tree_flags & layout.tree.ephemeral_flag != 0)
            return (try self.container.checkpoint.resolve(oid)) orelse error.DataException;
        if (self.object_map_root == 0) return error.DataException;
        return (try omap.lookup(self.container.image, self.object_map_root, oid, self.container.xid)) orelse
            error.DataException;
    }
};

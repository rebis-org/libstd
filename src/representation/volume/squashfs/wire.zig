const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const tree = @import("../tree.zig");

const Exception = exception_prim.Exception;
pub const max_component: usize = tree.max_component_bytes;
pub const max_dir_depth: u32 = tree.max_directory_depth;

pub const magic: u32 = 0x7371_7368;
pub const major_version: u16 = 4;
pub const minor_version: u16 = 0;
pub const super_size: u64 = 96;
pub const metadata_size: usize = 8192;
pub const block_size_default: u32 = 128 * 1024;
pub const block_log_default: u16 = 17;
pub const block_log_min: u16 = 12;
pub const block_log_max: u16 = 20;
pub const max_nodes: usize = 512;
pub const max_entries: u32 = 256;
pub const max_file_blocks: usize = 1 << 15;

pub const invalid32: u32 = 0xffff_ffff;
pub const invalid64: u64 = 0xffff_ffff_ffff_ffff;

pub const flag_uncompressed_metadata: u16 = 1 << 15;
pub const data_uncompressed_bit: u32 = 1 << 24;
pub const data_size_mask: u32 = 0x00ff_ffff;

pub const flag_no_frag: u16 = 1 << 4;
pub const flag_no_xattr: u16 = 1 << 9;
pub const flag_no_id: u16 = 1 << 11;
pub const write_flags: u16 = flag_no_frag | flag_no_xattr | flag_no_id;

pub const compression_gzip: u16 = 1;
pub const compression_lzma: u16 = 2;
pub const compression_lzo: u16 = 3;
pub const compression_xz: u16 = 4;
pub const compression_lz4: u16 = 5;
pub const compression_zstd: u16 = 6;

pub const inode_type_dir: u16 = 1;
pub const inode_type_reg: u16 = 2;
pub const inode_type_lreg: u16 = 9;

pub const mode_file: u16 = 0o644;
pub const mode_dir: u16 = 0o755;
pub const uid_index: u16 = 0;
pub const gid_index: u16 = 1;

pub fn getU16(bytes: []const u8, at: usize) u16 {
    return std.mem.readInt(u16, bytes[at..][0..2], .little);
}

pub fn getU32(bytes: []const u8, at: usize) u32 {
    return std.mem.readInt(u32, bytes[at..][0..4], .little);
}

pub fn getU64(bytes: []const u8, at: usize) u64 {
    return std.mem.readInt(u64, bytes[at..][0..8], .little);
}

pub fn putU16(bytes: []u8, at: usize, value: u16) void {
    std.mem.writeInt(u16, bytes[at..][0..2], value, .little);
}

pub fn putU32(bytes: []u8, at: usize, value: u32) void {
    std.mem.writeInt(u32, bytes[at..][0..4], value, .little);
}

pub fn putU64(bytes: []u8, at: usize, value: u64) void {
    std.mem.writeInt(u64, bytes[at..][0..8], value, .little);
}

pub const Super = struct {
    inode_count: u32,
    mkfs_time: u32 = 0,
    block_size: u32,
    fragments: u32,
    compression: u16,
    block_log: u16 = block_log_default,
    flags: u16 = write_flags,
    id_count: u16 = 2,
    major: u16 = major_version,
    minor: u16 = minor_version,
    root_ref: u64,
    bytes_used: u64,
    id_table_start: u64,
    xattr_id_table_start: u64 = invalid64,
    inode_table_start: u64,
    dir_table_start: u64,
    fragment_table_start: u64,
    lookup_table_start: u64,

    pub fn parse(archive: []const u8) Exception!Super {
        if (archive.len < super_size) return error.DataException;
        if (getU32(archive, 0) != magic) return error.DataException;
        const major = getU16(archive, 28);
        const minor = getU16(archive, 30);
        if (major != major_version or minor != minor_version) return error.UnsupportedException;
        const block_log = getU16(archive, 22);
        const block_size = getU32(archive, 12);
        if (block_log < block_log_min or block_log > block_log_max) return error.DataException;
        if (@as(u32, 1) << @intCast(block_log) != block_size) return error.DataException;
        const bytes_used = getU64(archive, 40);
        if (bytes_used < super_size or bytes_used > archive.len) return error.DataException;
        return .{
            .inode_count = getU32(archive, 4),
            .mkfs_time = getU32(archive, 8),
            .block_size = block_size,
            .fragments = getU32(archive, 16),
            .compression = getU16(archive, 20),
            .block_log = block_log,
            .flags = getU16(archive, 24),
            .id_count = getU16(archive, 26),
            .major = major,
            .minor = minor,
            .root_ref = getU64(archive, 32),
            .bytes_used = bytes_used,
            .id_table_start = getU64(archive, 48),
            .xattr_id_table_start = getU64(archive, 56),
            .inode_table_start = getU64(archive, 64),
            .dir_table_start = getU64(archive, 72),
            .fragment_table_start = getU64(archive, 80),
            .lookup_table_start = getU64(archive, 88),
        };
    }

    pub fn write(self: Super, out: []u8) void {
        @memset(out[0..super_size], 0);
        putU32(out, 0, magic);
        putU32(out, 4, self.inode_count);
        putU32(out, 8, self.mkfs_time);
        putU32(out, 12, self.block_size);
        putU32(out, 16, self.fragments);
        putU16(out, 20, self.compression);
        putU16(out, 22, self.block_log);
        putU16(out, 24, self.flags);
        putU16(out, 26, self.id_count);
        putU16(out, 28, self.major);
        putU16(out, 30, self.minor);
        putU64(out, 32, self.root_ref);
        putU64(out, 40, self.bytes_used);
        putU64(out, 48, self.id_table_start);
        putU64(out, 56, self.xattr_id_table_start);
        putU64(out, 64, self.inode_table_start);
        putU64(out, 72, self.dir_table_start);
        putU64(out, 80, self.fragment_table_start);
        putU64(out, 88, self.lookup_table_start);
    }
};
pub const Inode = struct {
    kind: enum { dir, file },
    number: u32,
    file_size: u64 = 0,
    start_block: u64 = 0,
    fragment: u32 = invalid32,
    fragment_offset: u32 = 0,
    block_list: []const u8 = &.{},
    dir_start: u32 = 0,
    dir_offset: u16 = 0,
    dir_size: u32 = 0,
};

pub fn blockCount(file_size: u64, block_size: u32, fragment: u32) Exception!usize {
    if (fragment != invalid32) {
        return std.math.cast(usize, file_size / block_size) orelse return error.DataException;
    }
    const full = file_size / block_size;
    const blocks = full + @intFromBool(file_size % block_size != 0);
    return std.math.cast(usize, blocks) orelse return error.DataException;
}

pub const MetaBlock = struct {
    len: usize,
    disk_size: u64,
};

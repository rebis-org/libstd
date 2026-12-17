const std = @import("std");

const exception = @import("../../../common/primitive/exception.zig");

pub const Exception = exception.Exception;

pub const container_magic: u32 = 0x4253584e;
pub const volume_magic: u32 = 0x42535041;

pub const block_size_min: u64 = 4096;
pub const block_size_max: u64 = 65536;

pub const max_tree_depth: u32 = 64;
pub const max_descriptor_blocks: u32 = 10000;
pub const max_volumes: u32 = 100;

pub const object = struct {
    pub const oid = 8;
    pub const xid = 16;
    pub const kind = 24;
    pub const subtype = 28;
};

pub const kind = struct {
    pub const container_superblock: u32 = 0x1;
    pub const btree: u32 = 0x2;
    pub const btree_node: u32 = 0x3;
    pub const object_map: u32 = 0xb;
    pub const checkpoint_map: u32 = 0xc;
    pub const file_system: u32 = 0xd;
};

pub const storage_mask: u32 = 0xc0000000;
pub const storage_physical: u32 = 0x40000000;
pub const storage_ephemeral: u32 = 0x80000000;

pub const subtype = struct {
    pub const object_map = 0xb;
    pub const file_system_tree = 0xe;
};

pub const superblock = struct {
    pub const magic = 0x20;
};

pub const container = struct {
    pub const block_size = 0x24;
    pub const block_count = 0x28;
    pub const next_oid = 0x58;
    pub const next_xid = 0x60;
    pub const descriptor_blocks = 0x68;
    pub const data_blocks = 0x6c;
    pub const descriptor_base = 0x70;
    pub const data_base = 0x78;
    pub const object_map_oid = 0xa0;
    pub const max_file_systems = 0xb4;
    pub const file_systems = 0xb8;
};

pub const checkpoint_map = struct {
    pub const entry_size = 0x28;
    pub const count = 0x24;
    pub const entries = 0x28;
    pub const oid = 24;
    pub const paddr = 32;
};

pub const node = struct {
    pub const header_size = 0x38;
    pub const info_size = 0x28;
    pub const flags = 0x20;
    pub const level = 0x22;
    pub const key_count = 0x24;
    pub const table_offset = 0x28;
    pub const table_length = 0x2a;

    pub const root_flag: u16 = 0x1;
    pub const leaf_flag: u16 = 0x2;
    pub const fixed_flag: u16 = 0x4;

    pub const fixed_entry_size = 4;
    pub const variable_entry_size = 8;
    pub const branch_value_size = 8;
};

pub const tree = struct {
    pub const ephemeral_flag: u32 = 0x8;
    pub const physical_flag: u32 = 0x10;
};

pub const object_map = struct {
    pub const tree_type = 0x28;
    pub const tree_oid = 0x30;
};

pub const volume = struct {
    pub const incompat = 0x38;
    pub const tree_type = 0x74;
    pub const object_map_oid = 0x80;
    pub const tree_oid = 0x88;

    pub const incompat_case_insensitive: u64 = 0x1;
    pub const incompat_normalized: u64 = 0x8;
};

pub const inode = struct {
    pub const parent_id = 0;
    pub const private_id = 8;
    pub const children = 0x38;
    pub const mode = 0x50;
    pub const extension_count = 0x5c;
    pub const extensions = 0x60;
    pub const extension_entry_size = 4;
    pub const extension_type_offset = 0;
    pub const extension_size_offset = 2;
    pub const dstream_extension_len = 0x28;
    pub const dstream_type: u8 = 8;
    pub const dstream_size = 0;
    pub const dstream_allocated = 8;

    pub const header_size = 0x60;
    pub const directory_value_size = 0x60;
    pub const file_value_size = 0x8c;
};

pub const mode = struct {
    pub const format_mask: u16 = 0xf000;
    pub const directory: u16 = 0x4000;
    pub const regular: u16 = 0x8000;
    pub const directory_perm: u16 = 0o755;
    pub const regular_perm: u16 = 0o644;
};

pub const key = struct {
    pub const id_mask: u64 = 0x0fffffffffffffff;
    pub const type_shift: u6 = 60;
    pub const type_max: u64 = 15;
};

pub const record = struct {
    pub const inode: u64 = 3;
    pub const file_extent: u64 = 8;
    pub const directory: u64 = 9;
};

pub const directory = struct {
    pub const plain_name = 0xa;
    pub const hashed_name = 0xc;
    pub const length_and_hash = 8;
    pub const plain_length = 8;
    pub const name_length_mask: u32 = 0x3ff;
    pub const value_size = 18;
};

pub const extent = struct {
    pub const logical = 8;
    pub const length = 0;
    pub const physical = 8;
    pub const value_size = 24;
    pub const length_mask: u64 = 0x00ffffffffffffff;
};

pub const root_directory_id: u64 = 2;

pub fn readU16(bytes: []const u8, offset: usize) u16 {
    return std.mem.readInt(u16, bytes[offset..][0..2], .little);
}

pub fn readU32(bytes: []const u8, offset: usize) u32 {
    return std.mem.readInt(u32, bytes[offset..][0..4], .little);
}

pub fn readU64(bytes: []const u8, offset: usize) u64 {
    return std.mem.readInt(u64, bytes[offset..][0..8], .little);
}

pub fn writeU16(bytes: []u8, offset: usize, value: u16) void {
    std.mem.writeInt(u16, bytes[offset..][0..2], value, .little);
}

pub fn writeU32(bytes: []u8, offset: usize, value: u32) void {
    std.mem.writeInt(u32, bytes[offset..][0..4], value, .little);
}

pub fn writeU64(bytes: []u8, offset: usize, value: u64) void {
    std.mem.writeInt(u64, bytes[offset..][0..8], value, .little);
}

pub fn packedKey(id: u64, record_type: u64) u64 {
    return (record_type << key.type_shift) | (id & key.id_mask);
}

pub fn keyId(word: u64) u64 {
    return word & key.id_mask;
}

pub fn keyType(word: u64) u64 {
    return word >> key.type_shift;
}

pub fn fletcher64(data: []const u8) u64 {
    var lower: u64 = 0;
    var upper: u64 = 0;
    var index: usize = 0;
    while (index + 4 <= data.len) : (index += 4) {
        lower += readU32(data, index);
        upper += lower;
    }
    const modulus: u64 = 0xffffffff;
    lower %= modulus;
    upper %= modulus;
    const lo32 = modulus - ((lower + upper) % modulus);
    const hi32 = modulus - ((lower + lo32) % modulus);
    return (hi32 << 32) | lo32;
}

pub fn checksumMatches(block_bytes: []const u8) bool {
    if (block_bytes.len < 8) return false;
    return readU64(block_bytes, 0) == fletcher64(block_bytes[8..]);
}

pub fn seal(block_bytes: []u8) void {
    std.debug.assert(block_bytes.len >= 8);
    writeU64(block_bytes, 0, fletcher64(block_bytes[8..]));
}

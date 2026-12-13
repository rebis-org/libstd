pub const frame_magic: u32 = 0xFD2FB528;
pub const seek_table_magic: u32 = 0x184D2A5E;
pub const skippable_magic_min: u32 = 0x184D2A50;
pub const skippable_magic_max: u32 = 0x184D2A5F;
pub const seekable_magic: u32 = 0x8F92EAB1;

pub const header_size: usize = 8;
pub const footer_size: usize = 9;
pub const entry_size: usize = 8;
pub const checksum_size: usize = 4;
pub const descriptor_checksum: u8 = 0x80;
pub const descriptor_reserved_mask: u8 = 0x7C;

pub fn isSkippable(magic: u32) bool {
    return magic >= skippable_magic_min and magic <= skippable_magic_max;
}

pub fn entryStride(has_checksums: bool) usize {
    return entry_size + @as(usize, if (has_checksums) checksum_size else 0);
}

pub fn tableField(frame_count: usize, has_checksums: bool) usize {
    return frame_count *| entryStride(has_checksums) +| footer_size;
}

pub fn tableSize(frame_count: usize, has_checksums: bool) usize {
    return header_size +| tableField(frame_count, has_checksums);
}

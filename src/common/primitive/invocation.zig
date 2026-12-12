const builtin = @import("builtin");

pub const Path = enum {
    zlib_deflate_decode,
    zlib_deflate_encode,
    zlib_crc32,
    zlib_adler32,
    zip_inspect_count,
    zip_inspect_ordinal,
    zip_decode_ordinal,
    zip_required_size,
    zip_encode,
};

var counts: [@typeInfo(Path).@"enum".field_names.len]u64 = @splat(0);

pub fn note(comptime path: Path) void {
    if (!builtin.is_test) return;
    counts[@backingInt(path)] +%= 1;
}

pub fn read(comptime path: Path) u64 {
    if (!builtin.is_test) return 0;
    return counts[@backingInt(path)];
}

const std = @import("std");

const model = @import("model.zig");

const Coder = model.Coder;

const copy_id = [1]u8{0x00};
const lzma_id = [3]u8{ 0x03, 0x01, 0x01 };
const lzma2_id = [1]u8{0x21};
const deflate_id = [3]u8{ 0x04, 0x01, 0x08 };
const bzip2_id = [3]u8{ 0x04, 0x02, 0x02 };
const delta_id = [1]u8{0x03};
const bcj_x86_id = [4]u8{ 0x03, 0x03, 0x01, 0x03 };
const bcj_ppc_id = [4]u8{ 0x03, 0x03, 0x02, 0x05 };
const bcj_ia64_id = [4]u8{ 0x03, 0x03, 0x04, 0x01 };
const bcj_arm_id = [4]u8{ 0x03, 0x03, 0x05, 0x01 };
const bcj_armt_id = [4]u8{ 0x03, 0x03, 0x07, 0x01 };
const bcj_sparc_id = [4]u8{ 0x03, 0x03, 0x08, 0x05 };
const bcj_arm64_id = [4]u8{ 0x03, 0x03, 0x0A, 0x01 };
const bcj_riscv_id = [4]u8{ 0x03, 0x03, 0x0B, 0x01 };
const x86_id = [1]u8{0x04};
const ppc_id = [1]u8{0x05};
const ia64_id = [1]u8{0x06};
const arm_id = [1]u8{0x07};
const armt_id = [1]u8{0x08};
const sparc_id = [1]u8{0x09};
const arm64_id = [1]u8{0x0A};
const riscv_id = [1]u8{0x0B};
const ppmd_id = [3]u8{ 0x03, 0x04, 0x01 };
const bcj2_id = [4]u8{ 0x03, 0x03, 0x01, 0x1B };

const Row = struct {
    coder: Coder,
    id: []const u8,
    alias: ?[]const u8 = null,
    attribute_size: u8 = 0,
    filter: bool = false,
    recombiner: bool = false,
};

const registry = [_]Row{
    .{ .coder = .copy, .id = &copy_id },
    .{ .coder = .deflate, .id = &deflate_id },
    .{ .coder = .bzip2, .id = &bzip2_id },
    .{ .coder = .lzma, .id = &lzma_id, .attribute_size = 5 },
    .{ .coder = .lzma2, .id = &lzma2_id, .attribute_size = 1 },
    .{ .coder = .delta, .id = &delta_id, .attribute_size = 1, .filter = true },
    .{ .coder = .x86, .id = &bcj_x86_id, .alias = &x86_id, .filter = true },
    .{ .coder = .ppc, .id = &bcj_ppc_id, .alias = &ppc_id, .filter = true },
    .{ .coder = .ia64, .id = &bcj_ia64_id, .alias = &ia64_id, .filter = true },
    .{ .coder = .arm, .id = &bcj_arm_id, .alias = &arm_id, .filter = true },
    .{ .coder = .armt, .id = &bcj_armt_id, .alias = &armt_id, .filter = true },
    .{ .coder = .sparc, .id = &bcj_sparc_id, .alias = &sparc_id, .filter = true },
    .{ .coder = .arm64, .id = &bcj_arm64_id, .alias = &arm64_id, .filter = true },
    .{ .coder = .riscv, .id = &bcj_riscv_id, .alias = &riscv_id, .filter = true },
    .{ .coder = .ppmd, .id = &ppmd_id, .attribute_size = 5 },
    .{ .coder = .bcj2, .id = &bcj2_id, .recombiner = true },
};

fn row(coder: Coder) *const Row {
    inline for (&registry) |*entry| if (entry.coder == coder) return entry;
    unreachable;
}

pub fn id(coder: Coder) []const u8 {
    return row(coder).id;
}

pub fn attributeSize(coder: Coder) usize {
    return row(coder).attribute_size;
}

pub fn isFilter(coder: Coder) bool {
    return row(coder).filter;
}

pub fn isRecombiner(coder: Coder) bool {
    return row(coder).recombiner;
}

pub fn isCompressor(coder: Coder) bool {
    const entry = row(coder);
    return !entry.filter and !entry.recombiner;
}

pub fn fromId(bytes: []const u8) error{UnsupportedException}!Coder {
    inline for (registry) |entry| {
        if (std.mem.eql(u8, bytes, entry.id)) return entry.coder;
        if (entry.alias) |alias| if (std.mem.eql(u8, bytes, alias)) return entry.coder;
    }
    return error.UnsupportedException;
}

fn fromIdOptional(bytes: []const u8) ?Coder {
    return fromId(bytes) catch null;
}

pub fn fromVendorId(value: c_uint) ?Coder {
    var bytes: [4]u8 = undefined;
    var length: usize = 4;
    if (value <= 0xFF) {
        length = 1;
    } else if (value <= 0xFFFF) {
        length = 2;
    } else if (value <= 0xFFFFFF) {
        length = 3;
    }
    var remaining = value;
    var index = length;
    while (index > 0) {
        index -= 1;
        bytes[index] = @intCast(remaining & 0xFF);
        remaining >>= 8;
    }
    return fromIdOptional(bytes[0..length]);
}

pub fn vendorId(coder: Coder) c_uint {
    var value: c_uint = 0;
    for (id(coder)) |byte| value = (value << 8) | byte;
    return value;
}

const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const xz_grammar = @import("../../grammar/xz/onprem.zig");
const deflate_seam = @import("../../leaf/deflate/seam.zig");
const zstd_seam = @import("../../leaf/zstd/seam.zig");
const codec = @import("codec.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;

const frame_count = wire.max_dir_depth + 1;
const xz_dictionary_cap: u32 = 1 << 20;
const aux_capacity: usize = @max(xz_grammar.decodeWorkspaceSize(xz_dictionary_cap), @as(usize, codec.zstd_window));
const comp_capacity: usize = deflate_seam.history_size + aux_capacity;
pub const path_capacity: usize = (wire.max_dir_depth + 1) * (wire.max_component + 1);
pub const name_capacity: usize = wire.max_component + 1;
const plan_capacity: usize = 2 << 20;
const zstd_u32_count = zstd_seam.encoderWorkspaceU32Count(zstd_seam.default_provider, 0, wire.block_size_default, codec.zstd_options);

pub const ReaderStorage = struct {
    inode_buf: [wire.metadata_size]u8,
    dir_buf: [frame_count][wire.metadata_size]u8,
    frag: [1 << wire.block_log_max]u8,
    comp: [comp_capacity]u8 align(8),
    path: [path_capacity]u8,
    name: [name_capacity]u8,
    block_list: [wire.max_file_blocks * 4]u8,
    visited: [4096]u32,
};

pub const WriterStorage = struct {
    plan: [plan_capacity]u8,
    inode_buf: [wire.metadata_size]u8,
    dir_buf: [wire.metadata_size]u8,
    stage: [wire.block_size_default]u8,
    zstd_ws: [zstd_u32_count]u32,
};

pub const scratch_size: usize =
    @max(@sizeOf(ReaderStorage), @sizeOf(WriterStorage)) +
    @max(@alignOf(ReaderStorage), @alignOf(WriterStorage)) - 1;

pub fn reader(scratch: []u8) Exception!*ReaderStorage {
    return alignCast(ReaderStorage, scratch);
}

pub fn writer(scratch: []u8) Exception!*WriterStorage {
    return alignCast(WriterStorage, scratch);
}

pub fn history(storage: *ReaderStorage) []u8 {
    return storage.comp[0..deflate_seam.history_size];
}

pub fn aux(storage: *ReaderStorage) []u8 {
    return storage.comp[deflate_seam.history_size..];
}

fn alignCast(comptime T: type, scratch: []u8) Exception!*T {
    const alignment = @alignOf(T);
    const address = @intFromPtr(scratch.ptr);
    const offset = (alignment - (address & (alignment - 1))) & (alignment - 1);
    const required = std.math.add(usize, offset, @sizeOf(T)) catch return error.ResourceException;
    if (scratch.len < required) return error.CapacityException;
    return @ptrCast(@alignCast(scratch.ptr + offset));
}

const std = @import("std");

const blocks = @import("blocks.zig");
const options_mod = @import("options.zig");
const sequences = @import("sequences.zig");
const spec = @import("spec.zig");

pub const hash_size = 1 << 17;
pub const zip_frame_budget = 1 << 22;
pub const sequence_u32s = (spec.encoder_block_size_max * @sizeOf(sequences.Sequence) + 3) / 4;
pub const literal_u32s = (spec.encoder_block_size_max + 3) / 4;
pub const section_u32s = (3 * spec.encoder_block_size_max + 3) / 4;

pub const dp_stride = 4;
pub const dp_head3_bits = 17;
pub const dp_u32s = spec.encoder_block_size_max * (2 * dp_stride + 3) + 1 + (1 << dp_head3_bits);

pub const block_prefix_u32s = sequence_u32s + literal_u32s + section_u32s;
pub const encoder_workspace_size = (hash_size + zip_frame_budget + section_u32s) * @sizeOf(u32);

pub fn shortTableSize(options: options_mod.Options) usize {
    return @as(usize, 1) << (options.hash_bits - 1);
}

pub fn needed(dictionary_len: usize, frame_budget: usize, options: options_mod.Options) usize {
    const chain_size = if (options_mod.usesFixedTables(options)) shortTableSize(options) else @max(dictionary_len + frame_budget, shortTableSize(options));
    const dp_size: usize = if (options.strategy == options_mod.strategy.price) dp_u32s else 0;
    return hash_size + chain_size + block_prefix_u32s + dp_size;
}

pub const Layout = struct {
    head: []u32,
    chain: []u32,
    block: []u32,

    pub fn carve(workspace: []u32, content_len: usize, options: options_mod.Options) Layout {
        const chain_len = if (options_mod.usesFixedTables(options)) shortTableSize(options) else @max(content_len, shortTableSize(options));
        return .{
            .head = workspace[0..hash_size],
            .chain = workspace[hash_size..][0..chain_len],
            .block = workspace[hash_size + chain_len ..],
        };
    }
};

pub const Block = struct {
    sequences: []sequences.Sequence,
    literals: []u8,
    sections: blocks.Sections,
    dp: []u32,

    pub fn carve(scratch: []u32, options: options_mod.Options) Block {
        const sequence_slice = std.mem.bytesAsSlice(sequences.Sequence, std.mem.sliceAsBytes(scratch[0..sequence_u32s]));
        const literal_slice = std.mem.sliceAsBytes(scratch[sequence_u32s..][0..literal_u32s])[0..spec.encoder_block_size_max];
        const section_slice = std.mem.sliceAsBytes(scratch[block_prefix_u32s - section_u32s ..][0..section_u32s])[0 .. 3 * spec.encoder_block_size_max];
        const dp: []u32 = if (options.strategy == options_mod.strategy.price) scratch[block_prefix_u32s..][0..dp_u32s] else scratch[0..0];
        return .{
            .sequences = sequence_slice,
            .literals = literal_slice,
            .sections = .{
                .literal = section_slice[0..spec.encoder_block_size_max],
                .raw_literal = section_slice[spec.encoder_block_size_max .. 2 * spec.encoder_block_size_max],
                .sequence = section_slice[2 * spec.encoder_block_size_max ..],
            },
            .dp = dp,
        };
    }
};

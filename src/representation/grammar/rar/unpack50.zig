const std = @import("std");

const exception = @import("../../../common/primitive/exception.zig");
const sink = @import("../../../common/sink.zig");
const bit = @import("bit.zig");
const code = @import("code.zig");
const filter = @import("filter.zig");
const huffman = @import("huffman.zig");
const stage_mod = @import("stage.zig");

const Exception = exception.Exception;
const Sink = sink.Sink;
const BitReader = bit.BitReader;
const DecodeTable = huffman.DecodeTable;

pub const nc: u16 = 306;
pub const dc_rar5: u16 = 64;
pub const dc_rar7: u16 = 80;
pub const ldc: u16 = 16;
pub const rc: u16 = 44;

const code_length_symbols: u16 = 20;
const max_total_symbols: usize = nc + dc_rar7 + ldc + rc;
pub const table_pool_words: usize = max_total_symbols;
pub const max_pending_filters: usize = 8192;

const max_lz_match: usize = 0x1001 + 3;

pub const Unpacker = struct {
    br: BitReader,
    output: stage_mod.Stage,
    ld: DecodeTable,
    dd: DecodeTable,
    ldd: DecodeTable,
    rd: DecodeTable,
    prev_distances: [4]u64,
    last_length: u32,
    written_size: u64,
    is_rar7: bool,
    tables_loaded: bool,
    table_pool: []u16,

    pub fn init(
        st: *Unpacker,
        window_buffer: []u8,
        table_pool: []u16,
        filter_scratch: []u8,
        pending: []filter.Pending,
        is_rar7: bool,
    ) Exception!void {
        if (table_pool.len < table_pool_words * 4) return error.InternalException;
        st.* = .{
            .br = undefined,
            .output = try stage_mod.Stage.init(window_buffer, pending, filter_scratch, .{
                .flush_threshold = window_buffer.len / 2,
                .keep = 0,
                .cap_at_filter = true,
                .growth_guard = max_lz_match,
            }),
            .ld = .{},
            .dd = .{},
            .ldd = .{},
            .rd = .{},
            .prev_distances = .{ 0, 0, 0, 0 },
            .last_length = 0,
            .written_size = 0,
            .is_rar7 = is_rar7,
            .tables_loaded = false,
            .table_pool = table_pool,
        };
    }

    pub fn freeTables(st: *Unpacker) void {
        st.ld = .{};
        st.dd = .{};
        st.ldd = .{};
        st.rd = .{};
        st.tables_loaded = false;
    }
    pub fn decodeFile(self: *Unpacker, packed_data: []const u8, unpacked_size: u64, solid: bool, out: Sink) Exception!usize {
        return decodeFileImpl(self, packed_data, unpacked_size, solid, out);
    }
};

pub fn decodeLengthSlot(br: *BitReader, slot: u32) Exception!u32 {
    if (slot >= rc) return error.DataException;
    const entry = code.length_rar50[slot];
    if (entry.extra == 0) return entry.base;
    return entry.base + try br.readBits(entry.extra);
}

fn readWideBits(br: *BitReader, bit_count: u6) Exception!u64 {
    if (bit_count == 0) return 0;
    if (bit_count <= 31) return try br.readBits(@intCast(bit_count));
    const high: u64 = try br.readBits(@intCast(bit_count - 20));
    const low: u64 = try br.readBits(20);
    return (high << 20) | low;
}

pub fn decodeDistance(br: *BitReader, dd: *const DecodeTable, ldd: *const DecodeTable) Exception!u64 {
    const dist_slot: u32 = try huffman.decodeNumber(br, dd);
    if (dist_slot >= code.distance_rar50.len) return error.DataException;
    const entry = code.distance_rar50[dist_slot];
    var distance: u64 = entry.base;

    if (entry.extra < 4) {
        if (entry.extra > 0) distance += try br.readBits(entry.extra);
    } else {
        const high_extra: u6 = entry.extra - 4;
        if (high_extra > 0) {
            distance += (try readWideBits(br, high_extra)) << 4;
        }
        distance += try huffman.decodeNumber(br, ldd);
    }

    return distance + 1;
}

fn readTables(st: *Unpacker) Exception!void {
    const br = &st.br;
    const pool = st.table_pool;

    const cl_table = try huffman.readCodeLengthAlphabet(br, code_length_symbols, true, pool[0 * table_pool_words ..][0..table_pool_words]);
    if (!cl_table.valid) return error.DataException;

    const dc: u16 = if (st.is_rar7) dc_rar7 else dc_rar5;
    const total_symbols: usize = @as(usize, nc) + dc + ldc + rc;
    var code_lengths: [max_total_symbols]u8 = @splat(0);

    try huffman.readCodeLengths(br, &cl_table, huffman.rar50, &.{}, code_lengths[0..total_symbols]);

    var offset: usize = 0;
    st.ld = try huffman.makeDecodeTables(code_lengths[offset .. offset + nc], pool[0 * table_pool_words ..][0..table_pool_words]);
    offset += nc;
    st.dd = try huffman.makeDecodeTables(code_lengths[offset .. offset + dc], pool[1 * table_pool_words ..][0..table_pool_words]);
    offset += dc;
    st.ldd = try huffman.makeDecodeTables(code_lengths[offset .. offset + ldc], pool[2 * table_pool_words ..][0..table_pool_words]);
    offset += ldc;
    st.rd = try huffman.makeDecodeTables(code_lengths[offset .. offset + rc], pool[3 * table_pool_words ..][0..table_pool_words]);

    st.tables_loaded = true;
}

fn parseFilterDescriptor(st: *Unpacker) Exception!void {
    const br = &st.br;

    const block_start_delta = try filter.readFilterSize(br);
    const block_start = st.written_size +% block_start_delta;

    var block_length = try filter.readFilterSize(br);
    if (block_length == 0) return error.DataException;
    if (block_length > filter.rar5_max_block) block_length = 0;

    const raw_filter_type: u3 = @intCast(try br.readBits(3));
    const kind = filter.filterTypeFromRaw(raw_filter_type) orelse return error.UnsupportedException;

    var channels: u8 = 1;
    if (kind == .delta) {
        channels = @intCast((try br.readBits(5)) + 1);
    }

    try st.output.add(block_start, block_length, .{ .rar5 = .{
        .kind = kind,
        .channels = channels,
    } });
}

fn decodeBlock(st: *Unpacker, unpacked_size: u64) Exception!bool {
    const br = &st.br;

    br.alignByte();

    const flags: u8 = @intCast(try br.readBits(8));
    const block_bit_size: u4 = @intCast((flags & 7) + 1);
    const byte_count: u8 = @intCast(((flags >> 3) & 3) + 1);
    if (byte_count == 4) return error.DataException;
    const is_last_block = (flags & 0x40) != 0;
    const table_present = (flags & 0x80) != 0;

    const saved_checksum: u8 = @intCast(try br.readBits(8));

    var block_size: u32 = 0;
    for (0..byte_count) |i| {
        const b: u32 = try br.readBits(8);
        block_size += b << @intCast(i * 8);
    }

    const computed_checksum: u8 = 0x5a ^ flags ^ @as(u8, @truncate(block_size)) ^ @as(u8, @truncate(block_size >> 8)) ^ @as(u8, @truncate(block_size >> 16));
    if (computed_checksum != saved_checksum) return error.DataException;

    const block_start_byte = br.bit_pos / 8;

    if (table_present) try readTables(st);
    if (!st.tables_loaded) return error.DataException;

    const block_end_byte = block_start_byte + block_size;

    while (st.written_size < unpacked_size) {
        try st.output.maybeFlush();

        const cur_byte = br.bit_pos / 8;
        const cur_bit: u4 = @intCast(br.bit_pos % 8);
        if (cur_byte > block_end_byte -| 1) break;
        if (cur_byte == block_end_byte -| 1 and cur_bit >= block_bit_size) break;

        const symbol: u32 = try huffman.decodeNumber(br, &st.ld);

        if (symbol < 256) {
            st.output.putByte(@intCast(symbol));
            st.written_size += 1;
        } else if (symbol == 256) {
            try parseFilterDescriptor(st);
        } else if (symbol == 257) {
            if (st.last_length == 0) return error.DataException;
            const distance_native = std.math.cast(usize, st.prev_distances[0]) orelse return error.DataException;
            st.output.copyMatch(distance_native, @intCast(st.last_length));
            st.written_size += st.last_length;
        } else if (symbol >= 258 and symbol <= 261) {
            const dist_index: usize = symbol - 258;
            const distance = st.prev_distances[dist_index];

            var j: usize = dist_index;
            while (j > 0) : (j -= 1) {
                st.prev_distances[j] = st.prev_distances[j - 1];
            }
            st.prev_distances[0] = distance;

            const length_slot: u32 = try huffman.decodeNumber(br, &st.rd);
            const length = try decodeLengthSlot(br, length_slot);

            st.last_length = length;
            const distance_native = std.math.cast(usize, distance) orelse return error.DataException;
            st.output.copyMatch(distance_native, @intCast(length));
            st.written_size += @as(u64, length);
        } else {
            const length_slot: u32 = symbol - 262;
            var length = try decodeLengthSlot(br, length_slot);
            const distance = try decodeDistance(br, &st.dd, &st.ldd);
            length += code.bonusRar50New(distance);

            st.prev_distances[3] = st.prev_distances[2];
            st.prev_distances[2] = st.prev_distances[1];
            st.prev_distances[1] = st.prev_distances[0];
            st.prev_distances[0] = distance;
            st.last_length = length;

            const distance_native = std.math.cast(usize, distance) orelse return error.DataException;
            st.output.copyMatch(distance_native, @intCast(length));
            st.written_size += @as(u64, length);
        }
    }

    return !is_last_block;
}

fn resetForNewStream(st: *Unpacker) void {
    st.output.reset();
    st.prev_distances = .{ 0, 0, 0, 0 };
    st.last_length = 0;
    st.freeTables();
    st.tables_loaded = false;
}

fn decodeFileImpl(
    st: *Unpacker,
    packed_data: []const u8,
    unpacked_size: u64,
    solid: bool,
    out: Sink,
) Exception!usize {
    if (!solid) resetForNewStream(st);
    st.output.count = 0;

    st.br = BitReader.init(packed_data);
    st.written_size = 0;

    if (unpacked_size == 0) {
        if (packed_data.len != 0) _ = try decodeBlock(st, 0);
        return 0;
    }

    st.output.begin(if (unpacked_size > st.output.window.buffer.len) out else null, unpacked_size);
    defer st.output.stream = null;

    var more_blocks = true;
    while (more_blocks and st.written_size < unpacked_size) {
        more_blocks = try decodeBlock(st, unpacked_size);
    }

    if (st.written_size < unpacked_size) return error.DataException;

    const out_size: usize = @intCast(@min(unpacked_size, st.written_size));
    try st.output.finish(out, out_size);
    return out_size;
}

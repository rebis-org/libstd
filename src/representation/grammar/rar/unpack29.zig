const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const exception = @import("../../../common/primitive/exception.zig");
const sink = @import("../../../common/sink.zig");
const bit = @import("bit.zig");
const code = @import("code.zig");
const filter = @import("filter.zig");
const huffman = @import("huffman.zig");
const ppm_mod = @import("ppm.zig");
const stage_mod = @import("stage.zig");

const Exception = exception.Exception;
const Sink = sink.Sink;
const BitReader = bit.BitReader;
pub const max_filter_block: usize = filter.vm_max_block;
const DecodeTable = huffman.DecodeTable;
const PpmModel = ppm_mod.PpmModel;

const mc: usize = 299;
const dc: usize = 60;
const ldc: usize = 17;
const rc: usize = 28;
const bc: usize = 20;
const total_code_lengths: usize = mc + dc + ldc + rc;
pub const table_pool_words: usize = total_code_lengths;

const max_vm_code_size: usize = 0x1000;

pub const max_filters: u32 = 1024;

pub const max_pending_filters: usize = 8192;

const low_dist_rep_count: u32 = 16;

const BlockMode = enum { lz, ppm_mode };

pub const Unpacker = struct {
    provider: checksum.Provider,
    br: BitReader,
    output: stage_mod.Stage,
    mc: DecodeTable,
    dc_t: DecodeTable,
    ldc_t: DecodeTable,
    rc_t: DecodeTable,
    prev_distances: [4]u32,
    last_distance: u32,
    last_length: u32,
    written_size: u64,
    block_mode: BlockMode,
    tables_loaded: bool,
    old_table: [total_code_lengths]u8,
    filter_seen: filter.VmKind,
    unsupported_filter_seen: bool,
    prev_low_dist: u32,
    low_dist_rep_count: u32,
    filter_types: [max_filters]filter.VmKind,
    filter_count: u32,
    last_filter: u32,
    old_filter_lengths: [max_filters]u32,
    ppm_model: ?PpmModel,
    ppm_heap: []u8,
    ppm_esc_char: u8,
    table_pool: []u16,

    pub fn init(
        st: *Unpacker,
        window_buffer: []u8,
        table_pool: []u16,
        filter_scratch: []u8,
        pending: []filter.Pending,
        ppm_heap: []u8,
        provider: checksum.Provider,
    ) Exception!void {
        if (table_pool.len < table_pool_words * 4) return error.InternalException;
        st.* = .{
            .provider = provider,
            .br = undefined,
            .output = try stage_mod.Stage.init(window_buffer, pending, filter_scratch, .{
                .flush_threshold = 0,
                .keep = filter.vm_max_block,
                .cap_at_filter = false,
            }),
            .mc = .{},
            .dc_t = .{},
            .ldc_t = .{},
            .rc_t = .{},
            .prev_distances = [_]u32{ 0, 0, 0, 0 },
            .last_distance = 0,
            .last_length = 0,
            .written_size = 0,
            .block_mode = .lz,
            .tables_loaded = false,
            .old_table = @splat(0),
            .filter_seen = .none,
            .unsupported_filter_seen = false,
            .prev_low_dist = 0,
            .low_dist_rep_count = 0,
            .filter_types = @splat(.none),
            .filter_count = 0,
            .last_filter = 0,
            .old_filter_lengths = @splat(0),
            .ppm_model = null,
            .ppm_heap = ppm_heap,
            .ppm_esc_char = 2,
            .table_pool = table_pool,
        };
    }

    pub fn freeTables(st: *Unpacker) void {
        st.mc = .{};
        st.dc_t = .{};
        st.ldc_t = .{};
        st.rc_t = .{};
        st.tables_loaded = false;
    }

    pub fn readTables(st: *Unpacker) Exception!bool {
        const pool = st.table_pool;

        st.br.alignByte();

        const bit_field = try st.br.peekBits(16);
        if (bit_field & 0x8000 != 0) {
            st.block_mode = .ppm_mode;
            if (st.ppm_model == null) {
                st.ppm_model = PpmModel.init();
            }
            const ok = st.ppm_model.?.decodeInit(&st.br, st.ppm_heap, &st.ppm_esc_char) catch false;
            if (!ok) return error.DataException;
            return false;
        }

        st.block_mode = .lz;

        st.prev_low_dist = 0;
        st.low_dist_rep_count = 0;

        if (bit_field & 0x4000 == 0) {
            st.old_table = @splat(0);
        }
        st.br.skipBits(2);

        const bc_table = try huffman.readCodeLengthAlphabet(&st.br, bc, true, pool[0 * table_pool_words ..][0..table_pool_words]);
        if (!bc_table.valid) return error.DataException;

        var code_lengths: [total_code_lengths]u8 = @splat(0);
        try huffman.readCodeLengths(&st.br, &bc_table, huffman.rar29, &st.old_table, &code_lengths);

        st.old_table = code_lengths;

        st.mc = try huffman.makeDecodeTables(code_lengths[0..mc], pool[0 * table_pool_words ..][0..table_pool_words]);
        st.dc_t = try huffman.makeDecodeTables(code_lengths[mc .. mc + dc], pool[1 * table_pool_words ..][0..table_pool_words]);
        st.ldc_t = try huffman.makeDecodeTables(code_lengths[mc + dc .. mc + dc + ldc], pool[2 * table_pool_words ..][0..table_pool_words]);
        st.rc_t = try huffman.makeDecodeTables(code_lengths[mc + dc + ldc .. mc + dc + ldc + rc], pool[3 * table_pool_words ..][0..table_pool_words]);

        st.tables_loaded = true;
        return true;
    }

    fn readVMCode(st: *Unpacker) Exception!void {
        const first_byte: u32 = try st.br.readBits(8);
        var length: u32 = (first_byte & 7) + 1;
        if (length == 7) {
            length = (try st.br.readBits(8)) + 7;
        } else if (length == 8) {
            length = try st.br.readBits(16);
        }
        if (length == 0 or length > max_vm_code_size) return error.DataException;

        var code_buf: [max_vm_code_size]u8 = undefined;
        for (0..length) |j| {
            code_buf[j] = @intCast(try st.br.readBits(8));
        }

        try st.addVMCode(first_byte, code_buf[0..length]);
    }

    fn addVMCode(st: *Unpacker, first_byte: u32, program: []const u8) Exception!void {
        var padded: [max_vm_code_size + 8]u8 = undefined;
        @memcpy(padded[0..program.len], program);
        @memset(padded[program.len .. program.len + 8], 0);
        var cr = BitReader.init(padded[0 .. program.len + 8]);

        var filt_pos: u32 = undefined;
        if (first_byte & 0x80 != 0) {
            filt_pos = try filter.readVmData(&cr);
            if (filt_pos == 0) {
                st.filter_count = 0;
                st.old_filter_lengths = @splat(0);
                st.output.count = 0;
            } else {
                filt_pos -= 1;
            }
        } else {
            filt_pos = st.last_filter;
        }
        if (filt_pos > st.filter_count or filt_pos >= max_filters) {
            return error.DataException;
        }
        st.last_filter = filt_pos;
        const new_filter = (filt_pos == st.filter_count);
        if (new_filter) {
            st.filter_types[filt_pos] = .none;
            st.filter_count += 1;
        }

        var block_start = try filter.readVmData(&cr);
        if (first_byte & 0x40 != 0) block_start += 258;

        if (first_byte & 0x20 != 0) {
            st.old_filter_lengths[filt_pos] = try filter.readVmData(&cr);
        }
        const block_length = st.old_filter_lengths[filt_pos];

        var init_r: [7]u32 = @splat(0);
        init_r[4] = block_length;
        if (first_byte & 0x10 != 0) {
            const init_mask = try cr.readBits(7);
            for (0..7) |j| {
                if (init_mask & (@as(u32, 1) << @intCast(j)) != 0) {
                    init_r[j] = try filter.readVmData(&cr);
                }
            }
        }

        if (new_filter) {
            const code_size = try filter.readVmData(&cr);
            if (code_size == 0 or code_size >= 0x10000) return error.DataException;
            if (code_size > max_vm_code_size) return error.DataException;
            var prog: [max_vm_code_size]u8 = undefined;
            for (0..code_size) |j| {
                prog[j] = @intCast(try cr.readBits(8));
            }
            st.filter_types[filt_pos] = filter.identifyVm(st.provider, prog[0..code_size]);
        }

        const kind = st.filter_types[filt_pos];
        if (kind == .none) {
            st.unsupported_filter_seen = true;
            return;
        }
        st.filter_seen = kind;

        st.output.add(st.written_size + block_start, @intCast(block_length), .{ .vm = .{
            .kind = kind,
            .init_r = init_r,
        } }) catch {
            st.unsupported_filter_seen = true;
            return;
        };
    }

    fn decodeLength(st: *Unpacker) Exception!u32 {
        const slot = try huffman.decodeNumber(&st.br, &st.rc_t);
        if (slot >= rc) return error.DataException;
        const entry = code.length_rar29[slot];
        return entry.base + code.length_rep_bonus + (if (entry.extra > 0) try st.br.readBits(entry.extra) else 0);
    }

    fn decodeDistance(st: *Unpacker) Exception!u32 {
        const slot = try huffman.decodeNumber(&st.br, &st.dc_t);
        if (slot >= dc) return error.DataException;

        const entry = code.distance_rar29[slot];
        var distance: u32 = entry.base + 1;

        if (entry.extra > 0) {
            if (slot > 9) {
                if (entry.extra > 4) {
                    const high = try st.br.readBits(entry.extra - 4);
                    distance += high << 4;
                }
                if (st.low_dist_rep_count > 0) {
                    st.low_dist_rep_count -= 1;
                    distance += st.prev_low_dist;
                } else {
                    const low_dist = try huffman.decodeNumber(&st.br, &st.ldc_t);
                    if (low_dist == 16) {
                        st.low_dist_rep_count = low_dist_rep_count - 1;
                        distance += st.prev_low_dist;
                    } else {
                        distance += low_dist;
                        st.prev_low_dist = low_dist;
                    }
                }
            } else {
                distance += try st.br.readBits(entry.extra);
            }
        }

        return distance;
    }

    fn rotatePrevDistances(st: *Unpacker, index: usize) void {
        const dist = st.prev_distances[index];
        var i: usize = index;
        while (i > 0) : (i -= 1) {
            st.prev_distances[i] = st.prev_distances[i - 1];
        }
        st.prev_distances[0] = dist;
    }

    fn processLzSymbol(st: *Unpacker) Exception!bool {
        const symbol = try huffman.decodeNumber(&st.br, &st.mc);

        if (symbol < 256) {
            st.output.putByte(@intCast(symbol));
            st.written_size += 1;
            return true;
        }

        if (symbol == 256) {
            const bit_field = try st.br.peekBits(16);
            if (bit_field & 0x8000 != 0) {
                st.br.skipBits(1);
                _ = try st.readTables();
                return true;
            }
            const new_table = (bit_field & 0x4000) != 0;
            st.br.skipBits(2);
            st.tables_loaded = !new_table;
            return false;
        }

        if (symbol == 257) {
            try st.readVMCode();
            return true;
        }

        if (symbol == 258) {
            if (st.last_distance == 0 or st.last_length == 0) {
                return error.DataException;
            }
            st.output.copyMatch(st.last_distance, @intCast(st.last_length));
            st.written_size += st.last_length;
            return true;
        }

        if (symbol >= 259 and symbol <= 262) {
            const dist_index: usize = symbol - 259;
            st.rotatePrevDistances(dist_index);
            const distance = st.prev_distances[0];
            const length = try st.decodeLength();

            st.last_distance = distance;
            st.last_length = length;
            st.output.copyMatch(distance, @intCast(length));
            st.written_size += length;
            return true;
        }

        if (symbol >= 263 and symbol <= 270) {
            const dist_index = symbol - 263;
            var distance = code.short_base[dist_index];
            const dbits = code.short_extra[dist_index];
            if (dbits > 0) {
                distance += try st.br.readBits(dbits);
            }
            const length: u32 = 2;

            st.prev_distances[3] = st.prev_distances[2];
            st.prev_distances[2] = st.prev_distances[1];
            st.prev_distances[1] = st.prev_distances[0];
            st.prev_distances[0] = distance;

            st.last_distance = distance;
            st.last_length = length;
            st.output.copyMatch(distance, length);
            st.written_size += length;
            return true;
        }

        if (symbol >= 271) {
            const length_slot: u32 = symbol - 271;
            if (length_slot >= rc) return error.DataException;

            const entry = code.length_rar29[length_slot];
            var length: u32 = entry.base + code.length_match_bonus;
            if (entry.extra > 0) {
                length += try st.br.readBits(entry.extra);
            }

            const distance = try st.decodeDistance();

            length += code.bonusRar29New(distance);

            st.prev_distances[3] = st.prev_distances[2];
            st.prev_distances[2] = st.prev_distances[1];
            st.prev_distances[1] = st.prev_distances[0];
            st.prev_distances[0] = distance;

            st.last_distance = distance;
            st.last_length = length;
            st.output.copyMatch(distance, @intCast(length));
            st.written_size += length;
            return true;
        }

        return error.DataException;
    }

    fn processPpmSymbol(st: *Unpacker) Exception!bool {
        if (st.ppm_model == null) return error.UnsupportedException;
        var model = &st.ppm_model.?;
        const ch = model.decodeChar(&st.br) catch return error.DataException;

        if (ch == st.ppm_esc_char) {
            const next = model.decodeChar(&st.br) catch return error.DataException;
            switch (next) {
                0 => {
                    _ = try st.readTables();
                    return true;
                },
                2 => return false,
                3 => {
                    const first_byte = model.decodeChar(&st.br) catch return error.DataException;
                    var length: u32 = (first_byte & 7) + 1;
                    if (length == 7) {
                        const b1 = model.decodeChar(&st.br) catch return error.DataException;
                        length = b1 + 7;
                    } else if (length == 8) {
                        const b1 = model.decodeChar(&st.br) catch return error.DataException;
                        const b2 = model.decodeChar(&st.br) catch return error.DataException;
                        length = b1 * 256 + b2;
                    }
                    if (length == 0 or length > max_vm_code_size) return error.DataException;
                    var code_buf: [max_vm_code_size]u8 = undefined;
                    for (0..length) |j| {
                        const b = model.decodeChar(&st.br) catch return error.DataException;
                        code_buf[j] = @intCast(b & 0xFF);
                    }
                    try st.addVMCode(first_byte, code_buf[0..length]);
                    return true;
                },
                4 => {
                    var distance: u32 = 0;
                    for (0..3) |_| {
                        const b = model.decodeChar(&st.br) catch return error.DataException;
                        distance = (distance << 8) + (b & 0xFF);
                    }
                    const len_b = model.decodeChar(&st.br) catch return error.DataException;
                    const length = (len_b & 0xFF) + 32;
                    st.output.copyMatch(distance + 2, length);
                    st.written_size += length;
                    return true;
                },
                5 => {
                    const len_b = model.decodeChar(&st.br) catch return error.DataException;
                    const length = (len_b & 0xFF) + 4;
                    st.output.copyMatch(1, length);
                    st.written_size += length;
                    return true;
                },
                else => {
                    st.output.putByte(@intCast(ch & 0xFF));
                    st.written_size += 1;
                    return true;
                },
            }
        }

        st.output.putByte(@intCast(ch & 0xFF));
        st.written_size += 1;
        return true;
    }

    fn decompressLoop(st: *Unpacker, unpacked_size: u64) Exception!void {
        if (!st.tables_loaded) {
            _ = try st.readTables();
        }

        const overshoot_limit = unpacked_size +| st.output.window.buffer.len;

        while (true) {
            const should_continue = switch (st.block_mode) {
                .lz => st.processLzSymbol(),
                .ppm_mode => st.processPpmSymbol(),
            } catch |err| {
                if (st.written_size >= unpacked_size) break;
                return err;
            };

            if (!should_continue) break;

            try st.output.maybeFlush();

            if (st.written_size > overshoot_limit) return error.DataException;
        }
    }
    pub fn decodeFile(self: *Unpacker, packed_data: []const u8, unpacked_size: u64, solid: bool, out: Sink) Exception!void {
        return decodeFileImpl(self, packed_data, unpacked_size, solid, out);
    }
};

fn resetForNewStream(st: *Unpacker) void {
    st.output.reset();
    st.prev_distances = [_]u32{ 0, 0, 0, 0 };
    st.last_distance = 0;
    st.last_length = 0;
    st.freeTables();
    st.old_table = @splat(0);
    st.block_mode = .lz;
    st.ppm_esc_char = 2;
    st.filter_types = @splat(.none);
    st.filter_count = 0;
    st.last_filter = 0;
    st.old_filter_lengths = @splat(0);
    st.prev_low_dist = 0;
    st.low_dist_rep_count = 0;
}

fn decodeFileImpl(
    st: *Unpacker,
    packed_data: []const u8,
    unpacked_size: u64,
    solid: bool,
    out: Sink,
) Exception!void {
    if (!solid) resetForNewStream(st);

    st.output.count = 0;
    st.filter_seen = .none;
    st.unsupported_filter_seen = false;

    st.br = BitReader.initPadded(packed_data, bit.default_pad_bytes);
    st.written_size = 0;

    if (unpacked_size == 0) {
        if (packed_data.len != 0) try st.decompressLoop(0);
        return;
    }

    const window_len = st.output.window.buffer.len;
    const stream = unpacked_size > window_len and window_len >= filter.vm_max_block * 2;
    if (stream) st.output.policy.flush_threshold = window_len - filter.vm_max_block;
    st.output.begin(if (stream) out else null, unpacked_size);
    defer st.output.stream = null;

    try st.decompressLoop(unpacked_size);

    if (st.unsupported_filter_seen) return error.UnsupportedException;

    const out_size: usize = @intCast(@min(st.written_size, unpacked_size));
    try st.output.finish(out, out_size);
}

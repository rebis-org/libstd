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

const nc20: u16 = 298;
const mc20: u16 = 257;
const dc20: u16 = 48;
const rc20: u16 = 28;
const bc20: u16 = 19;

const max_audio_channels: u8 = 4;

const old_table_size: usize = @as(usize, mc20) * @as(usize, max_audio_channels);

pub const table_pool_words: usize = @as(usize, nc20) + dc20 + rc20 + @as(usize, mc20) * max_audio_channels;

fn decodeDistance(slot: u32, br: *BitReader) Exception!u32 {
    if (slot >= dc20) return error.DataException;
    const entry = code.distance_rar20[slot];
    var distance: u32 = entry.base + 1;
    if (entry.extra > 0) distance += try br.readBits(entry.extra);
    return distance;
}

const AudioChannel = struct {
    k1: i32 = 0,
    k2: i32 = 0,
    k3: i32 = 0,
    k4: i32 = 0,
    k5: i32 = 0,

    d1: i32 = 0,
    d2: i32 = 0,
    d3: i32 = 0,
    d4: i32 = 0,
    last_delta: i32 = 0,
    dif: [11]u32 = @splat(0),
    byte_count: u32 = 0,
    last_char: i32 = 0,

    fn adaptGain(self: *@This(), comptime bucket: usize) void {
        const gain = switch (comptime (bucket + 1) / 2) {
            1 => &self.k1,
            2 => &self.k2,
            3 => &self.k3,
            4 => &self.k4,
            5 => &self.k5,
            else => unreachable,
        };
        if (comptime bucket % 2 == 0) {
            if (gain.* < 16) gain.* += 1;
        } else {
            if (gain.* >= -16) gain.* -= 1;
        }
    }

    fn decode(self: *AudioChannel, channel_delta: *i32, delta_symbol: u32) u8 {
        self.byte_count +%= 1;
        self.d4 = self.d3;
        self.d3 = self.d2;
        self.d2 = self.last_delta -% self.d1;
        self.d1 = self.last_delta;
        var predicted_sample: i32 = 8 *% self.last_char +%
            self.k1 *% self.d1 +% self.k2 *% self.d2 +%
            self.k3 *% self.d3 +% self.k4 *% self.d4 +%
            self.k5 *% channel_delta.*;
        predicted_sample = (predicted_sample >> 3) & 0xFF;

        const sample: u32 = @as(u32, @bitCast(predicted_sample)) -% delta_symbol;

        const signed_delta: i32 = @as(i8, @bitCast(@as(u8, @truncate(delta_symbol))));
        const scaled_delta: i32 = @bitCast(@as(u32, @bitCast(signed_delta)) << 3);

        self.dif[0] +%= @abs(scaled_delta);
        self.dif[1] +%= @abs(scaled_delta -% self.d1);
        self.dif[2] +%= @abs(scaled_delta +% self.d1);
        self.dif[3] +%= @abs(scaled_delta -% self.d2);
        self.dif[4] +%= @abs(scaled_delta +% self.d2);
        self.dif[5] +%= @abs(scaled_delta -% self.d3);
        self.dif[6] +%= @abs(scaled_delta +% self.d3);
        self.dif[7] +%= @abs(scaled_delta -% self.d4);
        self.dif[8] +%= @abs(scaled_delta +% self.d4);
        self.dif[9] +%= @abs(scaled_delta -% channel_delta.*);
        self.dif[10] +%= @abs(scaled_delta +% channel_delta.*);

        const new_delta: i32 = @as(i8, @bitCast(@as(u8, @truncate(sample -% @as(u32, @bitCast(self.last_char))))));
        channel_delta.* = new_delta;
        self.last_delta = new_delta;
        self.last_char = @bitCast(sample);

        if ((self.byte_count & 0x1F) == 0) {
            var min_dif: u32 = self.dif[0];
            var min_bucket: usize = 0;
            self.dif[0] = 0;
            for (1..11) |i| {
                if (self.dif[i] < min_dif) {
                    min_dif = self.dif[i];
                    min_bucket = i;
                }
                self.dif[i] = 0;
            }
            switch (min_bucket) {
                inline 1...10 => |bucket| self.adaptGain(bucket),
                else => {},
            }
        }
        return @truncate(sample);
    }

    fn reset(self: *AudioChannel) void {
        self.* = .{};
    }
};

pub const Decoder = struct {
    br: BitReader,
    output: stage_mod.Stage,
    literal_table: DecodeTable,
    distance_table: DecodeTable,
    length_table: DecodeTable,
    audio_tables: [max_audio_channels]DecodeTable,
    old_dist: [4]u32,
    old_dist_ptr: u32,
    last_distance: u32,
    last_length: u32,
    written_size: u64,
    unpacked_size: u64,
    audio_block: bool,
    audio_channels: u8,
    cur_channel: u8,
    old_table: [old_table_size]u8,
    channel_delta: i32,
    tables_loaded: bool,
    audio_state: [max_audio_channels]AudioChannel,
    table_pool: []u16,

    pub fn init(
        st: *Decoder,
        window_buffer: []u8,
        table_pool: []u16,
        filter_scratch: []u8,
        pending: []filter.Pending,
    ) Exception!void {
        if (table_pool.len < table_pool_words) return error.InternalException;
        st.* = .{
            .br = undefined,
            .output = try stage_mod.Stage.init(window_buffer, pending, filter_scratch, .{
                .flush_threshold = window_buffer.len / 2,
                .keep = 0,
                .cap_at_filter = false,
            }),
            .literal_table = .{},
            .distance_table = .{},
            .length_table = .{},
            .audio_tables = @splat(.{}),
            .old_dist = [_]u32{ 0, 0, 0, 0 },
            .old_dist_ptr = 0,
            .last_distance = 0,
            .last_length = 0,
            .written_size = 0,
            .unpacked_size = 0,
            .audio_block = false,
            .audio_channels = 0,
            .cur_channel = 0,
            .old_table = @splat(0),
            .channel_delta = 0,
            .tables_loaded = false,
            .audio_state = @splat(.{}),
            .table_pool = table_pool,
        };
    }

    fn freeTables(st: *Decoder) void {
        st.literal_table = .{};
        st.distance_table = .{};
        st.length_table = .{};
        st.audio_tables = @splat(.{});
    }
    pub fn decodeFile(self: *Decoder, packed_data: []const u8, unpacked_size: u64, solid: bool, out: Sink) Exception!usize {
        return decodeFileImpl(self, packed_data, unpacked_size, solid, out);
    }
};

fn tablePoolSlice(st: *Decoder, index: usize, comptime size: usize) []u16 {
    var offset: usize = 0;
    var i: usize = 0;
    while (i < index) : (i += 1) {
        offset += switch (i) {
            0 => nc20,
            1 => dc20,
            2 => rc20,
            else => mc20,
        };
    }
    return st.table_pool[offset..][0..size];
}

fn readTables(st: *Decoder) Exception!void {
    const br = &st.br;

    const bit_field = try br.peekBits(16);
    st.audio_block = (bit_field & 0x8000) != 0;

    if ((bit_field & 0x4000) == 0) {
        st.old_table = @splat(0);
    }
    br.skipBits(2);

    var table_size: u16 = undefined;
    if (st.audio_block) {
        st.audio_channels = @intCast(((bit_field >> 12) & 3) + 1);
        if (st.cur_channel >= st.audio_channels) st.cur_channel = 0;
        br.skipBits(2);
        table_size = @intCast(@as(u32, mc20) * @as(u32, st.audio_channels));
    } else {
        table_size = nc20 + dc20 + rc20;
    }

    const code_length_table = try huffman.readCodeLengthAlphabet(br, bc20, false, tablePoolSlice(st, 0, bc20));

    var code_lengths: [old_table_size]u8 = @splat(0);
    try huffman.readCodeLengths(br, &code_length_table, huffman.rar20, st.old_table[0..table_size], code_lengths[0..table_size]);

    if (st.audio_block) {
        st.audio_tables = @splat(.{});
        for (0..st.audio_channels) |channel| {
            const offset = channel * mc20;
            st.audio_tables[channel] = try huffman.makeDecodeTables(code_lengths[offset .. offset + mc20], tablePoolSlice(st, 3 + channel, mc20));
        }
    } else {
        st.literal_table = try huffman.makeDecodeTables(code_lengths[0..nc20], tablePoolSlice(st, 0, nc20));
        st.distance_table = try huffman.makeDecodeTables(code_lengths[nc20 .. nc20 + dc20], tablePoolSlice(st, 1, dc20));
        st.length_table = try huffman.makeDecodeTables(code_lengths[nc20 + dc20 .. nc20 + dc20 + rc20], tablePoolSlice(st, 2, rc20));
    }

    @memcpy(st.old_table[0..table_size], code_lengths[0..table_size]);

    st.tables_loaded = true;
}

fn decodeLength(br: *BitReader, length_table: *const DecodeTable) Exception!u32 {
    const slot = try huffman.decodeNumber(br, length_table);
    if (slot >= rc20) return error.DataException;
    const entry = code.length_rar20[slot];
    return entry.base + code.length_rep_bonus + (if (entry.extra > 0) try br.readBits(entry.extra) else 0);
}

fn unpackLoop(st: *Decoder) Exception!void {
    while (st.written_size < st.unpacked_size) {
        if (!st.tables_loaded) {
            try readTables(st);
        }

        if (st.audio_block) {
            try unpackAudioBlock(st);
        } else {
            try unpackLzBlock(st);
        }
    }
}

fn unpackAudioBlock(st: *Decoder) Exception!void {
    const br = &st.br;

    while (st.written_size < st.unpacked_size) {
        try st.output.maybeFlush();
        if (br.remainingBits() < 1) return error.DataException;

        const channel = st.cur_channel;
        const symbol = try huffman.decodeNumber(br, &st.audio_tables[channel]);

        if (symbol == 256) {
            st.tables_loaded = false;
            return;
        }

        const decoded_byte = st.audio_state[channel].decode(&st.channel_delta, symbol & 0xFF);
        st.output.putByte(decoded_byte);
        st.written_size += 1;

        st.cur_channel = (st.cur_channel + 1) % st.audio_channels;
    }
}

fn unpackLzBlock(st: *Decoder) Exception!void {
    const br = &st.br;

    while (st.written_size < st.unpacked_size) {
        try st.output.maybeFlush();
        if (br.remainingBits() < 1) return error.DataException;

        const symbol = try huffman.decodeNumber(br, &st.literal_table);

        if (symbol < 256) {
            st.output.putByte(@intCast(symbol));
            st.written_size += 1;
        } else if (symbol == 256) {
            if (st.last_distance == 0 or st.last_length == 0) {
                continue;
            }
            st.old_dist[st.old_dist_ptr] = st.last_distance;
            st.old_dist_ptr = (st.old_dist_ptr +% 1) & 3;
            st.output.copyMatch(st.last_distance, st.last_length);
            st.written_size += st.last_length;
        } else if (symbol >= 257 and symbol <= 260) {
            const dist_idx: u32 = symbol - 257;

            const dist = st.old_dist[(st.old_dist_ptr -% (dist_idx + 1)) & 3];

            var length = try decodeLength(br, &st.length_table);
            length += code.bonusRar20Rep(dist);

            st.old_dist[st.old_dist_ptr] = dist;
            st.old_dist_ptr = (st.old_dist_ptr +% 1) & 3;
            st.last_distance = dist;
            st.last_length = length;
            st.output.copyMatch(dist, length);
            st.written_size += length;
        } else if (symbol >= 261 and symbol <= 268) {
            const short_idx: u32 = symbol - 261;
            var dist = code.short_base[short_idx];
            const sd_bits = code.short_extra[short_idx];
            if (sd_bits > 0) dist += try br.readBits(sd_bits);

            st.old_dist[st.old_dist_ptr] = dist;
            st.old_dist_ptr = (st.old_dist_ptr +% 1) & 3;

            st.last_distance = dist;
            st.last_length = 2;
            st.output.copyMatch(dist, 2);
            st.written_size += 2;
        } else if (symbol == 269) {
            st.tables_loaded = false;
            return;
        } else if (symbol >= 270) {
            const length_slot: u32 = symbol - 270;
            if (length_slot >= rc20) return error.DataException;

            const entry = code.length_rar20[length_slot];
            var length: u32 = entry.base + code.length_match_bonus;
            if (entry.extra > 0) length += try br.readBits(entry.extra);

            const dist_sym = try huffman.decodeNumber(br, &st.distance_table);
            const dist = try decodeDistance(dist_sym, br);

            length += code.bonusRar20New(dist);

            st.old_dist[st.old_dist_ptr] = dist;
            st.old_dist_ptr = (st.old_dist_ptr +% 1) & 3;

            st.last_distance = dist;
            st.last_length = length;
            st.output.copyMatch(dist, length);
            st.written_size += length;
        } else {
            return error.DataException;
        }
    }
}

fn readLastTables(st: *Decoder) void {
    if (st.br.remainingBits() < 40) return;

    const table: *const DecodeTable = if (st.audio_block)
        &st.audio_tables[st.cur_channel]
    else
        &st.literal_table;
    const symbol = huffman.decodeNumber(&st.br, table) catch return;
    const refresh_symbol: u16 = if (st.audio_block) 256 else 269;
    if (symbol == refresh_symbol) {
        readTables(st) catch {};
    }
}

fn resetForNewStream(st: *Decoder) void {
    st.output.reset();
    st.old_dist = [_]u32{ 0, 0, 0, 0 };
    st.old_dist_ptr = 0;
    st.last_distance = 0;
    st.last_length = 0;
    st.freeTables();
    st.tables_loaded = false;
    st.audio_block = false;
    st.audio_channels = 1;
    st.cur_channel = 0;
    st.channel_delta = 0;
    st.audio_state = @splat(.{});
    st.old_table = @splat(0);
}

fn decodeFileImpl(
    st: *Decoder,
    packed_data: []const u8,
    unpacked_size: u64,
    solid: bool,
    out: Sink,
) Exception!usize {
    if (!solid) resetForNewStream(st);

    st.br = BitReader.init(packed_data);
    st.written_size = 0;
    st.unpacked_size = unpacked_size;

    if (unpacked_size == 0) {
        readLastTables(st);
        return 0;
    }

    const window_len = st.output.window.buffer.len;
    st.output.begin(if (unpacked_size > window_len) out else null, unpacked_size);
    defer st.output.stream = null;

    unpackLoop(st) catch |err| {
        if (st.written_size < st.unpacked_size) return err;
    };

    if (st.written_size < st.unpacked_size) return error.DataException;

    readLastTables(st);

    const out_size: usize = @intCast(@min(st.written_size, st.unpacked_size));
    try st.output.finish(out, out_size);
    return out_size;
}

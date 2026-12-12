const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const bits = @import("bits.zig");
const bwt = @import("bwt.zig");
const huffman = @import("huffman.zig");
const options_mod = @import("options.zig");
const rle = @import("rle.zig");
const spec = @import("spec.zig");
const symbols = @import("symbols.zig");
const workspace = @import("workspace.zig");

const Exception = exception_prim.Exception;
const Options = options_mod.Options;

const Crc = @TypeOf(checksum.Bzip2Crc32.bind(checksum.default_provider, {}));

pub fn stream(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    var cursor = input;
    var arena: io.Workspace = undefined;
    while (true) {
        const header = try spec.parseHeader(cursor);
        arena = try io.Workspace.init(scratch.ptr, scratch.len);
        const cuts = try workspace.carveDecode(&arena, header.max_block);
        var reader = bits.Reader.init(header.body);
        var combined: u32 = 0;
        while (true) {
            const marker = try reader.readBits(48);
            if (marker == spec.end_magic) {
                if (combined != try reader.readU32be()) return error.IntegrityException;
                break;
            }
            if (marker != spec.block_magic) return error.DataException;
            const block_crc = try decodeBlock(&reader, writer, cuts, header.max_block, options.provider);
            combined = (combined << 1) | (combined >> 31);
            combined ^= block_crc;
        }
        if (!reader.isZeroPadded()) return error.DataException;
        var remaining = reader.remaining();
        while (remaining.len > 0 and remaining[0] == 0) remaining = remaining[1..];
        if (remaining.len == 0) return;
        cursor = remaining;
    }
}

fn decodeBlock(reader: *bits.Reader, writer: *std.Io.Writer, cuts: workspace.Decode, max_block: u32, provider: checksum.Provider) Exception!u32 {
    const stored_crc = try reader.readU32be();
    const randomised = (try reader.readBit()) != 0;
    const orig_ptr = std.math.cast(u32, try reader.readBits(24)) orelse return error.DataException;
    const map = try symbols.Map.parse(reader);
    const alpha = map.count + 2;
    const eob = alpha - 1;
    const n_groups = std.math.cast(u32, try reader.readBits(3)) orelse return error.DataException;
    if (n_groups < 2 or n_groups > spec.max_groups) return error.DataException;
    var selectors: [spec.max_selectors]u8 = undefined;
    const n_selectors = try huffman.readSelectors(reader, n_groups, &selectors);
    var lens: huffman.Lengths = undefined;
    var tables: [spec.max_groups]huffman.Table = undefined;
    var group: u32 = 0;
    while (group < n_groups) : (group += 1) {
        try huffman.readLengths(reader, &lens[group], alpha);
        tables[group] = try huffman.buildTable(&lens[group], alpha);
    }
    var list = symbols.List.init(map.count);
    var nblock: u32 = 0;
    var group_no: i64 = -1;
    var group_pos: u32 = 0;
    var run_accum: i64 = -1;
    var run_weight: i64 = 1;
    while (true) {
        if (group_pos == 0) {
            group_no += 1;
            if (group_no >= n_selectors) return error.DataException;
            group_pos = spec.group_size;
        }
        group_pos -= 1;
        const table = &tables[selectors[@intCast(group_no)]];
        const symbol = try huffman.decodeSymbol(reader, table);
        if (symbol == 0 or symbol == 1) {
            if (run_weight >= 2 * 1024 * 1024) return error.DataException;
            run_accum += @as(i64, @intCast(symbol + 1)) * run_weight;
            run_weight *= 2;
            continue;
        }
        if (run_accum != -1) {
            const copies = std.math.cast(u32, run_accum + 1) orelse return error.DataException;
            const byte = map.seq_to_unseq[list.bytes[0]];
            var copy: u32 = 0;
            while (copy < copies) : (copy += 1) {
                if (nblock >= max_block) return error.DataException;
                cuts.bwt[nblock] = byte;
                nblock += 1;
            }
            run_accum = -1;
            run_weight = 1;
        }
        if (symbol == eob) break;
        const shifted = list.move(symbol - 1);
        if (nblock >= max_block) return error.DataException;
        cuts.bwt[nblock] = map.seq_to_unseq[shifted];
        nblock += 1;
    }
    if (nblock == 0 or orig_ptr >= nblock) return error.DataException;
    var inverse = bwt.Inverse.init(cuts.bwt[0..nblock], cuts.fwd[0..nblock], orig_ptr);
    var stage = Stage.init(writer, provider);
    var expander = rle.Decoder{};
    var mask = Mask{};
    var emitted: u32 = 0;
    while (emitted < nblock) {
        var byte = inverse.next();
        if (randomised) byte = mask.apply(byte);
        const piece = expander.push(byte);
        var pending = stage.append(piece.byte, piece.copies);
        while (true) {
            if (pending != 0) {
                try stage.flush();
                pending = stage.append(piece.byte, pending);
                continue;
            }
            if (stage.isFull()) try stage.flush();
            break;
        }
        emitted += 1;
    }
    if (try stage.finish() != stored_crc) return error.IntegrityException;
    return stored_crc;
}

const Stage = struct {
    writer: *std.Io.Writer,
    crc: Crc,
    buffer: [4096]u8 = undefined,
    len: usize = 0,

    fn init(writer: *std.Io.Writer, provider: checksum.Provider) Stage {
        return .{ .writer = writer, .crc = checksum.Bzip2Crc32.bind(provider, {}) };
    }

    fn append(self: *Stage, byte: u8, copies: u32) u32 {
        var remaining: usize = copies;
        if (remaining == 1) {
            self.buffer[self.len] = byte;
            self.len += 1;
            return 0;
        }
        const take = @min(remaining, self.buffer.len - self.len);
        @memset(self.buffer[self.len..][0..take], byte);
        self.len += take;
        remaining -= take;
        return @intCast(remaining);
    }

    fn isFull(self: *const Stage) bool {
        return self.len == self.buffer.len;
    }

    fn flush(self: *Stage) Exception!void {
        if (self.len == 0) return;
        try io.writeBytes(self.writer, self.buffer[0..self.len]);
        self.crc.update(self.buffer[0..self.len]);
        self.len = 0;
    }

    fn finish(self: *Stage) Exception!u32 {
        try self.flush();
        return self.crc.final({});
    }
};

const Mask = struct {
    to_go: u32 = 0,
    pos: usize = 0,

    fn apply(self: *Mask, byte: u8) u8 {
        if (self.to_go == 0) {
            self.to_go = randomisation_counts[self.pos];
            self.pos = (self.pos + 1) & 511;
        }
        self.to_go -= 1;
        return if (self.to_go == 1) byte ^ 1 else byte;
    }
};

const randomisation_counts = [512]u32{
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491,
    741, 242, 949, 214, 733, 859, 335, 708, 621, 574, 73,  654, 730, 472, 419, 436,
    278, 496, 867, 210, 399, 680, 480, 51,  878, 465, 811, 169, 869, 675, 611, 697,
    867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623, 150, 238, 59,  379,
    684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647,
    73,  122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874, 474,
    882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604,
    958, 533, 221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485,
    911, 276, 98,  553, 163, 354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186,
    263, 647, 537, 686, 600, 224, 469, 68,  770, 919, 190, 373, 294, 822, 808, 206,
    184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67,  618, 276, 204, 918,
    873, 777, 604, 560, 951, 160, 578, 722, 79,  804, 96,  409, 713, 940, 652, 934,
    970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93,  354, 99,
    820, 908, 609, 772, 154, 274, 580, 184, 79,  626, 630, 742, 653, 282, 762, 623,
    680, 81,  927, 626, 789, 125, 411, 521, 938, 300, 821, 78,  343, 175, 128, 250,
    170, 774, 972, 275, 999, 639, 495, 78,  352, 126, 857, 956, 358, 619, 580, 124,
    737, 594, 701, 612, 669, 112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375,
    748, 52,  600, 747, 642, 182, 862, 81,  344, 805, 988, 739, 511, 655, 814, 334,
    249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51,  686, 754, 806, 760, 493, 403, 415, 394, 687, 700,
    946, 670, 656, 610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502,
    894, 679, 243, 440, 680, 879, 194, 572, 640, 724, 926, 56,  204, 700, 707, 151,
    457, 449, 797, 195, 791, 558, 945, 679, 297, 59,  87,  824, 713, 663, 412, 693,
    342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329, 343, 97,  430, 751,
    497, 314, 983, 374, 822, 928, 140, 206, 73,  263, 980, 736, 876, 478, 430, 305,
    170, 514, 364, 692, 829, 82,  855, 953, 676, 246, 369, 970, 294, 750, 807, 827,
    150, 790, 288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82,  896, 831,
    547, 261, 524, 462, 293, 465, 502, 56,  661, 821, 976, 991, 658, 869, 905, 758,
    745, 193, 768, 550, 608, 933, 378, 286, 215, 979, 792, 961, 61,  688, 793, 644,
    986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
    780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265,
    203, 50,  668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
};

fn readBitsMsb(bytes: []const u8, bit_offset: usize, comptime count: usize) u64 {
    var value: u64 = 0;
    var index: usize = 0;
    while (index < count) : (index += 1) {
        const bit = bit_offset + index;
        value = (value << 1) | ((bytes[bit / 8] >> @intCast(7 - (bit % 8))) & 1);
    }
    return value;
}

const kernels = @import("../../../common/kernels.zig");
const bits = @import("bits.zig");
const errors = @import("errors.zig");
const header = @import("header.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");
const table = @import("table.zig");
const transform = @import("transform.zig");

const DecodeError = errors.DecodeError;

pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: options_mod.Options) DecodeError!usize {
    const carved = try table.Scratch.carve(scratch);
    var sc = carved.scratch;
    var reader = bits.Slice{ .data = input };
    var parser = header.Parser.init(options.large_window);
    const dict = options.custom_dictionary orelse &.{};
    const limit = options.max_decoded_bytes;

    var produced: usize = 0;
    var stream_base: usize = 0;
    var window_size: u32 = 0;
    var p1: u8 = 0;
    var p2: u8 = 0;
    var ring = spec.distance_ring_init;

    while (true) {
        const start = parser.run(&reader, &sc) catch |status| return errors.finished(status);
        switch (start) {
            .stream => |stream| {
                window_size = spec.windowSize(stream.window_bits);
                ring = spec.distance_ring_init;
                p1 = 0;
                p2 = 0;
                stream_base = produced;
                continue;
            },
            .empty => {
                if (try endStream(&reader, &parser)) break;
                continue;
            },
            .metadata => |skip| {
                try reader.alignToByte();
                try reader.skipBytes(skip);
                if (parser.is_last) {
                    if (try endStream(&reader, &parser)) break;
                }
                continue;
            },
            .uncompressed => |mlen| {
                if (!options_mod.fits(produced, mlen, limit)) return error.ResourceException;
                try reader.alignToByte();
                if (mlen > reader.data.len - reader.pos) return error.DataException;
                if (mlen > output.len - produced) return error.CapacityException;
                @memcpy(output[produced..][0..mlen], reader.data[reader.pos..][0..mlen]);
                reader.pos += mlen;
                spec.contextAfter(&p1, &p2, if (mlen >= 2) output[produced + mlen - 2] else 0, output[produced + mlen - 1], mlen);
                produced += mlen;
                if (parser.is_last and try endStream(&reader, &parser)) break;
                continue;
            },
            .compressed => |mlen| {
                if (!options_mod.fits(produced, mlen, limit)) return error.ResourceException;
                try decodeCommands(&reader, &parser, &sc, output, &produced, stream_base, dict, window_size, &p1, &p2, &ring, mlen);
                if (parser.is_last and try endStream(&reader, &parser)) break;
                continue;
            },
        }
    }
    return produced;
}

fn endStream(reader: *bits.Slice, parser: *header.Parser) DecodeError!bool {
    try reader.alignToByte();
    if (reader.atEnd()) return true;
    parser.beginStream();
    return false;
}

fn decodeCommands(
    reader: *bits.Slice,
    parser: *header.Parser,
    sc: *table.Scratch,
    output: []u8,
    produced: *usize,
    stream_base: usize,
    dict: []const u8,
    window_size: u32,
    p1: *u8,
    p2: *u8,
    ring: *[4]u32,
    mlen: usize,
) DecodeError!void {
    var pos: usize = 0;
    while (pos < mlen) {
        const insert = &parser.cats[1];
        if (insert.num_types >= 2) {
            if (insert.count == 0) {
                parser.readType(reader, insert) catch |status| return errors.finished(status);
                parser.readCount(reader, insert) catch |status| return errors.finished(status);
            }
            insert.count -= 1;
        }
        const icode = try parser.ins_trees[insert.cur_type].decode(reader);
        const cell = spec.icodeCell(icode) orelse return error.DataException;
        const ins_len: usize = @intCast(spec.insert_base[cell.ins_code] + try reader.readBits(spec.insert_extra[cell.ins_code]));
        const copy_len: usize = @intCast(spec.copy_base[cell.copy_code] + try reader.readBits(spec.copy_extra[cell.copy_code]));
        if (pos + ins_len > mlen) return error.DataException;

        for (0..ins_len) |_| {
            const literal = &parser.cats[0];
            if (literal.num_types >= 2) {
                if (literal.count == 0) {
                    parser.readType(reader, literal) catch |status| return errors.finished(status);
                    parser.readCount(reader, literal) catch |status| return errors.finished(status);
                }
                literal.count -= 1;
            }
            const context = spec.literalContext(parser.context_modes[literal.cur_type], p1.*, p2.*);
            const tree_index = sc.cmapl[64 * @as(usize, literal.cur_type) + context];
            const byte: u8 = @intCast(try parser.lit_trees[tree_index].decode(reader));
            if (produced.* >= output.len) return error.CapacityException;
            output[produced.*] = byte;
            produced.* += 1;
            p2.* = p1.*;
            p1.* = byte;
            pos += 1;
        }
        if (pos == mlen) break;

        var distance: u32 = 0;
        var push = false;
        if (cell.implicit) {
            distance = ring[0];
        } else {
            const dist = &parser.cats[2];
            if (dist.num_types >= 2) {
                if (dist.count == 0) {
                    parser.readType(reader, dist) catch |status| return errors.finished(status);
                    parser.readCount(reader, dist) catch |status| return errors.finished(status);
                }
                dist.count -= 1;
            }
            const context: usize = if (copy_len > 4) 3 else copy_len - 2;
            const tree_index = sc.cmapd[4 * @as(usize, dist.cur_type) + context];
            const dcode = try parser.dist_trees[tree_index].decode(reader);
            if (dcode < 16) {
                distance = spec.specialDistance(dcode, ring) orelse return error.DataException;
                push = dcode != 0;
            } else if (dcode < 16 + parser.ndirect) {
                distance = dcode - 16 + 1;
                push = true;
            } else {
                const extra_bits = spec.distanceExtraBits(dcode, parser.ndirect, parser.npostfix) orelse return error.DataException;
                const extra: u32 = @intCast(try reader.readBits(extra_bits));
                distance = spec.normalDistanceValue(dcode, extra, parser.ndirect, parser.npostfix, parser.postfix_mask);
                push = true;
            }
        }

        const in_stream = produced.* - stream_base;
        switch (spec.band(distance, copy_len, window_size, in_stream, dict.len)) {
            .static_word => |word_id| {
                var word: [transform.max_transformed_len]u8 = undefined;
                const transformed = try transform.renderWord(&word, copy_len, word_id);
                if (pos + transformed.len > mlen) return error.DataException;
                if (transformed.len > output.len - produced.*) return error.CapacityException;
                @memcpy(output[produced.*..][0..transformed.len], transformed);
                produced.* += transformed.len;
                if (transformed.len > 0) {
                    spec.contextAfter(p1, p2, if (transformed.len >= 2) output[produced.* - 2] else 0, output[produced.* - 1], transformed.len);
                }
                pos += transformed.len;
                continue;
            },
            .compound => |compound| {
                if (pos + copy_len > mlen) return error.DataException;
                if (copy_len > output.len - produced.*) return error.CapacityException;
                if (push) spec.pushRing(ring, distance);
                @memcpy(output[produced.*..][0..compound.prefix_len], dict[compound.dict_off..][0..compound.prefix_len]);
                produced.* += compound.prefix_len;
                if (compound.rest > 0) {
                    kernels.copyMatch(output, produced.*, distance, @intCast(compound.rest));
                    produced.* += compound.rest;
                }
                spec.contextAfter(p1, p2, output[produced.* - 2], output[produced.* - 1], copy_len);
                pos += copy_len;
                continue;
            },
            .match => {
                if (pos + copy_len > mlen) return error.DataException;
                if (copy_len > output.len - produced.*) return error.CapacityException;
                if (push) spec.pushRing(ring, distance);
                kernels.copyMatch(output, produced.*, distance, @intCast(copy_len));
                produced.* += copy_len;
                spec.contextAfter(p1, p2, output[produced.* - 2], output[produced.* - 1], copy_len);
                pos += copy_len;
                continue;
            },
        }
    }
}

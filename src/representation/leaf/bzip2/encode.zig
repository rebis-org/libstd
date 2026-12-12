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

pub fn stream(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    const max_block = options.block_size;
    const digit = try spec.blockSizeDigit(max_block);
    var bit_writer = bits.Writer.init(writer);
    try bit_writer.writeByte('B');
    try bit_writer.writeByte('Z');
    try bit_writer.writeByte('h');
    try bit_writer.writeByte('0' + digit);
    var combined: u32 = 0;
    var offset: usize = 0;
    var arena: io.Workspace = undefined;
    while (offset < input.len) {
        arena = try io.Workspace.init(scratch.ptr, scratch.len);
        const rle_buffer = try workspace.carveRle(&arena, max_block);
        const chunk = input[offset..];
        var rle_len: usize = 0;
        var consumed: usize = 0;
        var full = false;
        var scan: usize = 0;
        while (scan < chunk.len) {
            const run_start = scan;
            const run_end = rle.scan(chunk, run_start);
            try rle.append(rle_buffer, &rle_len, chunk[run_start], run_end - run_start);
            scan = run_end;
            consumed = scan;
            if (rle_len >= max_block - 19) {
                full = true;
                if (run_end - run_start < rle.run_max and run_end < chunk.len) {
                    try rle.append(rle_buffer, &rle_len, chunk[run_end], 1);
                    scan += 1;
                    consumed = scan;
                }
                break;
            }
        }
        var crc = checksum.Bzip2Crc32.bind(options.provider, {});
        crc.update(chunk[0..consumed]);
        const block_crc = crc.final({});
        offset += consumed;
        const buffers = try workspace.carveEncode(&arena, rle_len);
        try encodeBlock(rle_buffer[0..rle_len], block_crc, &bit_writer, buffers, options.max_work);
        combined = (combined << 1) | (combined >> 31);
        combined ^= block_crc;
        if (!full and offset < input.len) return error.InternalException;
    }
    try bit_writer.writeU64be(spec.end_magic, 6);
    try bit_writer.writeU32be(combined);
    try bit_writer.flush();
}

fn encodeBlock(block: []const u8, block_crc: u32, writer: *bits.Writer, buffers: workspace.Encode, max_work: u64) Exception!void {
    const nblock = block.len;
    if (nblock == 0) return;
    const log_n = std.math.log2_int_ceil(u32, @as(u32, @intCast(@max(2, nblock))));
    const estimate = @as(u64, nblock) * @as(u64, log_n) * 4;
    if (estimate > max_work) return error.ResourceException;
    const map = try symbols.Map.of(block);
    const alpha = map.count + 2;
    const eob = alpha - 1;
    const orig_ptr = try bwt.transform(block, buffers.last[0..nblock], .{
        .text = buffers.text,
        .sa = buffers.sa,
        .types = buffers.types,
        .pname = buffers.pname,
        .hist = buffers.hist,
        .bptr = buffers.bptr,
    });
    var mtf = symbols.List.init(map.count);
    var mtfv_length: usize = 0;
    var zero_run: u32 = 0;
    for (buffers.last[0..nblock]) |byte| {
        const sequence = map.unseq_to_seq[byte];
        if (mtf.bytes[0] == sequence) {
            zero_run += 1;
            continue;
        }
        if (zero_run > 0) try emitRun(&mtfv_length, buffers.mtfv, &zero_run);
        const index = mtf.find(sequence);
        _ = mtf.move(index);
        buffers.mtfv[mtfv_length] = index + 1;
        mtfv_length += 1;
    }
    if (zero_run > 0) try emitRun(&mtfv_length, buffers.mtfv, &zero_run);
    if (mtfv_length >= buffers.mtfv.len) return error.ResourceException;
    buffers.mtfv[mtfv_length] = @intCast(eob);
    mtfv_length += 1;

    var lens: huffman.Lengths = undefined;
    var codes: huffman.Codes = undefined;
    var selectors: [spec.max_selectors]u8 = undefined;
    const selection = huffman.selectGroups(buffers.mtfv[0..mtfv_length], alpha, &lens, &codes, &selectors);

    try writer.writeU64be(spec.block_magic, 6);
    try writer.writeU32be(block_crc);
    try writer.writeBit(0);
    try writer.writeBits(24, orig_ptr);
    try map.write(writer);
    try writer.writeBits(3, selection.groups);
    try huffman.writeSelectors(writer, selectors[0..selection.selectors], selection.groups);
    var group: u32 = 0;
    while (group < selection.groups) : (group += 1) {
        try huffman.writeLengths(writer, &lens[group], alpha);
    }
    for (0..mtfv_length) |index| {
        const symbol = buffers.mtfv[index];
        const selector = selectors[index / spec.group_size];
        try writer.writeBits(@intCast(lens[selector][symbol]), codes[selector][symbol]);
    }
}

fn emitRun(length: *usize, mtfv: []u16, pending: *u32) Exception!void {
    pending.* -%= 1;
    while (true) {
        if (length.* >= mtfv.len) return error.ResourceException;
        mtfv[length.*] = if (pending.* & 1 != 0) 1 else 0;
        length.* += 1;
        if (pending.* < 2) break;
        pending.* = (pending.* - 2) / 2;
    }
    pending.* = 0;
}

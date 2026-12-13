const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const block = @import("block.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;

pub fn decodeWorkspaceSize() usize {
    return spec.block_size_max + spec.window_size;
}

pub fn encodeWorkspaceSize() usize {
    return block.encodeWorkspaceSize();
}

pub fn frameContentSize(input: []const u8) Exception!?u64 {
    return spec.frameContentSize(input);
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: spec.Options) Exception!usize {
    var counter = measurement.Counter.init(null);
    return try decodeStream(input, &counter.writer, scratch, options);
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: spec.Options) Exception!usize {
    var counter = measurement.Counter.init(null);
    try encodeToWriter(input, &counter.writer, scratch, options);
    return measurement.measuredLength(&counter);
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: spec.Options) Exception!usize {
    var fixed = std.Io.Writer.fixed(output);
    encodeToWriter(input, &fixed, scratch, options) catch |err| switch (err) {
        error.IoException => return error.CapacityException,
        else => return err,
    };
    return fixed.end;
}

pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: spec.Options) Exception!usize {
    _ = scratch;
    return decodeInto(input, output, options);
}

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: spec.Options) Exception!usize {
    return decode(input, output, scratch, options);
}

pub fn decodeToWriter(input: []const u8, output: *std.Io.Writer, scratch: []u8, options: spec.Options) Exception!void {
    _ = try decodeStream(input, output, scratch, options);
}

const SliceSink = struct {
    output: []u8,
    total: usize = 0,
    frame_base: usize = 0,

    fn begin(self: *SliceSink) void {
        self.frame_base = self.total;
    }

    fn accept(self: *SliceSink, block_data: spec.Block, header: spec.FrameDescriptor, input_len: usize, max_work: u64) Exception![]const u8 {
        const room = self.output.len - self.total;
        const work_cap: usize = std.math.cast(usize, max_work) orelse std.math.maxInt(usize);
        const spent = try bounds.addUsize(input_len, self.total);
        if (spent > work_cap) return error.ResourceException;
        const budget = @min(room, work_cap - spent);
        if (block_data.stored) {
            if (block_data.data.len > budget) return if (budget < room) error.ResourceException else error.CapacityException;
            @memcpy(self.output[self.total..][0..block_data.data.len], block_data.data);
            self.total += block_data.data.len;
            return self.output[self.total - block_data.data.len .. self.total];
        }
        const prefix_len = if (header.linked) @min(self.total - self.frame_base, spec.window_size) else 0;
        const prefix = self.output[self.total - prefix_len .. self.total];
        const produced = block.decompressBlock(block_data.data, self.output[self.total..][0..budget], prefix) catch |err| {
            if (err == error.OutputTooSmall and budget < room) return error.ResourceException;
            return switch (err) {
                error.DataException => error.DataException,
                error.OutputTooSmall => error.CapacityException,
            };
        };
        self.total += produced;
        return self.output[self.total - produced .. self.total];
    }
};

const WriterSink = struct {
    writer: *std.Io.Writer,
    block_buffer: []u8,
    history: []u8,
    total: usize = 0,
    history_len: usize = 0,
    frame_base: usize = 0,

    fn begin(self: *WriterSink) void {
        self.frame_base = self.total;
        self.history_len = 0;
    }

    fn accept(self: *WriterSink, block_data: spec.Block, header: spec.FrameDescriptor, input_len: usize, max_work: u64) Exception![]const u8 {
        const work_cap: usize = std.math.cast(usize, max_work) orelse std.math.maxInt(usize);
        const spent = try bounds.addUsize(input_len, self.total);
        if (spent > work_cap) return error.ResourceException;
        const budget = @min(self.block_buffer.len, work_cap - spent);
        if (block_data.stored) {
            if (block_data.data.len > budget) return error.ResourceException;
            io.writeBytes(self.writer, block_data.data) catch return error.IoException;
            self.total += block_data.data.len;
            self.updateHistory(block_data.data, header.linked);
            return block_data.data;
        }
        const produced = block.decompressBlock(block_data.data, self.block_buffer[0..budget], self.history[0..self.history_len]) catch |err| {
            if (err == error.OutputTooSmall and budget < self.block_buffer.len) return error.ResourceException;
            return switch (err) {
                error.DataException => error.DataException,
                error.OutputTooSmall => error.DataException,
            };
        };
        io.writeBytes(self.writer, self.block_buffer[0..produced]) catch return error.IoException;
        self.total += produced;
        self.updateHistory(self.block_buffer[0..produced], header.linked);
        return self.block_buffer[0..produced];
    }

    fn updateHistory(self: *WriterSink, produced: []const u8, linked: bool) void {
        if (!linked) return;
        if (produced.len >= spec.window_size) {
            @memcpy(self.history, produced[produced.len - spec.window_size ..][0..spec.window_size]);
            self.history_len = spec.window_size;
        } else {
            const keep = @min(self.history_len, spec.window_size - produced.len);
            std.mem.copyForwards(u8, self.history[0..keep], self.history[self.history_len - keep ..][0..keep]);
            @memcpy(self.history[keep..][0..produced.len], produced);
            self.history_len = keep + produced.len;
        }
    }
};

fn decodeFrame(sink: anytype, frame: []const u8, header: spec.FrameDescriptor, input_len: usize, options: spec.Options) Exception!usize {
    sink.begin();
    var cursor = spec.Cursor{ .input = frame, .at = header.offset };
    var content_hasher = checksum.XxHash32.bind(options.provider, 0);
    while (try spec.nextBlock(&cursor, header.max_block, header.flags & spec.flag_block_checksum != 0, options.provider)) |block_data| {
        const produced = try sink.accept(block_data, header, input_len, options.max_work);
        content_hasher.update(produced);
        if (try bounds.addUsize(input_len, sink.total) > options.max_work) return error.ResourceException;
    }
    if (header.flags & spec.flag_content_checksum != 0) {
        const stored_sum = try cursor.readU32();
        if (stored_sum != content_hasher.final({})) return error.IntegrityException;
    }
    if (header.content_size) |expected| {
        if (expected != sink.total - sink.frame_base) return error.IntegrityException;
    }
    return cursor.at;
}

fn decodeInto(input: []const u8, output: []u8, options: spec.Options) Exception!usize {
    if (input.len < 4) return error.DataException;
    var sink = SliceSink{ .output = output };
    var start: usize = 0;
    while (start < input.len) {
        const frame = input[start..];
        if (frame.len < 4) return error.DataException;
        const magic = std.mem.readInt(u32, frame[0..4], .little);
        if (spec.isSkippableMagic(magic)) {
            start += try spec.skippableFrameSize(frame);
            continue;
        }
        if (spec.isLegacyMagic(magic)) {
            start += try decodeLegacyFrame(frame, output, &sink.total, input.len, options);
            continue;
        }
        if (magic != spec.magic) return error.DataException;
        const header = try spec.readFrameDescriptor(frame, options.provider);
        start += try decodeFrame(&sink, frame, header, input.len, options);
    }
    return sink.total;
}

fn decodeStream(input: []const u8, output: *std.Io.Writer, scratch: []u8, options: spec.Options) Exception!usize {
    if (scratch.len < decodeWorkspaceSize()) return error.CapacityException;
    if (input.len < 4) return error.DataException;
    var total: usize = 0;
    var start: usize = 0;
    while (start < input.len) {
        const frame = input[start..];
        if (frame.len < 4) return error.DataException;
        const magic = std.mem.readInt(u32, frame[0..4], .little);
        if (spec.isSkippableMagic(magic)) {
            start += try spec.skippableFrameSize(frame);
            continue;
        }
        if (spec.isLegacyMagic(magic)) return error.UnsupportedException;
        if (magic != spec.magic) return error.DataException;
        const header = try spec.readFrameDescriptor(frame, options.provider);
        var sink = WriterSink{
            .writer = output,
            .block_buffer = scratch[0..header.max_block],
            .history = scratch[header.max_block..][0..spec.window_size],
            .total = total,
        };
        start += try decodeFrame(&sink, frame, header, input.len, options);
        total = sink.total;
    }
    return total;
}

fn decodeLegacyFrame(frame: []const u8, output: []u8, total: *usize, input_work: usize, options: spec.Options) Exception!usize {
    var offset: usize = 4;
    const legacy_compressed_max = spec.blockCompressBound(spec.legacy_block_size);
    while (true) {
        if (frame.len < offset + 4) break;
        const next = std.mem.readInt(u32, frame[offset..][0..4], .little);
        if (spec.isFrameMagic(next)) break;
        offset += 4;
        if (next == 0) break;
        const block_len: usize = next;
        if (block_len > legacy_compressed_max) return error.DataException;
        if (frame.len < offset + block_len) return error.DataException;
        const block_data = frame[offset .. offset + block_len];
        offset += block_len;
        const room = output.len - total.*;
        const cap = @min(room, spec.legacy_block_size);
        const produced = block.decompressBlock(block_data, output[total.*..][0..cap], &[_]u8{}) catch |err| return switch (err) {
            error.DataException => error.DataException,
            error.OutputTooSmall => if (room >= spec.legacy_block_size) error.DataException else error.CapacityException,
        };
        total.* += produced;
        if (try bounds.addUsize(input_work, total.*) > options.max_work) return error.ResourceException;
    }
    return offset;
}

pub fn encodeToWriter(input: []const u8, output: *std.Io.Writer, scratch: []u8, options: spec.Options) Exception!void {
    if (scratch.len < encodeWorkspaceSize()) return error.CapacityException;
    const block_size_byte = (try spec.blockSizeCode(options.block_size)) << 4;
    var acceleration = options.acceleration;
    if (acceleration < 1) acceleration = 1;
    var flags: u8 = spec.version_bits | spec.flag_block_independence | spec.flag_content_size;
    if (options.block_checksum) flags |= spec.flag_block_checksum;
    if (options.content_checksum) flags |= spec.flag_content_checksum;
    var header: [spec.header_size_max]u8 = undefined;
    std.mem.writeInt(u32, header[0..4], spec.magic, .little);
    header[4] = flags;
    header[5] = block_size_byte;
    std.mem.writeInt(u64, header[6..14], std.math.cast(u64, input.len) orelse return error.ResourceException, .little);
    header[14] = @truncate(checksum.xxh32With(options.provider, header[4..14]) >> 8);
    output.writeAll(&header) catch return error.IoException;
    const workspace = block.workspace(scratch);
    const block_size: usize = options.block_size;
    var offset: usize = 0;
    while (offset < input.len) {
        const block_len: usize = @min(input.len - offset, block_size);
        const chunk = input[offset..][0..block_len];
        const compressed_len = if (options.search_depth == 0)
            block.compressBlock(chunk, workspace.block_buffer, workspace.hash_table, acceleration)
        else
            block.compressBlockHc(chunk, workspace.block_buffer, workspace.hc_head, workspace.hc_chain, options.search_depth);
        if (compressed_len >= block_len) {
            output.writeInt(u32, spec.uncompressed_block | (std.math.cast(u32, block_len) orelse return error.ResourceException), .little) catch return error.IoException;
            output.writeAll(chunk) catch return error.IoException;
            if (options.block_checksum) output.writeInt(u32, checksum.xxh32With(options.provider, chunk), .little) catch return error.IoException;
        } else {
            output.writeInt(u32, std.math.cast(u32, compressed_len) orelse return error.ResourceException, .little) catch return error.IoException;
            output.writeAll(workspace.block_buffer[0..compressed_len]) catch return error.IoException;
            if (options.block_checksum) output.writeInt(u32, checksum.xxh32With(options.provider, workspace.block_buffer[0..compressed_len]), .little) catch return error.IoException;
        }
        offset += block_len;
    }
    if (input.len == 0) {
        output.writeInt(u32, 1, .little) catch return error.IoException;
        output.writeByte(0) catch return error.IoException;
    }
    output.writeInt(u32, 0, .little) catch return error.IoException;
    if (options.content_checksum) output.writeInt(u32, checksum.xxh32With(options.provider, input), .little) catch return error.IoException;
}

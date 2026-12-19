const std = @import("std");

pub const c = @import("system_liblzma");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const model = @import("model.zig");

pub const Exception = exception_prim.Exception;

const chunk_size = 64 * 1024;

const lzma_ok: c_int = @intCast(c.LZMA_OK);
const lzma_stream_end: c_int = @intCast(c.LZMA_STREAM_END);
const lzma_mem_error: c_int = @intCast(c.LZMA_MEM_ERROR);
const lzma_memlimit_error: c_int = @intCast(c.LZMA_MEMLIMIT_ERROR);
const lzma_options_error: c_int = @intCast(c.LZMA_OPTIONS_ERROR);
const lzma_prog_error: c_int = @intCast(c.LZMA_PROG_ERROR);

pub fn validateProperties(lc: u32, lp: u32, pb: u32, dictionary_size: u32) Exception!void {
    return model.validateShape(lc, lp, pb, dictionary_size);
}

const Status = enum { ok, stream_end };

fn classify(ret_raw: anytype) Exception!Status {
    const ret = std.math.cast(c_int, ret_raw) orelse return error.InternalException;
    return switch (ret) {
        lzma_ok => .ok,
        lzma_stream_end => .stream_end,
        lzma_mem_error => error.CapacityException,
        lzma_memlimit_error => error.ResourceException,
        lzma_options_error => error.UnsupportedException,
        lzma_prog_error => error.InternalException,
        else => error.DataException,
    };
}

pub fn mapRet(ret_raw: anytype) Exception!bool {
    return switch (try classify(ret_raw)) {
        .ok => false,
        .stream_end => true,
    };
}

pub const Stream = struct {
    inner: c.lzma_stream,

    fn start(comptime constructor: anytype, filters: [*]c.lzma_filter) Exception!Stream {
        var stream = Stream{ .inner = std.mem.zeroes(c.lzma_stream) };
        const status = try classify(constructor(&stream.inner, filters));
        if (status != .ok) {
            stream.deinit();
            return error.InternalException;
        }
        return stream;
    }

    pub fn decoder(filters: [*]c.lzma_filter) Exception!Stream {
        return start(c.lzma_raw_decoder, filters);
    }

    pub fn encoder(filters: [*]c.lzma_filter) Exception!Stream {
        return start(c.lzma_raw_encoder, filters);
    }

    pub fn consumedInput(self: *const Stream, input_len: usize) usize {
        return input_len - self.inner.avail_in;
    }

    pub fn deinit(self: *Stream) void {
        c.lzma_end(&self.inner);
        self.inner = std.mem.zeroes(c.lzma_stream);
    }

    const Run = struct { total: u64, consumed: usize };

    fn runFinish(self: *Stream, input: []const u8, writer: *std.Io.Writer, max_work: u64) Exception!Run {
        self.inner.next_in = @ptrCast(@constCast(input.ptr));
        self.inner.avail_in = input.len;
        var out: [chunk_size]u8 = undefined;
        var total: u64 = 0;
        while (true) {
            self.inner.next_out = &out;
            self.inner.avail_out = out.len;
            const ret = c.lzma_code(&self.inner, c.LZMA_FINISH);
            const produced = out.len - self.inner.avail_out;
            if (produced != 0) {
                io.writeBytes(writer, out[0..produced]) catch return error.CapacityException;
                total += produced;
                if (total > max_work) return error.ResourceException;
            }
            if (try mapRet(ret)) break;
            if (produced == 0 and self.inner.avail_out != 0) return error.DataException;
        }
        return .{ .total = total, .consumed = input.len - self.inner.avail_in };
    }

    pub fn decodeSlice(self: *Stream, input: []const u8, writer: *std.Io.Writer, expected: ?u64, reject_trailing: bool, max_work: u64) Exception!usize {
        const run = try self.runFinish(input, writer, max_work);
        if (expected) |size| {
            if (run.total != size) return error.DataException;
        }
        if (reject_trailing and run.consumed != input.len) return error.DataException;
        return std.math.cast(usize, run.total) orelse error.ResourceException;
    }

    pub fn decodeReader(self: *Stream, reader: *std.Io.Reader, writer: *std.Io.Writer, max_work: u64) Exception!usize {
        var in: [chunk_size]u8 = undefined;
        var out: [chunk_size]u8 = undefined;
        var total: u64 = 0;
        while (true) {
            if (self.inner.avail_in == 0) {
                const count = reader.readSliceShort(&in) catch return error.IoException;
                if (count == 0) return error.DataException;
                self.inner.next_in = &in;
                self.inner.avail_in = count;
            }
            self.inner.next_out = &out;
            self.inner.avail_out = out.len;
            const ret = c.lzma_code(&self.inner, c.LZMA_RUN);
            const produced = out.len - self.inner.avail_out;
            if (produced != 0) {
                io.writeBytes(writer, out[0..produced]) catch return error.CapacityException;
                total += produced;
                if (total > max_work) return error.ResourceException;
            }
            if (try mapRet(ret)) return std.math.cast(usize, total) orelse error.ResourceException;
        }
    }

    pub fn encodeSlice(self: *Stream, input: []const u8, writer: *std.Io.Writer, max_work: u64) Exception!usize {
        const run = try self.runFinish(input, writer, max_work);
        return std.math.cast(usize, run.total) orelse error.ResourceException;
    }
};

pub fn preset(options: *c.lzma_options_lzma) Exception!void {
    const ret = c.lzma_lzma_preset(options, c.LZMA_PRESET_DEFAULT);
    if (!isOk(ret)) return error.InternalException;
}

fn isOk(ret_raw: anytype) bool {
    const status = classify(ret_raw) catch return false;
    return status == .ok;
}

pub const match_finder_type = @TypeOf((std.mem.zeroes(c.lzma_options_lzma)).mf);

pub fn matchFinder(find: anytype) match_finder_type {
    return switch (find) {
        .hash_chain => @intCast(c.LZMA_MF_HC4),
        .bt4 => @intCast(c.LZMA_MF_BT4),
    };
}

pub fn clampedNiceLength(nice_len: u32) u32 {
    return std.math.clamp(nice_len, 4, 273);
}

const std = @import("std");

const checksum = @import("../../common/primitive/checksum.zig");
const exception_prim = @import("../../common/primitive/exception.zig");
const gzip_frame = @import("../../representation/grammar/gzip/frame.zig");
const zlib_frame = @import("../../representation/grammar/zlib/frame.zig");
const deflate = @import("../../representation/leaf/deflate/onprem.zig");
const deflate_seam = @import("../../representation/leaf/deflate/seam.zig");
const sessions = @import("../sessions.zig");
const stage = @import("../stage.zig");
const framed = @import("framed.zig");

const Exception = exception_prim.Exception;
const StepResult = sessions.StepResult;
const carveHistory = sessions.carveHistory;
const encodeFailed = sessions.encodeFailed;
const framingFailed = sessions.framingFailed;
const stateSize = sessions.stateSize;
const pending_cap = framed.pending_cap;
const pumpInflated = framed.pumpInflated;
const restageInflated = framed.restageInflated;

pub const DeflateDecode = struct {
    inflater: deflate_seam.Decode,
    provider: deflate_seam.Provider,
    history: []u8 = &.{},
    pending: [pending_cap]u8,
    pending_len: usize = 0,
    started: bool = false,
    budgets: sessions.Budgets,

    fn restage(self: *DeflateDecode, input: []const u8, result: *StepResult) Exception!void {
        return restageInflated(&self.inflater, self.pending[0..], &self.pending_len, input, result);
    }
};

pub fn deflateDecodeStorage() usize {
    return stateSize(DeflateDecode) + deflate.history_size;
}

pub fn deflateDecodeServed(provider: deflate_seam.Provider) bool {
    return deflate_seam.decodeServed(provider);
}

pub fn deflateDecodeInit(storage: []u8, budgets: sessions.Budgets, provider: deflate_seam.Provider) error{ CapacityException, UnsupportedException }!*DeflateDecode {
    const carved = try carveHistory(DeflateDecode, storage, deflate.history_size);
    const state = carved.state;
    const history = carved.history;
    state.* = .{
        .inflater = undefined,
        .provider = provider,
        .history = history,
        .pending = undefined,
        .budgets = budgets,
    };
    try deflate_seam.initDecodeEmptyInPlace(&state.inflater, provider, history);
    return state;
}

fn deflateDecodeDestroy(state: *DeflateDecode) void {
    deflate_seam.deinitDecode(&state.inflater);
}

const deflate_decode_pair = sessions.Pair(.{ .state = DeflateDecode, .storage = deflateDecodeStorage, .init = deflateDecodeInit, .step = deflateDecodeStep, .destroy = deflateDecodeDestroy });
pub const deflateDecodeSession = deflate_decode_pair.session;
pub const deflateDecodeDriver = deflate_decode_pair.driver;

fn noteDeflateDecoded(state: *DeflateDecode, slice: []const u8) void {
    _ = state;
    _ = slice;
}

pub fn deflateDecodeStep(state: *DeflateDecode, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    if (framed.stageInput(state, DeflateDecode.restage, input, &result)) |terminal| return terminal;
    if (!state.started) {
        state.inflater.initSliceBoundInPlace(state.provider, state.pending[0..state.pending_len], state.history) catch |exception| return framingFailed(&result, 0, exception);
        state.started = true;
    }
    if (output.len != 0 and result.produced < output.len) {
        if (pumpInflated(state, &result, output, input.len, end_of_input, noteDeflateDecoded)) |terminal| return terminal;
    }
    switch (framed.finish(&state.inflater)) {
        .streaming => {
            result.consumed = input.len;
            if (end_of_input and state.inflater.streamPosition() == state.pending_len) {
                return framingFailed(&result, input.len, error.DataException);
            }
            result.status = .open;
            return result;
        },
        .draining => {
            result.consumed = input.len;
            result.status = .open;
            return result;
        },
        .ended => |stream_end| {
            if (stream_end != state.pending_len) {
                return framingFailed(&result, input.len, error.DataException);
            }
            result.consumed = input.len;
            result.status = .done;
            return result;
        },
    }
}

pub const encode_pending_len: usize = pending_cap + 32768;

const EncodeWrap = enum { raw, gzip, zlib };

const DeflateEncode = struct {
    const Self = @This();
    compressor: deflate_seam.Compress,
    provider: deflate_seam.Provider,
    history: []u8 = &.{},
    downstream: std.Io.Writer,
    stage: stage.Stage(encode_pending_len),
    header_written: bool = false,
    finished: bool = false,
    hasher: checksum.Crc32,
    adler: checksum.Adler32,
    size: u64 = 0,
    budgets: sessions.Budgets,
};

fn writePrologue(comptime wrap: EncodeWrap, state: *DeflateEncode) Exception!void {
    switch (wrap) {
        .raw => {},
        .gzip => {
            if (state.stage.room() < gzip_frame.fixed_header_size) return error.CapacityException;
            var writer = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
            try gzip_frame.HeaderLayout.init(.{}).write(&writer);
            state.stage.len += writer.end;
            state.hasher = checksum.Crc32.bind(state.provider, {});
        },
        .zlib => {
            if (state.stage.room() < zlib_frame.header_size) return error.CapacityException;
            var writer = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
            const header = zlib_frame.Header{ .window_size = zlib_frame.window_size_max };
            try header.write(&writer);
            state.stage.len += writer.end;
            state.adler = checksum.Adler32.bind(state.provider, {});
        },
    }
    state.header_written = true;
}

fn writeEpilogue(comptime wrap: EncodeWrap, state: *DeflateEncode) Exception!void {
    switch (wrap) {
        .raw => {},
        .gzip => {
            if (state.stage.room() < gzip_frame.trailer_size) return error.CapacityException;
            var writer = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
            try gzip_frame.writeTrailer(&writer, state.hasher.final({}), state.size);
            state.stage.len += writer.end;
        },
        .zlib => {
            if (state.stage.room() < zlib_frame.trailer_size) return error.CapacityException;
            var writer = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
            const trailer = zlib_frame.Trailer{ .adler32 = state.adler.final({}) };
            try trailer.write(&writer);
            state.stage.len += writer.end;
        },
    }
}

const deflate_encode_options: deflate.Options = .{ .good = 8, .nice = 128, .lazy = 16, .chain = 8 };

fn encodeStorage() usize {
    return stateSize(DeflateEncode) + deflate.history_size;
}

pub fn deflateEncodeServed(provider: deflate_seam.Provider) bool {
    return deflate_seam.encodeServed(provider);
}

pub fn gzipEncodeServed(provider: deflate_seam.Provider) bool {
    return deflate_seam.encodeServed(provider) and checksum.Crc32.served(provider);
}

pub fn zlibEncodeServed(provider: deflate_seam.Provider) bool {
    return deflate_seam.encodeServed(provider) and checksum.Adler32.served(provider);
}

fn deflateEncodeInitImpl(storage: []u8, budgets: sessions.Budgets, provider: deflate_seam.Provider) Exception!*DeflateEncode {
    const carved = try carveHistory(DeflateEncode, storage, deflate.history_size);
    const state = carved.state;
    const history = carved.history;
    state.* = .{
        .compressor = undefined,
        .provider = provider,
        .history = history,
        .stage = .{},
        .downstream = undefined,
        .hasher = undefined,
        .adler = undefined,
        .budgets = budgets,
    };
    state.downstream = std.Io.Writer.fixed(&state.stage.buf);
    state.compressor = try deflate_seam.initCompress(provider, &state.downstream, history, deflate_encode_options);
    return state;
}

fn deflateEncodeDestroy(state: *DeflateEncode) void {
    state.compressor.deinit();
}

fn deflateEncodeStep(comptime wrap: EncodeWrap, state: *DeflateEncode, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    state.stage.drain(output, &result);
    if (!state.header_written) {
        writePrologue(wrap, state) catch |exception| {
            return encodeFailed(&result, exception);
        };
        state.stage.drain(output, &result);
    }
    if (input.len > 0) {
        if (!state.finished) {
            const needed = deflate.encodedSizeBound(input.len);
            if (state.stage.room() < needed) {
                result.required_capacity = needed - state.stage.room();
                return encodeFailed(&result, error.CapacityException);
            }
            state.downstream.end = state.stage.len;
            state.downstream.buffer = state.stage.buf[0..];
            state.compressor.writer.writeAll(input) catch {
                return encodeFailed(&result, deflate_seam.compressFailureHint(&state.compressor) orelse error.InternalException);
            };
            state.stage.len = state.downstream.end;
            switch (wrap) {
                .raw => {},
                .gzip => state.hasher.update(input),
                .zlib => state.adler.update(input),
            }
            state.size = std.math.add(u64, state.size, input.len) catch return encodeFailed(&result, error.ResourceException);
            state.budgets.addDecoded(input.len) catch |exception| return encodeFailed(&result, exception);
            state.budgets.addWork(input.len) catch |exception| return encodeFailed(&result, exception);
            result.consumed = input.len;
        } else {
            return encodeFailed(&result, error.CallException);
        }
    }
    if (end_of_input and !state.finished) {
        state.downstream.end = state.stage.len;
        state.downstream.buffer = state.stage.buf[0..];
        state.compressor.finish() catch {
            return encodeFailed(&result, deflate_seam.compressFailureHint(&state.compressor) orelse error.InternalException);
        };
        state.stage.len = state.downstream.end;
        writeEpilogue(wrap, state) catch |exception| {
            return encodeFailed(&result, exception);
        };
        state.finished = true;
    }
    state.stage.drain(output, &result);
    state.budgets.addEncoded(result.produced) catch |exception| return encodeFailed(&result, exception);
    state.budgets.addWork(result.produced) catch |exception| return encodeFailed(&result, exception);
    if (state.finished and state.stage.read == 0 and state.stage.len == 0) {
        result.status = .done;
        return result;
    }
    result.status = .open;
    return result;
}

fn deflateEncodeStepRaw(state: *DeflateEncode, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    return deflateEncodeStep(.raw, state, input, output, end_of_input);
}

fn gzipEncodeStepRaw(state: *DeflateEncode, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    return deflateEncodeStep(.gzip, state, input, output, end_of_input);
}

fn zlibEncodeStepRaw(state: *DeflateEncode, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    return deflateEncodeStep(.zlib, state, input, output, end_of_input);
}

const deflate_encode_pair = sessions.Pair(.{ .state = DeflateEncode, .storage = encodeStorage, .init = deflateEncodeInitImpl, .step = deflateEncodeStepRaw, .destroy = deflateEncodeDestroy });
pub const deflateEncodeStorage = deflate_encode_pair.storage;
pub const deflateEncodeInit = deflate_encode_pair.init;
pub const deflateEncodeSession = deflate_encode_pair.session;
pub const deflateEncodeDriver = deflate_encode_pair.driver;

const gzip_encode_pair = sessions.Pair(.{ .state = DeflateEncode, .storage = encodeStorage, .init = deflateEncodeInitImpl, .step = gzipEncodeStepRaw, .destroy = deflateEncodeDestroy });
pub const gzipEncodeStorage = gzip_encode_pair.storage;
pub const gzipEncodeInit = gzip_encode_pair.init;
pub const gzipEncodeSession = gzip_encode_pair.session;
pub const gzipEncodeDriver = gzip_encode_pair.driver;

const zlib_encode_pair = sessions.Pair(.{ .state = DeflateEncode, .storage = encodeStorage, .init = deflateEncodeInitImpl, .step = zlibEncodeStepRaw, .destroy = deflateEncodeDestroy });
pub const zlibEncodeStorage = zlib_encode_pair.storage;
pub const zlibEncodeInit = zlib_encode_pair.init;
pub const zlibEncodeSession = zlib_encode_pair.session;
pub const zlibEncodeDriver = zlib_encode_pair.driver;

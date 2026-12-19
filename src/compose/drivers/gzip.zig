const std = @import("std");

const build_options = @import("options");

const checksum = @import("../../common/primitive/checksum.zig");
const exception_prim = @import("../../common/primitive/exception.zig");
const measurement = @import("../../common/primitive/measurement.zig");
const gzip = @import("../../representation/grammar/gzip/onprem.zig");
const deflate = @import("../../representation/leaf/deflate/onprem.zig");
const deflate_seam = @import("../../representation/leaf/deflate/seam.zig");
const sessions = @import("../sessions.zig");
const stage = @import("../stage.zig");
const framed = @import("framed.zig");

const Exception = exception_prim.Exception;
const StepResult = sessions.StepResult;
const carveHistory = sessions.carveHistory;
const framingFailed = sessions.framingFailed;
const stateSize = sessions.stateSize;
const pending_cap = framed.pending_cap;
const pumpInflated = framed.pumpInflated;

pub const Phase = enum { header, deflate, trailer };

pub const GzipDecode = struct {
    inflater: deflate_seam.Decode,
    provider: deflate_seam.Provider,
    history: []u8 = &.{},
    pending: [pending_cap]u8,
    pending_len: usize = 0,
    frame_pos: usize = 0,
    phase: Phase = .header,
    scanner: gzip.HeaderScanner = .init(),
    member_crc: checksum.Crc32,
    member_size: u64 = 0,
    members: usize = 0,
    trailer: [gzip.trailer_size]u8,
    trailer_len: usize = 0,
    budgets: sessions.Budgets,

    fn nextByte(self: *GzipDecode) ?u8 {
        if (self.frame_pos >= self.pending_len) return null;
        const byte = self.pending[self.frame_pos];
        self.frame_pos += 1;
        return byte;
    }

    fn restage(self: *GzipDecode, input: []const u8, result: *StepResult) Exception!void {
        const consumed = self.inflater.streamPosition();
        const floor = if (self.phase == .deflate) self.inflater.inputBitsConsumed() / 8 else self.frame_pos;
        try stage.compactPending(self.pending[0..], &self.pending_len, floor);
        if (floor > 0) {
            if (self.phase == .deflate) {
                self.frame_pos = 0;
            } else {
                self.frame_pos -= floor;
            }
        }
        try stage.appendBytes(self.pending[0..], &self.pending_len, input, result);
        if (self.phase == .deflate) {
            self.inflater.restage(self.pending[0..self.pending_len], consumed - floor);
        } else {
            self.inflater.restage(self.pending[0..self.pending_len], if (floor > 0) 0 else consumed);
        }
    }
};

pub fn gzipDecodeStorage() usize {
    return stateSize(GzipDecode) + gzip.deflate_history_size;
}

pub fn gzipDecodeServed(provider: deflate_seam.Provider) bool {
    return deflate_seam.decodeServed(provider) and checksum.Crc32.served(provider);
}

pub fn gzipDecodeInit(storage: []u8, budgets: sessions.Budgets, provider: deflate_seam.Provider) error{ CapacityException, UnsupportedException }!*GzipDecode {
    const carved = try carveHistory(GzipDecode, storage, gzip.deflate_history_size);
    const state = carved.state;
    const history = carved.history;
    state.* = .{
        .inflater = undefined,
        .provider = provider,
        .history = history,
        .pending = undefined,
        .scanner = gzip.HeaderScanner.init(),
        .member_crc = checksum.Crc32.bind(provider, {}),
        .trailer = undefined,
        .budgets = budgets,
    };
    try deflate_seam.initDecodeEmptyInPlace(&state.inflater, provider, history);
    return state;
}

fn gzipDecodeDestroy(state: *GzipDecode) void {
    deflate_seam.deinitDecode(&state.inflater);
}

fn enterDeflate(state: *GzipDecode) error{ UnsupportedException, CapacityException, ResourceException }!void {
    deflate_seam.deinitDecode(&state.inflater);
    try state.inflater.initSliceBoundInPlace(state.provider, state.pending[0..state.pending_len], state.history);
    state.inflater.setFramePos(state.frame_pos);
    state.phase = .deflate;
}

const gzip_decode_pair = sessions.Pair(.{ .state = GzipDecode, .storage = gzipDecodeStorage, .init = gzipDecodeInit, .step = gzipDecodeStep, .destroy = gzipDecodeDestroy });
pub const gzipDecodeSession = gzip_decode_pair.session;
pub const gzipDecodeDriver = gzip_decode_pair.driver;

fn noteGzipDecoded(state: *GzipDecode, slice: []const u8) void {
    state.member_crc.update(slice);
    state.member_size += slice.len;
}

pub fn gzipDecodeStep(state: *GzipDecode, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    if (framed.stageInput(state, GzipDecode.restage, input, &result)) |terminal| return terminal;

    outer: while (true) {
        framing: {
            while (true) {
                switch (state.phase) {
                    .header => {
                        const header = state.scanner.feed(state.pending[0..state.pending_len], &state.frame_pos) catch |exception| {
                            return framingFailed(&result, input.len, exception);
                        };
                        if (header == null) break :framing;
                        state.member_crc = checksum.Crc32.bind(state.provider, {});
                        state.member_size = 0;
                        enterDeflate(state) catch |exception| return framingFailed(&result, input.len, exception);
                    },
                    .deflate => break :framing,
                    .trailer => {
                        while (state.trailer_len < state.trailer.len) {
                            const byte = state.nextByte() orelse break :framing;
                            state.trailer[state.trailer_len] = byte;
                            state.trailer_len += 1;
                        }
                        const trailer = gzip.Trailer.parse(state.trailer[0..]) catch |exception| {
                            return framingFailed(&result, input.len, exception);
                        };
                        if (!trailer.matches(state.member_crc.final({}), state.member_size)) {
                            return framingFailed(&result, input.len, error.IntegrityException);
                        }
                        state.members += 1;
                        state.phase = .header;
                        state.scanner = gzip.HeaderScanner.init();
                    },
                }
            }
        }

        if (state.phase != .deflate) {
            result.consumed = input.len;
            if (state.phase == .header and state.scanner.consumed == 0) {
                if (!end_of_input) {
                    result.status = .open;
                } else if (state.members != 0) {
                    result.status = .done;
                } else {
                    return framingFailed(&result, input.len, error.DataException);
                }
            } else if (end_of_input) {
                return framingFailed(&result, input.len, error.DataException);
            } else {
                result.status = .open;
            }
            return result;
        }

        if (result.produced < output.len) {
            if (pumpInflated(state, &result, output, input.len, end_of_input, noteGzipDecoded)) |terminal| return terminal;
            switch (framed.finish(&state.inflater)) {
                .streaming => break,
                .draining => {
                    if (result.produced < output.len) continue;
                    break;
                },
                .ended => |end_pos| {
                    state.frame_pos = end_pos;
                    state.inflater.setFramePos(end_pos);
                    state.phase = .trailer;
                    state.trailer_len = 0;
                    continue :outer;
                },
            }
        } else {
            break;
        }
    }

    result.consumed = input.len;
    result.status = .open;
    return result;
}

pub const GzipEncodeSizing = enum { measured, bounded };

pub const default_encode_options: gzip.Options = .{
    .deflate = deflate.default_options,
};

pub fn gzipEncodedSizeBound(input_len: usize) usize {
    return gzip.encodedSizeBound(input_len, default_encode_options);
}

pub fn gzipEncode(output: []u8, input: []const u8, history: []u8, options: gzip.Options, sizing: GzipEncodeSizing) Exception!usize {
    if (history.len < gzip.encodeWorkspaceSize(options)) return error.CapacityException;
    switch (sizing) {
        .bounded => {
            const bound = gzip.encodedSizeBound(input.len, options);
            if (output.len < bound) return error.CapacityException;
            var source = std.Io.Reader.fixed(input);
            var sink = std.Io.Writer.fixed(output);
            gzip.encodeStream(&source, &sink, history, options) catch return error.IoException;
            return sink.end;
        },
        .measured => {
            var counter = measurement.Counter.init(null);
            {
                var source = std.Io.Reader.fixed(input);
                gzip.encodeStream(&source, &counter.writer, history, options) catch return error.IoException;
            }
            const exact = try measurement.measuredLength(&counter);
            if (output.len < exact) return error.CapacityException;
            var source = std.Io.Reader.fixed(input);
            var sink = std.Io.Writer.fixed(output);
            gzip.encodeStream(&source, &sink, history, options) catch return error.IoException;
            return sink.end;
        },
    }
}

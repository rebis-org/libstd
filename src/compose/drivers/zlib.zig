const checksum = @import("../../common/primitive/checksum.zig");
const exception_prim = @import("../../common/primitive/exception.zig");
const zlib = @import("../../representation/grammar/zlib/onprem.zig");
const deflate_seam = @import("../../representation/leaf/deflate/seam.zig");
const sessions = @import("../sessions.zig");
const framed = @import("framed.zig");

const Exception = exception_prim.Exception;
const StepResult = sessions.StepResult;
const carveHistory = sessions.carveHistory;
const framingFailed = sessions.framingFailed;
const stateSize = sessions.stateSize;
const pending_cap = framed.pending_cap;
const pumpInflated = framed.pumpInflated;
const restageInflated = framed.restageInflated;

pub const ZlibDecode = struct {
    inflater: deflate_seam.Decode,
    provider: deflate_seam.Provider,
    history: []u8 = &.{},
    pending: [pending_cap]u8,
    pending_len: usize = 0,
    started: bool = false,
    adler: checksum.Adler32,
    budgets: sessions.Budgets,

    fn restage(self: *ZlibDecode, input: []const u8, result: *StepResult) Exception!void {
        return restageInflated(&self.inflater, self.pending[0..], &self.pending_len, input, result);
    }
};

pub fn zlibDecodeStorage() usize {
    return stateSize(ZlibDecode) + zlib.deflate_history_size;
}

pub fn zlibDecodeServed(provider: deflate_seam.Provider) bool {
    return deflate_seam.decodeServed(provider) and checksum.Adler32.served(provider);
}

pub fn zlibDecodeInit(storage: []u8, budgets: sessions.Budgets, provider: deflate_seam.Provider) error{ CapacityException, UnsupportedException }!*ZlibDecode {
    const carved = try carveHistory(ZlibDecode, storage, zlib.deflate_history_size);
    const state = carved.state;
    const history = carved.history;
    state.* = .{
        .inflater = undefined,
        .provider = provider,
        .history = history,
        .pending = undefined,
        .adler = checksum.Adler32.bind(provider, {}),
        .budgets = budgets,
    };
    try deflate_seam.initDecodeEmptyInPlace(&state.inflater, provider, history);
    return state;
}

fn zlibDecodeDestroy(state: *ZlibDecode) void {
    deflate_seam.deinitDecode(&state.inflater);
}

const zlib_decode_pair = sessions.Pair(.{ .state = ZlibDecode, .storage = zlibDecodeStorage, .init = zlibDecodeInit, .step = zlibDecodeStep, .destroy = zlibDecodeDestroy });
pub const zlibDecodeSession = zlib_decode_pair.session;
pub const zlibDecodeDriver = zlib_decode_pair.driver;

fn noteZlibDecoded(state: *ZlibDecode, slice: []const u8) void {
    state.adler.update(slice);
}

pub fn zlibDecodeStep(state: *ZlibDecode, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    if (framed.stageInput(state, ZlibDecode.restage, input, &result)) |terminal| return terminal;
    if (!state.started) {
        const parsed = zlib.Header.parse(state.pending[0..state.pending_len]) catch |exception| {
            return framingFailed(&result, input.len, exception);
        };
        const header = parsed orelse {
            if (end_of_input) return framingFailed(&result, input.len, error.DataException);
            result.consumed = input.len;
            result.status = .open;
            return result;
        };
        if (header.hasDictionary()) return framingFailed(&result, input.len, error.UnsupportedException);
        state.adler = checksum.Adler32.bind(state.provider, {});
        state.inflater.initSliceBoundInPlace(state.provider, state.pending[0..state.pending_len], state.history) catch |exception| return framingFailed(&result, input.len, exception);
        state.inflater.setFramePos(header.encodedLength());
        state.started = true;
    }
    if (output.len != 0 and result.produced < output.len) {
        if (pumpInflated(state, &result, output, input.len, end_of_input, noteZlibDecoded)) |terminal| return terminal;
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
        .ended => |trailer_pos| {
            if (trailer_pos > state.pending_len) return framingFailed(&result, input.len, error.DataException);
            if (state.pending_len - trailer_pos < zlib.trailer_size) {
                if (end_of_input) return framingFailed(&result, input.len, error.DataException);
                result.consumed = input.len;
                result.status = .open;
                return result;
            }
            const trailer = zlib.Trailer.parse(state.pending[trailer_pos..]) catch |exception| {
                return framingFailed(&result, input.len, exception);
            };
            if (!trailer.matches(state.adler.final({}))) return framingFailed(&result, input.len, error.IntegrityException);
            const total = trailer_pos + zlib.trailer_size;
            if (total != state.pending_len) return framingFailed(&result, input.len, error.DataException);
            result.consumed = input.len;
            result.status = .done;
            return result;
        },
    }
}

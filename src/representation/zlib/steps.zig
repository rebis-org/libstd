const std = @import("std");

const checksum = @import("substrate").primitive.checksum;

const framed = @import("../deflate/framed.zig");
const deflate_seam = @import("../deflate/seam.zig");
const deflate_steps = @import("../deflate/steps.zig");
const transform = @import("../transform.zig");
const frame = @import("frame.zig");
const zlib = @import("onprem.zig");

const pending_cap = framed.pending_cap;
const pumpInflated = framed.pumpInflated;
const restageInflated = framed.restageInflated;
const Exception = transform.Exception;
const Open = transform.Open;
const StepResult = transform.StepResult;
const carveHistory = transform.carveHistory;
const framingFailed = transform.framingFailed;

pub const Decoder = struct {
    inflater: deflate_seam.Decode,
    provider: deflate_seam.Provider,
    history: []u8 = &.{},
    pending: [pending_cap]u8,
    pending_len: usize = 0,
    started: bool = false,
    adler: checksum.Adler32,
    budgets: transform.Budgets,

    fn restage(self: *Decoder, input: []const u8, result: *StepResult) Exception!void {
        return restageInflated(&self.inflater, self.pending[0..], &self.pending_len, input, result);
    }
};

pub fn decodeStorage() usize {
    return transform.stateSize(Decoder) + zlib.deflate_history_size;
}

pub fn decodeServed(provider: transform.Provider) bool {
    return deflate_seam.decodeServed(provider) and checksum.Adler32.served(provider);
}

pub fn decodeInit(open: Open) error{ CapacityException, UnsupportedException }!*Decoder {
    const carved = try carveHistory(Decoder, open.storage, zlib.deflate_history_size);
    const state = carved.state;
    const history = carved.history;
    state.* = .{
        .inflater = undefined,
        .provider = open.provider,
        .history = history,
        .pending = undefined,
        .adler = checksum.Adler32.bind(open.provider, {}),
        .budgets = open.budgets,
    };
    try deflate_seam.initDecodeEmptyInPlace(&state.inflater, open.provider, history);
    return state;
}

fn decodeDestroy(state: *Decoder) void {
    deflate_seam.deinitDecode(&state.inflater);
}

fn noteDecoded(state: *Decoder, slice: []const u8) void {
    state.adler.update(slice);
}

pub fn decodeStep(state: *Decoder, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    if (framed.stageInput(state, Decoder.restage, input, &result)) |terminal| return terminal;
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
        if (pumpInflated(state, &result, output, input.len, end_of_input, noteDecoded)) |terminal| return terminal;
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

pub const Decode = struct {
    pub const State = Decoder;
    pub const storage = decodeStorage;
    pub const init = decodeInit;
    pub const step = decodeStep;
    pub const destroy = decodeDestroy;
    pub const served = decodeServed;
};

const ZlibWrap = struct {
    pub fn prologue(state: anytype) Exception!void {
        if (state.stage.room() < frame.header_size) return error.CapacityException;
        var writer = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
        const header = frame.Header{ .window_size = frame.window_size_max };
        try header.write(&writer);
        state.stage.len += writer.end;
        state.adler = checksum.Adler32.bind(state.provider, {});
    }

    pub fn epilogue(state: anytype) Exception!void {
        if (state.stage.room() < frame.trailer_size) return error.CapacityException;
        var writer = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
        const trailer = frame.Trailer{ .adler32 = state.adler.final({}) };
        try trailer.write(&writer);
        state.stage.len += writer.end;
    }

    pub fn update(state: anytype, input: []const u8) void {
        state.adler.update(input);
    }
};

const Encoder = deflate_steps.Encoder(ZlibWrap);

pub fn encodeStorage() usize {
    return Encoder.storage();
}

pub fn encodeServed(provider: transform.Provider) bool {
    return deflate_seam.encodeServed(provider) and checksum.Adler32.served(provider);
}

pub fn encodeInit(open: Open) Exception!*Encoder {
    return Encoder.init(open);
}

pub fn encodeStep(state: *Encoder, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    return Encoder.step(state, input, output, end_of_input);
}

pub fn encodeDestroy(state: *Encoder) void {
    Encoder.destroy(state);
}

pub const Encode = struct {
    pub const State = Encoder;
    pub const storage = encodeStorage;
    pub const init = encodeInit;
    pub const step = encodeStep;
    pub const destroy = encodeDestroy;
    pub const served = encodeServed;
};

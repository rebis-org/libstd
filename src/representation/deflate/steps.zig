const std = @import("std");

const checksum = @import("substrate").primitive.checksum;

const transform = @import("../transform.zig");
const framed = @import("framed.zig");
const onprem = @import("onprem.zig");
const deflate_seam = @import("seam.zig");

const Exception = transform.Exception;
const Open = transform.Open;
const StepResult = transform.StepResult;
const carveHistory = transform.carveHistory;
const encodeFailed = transform.encodeFailed;
const framingFailed = transform.framingFailed;
const pending_cap = framed.pending_cap;
const pumpInflated = framed.pumpInflated;
const restageInflated = framed.restageInflated;
const deflate_encode_options: onprem.Options = onprem.default_options;

pub const Decoder = struct {
    inflater: deflate_seam.Decode,
    provider: deflate_seam.Provider,
    history: []u8 = &.{},
    pending: [pending_cap]u8,
    pending_len: usize = 0,
    started: bool = false,
    budgets: transform.Budgets,

    fn restage(self: *Decoder, input: []const u8, result: *StepResult) Exception!void {
        return restageInflated(&self.inflater, self.pending[0..], &self.pending_len, input, result);
    }
};

pub fn decodeStorage() usize {
    return transform.stateSize(Decoder) + onprem.history_size;
}

pub fn decodeServed(provider: transform.Provider) bool {
    return deflate_seam.decodeServed(provider);
}

pub fn decodeInit(open: Open) error{ CapacityException, UnsupportedException }!*Decoder {
    const carved = try carveHistory(Decoder, open.storage, onprem.history_size);
    const state = carved.state;
    const history = carved.history;
    state.* = .{
        .inflater = undefined,
        .provider = open.provider,
        .history = history,
        .pending = undefined,
        .budgets = open.budgets,
    };
    try deflate_seam.initDecodeEmptyInPlace(&state.inflater, open.provider, history);
    return state;
}

fn decodeDestroy(state: *Decoder) void {
    deflate_seam.deinitDecode(&state.inflater);
}

fn noteDecoded(state: *Decoder, slice: []const u8) void {
    _ = state;
    _ = slice;
}

pub fn decodeStep(state: *Decoder, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    if (framed.stageInput(state, Decoder.restage, input, &result)) |terminal| return terminal;
    if (!state.started) {
        state.inflater.initSliceBoundInPlace(state.provider, state.pending[0..state.pending_len], state.history) catch |exception| return framingFailed(&result, 0, exception);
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

pub const Decode = struct {
    pub const State = Decoder;
    pub const storage = decodeStorage;
    pub const init = decodeInit;
    pub const step = decodeStep;
    pub const destroy = decodeDestroy;
    pub const served = decodeServed;
};

pub const encode_pending_len: usize = framed.pending_cap + 32768;

pub const Raw = struct {
    pub fn prologue(state: anytype) Exception!void {
        _ = state;
    }

    pub fn epilogue(state: anytype) Exception!void {
        _ = state;
    }

    pub fn update(state: anytype, input: []const u8) void {
        _ = state;
        _ = input;
    }
};

pub fn Encoder(comptime Wrap: type) type {
    return struct {
        const Self = @This();
        compressor: deflate_seam.Compress,
        provider: deflate_seam.Provider,
        history: []u8 = &.{},
        downstream: std.Io.Writer,
        stage: transform.stage.Stage(encode_pending_len),
        header_written: bool = false,
        finished: bool = false,
        hasher: checksum.Crc32,
        adler: checksum.Adler32,
        size: u64 = 0,
        budgets: transform.Budgets,

        pub fn storage() usize {
            return transform.stateSize(Self) + onprem.history_size;
        }

        pub fn init(open: Open) Exception!*Self {
            const carved = try carveHistory(Self, open.storage, onprem.history_size);
            const state = carved.state;
            const history = carved.history;
            state.* = .{
                .compressor = undefined,
                .provider = open.provider,
                .history = history,
                .stage = .{},
                .downstream = undefined,
                .hasher = undefined,
                .adler = undefined,
                .budgets = open.budgets,
            };
            state.downstream = std.Io.Writer.fixed(&state.stage.buf);
            state.compressor = try deflate_seam.initCompress(open.provider, &state.downstream, history, deflate_encode_options);
            return state;
        }

        pub fn destroy(state: *Self) void {
            state.compressor.deinit();
        }

        pub fn step(state: *Self, input: []const u8, output: []u8, end_of_input: bool) StepResult {
            var result = StepResult{};
            state.stage.drain(output, &result);
            if (!state.header_written) {
                Wrap.prologue(state) catch |exception| {
                    return encodeFailed(&result, exception);
                };
                state.header_written = true;
                state.stage.drain(output, &result);
            }
            if (input.len > 0) {
                if (!state.finished) {
                    const needed = onprem.encodedSizeBound(input.len);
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
                    Wrap.update(state, input);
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
                Wrap.epilogue(state) catch |exception| {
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
    };
}

const EncoderRaw = Encoder(Raw);

pub fn encodeStorage() usize {
    return EncoderRaw.storage();
}

pub fn encodeServed(provider: transform.Provider) bool {
    return deflate_seam.encodeServed(provider);
}

pub fn encodeInit(open: Open) Exception!*EncoderRaw {
    return EncoderRaw.init(open);
}

pub fn encodeStep(state: *EncoderRaw, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    return EncoderRaw.step(state, input, output, end_of_input);
}

pub fn encodeDestroy(state: *EncoderRaw) void {
    EncoderRaw.destroy(state);
}

pub const Encode = struct {
    pub const State = EncoderRaw;
    pub const storage = encodeStorage;
    pub const init = encodeInit;
    pub const step = encodeStep;
    pub const destroy = encodeDestroy;
    pub const served = encodeServed;
};

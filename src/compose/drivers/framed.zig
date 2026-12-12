const std = @import("std");

const exception_prim = @import("../../common/primitive/exception.zig");
const deflate_seam = @import("../../representation/leaf/deflate/seam.zig");
const composition = @import("../composition.zig");
const sessions = @import("../sessions.zig");
const stage = @import("../stage.zig");

const Exception = exception_prim.Exception;
const StepResult = sessions.StepResult;
const framingFailed = sessions.framingFailed;

pub const Boundary = union(enum) {
    streaming,
    draining,
    ended: usize,
};

pub fn finish(inflater: *deflate_seam.Decode) Boundary {
    if (!inflater.atEnd()) return .streaming;
    const reader = inflater.readerPtr();
    if (reader.seek < reader.end) return .draining;
    const consumed_bits = inflater.inputBitsConsumed();
    return .{ .ended = (consumed_bits + 7) / 8 };
}

pub const pending_cap: usize = 131072;

pub fn restageInflated(inflater: *deflate_seam.Decode, pending: []u8, pending_len: *usize, input: []const u8, result: *StepResult) Exception!void {
    const consumed = inflater.streamPosition();
    const floor = inflater.inputBitsConsumed() / 8;
    try stage.compactPending(pending, pending_len, floor);
    try stage.appendStaged(pending, pending_len, input, result);
    inflater.restage(pending[0..pending_len.*], consumed - floor);
}

pub fn pumpInflated(
    state: anytype,
    result: *StepResult,
    output: []u8,
    input_len: usize,
    end_of_input: bool,
    comptime note: fn (@TypeOf(state), []const u8) void,
) ?StepResult {
    var sink = std.Io.Writer.fixed(output[result.produced..]);
    const limit = composition.limitFor(output.len - result.produced);
    const emitted = state.inflater.streamTo(&sink, limit) catch |err| {
        const partial = sink.end;
        if (partial > 0) {
            result.produced += partial;
            note(state, output[result.produced - partial ..][0..partial]);
            state.budgets.addWork(partial) catch |exception| {
                return framingFailed(result, input_len, exception);
            };
            state.budgets.addDecoded(partial) catch |exception| {
                return framingFailed(result, input_len, exception);
            };
        }
        if (err == error.EndOfStream and state.inflater.atEnd()) return null;
        if (err == error.ReadFailed and !state.inflater.isFailed() and !end_of_input) {
            state.inflater.clearFailure();
            result.consumed = input_len;
            result.status = .open;
            return result.*;
        }
        return framingFailed(result, input_len, state.inflater.failureHint() orelse error.DataException);
    };
    result.produced += emitted;
    note(state, output[result.produced - emitted ..][0..emitted]);
    state.budgets.addWork(emitted) catch |exception| {
        return framingFailed(result, input_len, exception);
    };
    state.budgets.addDecoded(emitted) catch |exception| {
        return framingFailed(result, input_len, exception);
    };
    return null;
}

pub fn stageInput(
    state: anytype,
    comptime restage: fn (@TypeOf(state), []const u8, *StepResult) Exception!void,
    input: []const u8,
    result: *StepResult,
) ?StepResult {
    restage(state, input, result) catch |exception| {
        return framingFailed(result, 0, exception);
    };
    state.budgets.addEncoded(input.len) catch |exception| {
        return framingFailed(result, 0, exception);
    };
    state.budgets.addWork(input.len) catch |exception| {
        return framingFailed(result, 0, exception);
    };
    return null;
}

const std = @import("std");

const tar = @import("../../representation/grammar/tar/onprem.zig");
const sessions = @import("../sessions.zig");
const Exception = @import("../../common/primitive/exception.zig").Exception;

const StepResult = sessions.StepResult;
const framingFailed = sessions.framingFailed;
const stateSize = sessions.stateSize;

const TarEncodePhase = enum { header, data, pad, trailer, done };

pub const TarEncode = struct {
    phase: TarEncodePhase = .header,
    hold: [512]u8 = undefined,
    hold_len: usize = 0,
    entry_size: u64 = 0,
    data_remaining: u64 = 0,
    pad_len: usize = 0,
    trailer_remaining: usize = 0,
    budgets: sessions.Budgets,
};

pub fn tarEncodeStorage() usize {
    return stateSize(TarEncode);
}

pub fn tarEncodeInit(storage: []u8, budgets: sessions.Budgets, provider: sessions.Provider) error{CapacityException}!*TarEncode {
    _ = provider;
    if (storage.len < stateSize(TarEncode)) return error.CapacityException;
    const state: *TarEncode = @ptrCast(@alignCast(storage.ptr));
    state.* = .{ .budgets = budgets };
    return state;
}

const tar_encode_pair = sessions.Pair(.{ .state = TarEncode, .storage = tarEncodeStorage, .init = tarEncodeInit, .step = tarEncodeStep });
pub const tarEncodeSession = tar_encode_pair.session;
pub const tarEncodeDriver = tar_encode_pair.driver;

fn failStep(state: *TarEncode, result: *StepResult, in_off: usize, out_off: usize, exception: Exception) StepResult {
    result.consumed = in_off;
    result.produced = out_off;
    state.budgets.addDecoded(in_off) catch return framingFailed(result, in_off, error.ResourceException);
    state.budgets.addEncoded(out_off) catch return framingFailed(result, in_off, error.ResourceException);
    const work = std.math.add(usize, in_off, out_off) catch return framingFailed(result, in_off, error.ResourceException);
    state.budgets.addWork(work) catch return framingFailed(result, in_off, error.ResourceException);
    return framingFailed(result, in_off, exception);
}

pub fn tarEncodeStep(state: *TarEncode, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    var in_off: usize = 0;
    var out_off: usize = 0;
    while (true) {
        switch (state.phase) {
            .header => {
                if (in_off >= input.len) {
                    if (end_of_input and state.hold_len == 0) {
                        state.phase = .trailer;
                        state.trailer_remaining = 1024;
                        continue;
                    }
                    if (end_of_input) return failStep(state, &result, in_off, out_off, error.DataException);
                    break;
                }
                if (state.hold_len == 0 and input.len - in_off >= 512 and output.len - out_off >= 512) {
                    @memcpy(output[out_off..][0..512], input[in_off..][0..512]);
                    in_off += 512;
                    out_off += 512;
                    const size = tar.parseHeaderDataSize(output[out_off - 512 ..][0..512]) catch |exception| {
                        return failStep(state, &result, in_off, out_off, exception);
                    };
                    state.entry_size = size;
                    state.data_remaining = size;
                    state.phase = .data;
                    continue;
                }
                const take = @min(512 - state.hold_len, input.len - in_off);
                @memcpy(state.hold[state.hold_len..][0..take], input[in_off..][0..take]);
                state.hold_len += take;
                in_off += take;
                if (state.hold_len == 512) {
                    if (output.len - out_off < 512) {
                        result.status = .open;
                        break;
                    }
                    @memcpy(output[out_off..][0..512], &state.hold);
                    out_off += 512;
                    const size = tar.parseHeaderDataSize(&state.hold) catch |exception| {
                        return failStep(state, &result, in_off, out_off, exception);
                    };
                    state.hold_len = 0;
                    state.entry_size = size;
                    state.data_remaining = size;
                    state.phase = .data;
                }
            },
            .data => {
                if (state.data_remaining == 0) {
                    state.pad_len = @intCast((512 - (state.entry_size % 512)) % 512);
                    state.phase = .pad;
                    continue;
                }
                if (in_off >= input.len) {
                    if (end_of_input) return failStep(state, &result, in_off, out_off, error.DataException);
                    break;
                }
                const want: usize = @intCast(@min(state.data_remaining, std.math.maxInt(u32)));
                const take = @min(want, @min(input.len - in_off, output.len - out_off));
                if (take == 0) break;
                @memcpy(output[out_off..][0..take], input[in_off..][0..take]);
                in_off += take;
                out_off += take;
                state.data_remaining -= take;
            },
            .pad => {
                if (state.pad_len == 0) {
                    state.phase = .header;
                    continue;
                }
                if (output.len - out_off == 0) break;
                const take = @min(state.pad_len, output.len - out_off);
                @memset(output[out_off..][0..take], 0);
                out_off += take;
                state.pad_len -= take;
                if (state.pad_len == 0) {
                    state.phase = .header;
                    continue;
                }
            },
            .trailer => {
                if (state.trailer_remaining == 0) {
                    state.phase = .done;
                    result.status = .done;
                    break;
                }
                if (output.len - out_off == 0) break;
                const take = @min(state.trailer_remaining, output.len - out_off);
                @memset(output[out_off..][0..take], 0);
                out_off += take;
                state.trailer_remaining -= take;
                if (state.trailer_remaining == 0) {
                    state.phase = .done;
                    result.status = .done;
                }
            },
            .done => {
                if (in_off < input.len) return failStep(state, &result, in_off, out_off, error.DataException);
                result.status = .done;
                break;
            },
        }
    }
    result.consumed = in_off;
    result.produced = out_off;
    state.budgets.addDecoded(in_off) catch |exception| {
        return framingFailed(&result, in_off, exception);
    };
    state.budgets.addEncoded(out_off) catch |exception| {
        return framingFailed(&result, in_off, exception);
    };
    const work = std.math.add(usize, in_off, out_off) catch return framingFailed(&result, in_off, error.ResourceException);
    state.budgets.addWork(work) catch |exception| {
        return framingFailed(&result, in_off, exception);
    };
    return result;
}

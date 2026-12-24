const transform = @import("../transform.zig");
const onprem = @import("onprem.zig");

const Open = transform.Open;
const StepResult = transform.StepResult;
const framingFailed = transform.framingFailed;
const stage = transform.stage;

const in_staging_len: usize = 4 << 20;
const out_staging_len: usize = 1 << 20;

pub const Decoder = struct {
    inc: onprem.Incremental,
    pending: []u8 = &.{},
    pending_len: usize = 0,
    pending_read: usize = 0,
    out: []u8 = &.{},
    out_read: usize = 0,
    finishing: bool = false,
    budgets: transform.Budgets,
};

pub fn decodeStorage() usize {
    return transform.stateSize(Decoder) + onprem.incrementalWorkspaceSize(.{}) + in_staging_len + out_staging_len;
}

pub fn decodeServed(provider: transform.Provider) bool {
    return provider == .onprem;
}

pub fn decodeInit(open: Open) error{ CapacityException, UnsupportedException }!*Decoder {
    const size = transform.stateSize(Decoder);
    const ws = onprem.incrementalWorkspaceSize(.{});
    if (open.storage.len < size + ws + in_staging_len + out_staging_len) return error.CapacityException;
    const state: *Decoder = @ptrCast(@alignCast(open.storage.ptr));
    const workspace = open.storage[size..][0..ws];
    state.* = .{
        .inc = onprem.incrementalInit(workspace, .{}) catch return error.CapacityException,
        .pending = open.storage[size + ws ..][0..in_staging_len],
        .out = open.storage[size + ws + in_staging_len ..][0..out_staging_len],
        .budgets = open.budgets,
    };
    return state;
}

pub fn decodeStep(state: *Decoder, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    stage.compactPending(state.pending[0..], &state.pending_len, state.pending_read) catch |exception| {
        return framingFailed(&result, 0, exception);
    };
    state.pending_read = 0;
    var accepted: usize = 0;
    while (accepted < input.len and state.pending_len < state.pending.len) {
        state.pending[state.pending_len] = input[accepted];
        state.pending_len += 1;
        accepted += 1;
    }
    result.consumed = accepted;
    const stream_end = end_of_input and accepted == input.len;
    while (true) {
        const res = state.inc.run(state.pending[state.pending_read..state.pending_len], state.out[state.out_read..], stream_end) catch |exception| {
            return framingFailed(&result, accepted, exception);
        };
        state.pending_read += res.consumed;
        state.out_read += res.produced;
        state.budgets.addEncoded(res.consumed) catch |exception| {
            return framingFailed(&result, accepted, exception);
        };
        state.budgets.addWork(res.consumed) catch |exception| {
            return framingFailed(&result, accepted, exception);
        };
        const take = @min(state.out_read, output.len - result.produced);
        if (take > 0) {
            @memcpy(output[result.produced..][0..take], state.out[0..take]);
            result.produced += take;
            state.out_read -= take;
            if (state.out_read > 0) @memmove(state.out[0..state.out_read], state.out[take .. take + state.out_read]);
            state.budgets.addWork(take) catch |exception| {
                return framingFailed(&result, accepted, exception);
            };
            state.budgets.addDecoded(take) catch |exception| {
                return framingFailed(&result, accepted, exception);
            };
        }
        if (res.status == .done) state.finishing = true;
        if (state.finishing and state.out_read == 0) {
            result.status = .done;
            return result;
        }
        if (state.out_read > 0) return result;
        if (accepted < input.len) return result;
        if (res.consumed == 0 and res.produced == 0) return result;
    }
}

pub const Decode = struct {
    pub const State = Decoder;
    pub const storage = decodeStorage;
    pub const init = decodeInit;
    pub const step = decodeStep;
    pub const served = decodeServed;
};

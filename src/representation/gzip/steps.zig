const std = @import("std");

const checksum = @import("substrate").primitive.checksum;

const framed = @import("../deflate/framed.zig");
const deflate_seam = @import("../deflate/seam.zig");
const deflate_steps = @import("../deflate/steps.zig");
const transform = @import("../transform.zig");
const frame = @import("frame.zig");
const gzip = @import("onprem.zig");

const pending_cap = framed.pending_cap;
const pumpInflated = framed.pumpInflated;
const Exception = transform.Exception;
const Open = transform.Open;
const StepResult = transform.StepResult;
const carveHistory = transform.carveHistory;
const framingFailed = transform.framingFailed;
const stage = transform.stage;

pub const Phase = enum { header, deflate, trailer };

pub const Decoder = struct {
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
    budgets: transform.Budgets,

    fn nextByte(self: *Decoder) ?u8 {
        if (self.frame_pos >= self.pending_len) return null;
        const byte = self.pending[self.frame_pos];
        self.frame_pos += 1;
        return byte;
    }

    fn restage(self: *Decoder, input: []const u8, result: *StepResult) Exception!void {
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

pub fn decodeStorage() usize {
    return transform.stateSize(Decoder) + gzip.deflate_history_size;
}

pub fn decodeServed(provider: transform.Provider) bool {
    return deflate_seam.decodeServed(provider) and checksum.Crc32.served(provider);
}

pub fn decodeInit(open: Open) error{ CapacityException, UnsupportedException }!*Decoder {
    const carved = try carveHistory(Decoder, open.storage, gzip.deflate_history_size);
    const state = carved.state;
    const history = carved.history;
    state.* = .{
        .inflater = undefined,
        .provider = open.provider,
        .history = history,
        .pending = undefined,
        .scanner = gzip.HeaderScanner.init(),
        .member_crc = checksum.Crc32.bind(open.provider, {}),
        .trailer = undefined,
        .budgets = open.budgets,
    };
    try deflate_seam.initDecodeEmptyInPlace(&state.inflater, open.provider, history);
    return state;
}

fn decodeDestroy(state: *Decoder) void {
    deflate_seam.deinitDecode(&state.inflater);
}

fn enterDeflate(state: *Decoder) error{ UnsupportedException, CapacityException, ResourceException }!void {
    deflate_seam.deinitDecode(&state.inflater);
    try state.inflater.initSliceBoundInPlace(state.provider, state.pending[0..state.pending_len], state.history);
    state.inflater.setFramePos(state.frame_pos);
    state.phase = .deflate;
}

fn noteDecoded(state: *Decoder, slice: []const u8) void {
    state.member_crc.update(slice);
    state.member_size += slice.len;
}

pub fn decodeStep(state: *Decoder, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    if (framed.stageInput(state, Decoder.restage, input, &result)) |terminal| return terminal;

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
            if (pumpInflated(state, &result, output, input.len, end_of_input, noteDecoded)) |terminal| return terminal;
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

pub const Decode = struct {
    pub const State = Decoder;
    pub const storage = decodeStorage;
    pub const init = decodeInit;
    pub const step = decodeStep;
    pub const destroy = decodeDestroy;
    pub const served = decodeServed;
};

const GzipWrap = struct {
    pub fn prologue(state: anytype) Exception!void {
        if (state.stage.room() < frame.fixed_header_size) return error.CapacityException;
        var writer = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
        try frame.HeaderLayout.init(.{}).write(&writer);
        state.stage.len += writer.end;
        state.hasher = checksum.Crc32.bind(state.provider, {});
    }

    pub fn epilogue(state: anytype) Exception!void {
        if (state.stage.room() < frame.trailer_size) return error.CapacityException;
        var writer = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
        try frame.writeTrailer(&writer, state.hasher.final({}), state.size);
        state.stage.len += writer.end;
    }

    pub fn update(state: anytype, input: []const u8) void {
        state.hasher.update(input);
    }
};

const Encoder = deflate_steps.Encoder(GzipWrap);

pub fn encodeStorage() usize {
    return Encoder.storage();
}

pub fn encodeServed(provider: transform.Provider) bool {
    return deflate_seam.encodeServed(provider) and checksum.Crc32.served(provider);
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

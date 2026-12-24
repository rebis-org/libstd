const std = @import("std");

const checksum = @import("substrate").primitive.checksum;

const framed = @import("../deflate/framed.zig");
const transform = @import("../transform.zig");
const lz4 = @import("onprem.zig");

const Exception = transform.Exception;
const Open = transform.Open;
const StepResult = transform.StepResult;
const encodeFailed = transform.encodeFailed;
const framingFailed = transform.framingFailed;
const stage = transform.stage;

pub const pending_len: usize = lz4.block_size_max + 64;
pub const magic_value: u32 = 0x184D2204;
pub const window_len: usize = 64 * 1024;
const Phase = enum { header, block_size, block_data, block_drain, block_checksum, content_checksum, done };

pub const Decoder = struct {
    phase: Phase = .header,
    stage: stage.Stage(pending_len) = .{},
    staging: []u8 = &.{},
    staging_read: usize = 0,
    staging_len: usize = 0,
    window: []u8 = &.{},
    window_len: usize = 0,
    flags: u8 = 0,
    max_block: usize = 0,
    block_is_stored: bool = false,
    block_remaining: usize = 0,
    content_size: ?u64 = null,
    content_hasher: checksum.XxHash32,
    block_checksum: u32 = 0,
    total: usize = 0,
    budgets: transform.Budgets,

    fn restage(self: *Decoder, input: []const u8, result: *StepResult) Exception!void {
        try self.stage.compact();
        try self.stage.append(input, result);
    }
};

pub fn decodeStorage() usize {
    return transform.stateSize(Decoder) + lz4.block_size_max + window_len;
}

pub fn decodeServed(provider: transform.Provider) bool {
    return provider == .onprem and checksum.XxHash32.served(provider);
}

pub fn decodeInit(open: Open) error{CapacityException}!*Decoder {
    const state_size = transform.stateSize(Decoder);
    if (open.storage.len < state_size + lz4.block_size_max + window_len) return error.CapacityException;
    const state: *Decoder = @ptrCast(@alignCast(open.storage.ptr));
    state.* = .{
        .staging = open.storage[state_size..][0..lz4.block_size_max],
        .window = open.storage[state_size + lz4.block_size_max ..][0..window_len],
        .content_hasher = checksum.XxHash32.init(0),
        .budgets = open.budgets,
    };
    return state;
}

fn decodeDestroy(state: *Decoder) void {
    _ = state;
}

pub fn decodeStep(state: *Decoder, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    if (framed.stageInput(state, Decoder.restage, input, &result)) |terminal| return terminal;
    var stalled = false;
    while (!stalled) {
        switch (state.phase) {
            .header => {
                const avail = state.stage.available();
                if (state.stage.need(7, end_of_input) != .enough) break;
                if (std.mem.readInt(u32, avail[0..4], .little) != magic_value) return framingFailed(&result, input.len, error.DataException);
                state.flags = avail[4];
                if ((state.flags & 0xC0) != 0x40) return framingFailed(&result, input.len, error.UnsupportedException);
                if (state.flags & 0x02 != 0) return framingFailed(&result, input.len, error.DataException);
                const bd = avail[5];
                if (bd & 0x8F != 0) return framingFailed(&result, input.len, error.DataException);
                const block_code = (bd >> 4) & 0x07;
                if (block_code < 4 or block_code > 7) return framingFailed(&result, input.len, error.DataException);
                state.max_block = @as(usize, 65536) << @intCast(2 * (@as(usize, block_code) - 4));
                var offset: usize = 6;
                if (state.flags & 0x08 != 0) {
                    if (state.stage.need(14, end_of_input) != .enough) break;
                    state.content_size = std.mem.readInt(u64, avail[6..14], .little);
                    offset = 14;
                }
                if (state.flags & 0x01 != 0) {
                    if (state.stage.need(offset + 4, end_of_input) != .enough) break;
                    offset += 4;
                }
                if (state.stage.need(offset + 1, end_of_input) != .enough) break;
                const stored_sum = avail[offset];
                const computed: u8 = @truncate(checksum.xxh32With(checksum.default_provider, avail[4..offset]) >> 8);
                if (stored_sum != computed) return framingFailed(&result, input.len, error.IntegrityException);
                state.stage.read += offset + 1;
                state.content_hasher = checksum.XxHash32.init(0);
                state.phase = .block_size;
            },
            .block_size => {
                const avail = state.stage.available();
                if (state.stage.need(4, end_of_input) != .enough) break;
                const field = std.mem.readInt(u32, avail[0..4], .little);
                state.stage.read += 4;
                if (field == 0) {
                    state.phase = .content_checksum;
                    continue;
                }
                state.block_is_stored = (field & 0x80000000) != 0;
                state.block_remaining = @intCast(field & ~@as(u32, 0x80000000));
                if (state.block_remaining > state.max_block) return framingFailed(&result, input.len, error.DataException);
                state.phase = .block_data;
            },
            .block_data => {
                const avail = state.stage.available();
                if (state.stage.need(state.block_remaining, end_of_input) != .enough) break;
                const block_data = avail[0..state.block_remaining];
                state.stage.read += state.block_remaining;
                if (state.flags & 0x10 != 0) {
                    state.block_checksum = checksum.xxh32With(checksum.default_provider, block_data);
                }
                const produced = if (state.block_is_stored) blk: {
                    @memcpy(state.staging[0..block_data.len], block_data);
                    break :blk block_data.len;
                } else lz4.decompressBlock(block_data, state.staging, state.window[0..state.window_len]) catch {
                    return framingFailed(&result, input.len, error.DataException);
                };
                state.content_hasher.update(state.staging[0..produced]);
                state.total = std.math.add(usize, state.total, produced) catch return framingFailed(&result, input.len, error.ResourceException);
                state.budgets.addDecoded(produced) catch |exception| return framingFailed(&result, input.len, exception);
                state.budgets.addWork(produced) catch |exception| return framingFailed(&result, input.len, exception);
                if (state.flags & 0x20 == 0) {
                    const produced_bytes = state.staging[0..produced];
                    if (produced_bytes.len >= window_len) {
                        @memcpy(state.window, produced_bytes[produced_bytes.len - window_len ..][0..window_len]);
                        state.window_len = window_len;
                    } else {
                        const keep = @min(state.window_len, window_len - produced_bytes.len);
                        std.mem.copyForwards(u8, state.window[0..keep], state.window[state.window_len - keep ..][0..keep]);
                        @memcpy(state.window[keep..][0..produced_bytes.len], produced_bytes);
                        state.window_len = keep + produced_bytes.len;
                    }
                }
                state.staging_len = produced;
                state.staging_read = 0;
                state.phase = .block_drain;
            },
            .block_drain => {
                const amount = @min(state.staging_len - state.staging_read, output.len - result.produced);
                if (amount > 0) {
                    @memcpy(output[result.produced..][0..amount], state.staging[state.staging_read..][0..amount]);
                    result.produced += amount;
                    state.staging_read += amount;
                }
                if (state.staging_read < state.staging_len) {
                    stalled = true;
                    continue;
                }
                state.staging_len = 0;
                state.phase = if (state.flags & 0x10 != 0) .block_checksum else .block_size;
            },
            .block_checksum => {
                const avail = state.stage.available();
                if (state.stage.need(4, end_of_input) != .enough) break;
                const stored_sum = std.mem.readInt(u32, avail[0..4], .little);
                if (stored_sum != state.block_checksum) return framingFailed(&result, input.len, error.IntegrityException);
                state.stage.read += 4;
                state.phase = .block_size;
            },
            .content_checksum => {
                if (state.flags & 0x04 == 0) {
                    if (state.content_size) |expected| {
                        if (expected != state.total) return framingFailed(&result, input.len, error.IntegrityException);
                    }
                    state.phase = .done;
                    continue;
                }
                const avail = state.stage.available();
                if (state.stage.need(4, end_of_input) != .enough) break;
                const stored_sum = std.mem.readInt(u32, avail[0..4], .little);
                if (stored_sum != state.content_hasher.final({})) return framingFailed(&result, input.len, error.IntegrityException);
                state.stage.read += 4;
                if (state.content_size) |expected| {
                    if (expected != state.total) return framingFailed(&result, input.len, error.IntegrityException);
                }
                state.phase = .done;
            },
            .done => {
                if (state.stage.read != state.stage.len) return framingFailed(&result, input.len, error.DataException);
                result.consumed = input.len;
                result.status = .done;
                return result;
            },
        }
    }
    result.consumed = input.len;
    if (end_of_input and !stalled and state.phase != .done) {
        return framingFailed(&result, input.len, error.DataException);
    }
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

pub const hash_words: usize = 1 << 12;

pub fn blockCompressBound(block_len: usize) usize {
    return block_len + (block_len / 255) + 16;
}

pub const Encoder = struct {
    stage: stage.Stage(pending_len) = .{},
    hash_table: []u32 = &.{},
    block_buffer: []u8 = &.{},
    content_hasher: checksum.XxHash32,
    finished: bool = false,
    budgets: transform.Budgets,
};

pub fn encodeStorage() usize {
    return transform.stateSize(Encoder) + lz4.encodeWorkspaceSize();
}

pub fn encodeServed(provider: transform.Provider) bool {
    return provider == .onprem and checksum.XxHash32.served(provider);
}

pub fn encodeInit(open: Open) error{CapacityException}!*Encoder {
    const state_size = transform.stateSize(Encoder);
    if (open.storage.len < state_size + lz4.encodeWorkspaceSize()) return error.CapacityException;
    const state: *Encoder = @ptrCast(@alignCast(open.storage.ptr));
    const workspace = open.storage[state_size..][0..lz4.encodeWorkspaceSize()];
    state.* = .{
        .hash_table = std.mem.bytesAsSlice(u32, @as([]align(4) u8, @alignCast(workspace[0 .. hash_words * 4]))),
        .block_buffer = workspace[hash_words * 4 ..],
        .content_hasher = checksum.XxHash32.init(0),
        .budgets = open.budgets,
    };
    var fixed = std.Io.Writer.fixed(&state.stage.buf);
    fixed.writeInt(u32, magic_value, .little) catch return error.CapacityException;
    const flags: u8 = 0x40 | 0x20 | 0x04;
    fixed.writeByte(flags) catch return error.CapacityException;
    fixed.writeByte(7 << 4) catch return error.CapacityException;
    state.content_hasher = checksum.XxHash32.init(0);
    var crc_state = checksum.XxHash32.init(0);
    crc_state.update(&.{ flags, 7 << 4 });
    fixed.writeByte(@truncate(crc_state.final({}) >> 8)) catch return error.CapacityException;
    state.stage.len = fixed.end;
    return state;
}

pub fn encodeStep(state: *Encoder, input: []const u8, output: []u8, end_of_input: bool) StepResult {
    var result = StepResult{};
    state.stage.drain(output, &result);
    if (state.finished and input.len > 0 and (state.stage.len == 0 or result.produced == 0))
        return encodeFailed(&result, error.DataException);
    if (input.len > 0 and !state.finished) {
        var rest = input;
        while (rest.len > 0) {
            const take = @min(rest.len, lz4.block_size_max);
            const chunk = rest[0..take];
            const bound = blockCompressBound(take);
            if (state.stage.room() < bound + 8) {
                if (result.consumed == 0 and result.produced == 0) {
                    result.required_capacity = bound + 8 - state.stage.room();
                    return encodeFailed(&result, error.CapacityException);
                }
                break;
            }
            const compressed_len = lz4.compressBlock(chunk, state.block_buffer, state.hash_table, 1);
            const compressed = state.block_buffer[0..compressed_len];
            const is_stored = compressed_len >= take;
            var fixed = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
            if (is_stored) {
                fixed.writeInt(u32, 0x80000000 | @as(u32, @intCast(take)), .little) catch return encodeFailed(&result, error.InternalException);
                fixed.writeAll(chunk) catch return encodeFailed(&result, error.InternalException);
            } else {
                fixed.writeInt(u32, @as(u32, @intCast(compressed_len)), .little) catch return encodeFailed(&result, error.InternalException);
                fixed.writeAll(compressed) catch return encodeFailed(&result, error.InternalException);
            }
            state.stage.len += fixed.end;
            state.content_hasher.update(chunk);
            state.budgets.addDecoded(take) catch |exception| return encodeFailed(&result, exception);
            state.budgets.addWork(take) catch |exception| return encodeFailed(&result, exception);
            result.consumed += take;
            rest = rest[take..];
        }
    }
    if (end_of_input and !state.finished) {
        if (state.stage.room() < 8) {
            result.required_capacity = 8 - state.stage.room();
            return encodeFailed(&result, error.CapacityException);
        }
        var fixed = std.Io.Writer.fixed(state.stage.buf[state.stage.len..]);
        fixed.writeInt(u32, 0, .little) catch return encodeFailed(&result, error.InternalException);
        fixed.writeInt(u32, state.content_hasher.final({}), .little) catch return encodeFailed(&result, error.InternalException);
        state.stage.len += fixed.end;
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

pub fn encodeDestroy(state: *Encoder) void {
    _ = state;
}

pub const Encode = struct {
    pub const State = Encoder;
    pub const storage = encodeStorage;
    pub const init = encodeInit;
    pub const step = encodeStep;
    pub const destroy = encodeDestroy;
    pub const served = encodeServed;
};

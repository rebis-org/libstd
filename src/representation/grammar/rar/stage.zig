const std = @import("std");

const exception = @import("../../../common/primitive/exception.zig");
const sink = @import("../../../common/sink.zig");
const filter = @import("filter.zig");
const window_mod = @import("window.zig");

const Exception = exception.Exception;
const Sink = sink.Sink;
const Window = window_mod.Window;

pub const Policy = struct {
    flush_threshold: usize,
    keep: usize,
    cap_at_filter: bool,
    growth_guard: usize = 0,
};

pub const Stage = struct {
    window: Window,
    filters: []filter.Pending,
    count: usize = 0,
    staged: []u8,
    scratch: []u8,
    policy: Policy,
    entry_start: usize = 0,
    flushed: usize = 0,
    limit: u64 = 0,
    stream: ?Sink = null,

    pub fn init(
        window_buffer: []u8,
        filters: []filter.Pending,
        filter_scratch: []u8,
        policy: Policy,
    ) Exception!Stage {
        if (filter_scratch.len < filter.scratch_max) return error.InternalException;
        const staged = filter_scratch[filter.scratch_max..];
        if (staged.len < window_buffer.len) return error.InternalException;
        return .{
            .window = Window.init(window_buffer),
            .filters = filters,
            .staged = staged,
            .scratch = filter_scratch[0..filter.scratch_max],
            .policy = policy,
        };
    }

    pub fn begin(self: *Stage, stream: ?Sink, limit: u64) void {
        self.entry_start = self.window.write_pos;
        self.flushed = 0;
        self.limit = limit;
        self.stream = stream;
        self.count = 0;
    }

    pub fn reset(self: *Stage) void {
        self.window.reset();
        self.entry_start = 0;
        self.flushed = 0;
        self.limit = 0;
        self.stream = null;
        self.count = 0;
    }

    pub inline fn putByte(self: *Stage, byte: u8) void {
        self.window.putByte(byte);
    }

    pub inline fn copyMatch(self: *Stage, distance: usize, length: usize) void {
        self.window.copyMatch(distance, length);
    }

    pub inline fn streaming(self: *const Stage) bool {
        return self.stream != null;
    }

    pub fn add(self: *Stage, start: u64, length: usize, spec: filter.Spec) Exception!void {
        if (self.count >= self.filters.len) return error.UnsupportedException;
        self.filters[self.count] = .{ .start = start, .length = length, .spec = spec };
        self.count += 1;
    }

    pub inline fn maybeFlush(self: *Stage) Exception!void {
        if (self.stream == null) return;
        const produced = self.window.write_pos - self.entry_start;
        if (produced - self.flushed > self.policy.flush_threshold) {
            try self.flush(self.policy.keep);
        }
    }

    fn flush(self: *Stage, keep: usize) Exception!void {
        const out = self.stream orelse return;
        const produced = self.window.write_pos - self.entry_start;
        const held = produced -| keep;
        var emit_upto: usize = @intCast(@min(@as(u64, held), self.limit));

        if (self.policy.cap_at_filter) {
            for (self.filters[0..self.count]) |pending| {
                if (pending.length == 0) continue;
                const start: usize = @intCast(pending.start);
                if (start >= self.flushed and start < emit_upto and start + pending.length > emit_upto) {
                    emit_upto = start;
                }
            }
        }

        if (emit_upto <= self.flushed) {
            if (self.policy.growth_guard != 0 and
                produced - self.flushed + self.policy.growth_guard >= self.window.buffer.len)
            {
                return error.UnsupportedException;
            }
            return;
        }

        const count = emit_upto - self.flushed;
        const back = produced - self.flushed;
        if (back > self.window.buffer.len) return error.DataException;
        try self.emit(out, self.flushed, count, back);
        self.flushed += count;
    }

    pub fn finish(self: *Stage, out: Sink, out_size: usize) Exception!void {
        const produced = self.window.write_pos - self.entry_start;
        if (self.stream != null) {
            try self.flush(0);
            return;
        }
        try self.emit(out, 0, out_size, produced);
    }

    fn emit(self: *Stage, out: Sink, span_start: usize, count: usize, back: usize) Exception!void {
        if (count == 0) return;
        const span_end = span_start + count;

        var touches = false;
        for (self.filters[0..self.count]) |pending| {
            if (pending.length == 0) continue;
            const start: usize = @intCast(pending.start);
            if (start < span_end and start + pending.length > span_start) {
                touches = true;
                break;
            }
        }
        if (!touches) {
            if (!self.window.emitTo(out, back, count)) return error.DataException;
            return;
        }

        if (count > self.staged.len) return error.InternalException;
        var staged = sink.BufferSink.init(self.staged[0..count]);
        if (!self.window.emitTo(staged.sink(), back, count)) return error.DataException;
        if (staged.overflowed) return error.DataException;

        for (self.filters[0..self.count]) |*pending| {
            if (pending.length == 0) continue;
            const start: usize = @intCast(pending.start);
            if (start + pending.length <= span_start or start >= span_end) continue;
            if (start < span_start or start + pending.length > span_end) return error.UnsupportedException;
            try filter.apply(pending, self.staged[start - span_start ..][0..pending.length], self.scratch);
            pending.length = 0;
        }
        out.write(self.staged[0..count]);
    }
};

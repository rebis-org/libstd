const std = @import("std");

const executor_prim = @import("executor.zig");

const Executor = executor_prim.Executor;
const Task = executor_prim.Task;
const status = executor_prim.status;

pub const max_lanes: u8 = 8;

pub const Unit = struct {
    ordinal: u32,
    input: []const u8,
    output: []u8,
    decoded_size: u64,
};

pub const Join = struct {
    context: *anyopaque,
    wait: *const fn (context: *anyopaque) callconv(.c) u32,
};

pub const Options = struct {
    lanes: u8 = 1,
    executor: ?Executor = null,
    join: ?Join = null,
};

pub const Lane = struct {
    scratch: []u8 = &.{},
    staging: []u8 = &.{},
};

pub fn Slot(comptime Source: type) type {
    return struct {
        const Self = @This();

        pub const State = enum { idle, running, done, failed };

        decoder: *Decoder(Source) = undefined,
        index: u8 = 0,
        unit: Unit = .{ .ordinal = 0, .input = &.{}, .output = &.{}, .decoded_size = 0 },
        produced: usize = 0,
        failure: ?Source.Exception = null,
        state: State = .idle,

        fn task(self: *Self) Task {
            return .{ .context = self, .invoke = invoke };
        }

        fn invoke(context: *anyopaque) callconv(.c) u32 {
            const self: *Self = @ptrCast(@alignCast(context));
            self.decoder.runLane(self);
            return status.ok;
        }
    };
}

pub fn Decoder(comptime Source: type) type {
    return struct {
        const Self = @This();
        const Exception = Source.Exception;

        source: Source,
        options: Options,
        lanes: [max_lanes]Lane,
        slots: [max_lanes]Slot(Source),
        submitted: u32 = 0,
        drain: u32 = 0,
        exhausted: bool = false,
        failure: ?Exception = null,

        comptime {
            if (!@hasDecl(Source, "Exception")) @compileError("a lane source declares its exception set.");
        }

        pub fn init(source: Source, options: Options, lanes: [max_lanes]Lane) Exception!Self {
            if (options.lanes == 0 or options.lanes > max_lanes) return error.CallException;
            if ((options.lanes > 1 or options.executor != null) and options.join == null) return error.UnsupportedException;
            var self: Self = .{ .source = source, .options = options, .lanes = lanes, .slots = undefined };
            for (&self.slots, 0..) |*slot, index| slot.* = .{ .index = @intCast(index) };
            return self;
        }

        pub fn next(self: *Self) Exception!?Unit {
            if (self.failure) |failure| return failure;
            if (self.drain == self.submitted) {
                try self.fill();
                if (self.drain == self.submitted) return null;
            }
            const lane: u32 = self.drain % @as(u32, self.options.lanes);
            const slot = &self.slots[lane];
            if (slot.failure) |failure| {
                self.failure = failure;
                return failure;
            }
            if (slot.state != .done) {
                self.failure = error.InternalException;
                return error.InternalException;
            }
            const unit = slot.unit;
            self.drain += 1;
            slot.state = .idle;
            return .{
                .ordinal = unit.ordinal,
                .input = unit.input,
                .output = unit.output[0..slot.produced],
                .decoded_size = unit.decoded_size,
            };
        }

        pub fn skip(self: *Self, bytes: u64) Exception!void {
            if (self.failure) |failure| return failure;
            if (self.drain != self.submitted) return error.CallException;
            if (!@hasDecl(Source, "skipUnits")) return error.UnsupportedException;
            const units = try self.source.skipUnits(bytes);
            self.submitted = std.math.add(u32, self.submitted, units) catch return error.ResourceException;
            self.drain = self.submitted;
        }

        fn fill(self: *Self) Exception!void {
            const submitted = self.fillWave();
            const joined = if (self.options.join) |join| join.wait(join.context) else status.ok;
            if (submitted) |_| {
                if (joined != status.ok) {
                    self.failure = error.InternalException;
                    return error.InternalException;
                }
            } else |err| {
                self.failure = err;
                return err;
            }
        }

        fn fillWave(self: *Self) Exception!void {
            while (self.submitted - self.drain < self.options.lanes and !self.exhausted) {
                const ordinal = self.submitted;
                const lane: u8 = @intCast(ordinal % @as(u32, self.options.lanes));
                const unit = (try self.source.nextUnit(ordinal, self.lanes[lane].staging)) orelse {
                    self.exhausted = true;
                    break;
                };
                const slot = &self.slots[lane];
                slot.* = .{
                    .decoder = self,
                    .index = lane,
                    .unit = .{
                        .ordinal = ordinal,
                        .input = unit.input,
                        .output = unit.output,
                        .decoded_size = unit.decoded_size,
                    },
                };
                slot.state = .running;
                if (self.options.executor) |executor| {
                    const code = executor.run(slot.task());
                    if (code != status.ok) {
                        slot.failure = statusException(Exception, code);
                        slot.state = .failed;
                    }
                } else {
                    self.runLane(slot);
                }
                self.submitted += 1;
            }
        }

        fn runLane(self: *Self, slot: *Slot(Source)) void {
            const produced = self.source.decode(slot.unit, self.lanes[slot.index].scratch) catch |err| {
                slot.failure = err;
                slot.state = .failed;
                return;
            };
            if (produced > slot.unit.output.len) {
                slot.failure = error.InternalException;
                slot.state = .failed;
                return;
            }
            slot.produced = produced;
            slot.state = .done;
        }
    };
}

fn statusException(comptime Exception: type, code: u32) Exception {
    return switch (code) {
        status.unsupported => error.UnsupportedException,
        status.resource_limit => error.ResourceException,
        else => error.InternalException,
    };
}

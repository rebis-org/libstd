const std = @import("std");

const seam = @import("seam");

const Exception = @import("../common/primitive/exception.zig").Exception;

pub const Provider = seam.Provider;

pub const StepStatus = enum { open, done, failed };

pub const StepResult = struct {
    consumed: usize = 0,
    produced: usize = 0,
    status: StepStatus = .open,
    committed: usize = 0,
    downstream: u32 = 0,
    exception: ?Exception = null,
    required_capacity: u64 = 0,
};

pub const Budgets = struct {
    encoded: u64 = 0,
    decoded: u64 = 0,
    work: u64 = 0,
    entries: u64 = 0,
    max_encoded: u64 = std.math.maxInt(u64),
    max_decoded: u64 = std.math.maxInt(u64),
    max_work: u64 = std.math.maxInt(u64),
    max_entries: u64 = std.math.maxInt(u64),

    fn charge(current: *u64, ceiling: u64, amount: usize) Exception!void {
        const next = std.math.add(u64, current.*, amount) catch return error.ResourceException;
        if (next > ceiling) return error.ResourceException;
        current.* = next;
    }

    pub fn addDecoded(self: *Budgets, amount: usize) Exception!void {
        try charge(&self.decoded, self.max_decoded, amount);
    }

    pub fn addEncoded(self: *Budgets, amount: usize) Exception!void {
        try charge(&self.encoded, self.max_encoded, amount);
    }

    pub fn addWork(self: *Budgets, amount: usize) Exception!void {
        try charge(&self.work, self.max_work, amount);
    }
};

pub const Ops = struct {
    step: *const fn (state: *anyopaque, input: []const u8, output: []u8, end_of_input: bool) StepResult,
    destroy: *const fn (state: *anyopaque) void,
};

pub const Session = struct {
    cookie: u64 = 0,
    state: *anyopaque,
    ops: *const Ops,
    alive: bool = true,
    failed: bool = false,
    storage_len: u64 = 0,
    failure_status: u32 = 0,
    failure_detail: u64 = 0,

    pub fn step(self: *Session, input: []const u8, output: []u8, end_of_input: bool) StepResult {
        if (!self.alive or self.failed) return .{ .status = .failed, .exception = error.CallException };
        return self.ops.step(self.state, input, output, end_of_input);
    }

    pub fn destroy(self: *Session) void {
        if (!self.alive) return;
        self.ops.destroy(self.state);
        self.alive = false;
    }
};

pub const Driver = struct {
    storage: *const fn () usize,
    session: *const fn ([]u8, Budgets, Provider) Exception!Session,
};

pub fn onpremOnly(provider: Provider) bool {
    return provider == .onprem;
}

pub fn stateSize(comptime T: type) usize {
    return std.mem.alignForward(usize, @sizeOf(T), 16);
}

pub fn carveHistory(comptime T: type, storage: []u8, comptime history_len: usize) error{CapacityException}!struct { state: *T, history: []u8 } {
    const size = stateSize(T);
    if (storage.len < size + history_len) return error.CapacityException;
    return .{
        .state = @ptrCast(@alignCast(storage.ptr)),
        .history = storage[size..][0..history_len],
    };
}

fn OpsOf(
    comptime DriverState: type,
    comptime step: fn (*DriverState, []const u8, []u8, bool) StepResult,
    comptime destroy: fn (*DriverState) void,
) Ops {
    return .{
        .step = struct {
            fn call(state: *anyopaque, input: []const u8, output: []u8, end_of_input: bool) StepResult {
                return step(@ptrCast(@alignCast(state)), input, output, end_of_input);
            }
        }.call,
        .destroy = struct {
            fn call(state: *anyopaque) void {
                destroy(@ptrCast(@alignCast(state)));
            }
        }.call,
    };
}

fn noopDestroy(comptime DriverState: type) fn (*DriverState) void {
    return struct {
        fn destroy(state: *DriverState) void {
            _ = state;
        }
    }.destroy;
}

pub fn Pair(comptime args: anytype) type {
    const DriverState = args.state;
    const destroy = if (@hasField(@TypeOf(args), "destroy")) args.destroy else noopDestroy(DriverState);
    const ops = OpsOf(DriverState, args.step, destroy);
    const init_return = @typeInfo(@TypeOf(args.init)).@"fn".return_type.?;
    const InitError = @typeInfo(init_return).error_union.error_set;
    return struct {
        pub const storage = args.storage;
        pub const init = args.init;
        pub const session = struct {
            fn open(storage_bytes: []u8, budgets: Budgets, provider: Provider) InitError!Session {
                const state = try @call(.auto, args.init, .{ storage_bytes, budgets, provider });
                return .{ .state = state, .ops = &ops };
            }
        }.open;
        pub const driver: Driver = .{ .storage = args.storage, .session = session };
    };
}

pub fn framingFailed(result: *StepResult, consumed: usize, exception: Exception) StepResult {
    result.consumed = consumed;
    result.status = .failed;
    result.exception = exception;
    return result.*;
}

pub fn encodeFailed(result: *StepResult, exception: Exception) StepResult {
    result.status = .failed;
    result.exception = exception;
    return result.*;
}

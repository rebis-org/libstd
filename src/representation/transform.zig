const std = @import("std");

const seam = @import("seam");
const exception_prim = @import("substrate").primitive.exception;
const measurement = @import("substrate").primitive.measurement;

pub const Provider = seam.Provider;
pub const Exception = exception_prim.Exception;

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
    max_encoded: u64 = std.math.maxInt(u64),
    max_decoded: u64 = std.math.maxInt(u64),
    max_work: u64 = std.math.maxInt(u64),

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

pub const Open = struct {
    storage: []u8,
    budgets: Budgets,
    provider: Provider,
};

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

pub const stage = struct {
    pub fn compactPending(pending: []u8, len: *usize, floor: usize) Exception!void {
        if (floor > len.*) return error.InternalException;
        if (floor > 0) {
            @memmove(pending[0 .. len.* - floor], pending[floor..len.*]);
            len.* -= floor;
        }
    }

    pub fn compactWindow(pending: []u8, len: *usize, read: *usize, floor: usize) Exception!void {
        try compactPending(pending, len, floor);
        read.* -|= floor;
    }

    pub fn appendBytes(pending: []u8, len: *usize, input: []const u8, result: *StepResult) Exception!void {
        if (input.len > pending.len - len.*) {
            result.required_capacity = input.len - (pending.len - len.*);
            return error.CapacityException;
        }
        @memcpy(pending[len.*..][0..input.len], input);
        len.* += input.len;
    }

    pub fn drainBytes(pending: []u8, len: *usize, read: *usize, output: []u8, result: *StepResult) void {
        const available = pending[read.*..len.*];
        const amount = @min(available.len, output.len - result.produced);
        if (amount == 0) return;
        @memcpy(output[result.produced..][0..amount], available[0..amount]);
        result.produced += amount;
        read.* += amount;
        if (read.* == len.*) {
            len.* = 0;
            read.* = 0;
        }
    }

    pub const Need = enum { enough, stall, truncated };

    pub fn Stage(comptime cap: usize) type {
        return struct {
            const Self = @This();

            buf: [cap]u8 = undefined,
            len: usize = 0,
            read: usize = 0,

            pub fn room(self: *const Self) usize {
                return self.buf.len - self.len;
            }

            pub fn available(self: *const Self) []const u8 {
                return self.buf[self.read..self.len];
            }

            pub fn compact(self: *Self) Exception!void {
                try compactWindow(self.buf[0..], &self.len, &self.read, self.read);
            }

            pub fn append(self: *Self, input: []const u8, result: *StepResult) Exception!void {
                try appendBytes(self.buf[0..], &self.len, input, result);
            }

            pub fn drain(self: *Self, output: []u8, result: *StepResult) void {
                drainBytes(self.buf[0..], &self.len, &self.read, output, result);
            }

            pub fn need(self: *const Self, n: usize, end_of_input: bool) Need {
                if (self.len - self.read >= n) return .enough;
                return if (end_of_input) .truncated else .stall;
            }
        };
    }
};

pub const Direction = enum { encode, decode };

pub const Stepped = struct {
    storage: *const fn () usize,
    init: *const fn (open: Open) Exception!*anyopaque,
    step: *const fn (state: *anyopaque, input: []const u8, output: []u8, end_of_input: bool) StepResult,
    destroy: *const fn (state: *anyopaque) void,
    served: *const fn (provider: Provider) bool,
};

pub fn StepperOf(comptime Decl: type) type {
    const StepState = Decl.State;
    return struct {
        pub const State = StepState;
        pub const storage = Decl.storage;
        pub const served = Decl.served;

        pub fn init(open: Open) Exception!*State {
            return Decl.init(open);
        }

        pub fn step(state: *State, input: []const u8, output: []u8, end_of_input: bool) StepResult {
            return Decl.step(state, input, output, end_of_input);
        }

        pub fn destroy(state: *State) void {
            if (comptime @hasDecl(Decl, "destroy")) Decl.destroy(state);
        }

        pub const erased: Stepped = .{
            .storage = Decl.storage,
            .init = erasedInit,
            .step = erasedStep,
            .destroy = erasedDestroy,
            .served = Decl.served,
        };

        fn erasedInit(open: Open) Exception!*anyopaque {
            return @ptrCast(try Decl.init(open));
        }

        fn erasedStep(raw: *anyopaque, input: []const u8, output: []u8, end_of_input: bool) StepResult {
            return Decl.step(@ptrCast(@alignCast(raw)), input, output, end_of_input);
        }

        fn erasedDestroy(raw: *anyopaque) void {
            if (comptime @hasDecl(Decl, "destroy")) Decl.destroy(@ptrCast(@alignCast(raw)));
        }
    };
}

fn declaredStepper(comptime spec: anytype, comptime direction: Direction) ?type {
    return switch (direction) {
        .encode => spec.EncodeStepped,
        .decode => spec.DecodeStepped,
    };
}

pub fn CodecSpec(comptime Options: type) type {
    return struct {
        Options: type,
        name: []const u8,
        decode_only: bool = false,
        encode: ?*const fn (input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize = null,
        encode_stream: ?*const fn (input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void = null,
        encode_reader: ?*const fn (source: *std.Io.Reader, output: *std.Io.Writer, scratch: []u8, options: Options) Exception!void = null,
        required_size: ?*const fn (input: []const u8, scratch: []u8, options: Options) Exception!usize = null,
        encoded_size_bound: ?*const fn (input_len: usize, options: Options) usize = null,
        decode: ?*const fn (input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize = null,
        decode_in_place: ?*const fn (input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize = null,
        decode_stream: ?*const fn (input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void = null,
        decoded_size: ?*const fn (input: []const u8, scratch: []u8, options: Options) Exception!usize = null,
        frame_content_size: ?*const fn (input: []const u8, options: Options) Exception!?u64 = null,
        decode_workspace_size: *const fn (options: Options) usize,
        encode_workspace_size: ?*const fn (options: Options) usize = null,
        decode_workspace_size_for: ?*const fn (input: []const u8, options: Options) usize = null,
        encode_workspace_size_for: ?*const fn (input_len: usize, options: Options) usize = null,
        EncodeStepped: ?type = null,
        DecodeStepped: ?type = null,
    };
}

pub fn Engine(comptime spec: anytype) type {
    const CodecOptions = spec.Options;
    if (comptime !spec.decode_only) {
        if (comptime spec.encode == null and spec.encode_stream == null and spec.encode_reader == null) @compileError("the codec specification " ++ spec.name ++ " has no encode verb");
        if (comptime spec.required_size == null and spec.encode_stream == null and spec.encode_reader == null) @compileError("the codec specification " ++ spec.name ++ " has no required size verb");
    }
    if (comptime spec.decode == null and spec.decode_stream == null) @compileError("the codec specification " ++ spec.name ++ " has no decode verb");
    if (comptime spec.decoded_size == null and spec.decode_stream == null) @compileError("the codec specification " ++ spec.name ++ " has no decoded size verb");
    return struct {
        pub const name = spec.name;
        pub const Options = CodecOptions;
        pub const decode_only = spec.decode_only;

        pub fn Stepper(comptime direction: Direction) type {
            const Decl = declaredStepper(spec, direction) orelse
                @compileError("the codec specification " ++ spec.name ++ " has no " ++ @tagName(direction) ++ " stepped state");
            return StepperOf(Decl);
        }

        pub fn stepperFor(comptime direction: Direction) ?Stepped {
            const Decl = declaredStepper(spec, direction);
            if (comptime Decl) |declared| return StepperOf(declared).erased;
            return null;
        }

        pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
            if (comptime spec.decode_only) @compileError("the codec specification " ++ spec.name ++ " is decode-only");
            if (comptime spec.encode != null) return spec.encode.?(input, output, scratch, options);
            var fixed = std.Io.Writer.fixed(output);
            if (comptime spec.encode_stream != null) {
                spec.encode_stream.?(input, &fixed, scratch, options) catch |failure| return mapFixed(failure);
            } else {
                var source = std.Io.Reader.fixed(input);
                spec.encode_reader.?(&source, &fixed, scratch, options) catch |failure| return mapFixed(failure);
            }
            return fixed.end;
        }

        pub fn encodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
            if (comptime spec.decode_only) @compileError("the codec specification " ++ spec.name ++ " is decode-only");
            if (comptime spec.encode_stream != null) return spec.encode_stream.?(input, writer, scratch, options);
            if (comptime spec.encode_reader != null) {
                var source = std.Io.Reader.fixed(input);
                return spec.encode_reader.?(&source, writer, scratch, options);
            }
            @compileError("the codec specification " ++ spec.name ++ " has no stream encode verb");
        }

        pub fn encodeReader(source: *std.Io.Reader, output: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
            if (comptime spec.decode_only) @compileError("the codec specification " ++ spec.name ++ " is decode-only");
            if (comptime spec.encode_reader != null) return spec.encode_reader.?(source, output, scratch, options);
            @compileError("the codec specification " ++ spec.name ++ " has no reader encode verb");
        }

        pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
            if (comptime spec.decode_only) @compileError("the codec specification " ++ spec.name ++ " is decode-only");
            if (comptime spec.required_size != null) return spec.required_size.?(input, scratch, options);
            var counter = measurement.Counter.init(null);
            if (comptime spec.encode_stream != null) {
                try spec.encode_stream.?(input, &counter.writer, scratch, options);
            } else {
                var source = std.Io.Reader.fixed(input);
                try spec.encode_reader.?(&source, &counter.writer, scratch, options);
            }
            return measurement.measuredLength(&counter);
        }

        pub fn encodedSizeBound(input_len: usize, options: Options) usize {
            if (comptime spec.decode_only) @compileError("the codec specification " ++ spec.name ++ " is decode-only");
            if (comptime spec.encoded_size_bound != null) return spec.encoded_size_bound.?(input_len, options);
            @compileError("the codec specification " ++ spec.name ++ " has no encoded size bound verb");
        }

        pub fn frameContentSize(input: []const u8, options: Options) Exception!?u64 {
            if (comptime spec.frame_content_size != null) return spec.frame_content_size.?(input, options);
            @compileError("the codec specification " ++ spec.name ++ " has no frame content size verb");
        }

        pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
            if (comptime spec.decode != null) return spec.decode.?(input, output, scratch, options);
            var fixed = std.Io.Writer.fixed(output);
            spec.decode_stream.?(input, &fixed, scratch, options) catch |failure| return mapFixed(failure);
            return fixed.end;
        }

        pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
            if (comptime spec.decode_in_place != null) return spec.decode_in_place.?(input, output, scratch, options);
            return decode(input, output, scratch, options);
        }

        pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
            if (comptime spec.decode_stream != null) return spec.decode_stream.?(input, writer, scratch, options);
            @compileError("the codec specification " ++ spec.name ++ " has no stream decode verb");
        }

        pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
            if (comptime spec.decoded_size != null) return spec.decoded_size.?(input, scratch, options);
            var counter = measurement.Counter.init(null);
            try spec.decode_stream.?(input, &counter.writer, scratch, options);
            return measurement.measuredLength(&counter);
        }

        pub fn decodeWorkspaceSize(options: Options) usize {
            return spec.decode_workspace_size(options);
        }

        pub fn encodeWorkspaceSize(options: Options) usize {
            if (comptime spec.encode_workspace_size != null) return spec.encode_workspace_size.?(options);
            return 0;
        }

        pub fn decodeWorkspaceSizeFor(input: []const u8, options: Options) usize {
            if (comptime spec.decode_workspace_size_for != null) return spec.decode_workspace_size_for.?(input, options);
            return spec.decode_workspace_size(options);
        }

        pub fn encodeWorkspaceSizeFor(input_len: usize, options: Options) usize {
            if (comptime spec.encode_workspace_size_for != null) return spec.encode_workspace_size_for.?(input_len, options);
            if (comptime spec.encode_workspace_size != null) return spec.encode_workspace_size.?(options);
            return 0;
        }

        fn mapFixed(failure: Exception) Exception {
            return if (failure == error.IoException) error.CapacityException else failure;
        }
    };
}

const contract_probe = struct {
    const Options = struct {};
    const State = extern struct { copied: usize };

    fn decodeStream(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
        _ = scratch;
        _ = options;
        writer.writeAll(input) catch return error.IoException;
    }

    fn decodeWorkspace(options: Options) usize {
        _ = options;
        return 0;
    }

    fn storage() usize {
        return stateSize(State);
    }

    fn init(open: Open) Exception!*State {
        if (open.storage.len < @sizeOf(State)) return error.CapacityException;
        const state: *State = @ptrCast(@alignCast(open.storage.ptr));
        state.* = .{ .copied = 0 };
        return state;
    }

    fn step(state: *State, input: []const u8, output: []u8, end_of_input: bool) StepResult {
        _ = end_of_input;
        const take = @min(input.len, output.len);
        @memcpy(output[0..take], input[0..take]);
        state.copied += take;
        return .{ .consumed = take, .produced = take };
    }

    fn destroy(state: *State) void {
        _ = state;
    }

    fn served(provider: Provider) bool {
        _ = provider;
        return true;
    }

    const steps = struct {
        pub const State = contract_probe.State;
        pub const storage = contract_probe.storage;
        pub const init = contract_probe.init;
        pub const step = contract_probe.step;
        pub const destroy = contract_probe.destroy;
        pub const served = contract_probe.served;
    };

    const plain_spec: CodecSpec(Options) = .{
        .Options = Options,
        .name = "contract-probe-plain",
        .decode_only = true,
        .decode_stream = decodeStream,
        .decode_workspace_size = decodeWorkspace,
    };

    const stepped_spec: CodecSpec(Options) = .{
        .Options = Options,
        .name = "contract-probe-stepped",
        .decode_only = true,
        .decode_stream = decodeStream,
        .decode_workspace_size = decodeWorkspace,
        .DecodeStepped = steps,
    };
};

comptime {
    const plain = Engine(contract_probe.plain_spec);
    if (plain.stepperFor(.decode) != null or plain.stepperFor(.encode) != null) @compileError("a spec without a stepped state must not produce a stepper.");
    var plain_output: [4]u8 = undefined;
    var plain_scratch: [0]u8 = .{};
    const plain_result = plain.decode("ab", &plain_output, &plain_scratch, .{}) catch @compileError("the buffered verb did not run.");
    if (plain_result != 2) @compileError("the buffered verb did not copy the input.");
    const declared_engine = Engine(contract_probe.stepped_spec);
    const erased = declared_engine.stepperFor(.decode) orelse @compileError("a spec with a stepped state must produce a stepper.");
    if (declared_engine.stepperFor(.encode) != null) @compileError("an undeclared encode stepper must stay absent.");
    if (erased.storage() != stateSize(contract_probe.State)) @compileError("the stepped storage size drifted.");
    if (!erased.served(.onprem)) @compileError("the stepped served predicate drifted.");
    const accessor = declared_engine.Stepper(.decode);
    if (accessor.State != contract_probe.State) @compileError("the typed stepper state drifted.");
    var storage: [stateSize(contract_probe.State)]u8 align(16) = undefined;
    var output: [4]u8 = undefined;
    const state = accessor.init(.{ .storage = &storage, .budgets = .{}, .provider = .onprem }) catch @compileError("the typed stepper did not open.");
    const result = accessor.step(state, "ab", &output, true);
    if (result.consumed != 2 or result.produced != 2) @compileError("the typed stepper did not step.");
    const drained = accessor.step(state, &.{}, &output, true);
    if (drained.consumed != 0 or drained.produced != 0) @compileError("the typed stepper did not drain.");
    accessor.destroy(state);
    var erased_storage: [stateSize(contract_probe.State)]u8 align(16) = undefined;
    const erased_state = erased.init(.{ .storage = &erased_storage, .budgets = .{}, .provider = .onprem }) catch @compileError("the erased stepper did not open.");
    const erased_result = erased.step(erased_state, "cd", &output, false);
    if (erased_result.consumed != 2 or erased_result.produced != 2) @compileError("the erased stepper did not step.");
    erased.destroy(erased_state);
}

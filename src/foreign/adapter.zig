const std = @import("std");

const descriptor = @import("descriptor");
const tlv = @import("tlv");

pub const status_ok: u32 = 0;
pub const status_invalid_call: u32 = 1;
pub const status_unsupported: u32 = 2;
pub const status_insufficient_capacity: u32 = 3;
pub const status_max: u32 = 9;

pub const Request = struct {
    output: ?[*]u8,
    output_capacity: u64,
    output_length: ?*u64,
    output_required: ?*u64,
    diagnostic: ?[*]u8,
    diagnostic_capacity: u64,
    diagnostic_length: ?*u64,
    workspace: ?[*]u8,
    workspace_capacity: u64,
    callback: ?CallbackFn,
    callback_context: ?*anyopaque,
};

pub const CallbackFn = *const fn (
    context: ?*anyopaque,
    token: u64,
    arguments: ?[*]const u8,
    arguments_length: u64,
    result: ?[*]u8,
    result_capacity: u64,
    result_length: ?*u64,
    diagnostic: ?[*]u8,
    diagnostic_capacity: u64,
    diagnostic_length: ?*u64,
) callconv(.c) u32;

pub const argument_tag: u32 = 0x0001;
pub const scalar_kind: u32 = 0;
pub const bytes_kind: u32 = 1;
pub const string_kind: u32 = 2;
pub const structure_kind: u32 = 3;
pub const handle_kind: u32 = 5;
pub const buffer_kind: u32 = 7;
pub const callback_kind: u32 = 6;

pub const result_return_tag: u32 = 0x0002;
pub const result_out_tag: u32 = 0x0003;

const max_arguments: usize = 64;
const max_out_targets: usize = max_arguments;
const max_result_bytes: usize = 4096;
const max_callback_bytes: usize = 256;
const max_callback_result_bytes: usize = 16;
const max_callback_diagnostic_bytes: usize = 256;

const result_item_bytes: usize = 4 + 4 + 4 + 8;
const result_out_header_bytes: usize = 4 + 4 + 4 + 4 + 4;
const result_field_bytes: usize = 4 + 4 + 8;

pub const Table = struct {
    provider: []const u8,
    library_id: u32,
    entries: []const Entry,
};

pub const Invoke = *const fn (*Invocation) u32;

pub const Entry = struct {
    id: u32,
    invoke: Invoke,
};

const CallbackFailure = struct {
    status: u32,
    length: usize,
};

pub const Invocation = struct {
    request: Request,
    library: *const descriptor.Library,
    function: *const descriptor.Function,
    arguments: []const u8,
    callback_failure: ?CallbackFailure = null,
    callback_diagnostic: [max_callback_diagnostic_bytes]u8 = undefined,
};

threadlocal var callback_registry: [2 * max_arguments]u64 = @splat(0);

threadlocal var active_invocation: ?*Invocation = null;

const ItemIterator = struct {
    inner: tlv.Iterator,

    fn next(self: *ItemIterator) !?tlv.Item {
        return self.inner.next() catch error.Truncated;
    }
};

const Argument = struct {
    parameter: u32,
    kind: u32,
    body: []const u8,
};

const Args = struct {
    items: [max_arguments]Argument = undefined,
    count: usize = 0,

    fn parse(blob: []const u8) !Args {
        var args: Args = .{};
        var iterator = ItemIterator{ .inner = .{ .blob = blob } };
        while (true) {
            const item = try iterator.next() orelse return args;
            if (item.tag != argument_tag) return error.UnknownTag;
            if (item.value.len < 8) return error.Truncated;
            if (args.count == max_arguments) return error.TooManyArguments;
            args.items[args.count] = .{
                .parameter = std.mem.readInt(u32, item.value[0..4], .little),
                .kind = std.mem.readInt(u32, item.value[4..8], .little),
                .body = item.value[8..],
            };
            args.count += 1;
        }
    }

    fn find(self: *const Args, index: usize) ?Argument {
        for (self.items[0..self.count]) |item| {
            if (item.parameter == index) return item;
        }
        return null;
    }

    fn require(self: *const Args, index: usize) !Argument {
        return self.find(index) orelse error.MissingArgument;
    }
};

const EncodeFn = *const fn ([*]u8, usize, usize) error{ResultTooLarge}!usize;

const OutTarget = struct {
    parameter: u32,
    layout: u32,
    address: usize,
    encode: EncodeFn,
};

const OutList = struct {
    items: [max_out_targets]OutTarget = undefined,
    count: usize = 0,

    fn record(self: *OutList, target: OutTarget) !void {
        if (self.count == max_out_targets) return error.TooManyOutTargets;
        self.items[self.count] = target;
        self.count += 1;
    }
};

fn report(context: *Invocation, status: u32, text: []const u8) u32 {
    if (context.request.diagnostic) |bits| {
        const capacity = std.math.cast(usize, context.request.diagnostic_capacity) orelse 0;
        const written = @min(capacity, text.len);
        @memcpy(bits[0..written], text[0..written]);
    }
    if (context.request.diagnostic_length) |length| length.* = text.len;
    return status;
}

fn statusFor(err: anyerror) u32 {
    return switch (err) {
        error.OutOfCapacity, error.NoOutput => status_insufficient_capacity,
        error.UnsupportedType, error.UnsupportedField, error.CallbackUnsupported, error.TooManyArguments, error.TooManyOutTargets, error.ResultTooLarge => status_unsupported,
        else => status_invalid_call,
    };
}

fn textFor(err: anyerror) []const u8 {
    return switch (err) {
        error.MissingArgument => "foreign: a required argument is missing.",
        error.UnknownTag => "foreign: the argument tag is unknown.",
        error.Truncated => "foreign: an argument value is truncated.",
        error.WrongKind => "foreign: an argument has the wrong value kind.",
        error.OutOfRange => "foreign: an argument value does not fit its parameter.",
        error.DuplicateArgument => "foreign: an argument parameter appears more than once.",
        error.MissingAddress => "foreign: a structure argument has no workspace address.",
        error.NullHandle => "foreign: a non-optional pointer argument carries a zero handle.",
        error.ImmutableArgument => "foreign: a bytes argument cannot satisfy a writable pointer parameter.",
        error.OutOfWorkspace => "foreign: an argument address leaves the call workspace.",
        error.NoWorkspace => "foreign: the call carries no workspace for its structures.",
        error.MisalignedAddress => "foreign: an argument address is not aligned for its type.",
        error.UnknownFlags => "foreign: a structure flag bit is unknown.",
        error.LayoutMismatch => "foreign: the structure layout does not describe the parameter type.",
        error.UnknownField => "foreign: a structure field ordinal is unknown.",
        error.DuplicateField => "foreign: a structure field appears more than once.",
        error.UnsupportedType => "foreign: the parameter type is not callable through the foreign surface.",
        error.UnsupportedField => "foreign: the structure field type is not representable.",
        error.CallbackUnsupported => "foreign: the callback parameter is not wired through a trampoline yet.",
        error.OutOfCapacity, error.NoOutput => "foreign: the output buffer is too small for the result.",
        error.ResultTooLarge => "foreign: the result does not fit the surface result limit.",
        error.TooManyArguments, error.TooManyOutTargets => "foreign: the call carries more items than the surface supports.",
        else => "foreign: the call frame is malformed.",
    };
}

fn makeImpl(comptime c: type, comptime symbol: []const u8) type {
    return struct {
        fn invoke(context: *Invocation) u32 {
            return run(c, symbol, context) catch |err| report(context, statusFor(err), textFor(err));
        }
    };
}

fn unsupportedSymbol(context: *Invocation) u32 {
    return report(context, status_unsupported, "foreign: the target library does not declare this function.");
}

fn unrepresentableSymbol(context: *Invocation) u32 {
    return report(context, status_unsupported, "foreign: the function signature is not callable through the foreign surface.");
}

fn argumentRepresentable(comptime T: type) bool {
    if (isCallbackPtr(T)) return true;
    return switch (@typeInfo(T)) {
        .int, .bool, .@"enum", .pointer, .void => true,
        .optional => |optional| argumentRepresentable(optional.child),
        else => false,
    };
}

fn resultRepresentable(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .void, .int, .bool, .@"enum", .pointer => true,
        .optional => |optional| @typeInfo(optional.child) == .pointer,
        else => false,
    };
}

fn signatureRepresentable(comptime c: type, comptime symbol: []const u8) bool {
    const info = @typeInfo(@TypeOf(@field(c, symbol))).@"fn";
    if (!resultRepresentable(info.return_type.?)) return false;
    inline for (info.param_types) |param_type| {
        if (param_type) |T| {
            if (!argumentRepresentable(T)) return false;
        }
    }
    return true;
}

pub fn make(comptime c: type, comptime symbol: []const u8) Invoke {
    if (comptime !@hasDecl(c, symbol)) return unsupportedSymbol;
    if (comptime !signatureRepresentable(c, symbol)) return unrepresentableSymbol;
    return makeImpl(c, symbol).invoke;
}

fn run(comptime c: type, comptime symbol: []const u8, context: *Invocation) !u32 {
    const previous = active_invocation;
    const previous_registry = callback_registry;
    active_invocation = context;
    defer active_invocation = previous;
    defer callback_registry = previous_registry;
    const func = @field(c, symbol);
    const Fn = @TypeOf(func);
    const info = @typeInfo(Fn).@"fn";
    var args = try Args.parse(context.arguments);
    var out_targets: OutList = .{};
    var tuple: std.meta.ArgsTuple(Fn) = undefined;
    inline for (info.param_types, 0..) |param_type, index| {
        tuple[index] = try decodeArg(param_type.?, context, &args, index, &out_targets);
    }
    const result = @call(.auto, func, tuple);
    if (context.callback_failure) |failure| return report(context, failure.status, context.callback_diagnostic[0..failure.length]);
    return encodeResult(@TypeOf(result), context, result, out_targets.items[0..out_targets.count]);
}

fn decodeArg(comptime T: type, context: *Invocation, args: *const Args, comptime index: usize, out: *OutList) !T {
    if (comptime isCallbackPtr(T)) return decodeCallback(T, args, index);
    return switch (@typeInfo(T)) {
        .int => decodeInt(T, args, index),
        .bool => decodeBool(args, index),
        .@"enum" => decodeEnum(T, args, index),
        .optional => decodeOptional(T, context, args, index, out),
        .pointer => decodePointer(T, context, args, index, out),
        .void => {},
        else => error.UnsupportedType,
    };
}

fn decodeInt(comptime T: type, args: *const Args, comptime index: usize) !T {
    const item = try args.require(index);
    if (item.kind != scalar_kind) return error.WrongKind;
    if (item.body.len != @sizeOf(u64)) return error.Truncated;
    const raw = std.mem.readInt(u64, item.body[0..8], .little);
    return castTo(T, raw) orelse error.OutOfRange;
}

fn castTo(comptime T: type, raw: u64) ?T {
    const info = @typeInfo(T);
    if (info.int.signedness == .signed) {
        const value: i64 = @bitCast(raw);
        return std.math.cast(T, value);
    }
    return std.math.cast(T, raw);
}

fn decodeBool(args: *const Args, comptime index: usize) !bool {
    const item = try args.require(index);
    if (item.kind != scalar_kind or item.body.len != @sizeOf(u64)) return error.WrongKind;
    return std.mem.readInt(u64, item.body[0..8], .little) != 0;
}

fn decodeEnum(comptime T: type, args: *const Args, comptime index: usize) !T {
    const info = @typeInfo(T).@"enum";
    const Tag = info.tag_type;
    const raw = try decodeInt(u64, args, index);
    const tag = castTo(Tag, raw) orelse return error.OutOfRange;
    inline for (info.field_values) |value| {
        if (tag == @as(Tag, @intCast(value))) return @fromBackingInt(@intCast(tag));
    }
    if (comptime info.mode == .nonexhaustive) return @fromBackingInt(@intCast(tag));
    return error.OutOfRange;
}

fn decodeOptional(comptime T: type, context: *Invocation, args: *const Args, comptime index: usize, out: *OutList) !T {
    const Child = @typeInfo(T).optional.child;
    const item = args.find(index) orelse return null;
    if (comptime @typeInfo(Child) == .pointer) {
        if (item.kind == handle_kind) {
            if (item.body.len != @sizeOf(u64)) return error.Truncated;
            if (std.mem.readInt(u64, item.body[0..8], .little) == 0) return null;
        } else if (item.kind == structure_kind) {
            if (comptime isStructPointee(@typeInfo(Child).pointer.child)) {
                if (item.body.len < 16) return error.Truncated;
                const flags = std.mem.readInt(u32, item.body[12..16], .little);
                if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
                if (std.mem.readInt(u64, item.body[4..12], .little) == 0) return null;
            }
        }
    }
    return try decodeArg(Child, context, args, index, out);
}

fn wireAddress(raw: u64) !usize {
    return std.math.cast(usize, raw) orelse error.OutOfRange;
}

fn isAligned(comptime alignment: usize, address: usize) bool {
    return alignment <= 1 or address % alignment == 0;
}

fn requireAlignment(comptime alignment: usize, address: usize) !void {
    if (!isAligned(alignment, address)) return error.MisalignedAddress;
}

fn pointerAlignment(comptime P: type) usize {
    const pointer = @typeInfo(P).pointer;
    return switch (@typeInfo(pointer.child)) {
        .@"opaque" => @alignOf(usize),
        else => @alignOf(pointer.child),
    };
}

fn fieldPointerAlignment(comptime F: type) usize {
    return switch (@typeInfo(F)) {
        .optional => |optional| pointerAlignment(optional.child),
        .pointer => pointerAlignment(F),
        else => @compileError("the field is not a pointer."),
    };
}

fn decodePointer(comptime T: type, context: *Invocation, args: *const Args, comptime index: usize, out: *OutList) !T {
    const info = @typeInfo(T).pointer;
    const Child = info.child;
    const item = args.find(index) orelse return error.MissingArgument;
    switch (item.kind) {
        handle_kind => {
            if (item.body.len != @sizeOf(u64)) return error.Truncated;
            const raw = std.mem.readInt(u64, item.body[0..8], .little);
            if (raw == 0) return error.NullHandle;
            const address = try wireAddress(raw);
            try requireAlignment(pointerAlignment(T), address);
            return @ptrFromInt(address);
        },
        bytes_kind, string_kind => {
            if (comptime isBytePointee(Child)) {
                if (comptime !info.attrs.@"const") return error.ImmutableArgument;
                if (item.body.len < @sizeOf(u64)) return error.Truncated;
                const length = std.mem.readInt(u64, item.body[0..8], .little);
                if (length > item.body.len - @sizeOf(u64)) return error.Truncated;
                const bytes = item.body[@sizeOf(u64)..][0..@intCast(length)];
                return @ptrCast(bytes.ptr);
            }
            return error.WrongKind;
        },
        buffer_kind => {
            if (item.body.len != 2 * @sizeOf(u64)) return error.Truncated;
            const address = try wireAddress(std.mem.readInt(u64, item.body[0..8], .little));
            try requireWorkspace(context, address, try wireAddress(std.mem.readInt(u64, item.body[8..16], .little)));
            try requireAlignment(pointerAlignment(T), address);
            return @ptrFromInt(address);
        },
        structure_kind => {
            if (comptime isStructPointee(Child)) return decodeStructPointer(T, context, item.body, index, out);
            return error.WrongKind;
        },
        else => return error.WrongKind,
    }
}

fn isStructPointee(comptime T: type) bool {
    return @typeInfo(T) == .@"struct";
}

fn isBytePointee(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .int => |int| int.bits == 8,
        .@"opaque" => true,
        else => false,
    };
}

fn requireWorkspace(context: *Invocation, address: usize, length: usize) !void {
    const workspace = context.request.workspace orelse return error.NoWorkspace;
    const base = @intFromPtr(workspace);
    const capacity = std.math.cast(usize, context.request.workspace_capacity) orelse return error.OutOfWorkspace;
    if (address < base) return error.OutOfWorkspace;
    if (length > capacity) return error.OutOfWorkspace;
    if (address - base > capacity - length) return error.OutOfWorkspace;
}

fn isCallbackPtr(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .optional => isCallbackPtr(@typeInfo(T).optional.child),
        .pointer => |pointer| pointer.size == .one and @typeInfo(pointer.child) == .@"fn",
        else => false,
    };
}

fn callbackPointerType(comptime T: type) type {
    return switch (@typeInfo(T)) {
        .optional => callbackPointerType(@typeInfo(T).optional.child),
        .pointer => T,
        else => @compileError("the parameter is not a callback pointer."),
    };
}

fn decodeCallback(comptime T: type, args: *const Args, comptime index: usize) !T {
    const item = args.find(index);
    if (item == null) {
        if (comptime @typeInfo(T) == .optional) return null;
        return error.MissingArgument;
    }
    const argument = item.?;
    if (argument.kind != callback_kind) return error.WrongKind;
    if (argument.body.len != @sizeOf(u64)) return error.Truncated;
    if (comptime index >= callback_registry.len) return error.TooManyArguments;
    callback_registry[index] = std.mem.readInt(u64, argument.body[0..8], .little);
    return trampolineFor(T, index) orelse error.CallbackUnsupported;
}

const callback_item_bytes: usize = @sizeOf(u32) + @sizeOf(u32) + @sizeOf(u32) + @sizeOf(u64);

comptime {
    if (callback_item_bytes != 8 + 12) @compileError("the callback argument item size drifted from the TLV header and body.");
    if (callback_item_bytes % tlv.item_alignment != 0) @compileError("the callback argument item is not aligned.");
    if (3 * callback_item_bytes > max_callback_bytes) @compileError("the alloc callback frame exceeds the callback argument buffer.");
    if (2 * callback_item_bytes > max_callback_bytes) @compileError("the free callback frame exceeds the callback argument buffer.");
    if (result_item_bytes != 8 + 12) @compileError("the result item size drifted from the TLV header and body.");
    if (result_out_header_bytes != 8 + 12) @compileError("the out-target header size drifted from its tag, length, parameter, layout, and count fields.");
    if (result_field_bytes != 4 + 4 + 8) @compileError("the out-structure field record size drifted from its ordinal, kind, and value.");
}

const CallbackArguments = struct {
    buffer: [max_callback_bytes]u8 = undefined,
    length: usize = 0,

    fn push(self: *CallbackArguments, ordinal: usize, kind: u32, value: u64) void {
        std.debug.assert(self.length + callback_item_bytes <= self.buffer.len);
        writeU32(&self.buffer, &self.length, @intCast(ordinal));
        writeU32(&self.buffer, &self.length, 12);
        writeU32(&self.buffer, &self.length, kind);
        writeU64(&self.buffer, &self.length, value);
        while (self.length % tlv.item_alignment != 0) {
            self.buffer[self.length] = 0;
            self.length += 1;
        }
    }

    fn items(self: *const CallbackArguments) []const u8 {
        return self.buffer[0..self.length];
    }
};

fn pushPointer(frame: *CallbackArguments, ordinal: usize, pointer: anytype) void {
    const address: usize = if (pointer) |value| @intFromPtr(value) else 0;
    frame.push(ordinal, handle_kind, address);
}

const alloc_callback_type = *const fn (?*anyopaque, c_uint, c_uint) callconv(.c) ?*anyopaque;
const free_callback_type = *const fn (?*anyopaque, ?*anyopaque) callconv(.c) void;

fn allocTrampoline(comptime slot: usize) alloc_callback_type {
    return struct {
        fn call(context: ?*anyopaque, items: c_uint, size: c_uint) callconv(.c) ?*anyopaque {
            var frame = CallbackArguments{};
            pushPointer(&frame, 0, context);
            frame.push(1, scalar_kind, items);
            frame.push(2, scalar_kind, size);
            return dispatchCallback(?*anyopaque, slot, frame.items());
        }
    }.call;
}

fn freeTrampoline(comptime slot: usize) free_callback_type {
    return struct {
        fn call(context: ?*anyopaque, address: ?*anyopaque) callconv(.c) void {
            var frame = CallbackArguments{};
            pushPointer(&frame, 0, context);
            pushPointer(&frame, 1, address);
            return dispatchCallback(void, slot, frame.items());
        }
    }.call;
}

fn trampolineFor(comptime T: type, comptime slot: usize) ?T {
    const P = callbackPointerType(T);
    if (comptime P == alloc_callback_type) return allocTrampoline(slot);
    if (comptime P == free_callback_type) return freeTrampoline(slot);
    return null;
}

fn failCallback(context: *Invocation, status: u32, text: []const u8) void {
    if (context.callback_failure != null) return;
    const length = @min(text.len, context.callback_diagnostic.len);
    @memcpy(context.callback_diagnostic[0..length], text[0..length]);
    context.callback_failure = .{ .status = status, .length = length };
}

fn callbackStatus(status: u32) u32 {
    if (status <= status_max) return status;
    return status_invalid_call;
}

fn failResult(comptime R: type, context: *Invocation, text: []const u8) R {
    failCallback(context, status_invalid_call, text);
    return zeroResult(R);
}

fn wrongCallbackKind(comptime R: type, context: *Invocation) R {
    return failResult(R, context, "foreign: a callback returned the wrong value kind.");
}

fn zeroResult(comptime R: type) R {
    return switch (@typeInfo(R)) {
        .void => {},
        .int => 0,
        .bool => false,
        .@"enum" => @fromBackingInt(0),
        .optional => null,
        .pointer => |pointer| if (comptime pointer.size == .c or pointer.size == .many) @ptrFromInt(0) else @compileError("the callback return type is not representable."),
        else => @compileError("the callback return type is not representable."),
    };
}

fn callbackResult(comptime R: type, context: *Invocation, kind: u32, value: u64) R {
    const info = @typeInfo(R);
    if (comptime info == .void) return {};
    if (comptime info == .int) {
        if (kind != scalar_kind) return wrongCallbackKind(R, context);
        return castTo(R, value) orelse failResult(R, context, "foreign: a callback result does not fit the return type.");
    }
    if (comptime info == .bool) {
        if (kind != scalar_kind) return wrongCallbackKind(R, context);
        return value != 0;
    }
    if (comptime info == .@"enum") {
        const Tag = info.@"enum".tag_type;
        if (kind != scalar_kind) return wrongCallbackKind(R, context);
        const tag = castTo(Tag, value) orelse return failResult(R, context, "foreign: a callback result does not fit the return type.");
        return @fromBackingInt(@intCast(tag));
    }
    if (comptime info == .optional) {
        const Child = info.optional.child;
        if (comptime @typeInfo(Child) == .pointer) {
            if (kind != handle_kind) return wrongCallbackKind(R, context);
            if (value == 0) return null;
            const address = std.math.cast(usize, value) orelse return failResult(R, context, "foreign: a callback result does not fit the return type.");
            if (!isAligned(pointerAlignment(Child), address)) return failResult(R, context, "foreign: a callback result address is not aligned.");
            return @ptrFromInt(address);
        }
        return failResult(R, context, "foreign: a callback return type is not representable.");
    }
    if (comptime info == .pointer) {
        if (kind != handle_kind) return wrongCallbackKind(R, context);
        if (value == 0) return zeroResult(R);
        const address = std.math.cast(usize, value) orelse return failResult(R, context, "foreign: a callback result does not fit the return type.");
        if (!isAligned(pointerAlignment(R), address)) return failResult(R, context, "foreign: a callback result address is not aligned.");
        return @ptrFromInt(address);
    }
    @compileError("the callback return type is not representable.");
}

fn dispatchCallback(comptime R: type, comptime slot: usize, arguments: []const u8) R {
    const context = active_invocation orelse return zeroResult(R);
    const dispatcher = context.request.callback orelse {
        failCallback(context, status_unsupported, "foreign: the call registered no callback dispatcher.");
        return zeroResult(R);
    };
    var result_bytes: [max_callback_result_bytes]u8 = undefined;
    var result_length: u64 = 0;
    var diagnostic: [max_callback_diagnostic_bytes]u8 = undefined;
    var diagnostic_length: u64 = 0;
    const status = dispatcher(
        context.request.callback_context,
        callback_registry[slot],
        arguments.ptr,
        arguments.len,
        result_bytes[0..].ptr,
        result_bytes.len,
        &result_length,
        diagnostic[0..].ptr,
        diagnostic.len,
        &diagnostic_length,
    );
    if (status != 0) {
        const length = @min(diagnostic_length, diagnostic.len);
        failCallback(context, callbackStatus(status), diagnostic[0..@intCast(length)]);
        return zeroResult(R);
    }
    if (comptime @typeInfo(R) == .void) return {};
    if (result_length < 12 or result_length > result_bytes.len) {
        failCallback(context, status_invalid_call, "foreign: a callback result is malformed.");
        return zeroResult(R);
    }
    const kind = std.mem.readInt(u32, result_bytes[0..4], .little);
    const value = std.mem.readInt(u64, result_bytes[4..12], .little);
    return callbackResult(R, context, kind, value);
}

const struct_callback_slot_base: usize = max_arguments;

fn fillStruct(comptime T: type, base: [*]u8, blob: []const u8) !void {
    const field_names = @typeInfo(T).@"struct".field_names;
    var seen: [field_names.len]bool = @splat(false);
    var iterator = ItemIterator{ .inner = .{ .blob = blob } };
    while (true) {
        const item = try iterator.next() orelse return;
        const ordinal: usize = item.tag;
        if (ordinal >= field_names.len) return error.UnknownField;
        if (seen[ordinal]) return error.DuplicateField;
        seen[ordinal] = true;
        if (item.value.len < 12) return error.Truncated;
        const kind = std.mem.readInt(u32, item.value[0..4], .little);
        const value = std.mem.readInt(u64, item.value[4..12], .little);
        inline for (field_names, 0..) |name, index| {
            if (ordinal == index) try writeField(T, base, struct_callback_slot_base + index, name, kind, value);
        }
    }
}

fn writeField(comptime T: type, base: [*]u8, comptime callback_slot: usize, comptime name: []const u8, kind: u32, value: u64) !void {
    const F = fieldType(T, name);
    const address = @intFromPtr(base) + @offsetOf(T, name);
    if (comptime isCallbackPtr(F)) {
        if (comptime callback_slot >= callback_registry.len) return error.CallbackUnsupported;
        if (kind != callback_kind) return error.WrongKind;
        callback_registry[callback_slot] = value;
        const trampoline = trampolineFor(F, callback_slot) orelse return error.CallbackUnsupported;
        const handle: *align(1) F = @ptrFromInt(address);
        handle.* = trampoline;
        return;
    }
    switch (@typeInfo(F)) {
        .int => {
            if (kind != scalar_kind) return error.WrongKind;
            const cast = castTo(F, value) orelse return error.OutOfRange;
            const slot: *align(1) F = @ptrFromInt(address);
            slot.* = cast;
        },
        .bool => {
            if (kind != scalar_kind) return error.WrongKind;
            const slot: *align(1) bool = @ptrFromInt(address);
            slot.* = value != 0;
        },
        .pointer => try storePointer(F, address, kind, value),
        .optional => |optional| {
            if (@typeInfo(optional.child) != .pointer) return error.UnsupportedField;
            try storePointer(F, address, kind, value);
        },
        else => return error.UnsupportedField,
    }
}

fn storePointer(comptime F: type, address: usize, kind: u32, value: u64) !void {
    if (kind != handle_kind and kind != scalar_kind) return error.WrongKind;
    const slot: *align(1) F = @ptrFromInt(address);
    if (value == 0) {
        if (comptime @typeInfo(F) == .optional) {
            slot.* = null;
        } else {
            slot.* = @ptrFromInt(0);
        }
        return;
    }
    const target_address = try wireAddress(value);
    try requireAlignment(fieldPointerAlignment(F), target_address);
    slot.* = @ptrFromInt(target_address);
}

fn fieldType(comptime T: type, comptime name: []const u8) type {
    const info = @typeInfo(T).@"struct";
    inline for (info.field_names, 0..) |field_name, index| {
        if (comptime std.mem.eql(u8, field_name, name)) return info.field_types[index];
    }
    @compileError("the field is absent from the translated structure.");
}

fn encodeOutStruct(comptime T: type) EncodeFn {
    return struct {
        fn encode(writer: [*]u8, capacity: usize, address: usize) error{ResultTooLarge}!usize {
            var position: usize = 0;
            const info = @typeInfo(T).@"struct";
            inline for (info.field_names, info.field_types, 0..) |name, F, ordinal| {
                switch (@typeInfo(F)) {
                    .int => {
                        if (position + result_field_bytes > capacity) return error.ResultTooLarge;
                        const slot: *align(1) F = @ptrFromInt(address + @offsetOf(T, name));
                        writeU32(writer, &position, @intCast(ordinal));
                        writeU32(writer, &position, scalar_kind);
                        writeU64(writer, &position, scalarValue(F, slot.*));
                    },
                    .bool => {
                        if (position + result_field_bytes > capacity) return error.ResultTooLarge;
                        const slot: *align(1) bool = @ptrFromInt(address + @offsetOf(T, name));
                        writeU32(writer, &position, @intCast(ordinal));
                        writeU32(writer, &position, scalar_kind);
                        writeU64(writer, &position, @intFromBool(slot.*));
                    },
                    .pointer => {
                        if (position + result_field_bytes > capacity) return error.ResultTooLarge;
                        const slot: *align(1) F = @ptrFromInt(address + @offsetOf(T, name));
                        writeU32(writer, &position, @intCast(ordinal));
                        writeU32(writer, &position, handle_kind);
                        writeU64(writer, &position, @intFromPtr(slot.*));
                    },
                    else => {},
                }
            }
            return position;
        }
    }.encode;
}

fn scalarValue(comptime T: type, value: T) u64 {
    if (@typeInfo(T).int.bits > 64) @compileError("scalarValue supports integer types of at most 64 bits.");
    const signed = @typeInfo(T).int.signedness == .signed;
    if (signed) {
        const widened: i64 = value;
        return @bitCast(widened);
    }
    return value;
}

fn writeU32(writer: [*]u8, position: *usize, value: u32) void {
    std.mem.writeInt(u32, writer[position.*..][0..4], value, .little);
    position.* += 4;
}

fn writeU64(writer: [*]u8, position: *usize, value: u64) void {
    std.mem.writeInt(u64, writer[position.*..][0..8], value, .little);
    position.* += 8;
}

fn writeReturnItem(writer: [*]u8, position: *usize, kind: u32, value: u64) void {
    writeU32(writer, position, result_return_tag);
    writeU32(writer, position, @intCast(result_item_bytes - 8));
    writeU32(writer, position, kind);
    writeU64(writer, position, value);
}

fn layoutMatches(comptime T: type, layout: descriptor.Layout) bool {
    if (!layout.availability.available) return false;
    if (layout.size != @sizeOf(T) or layout.alignment != @alignOf(T)) return false;
    const info = @typeInfo(T).@"struct";
    if (layout.fields.len != info.field_names.len) return false;
    inline for (info.field_names, 0..) |name, index| {
        const described = layout.fields[index];
        if (!std.mem.eql(u8, described.name, name)) return false;
        if (described.offset != @offsetOf(T, name)) return false;
        if (described.size < @sizeOf(@FieldType(T, name))) return false;
        if (described.bit_offset != 0 or described.bit_width != 0) return false;
    }
    return true;
}

fn decodeStructPointer(comptime T: type, context: *Invocation, body: []const u8, comptime index: usize, out: *OutList) !T {
    const Child = @typeInfo(T).pointer.child;
    if (body.len < 16) return error.Truncated;
    const layout_id = std.mem.readInt(u32, body[0..4], .little);
    const address = try wireAddress(std.mem.readInt(u64, body[4..12], .little));
    const flags = std.mem.readInt(u32, body[12..16], .little);
    if (address == 0) return error.MissingAddress;
    if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
    if (context.library.layouts.len != 0) {
        const layout = for (context.library.layouts) |candidate| {
            if (candidate.id == layout_id) break candidate;
        } else return error.LayoutMismatch;
        if (!layoutMatches(Child, layout)) return error.LayoutMismatch;
    }
    try requireWorkspace(context, address, @sizeOf(Child));
    try requireAlignment(@alignOf(Child), address);
    const base: [*]u8 = @ptrFromInt(address);
    if (flags & 1 == 0) @memset(base[0..@sizeOf(Child)], 0);
    try fillStruct(Child, base, body[16..]);
    try out.record(.{ .parameter = index, .layout = layout_id, .address = address, .encode = encodeOutStruct(Child) });
    return @ptrFromInt(address);
}

fn encodeResult(comptime T: type, context: *Invocation, value: T, out: []const OutTarget) !u32 {
    var buffer: [max_result_bytes]u8 = undefined;
    var position: usize = 0;
    switch (@typeInfo(T)) {
        .void => {},
        .int => writeReturnItem(&buffer, &position, scalar_kind, scalarValue(T, value)),
        .bool => writeReturnItem(&buffer, &position, scalar_kind, @intFromBool(value)),
        .@"enum" => writeReturnItem(&buffer, &position, scalar_kind, scalarValue(@typeInfo(T).@"enum".tag_type, @backingInt(value))),
        .pointer => writeReturnItem(&buffer, &position, handle_kind, @intFromPtr(value)),
        .optional => {
            const Child = @typeInfo(T).optional.child;
            if (@typeInfo(Child) != .pointer) return error.UnsupportedType;
            writeReturnItem(&buffer, &position, handle_kind, if (value) |pointer| @intFromPtr(pointer) else 0);
        },
        else => return error.UnsupportedType,
    }
    for (out) |target| {
        var fields: [max_result_bytes]u8 = undefined;
        const field_length = try target.encode(&fields, fields.len, target.address);
        if (position + result_out_header_bytes + field_length > buffer.len) return error.ResultTooLarge;
        writeU32(&buffer, &position, result_out_tag);
        writeU32(&buffer, &position, @intCast(result_out_header_bytes - 8 + field_length));
        writeU32(&buffer, &position, target.parameter);
        writeU32(&buffer, &position, target.layout);
        writeU32(&buffer, &position, @intCast(field_length / result_field_bytes));
        @memcpy(buffer[position..][0..field_length], fields[0..field_length]);
        position += field_length;
    }
    const required = position;
    context.request.output_required.?.* = required;
    const output = context.request.output orelse {
        if (required == 0) {
            if (context.request.output_length) |length| length.* = 0;
            return status_ok;
        }
        return error.NoOutput;
    };
    const capacity = std.math.cast(usize, context.request.output_capacity) orelse 0;
    if (required > capacity) return error.OutOfCapacity;
    @memcpy(output[0..required], buffer[0..required]);
    context.request.output_length.?.* = required;
    return status_ok;
}

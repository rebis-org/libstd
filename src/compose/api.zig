const std = @import("std");

const Provider = @import("seam").Provider;

const availability = @import("../kernel/availability.zig");
const envelope = @import("../kernel/envelope.zig");
const vocabulary = @import("../kernel/vocabulary.zig");
const dispatch = @import("dispatch.zig");
const brotli_driver = @import("drivers/brotli.zig");
const deflate_driver = @import("drivers/deflate.zig");
const gzip_driver = @import("drivers/gzip.zig");
const lz4_driver = @import("drivers/lz4.zig");
const lz4_legacy_driver = @import("drivers/lz4_legacy.zig");
const tar_driver = @import("drivers/tar.zig");
const zlib_driver = @import("drivers/zlib.zig");
const executor = @import("executor.zig");
const sessions = @import("sessions.zig");
const Exception = @import("../common/primitive/exception.zig").Exception;

pub const Completion = envelope.Completion;
pub const Submission = envelope.Submission;
const Session = sessions.Session;

comptime {
    _ = @import("foreign.zig");
}

const alive_cookie: u64 = 0x5354_444b_5f31_0001;
const dead_cookie: u64 = 0x5354_444b_5f31_dead;

const default_max_encoded: u64 = 16 << 30;
const default_max_decoded: u64 = 16 << 30;
const default_max_work: u64 = 32 << 30;
const default_max_entries: u64 = 1 << 20;

fn exceptionStatus(exception: Exception) u32 {
    return vocabulary.statusFor(exception);
}

const SessionDef = struct {
    component: [:0]const u8,
    verb: [:0]const u8,
    driver: sessions.Driver,
    served: *const fn (Provider) bool,
};
const session_defs = [_]SessionDef{
    .{ .component = "gzip", .verb = "decode", .driver = gzip_driver.gzipDecodeDriver, .served = gzip_driver.gzipDecodeServed },
    .{ .component = "deflate", .verb = "decode", .driver = deflate_driver.deflateDecodeDriver, .served = deflate_driver.deflateDecodeServed },
    .{ .component = "zlib", .verb = "decode", .driver = zlib_driver.zlibDecodeDriver, .served = zlib_driver.zlibDecodeServed },
    .{ .component = "deflate", .verb = "encode", .driver = deflate_driver.deflateEncodeDriver, .served = deflate_driver.deflateEncodeServed },
    .{ .component = "gzip", .verb = "encode", .driver = deflate_driver.gzipEncodeDriver, .served = deflate_driver.gzipEncodeServed },
    .{ .component = "zlib", .verb = "encode", .driver = deflate_driver.zlibEncodeDriver, .served = deflate_driver.zlibEncodeServed },
    .{ .component = "lz4", .verb = "decode", .driver = lz4_driver.lz4DecodeDriver, .served = lz4_driver.lz4DecodeServed },
    .{ .component = "lz4", .verb = "encode", .driver = lz4_driver.lz4EncodeDriver, .served = lz4_driver.lz4EncodeServed },
    .{ .component = "brotli", .verb = "decode", .driver = brotli_driver.brotliDecodeDriver, .served = sessions.onpremOnly },
    .{ .component = "lz4-legacy", .verb = "decode", .driver = lz4_legacy_driver.lz4LegacyDecodeDriver, .served = sessions.onpremOnly },
    .{ .component = "tar", .verb = "encode", .driver = tar_driver.tarEncodeDriver, .served = sessions.onpremOnly },
};

fn matchSessionIndex(component: ?[*:0]const u8, verb: ?[*:0]const u8) ?usize {
    const component_name = if (component) |ptr| std.mem.span(ptr) else return null;
    const verb_name = if (verb) |ptr| std.mem.span(ptr) else return null;
    for (session_defs, 0..) |def, index| {
        if (std.mem.eql(u8, component_name, def.component) and std.mem.eql(u8, verb_name, def.verb)) {
            return index;
        }
    }
    return null;
}

fn markDead(bytes: [*]u8, storage_len: u64) void {
    const len: usize = std.math.cast(usize, storage_len) orelse return;
    if (len < @sizeOf(Session)) return;
    std.mem.bytesAsValue(Session, bytes[0..@sizeOf(Session)]).* = .{
        .state = undefined,
        .ops = &destroyed_ops,
        .alive = false,
        .failed = true,
        .cookie = dead_cookie,
        .storage_len = 0,
    };
}

const Classified = union(enum) { invalid, dead, live: *Session };

fn classifyHandle(handle: ?*anyopaque) Classified {
    const raw = handle orelse return .invalid;
    if (@intFromPtr(raw) % @alignOf(Session) != 0) return .invalid;
    const cookie: *const u64 = @ptrCast(@alignCast(raw));
    if (cookie.* == dead_cookie) return .dead;
    if (cookie.* != alive_cookie) return .invalid;
    const session: *Session = @ptrCast(@alignCast(raw));
    if (session.ops == &destroyed_ops) return .dead;
    return .{ .live = session };
}

fn checkAlive(handle: ?*anyopaque) ?*Session {
    return switch (classifyHandle(handle)) {
        .live => |session| session,
        else => null,
    };
}

pub export fn stdk_session_storage(component: ?[*:0]const u8, verb: ?[*:0]const u8, provider_value: u32) callconv(.c) u64 {
    const index = matchSessionIndex(component, verb) orelse return 0;
    const provider = availability.providerForWire(@as(u64, provider_value)) orelse return 0;
    if (!session_defs[index].served(provider)) return 0;
    return driverStateOffset() + session_defs[index].driver.storage();
}

fn createWithBudgets(
    component: ?[*:0]const u8,
    verb: ?[*:0]const u8,
    storage: ?[*]u8,
    storage_len: u64,
    budgets: sessions.Budgets,
    provider_value: u32,
) u32 {
    const index = matchSessionIndex(component, verb) orelse {
        if (storage) |bytes| markDead(bytes, storage_len);
        return envelope.Status.unsupported;
    };
    const provider = availability.providerForWire(@as(u64, provider_value)) orelse {
        if (storage) |bytes| markDead(bytes, storage_len);
        return envelope.Status.invalid_call;
    };
    if (!session_defs[index].served(provider)) {
        if (storage) |bytes| markDead(bytes, storage_len);
        return envelope.Status.unsupported;
    }
    const bytes = storage orelse return envelope.Status.invalid_call;
    if (@intFromPtr(bytes) % @alignOf(Session) != 0) {
        markDead(bytes, storage_len);
        return envelope.Status.invalid_call;
    }
    if (storage_len < driverStateOffset()) {
        markDead(bytes, storage_len);
        return envelope.Status.insufficient_capacity;
    }
    const state_len = std.math.cast(usize, storage_len) orelse {
        markDead(bytes, storage_len);
        return envelope.Status.insufficient_capacity;
    };
    const state_storage = bytes[driverStateOffset()..state_len];
    const session = session_defs[index].driver.session(state_storage, budgets, provider) catch |exception| {
        markDead(bytes, storage_len);
        return exceptionStatus(exception);
    };
    std.mem.bytesAsValue(Session, bytes[0..@sizeOf(Session)]).* = session;
    const live = std.mem.bytesAsValue(Session, bytes[0..@sizeOf(Session)]);
    live.cookie = alive_cookie;
    live.storage_len = storage_len;
    return envelope.Status.ok;
}

export fn stdk_session_create(
    component: ?[*:0]const u8,
    verb: ?[*:0]const u8,
    storage: ?[*]u8,
    storage_len: u64,
    provider: u32,
) callconv(.c) u32 {
    return createWithBudgets(component, verb, storage, storage_len, .{
        .max_encoded = default_max_encoded,
        .max_decoded = default_max_decoded,
        .max_work = default_max_work,
        .max_entries = default_max_entries,
    }, provider);
}

export fn stdk_session_bounded(
    component: ?[*:0]const u8,
    verb: ?[*:0]const u8,
    storage: ?[*]u8,
    storage_len: u64,
    max_encoded: u64,
    max_decoded: u64,
    max_work: u64,
    max_entries: u64,
    provider: u32,
) callconv(.c) u32 {
    return createWithBudgets(component, verb, storage, storage_len, .{
        .max_encoded = max_encoded,
        .max_decoded = max_decoded,
        .max_work = max_work,
        .max_entries = max_entries,
    }, provider);
}

fn driverStateOffset() usize {
    return std.mem.alignForward(usize, @sizeOf(Session), 16);
}

fn rangesOverlap(a: ?[*]const u8, a_len: u64, b: ?[*]const u8, b_len: u64) bool {
    if (a_len == 0 or b_len == 0) return false;
    const a_start = if (a) |ptr| @as(u128, @intFromPtr(ptr)) else return false;
    const b_start = if (b) |ptr| @as(u128, @intFromPtr(ptr)) else return false;
    return a_start < b_start + b_len and b_start < a_start + a_len;
}

export fn stdk_session_step(
    handle: ?*anyopaque,
    input: ?[*]const u8,
    input_len: u64,
    output: ?[*]u8,
    output_len: u64,
    end_of_input: c_int,
    counts_out: ?*[2]u64,
    state_out: ?*c_int,
) callconv(.c) u32 {
    const session = checkAlive(handle) orelse return envelope.Status.invalid_call;
    const counts = counts_out orelse return envelope.Status.invalid_call;
    if (input == null and input_len != 0) return envelope.Status.invalid_call;
    if (output == null and output_len != 0) return envelope.Status.invalid_call;
    const storage_start: ?[*]const u8 = @ptrCast(handle.?);
    const counts_bytes: [*]const u8 = @ptrCast(counts);
    const state_bytes: ?[*]const u8 = if (state_out) |state| @ptrCast(state) else null;
    if (rangesOverlap(input, input_len, output, output_len) or
        rangesOverlap(input, input_len, storage_start, session.storage_len) or
        rangesOverlap(output, output_len, storage_start, session.storage_len) or
        rangesOverlap(counts_bytes, @sizeOf([2]u64), input, input_len) or
        rangesOverlap(counts_bytes, @sizeOf([2]u64), output, output_len) or
        rangesOverlap(counts_bytes, @sizeOf([2]u64), storage_start, session.storage_len) or
        rangesOverlap(counts_bytes, @sizeOf([2]u64), state_bytes, @sizeOf(c_int)) or
        rangesOverlap(state_bytes, @sizeOf(c_int), input, input_len) or
        rangesOverlap(state_bytes, @sizeOf(c_int), output, output_len) or
        rangesOverlap(state_bytes, @sizeOf(c_int), storage_start, session.storage_len))
    {
        return envelope.Status.invalid_call;
    }
    const input_slice: []const u8 = if (input) |ptr| ptr[0 .. std.math.cast(usize, input_len) orelse return envelope.Status.invalid_call] else &.{};
    const output_slice: []u8 = if (output) |ptr| ptr[0 .. std.math.cast(usize, output_len) orelse return envelope.Status.invalid_call] else &.{};
    const was_failed = session.failed;
    const result = session.step(input_slice, output_slice, end_of_input != 0);
    counts[0] = result.consumed;
    counts[1] = result.produced;
    if (state_out) |state| state.* = switch (result.status) {
        .open => 0,
        .done => 1,
        .failed => -1,
    };
    if (result.status == .failed) {
        if (!was_failed) {
            session.failed = true;
            session.failure_status = exceptionStatus(result.exception orelse error.InternalException);
            session.failure_detail = result.required_capacity;
        }
        return exceptionStatus(result.exception orelse error.InternalException);
    }
    return envelope.Status.ok;
}

export fn stdk_session_failure(
    handle: ?*anyopaque,
    status_out: ?*u32,
    detail_out: ?*u64,
) callconv(.c) u32 {
    const session = checkAlive(handle) orelse return envelope.Status.invalid_call;
    if (status_out) |status| status.* = session.failure_status;
    if (detail_out) |detail| detail.* = session.failure_detail;
    return envelope.Status.ok;
}

export fn stdk_session_catalog() callconv(.c) [*:0]const u8 {
    return session_catalog_text;
}

fn submitTask(context: *anyopaque) callconv(.c) u32 {
    const submission: *Submission = @ptrCast(@alignCast(context));
    const completion = submission.completion orelse return envelope.Status.invalid_call;
    if (@atomicLoad(u32, &completion.state, .seq_cst) == Completion.cancelling) {
        complete(completion, envelope.Status.cancelled);
        return envelope.Status.cancelled;
    }
    const status = if (submission.call) |handle|
        dispatch.run(handle, executor.inline_executor)
    else
        envelope.Status.invalid_call;
    complete(completion, status);
    return status;
}

fn readyRecord(record: ?*Completion) ?*Completion {
    const completion = record orelse return null;
    if (!completion.isValid()) return null;
    return completion;
}

export fn stdk_submit(call_handle: ?*envelope.Call, record: ?*Completion) callconv(.c) u32 {
    const completion = readyRecord(record) orelse return envelope.Status.invalid_call;
    if (@atomicLoad(u32, &completion.state, .seq_cst) != Completion.in_progress) return envelope.Status.invalid_call;
    if (call_handle == null) {
        complete(completion, envelope.Status.invalid_call);
        return envelope.Status.invalid_call;
    }
    var submission = Submission{ .call = call_handle, .completion = completion };
    _ = executor.inline_executor.run(.{ .context = &submission, .invoke = submitTask });
    return envelope.Status.ok;
}

export fn stdk_group(
    submissions: ?[*]Submission,
    count: u64,
    exec: ?*const executor.Executor,
) callconv(.c) u32 {
    const subs = submissions orelse return envelope.Status.invalid_call;
    const total = std.math.cast(usize, count) orelse return envelope.Status.invalid_call;
    if (total == 0) return envelope.Status.invalid_call;
    for (subs[0..total]) |*submission| {
        const completion = readyRecord(submission.completion) orelse return envelope.Status.invalid_call;
        if (@atomicLoad(u32, &completion.state, .seq_cst) != Completion.in_progress) return envelope.Status.invalid_call;
    }
    const selected = if (exec) |e| e.* else executor.inline_executor;
    var result: u32 = envelope.Status.ok;
    for (0..total) |index| {
        const submission = &subs[index];
        const completion = submission.completion.?;
        const code = selected.run(.{ .context = submission, .invoke = submitTask });
        if (code != envelope.Status.ok) {
            if (result == envelope.Status.ok) result = code;
            if (@atomicLoad(u32, &completion.state, .seq_cst) == Completion.in_progress) complete(completion, code);
        }
    }
    return result;
}

fn complete(completion: *Completion, status: u32) void {
    @atomicStore(u32, &completion.status, status, .seq_cst);
    @atomicStore(u32, &completion.state, Completion.done, .seq_cst);
}

export fn stdk_poll(record: ?*Completion) callconv(.c) u32 {
    const completion = readyRecord(record) orelse return envelope.Status.invalid_call;
    if (@atomicLoad(u32, &completion.state, .seq_cst) == Completion.done) return @atomicLoad(u32, &completion.status, .seq_cst);
    return Completion.pending;
}

export fn stdk_cancel(record: ?*Completion) callconv(.c) u32 {
    const completion = readyRecord(record) orelse return envelope.Status.invalid_call;
    while (true) {
        const state = @atomicLoad(u32, &completion.state, .seq_cst);
        switch (state) {
            Completion.done, Completion.cancelling => return envelope.Status.ok,
            Completion.in_progress => {
                if (@cmpxchgStrong(u32, &completion.state, Completion.in_progress, Completion.cancelling, .seq_cst, .seq_cst) == null) return envelope.Status.ok;
            },
            else => return envelope.Status.invalid_call,
        }
    }
}

const session_catalog_text: [:0]const u8 = blk: {
    var text: [:0]const u8 = std.fmt.comptimePrint("v{d}:", .{envelope.abi_epoch});
    for (session_defs, 0..) |def, index| {
        const entry = def.component ++ "/" ++ def.verb;
        text = if (index == 0) text ++ entry else text ++ "," ++ entry;
    }
    break :blk text;
};

export fn stdk_session_destroy(handle: ?*anyopaque) callconv(.c) u32 {
    switch (classifyHandle(handle)) {
        .invalid => return envelope.Status.invalid_call,
        .dead => return envelope.Status.ok,
        .live => |session| {
            session.destroy();
            session.cookie = dead_cookie;
            session.ops = &destroyed_ops;
            return envelope.Status.ok;
        },
    }
}

const destroyed_ops = sessions.Ops{
    .step = struct {
        fn call(state: *anyopaque, input: []const u8, output: []u8, end_of_input: bool) sessions.StepResult {
            _ = state;
            _ = input;
            _ = output;
            _ = end_of_input;
            unreachable;
        }
    }.call,
    .destroy = struct {
        fn call(state: *anyopaque) void {
            _ = state;
        }
    }.call,
};

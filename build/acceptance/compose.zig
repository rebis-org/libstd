const std = @import("std");

const libstd = @import("libstd");
const options = @import("options");

const drivers = libstd.assembly.drivers;
const gzip = libstd.assembly.grammar.gzip;
const zstd_seam = libstd.assembly.seam.zstd;
const sessions = libstd.assembly.sessions;
const bypass_module = libstd.bypass;

const throughput_rounds: usize = 5;

var failures: usize = 0;

fn nowNs(io: std.Io) u64 {
    const timestamp = std.Io.Clock.Timestamp.now(io, .awake);
    return @intCast(timestamp.raw.toNanoseconds());
}

fn check(ok: bool, label: []const u8) void {
    if (ok) {
        std.debug.print("ok {s}\n", .{label});
    } else {
        std.debug.print("FAIL {s}\n", .{label});
        failures += 1;
    }
}

fn makeCorpus(allocator: std.mem.Allocator, size: usize) ![]u8 {
    const corpus = try allocator.alloc(u8, size);
    var state: u64 = 0x9e3779b97f4a7c15;
    var index: usize = 0;
    while (index < size) : (index += 8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        const word = std.mem.toBytes(state);
        const count = @min(8, size - index);
        @memcpy(corpus[index..][0..count], word[0..count]);
    }
    return corpus;
}

fn encodeCorpus(allocator: std.mem.Allocator, corpus: []const u8) ![]u8 {
    const bound = drivers.gzipEncodedSizeBound(corpus.len);
    const out = try allocator.alloc(u8, bound);
    var history: [gzip.deflate_history_size]u8 = undefined;
    const size = drivers.gzipEncode(out, corpus, &history, drivers.default_encode_options, .bounded) catch return error.EncodeFailed;
    return out[0..size];
}

const DecodeOutcome = struct {
    bytes: []u8,
    steps: usize,
};

fn allocStateStorage(allocator: std.mem.Allocator) ![]u8 {
    const plan = drivers.gzipDecodeStorage();
    const raw = try allocator.alloc(u8, plan + @alignOf(drivers.GzipDecode));
    const base = @intFromPtr(raw.ptr);
    const aligned = std.mem.alignForward(usize, base, @alignOf(drivers.GzipDecode));
    return raw[aligned - base ..][0..plan];
}

fn decodePump(allocator: std.mem.Allocator, compressed: []const u8, context: anytype, comptime step: anytype, allow_budget_failure: bool) !?DecodeOutcome {
    var output: std.ArrayList(u8) = .empty;
    var steps: usize = 0;
    var pos: usize = 0;
    while (steps < 100000) {
        steps += 1;
        const take = @min(65536, compressed.len - pos);
        const chunk = compressed[pos..][0..take];
        const end_of_input = pos + take == compressed.len;
        var scratch: [98304]u8 = undefined;
        const result = step(context, chunk, &scratch, end_of_input);
        try output.appendSlice(allocator, scratch[0..result.produced]);
        if (result.status == .failed) {
            if (allow_budget_failure) {
                if (result.exception) |exception| {
                    if (exception == error.ResourceException) return null;
                }
            }
            return error.UnexpectedFailure;
        }
        if (result.status == .done) return DecodeOutcome{ .bytes = output.items, .steps = steps };
        if (result.consumed == 0 and result.produced == 0) return error.NoProgress;
        pos += result.consumed;
    }
    return error.NoProgress;
}

fn decodeKernel(allocator: std.mem.Allocator, compressed: []const u8, budgets: sessions.Budgets, expect_budget_failure: bool) !?DecodeOutcome {
    const storage = try allocStateStorage(allocator);
    var session = try drivers.gzipDecodeSession(storage, budgets, gzip.default_provider);
    return decodePump(allocator, compressed, &session, sessions.Session.step, expect_budget_failure);
}

fn decodeBypass(allocator: std.mem.Allocator, compressed: []const u8) !DecodeOutcome {
    const storage = try allocStateStorage(allocator);
    const state = try drivers.gzipDecodeInit(storage, .{}, gzip.default_provider);
    const outcome = try decodePump(allocator, compressed, state, drivers.gzipDecodeStep, false);
    return outcome orelse return error.UnexpectedFailure;
}

fn checkBypassMapping(allocator: std.mem.Allocator) !void {
    const input = "bypass mapping regression";
    const zstd_options: bypass_module.Options = .{ .window_size = 1 << 16 };
    if (!zstd_seam.encodeServed(zstd_seam.default_provider)) {
        std.debug.print("compose_ab: the zstd encoder is not served in this build; the bypass mapping checks are skipped\n", .{});
        return;
    }
    const bound = bypass_module.zstdEncodeBound(input.len, zstd_options);
    const output = try allocator.alloc(u8, bound);
    const history_len = bypass_module.zstdEncodeHistoryLen(input.len, 0, zstd_options);
    const history = try allocator.alloc(u8, history_len);
    const workspace = try allocator.alloc(u32, 1 << 20);
    const caller_storage = switch (zstd_seam.default_provider) {
        .onprem, .offprem => true,
        .vendor, .system => false,
    };
    var short_history = false;
    if (bypass_module.zstdEncode(.{ .ptr = input.ptr, .len = input.len }, .{ .ptr = output.ptr, .len = output.len }, .{ .ptr = history.ptr, .len = if (caller_storage) history.len - 1 else 0 }, .{ .ptr = @ptrCast(workspace.ptr), .len = workspace.len * @sizeOf(u32) }, zstd_options)) |_| {
        short_history = !caller_storage;
    } else |err| {
        short_history = caller_storage and err == error.CapacityException;
    }
    check(short_history, if (caller_storage) "Bypass short history reports CapacityException" else "Bypass foreign encoder ignores short history");
    var short_workspace = false;
    if (bypass_module.zstdEncode(.{ .ptr = input.ptr, .len = input.len }, .{ .ptr = output.ptr, .len = output.len }, .{ .ptr = history.ptr, .len = history.len }, .{ .ptr = @ptrCast(workspace.ptr), .len = if (caller_storage) @sizeOf(u32) else 0 }, zstd_options)) |_| {
        short_workspace = !caller_storage;
    } else |err| {
        short_workspace = caller_storage and err == error.CapacityException;
    }
    check(short_workspace, if (caller_storage) "Bypass short workspace reports CapacityException" else "Bypass foreign encoder ignores short workspace");
    var short_output = false;
    if (bypass_module.zstdEncode(.{ .ptr = input.ptr, .len = input.len }, .{ .ptr = output.ptr, .len = bound - 1 }, .{ .ptr = history.ptr, .len = history.len }, .{ .ptr = @ptrCast(workspace.ptr), .len = workspace.len * @sizeOf(u32) }, zstd_options)) |_| {
        short_output = false;
    } else |err| {
        short_output = err == error.CapacityException;
    }
    check(short_output, "Bypass short output reports CapacityException");
    const encoded_len = try bypass_module.zstdEncode(.{ .ptr = input.ptr, .len = input.len }, .{ .ptr = output.ptr, .len = output.len }, .{ .ptr = history.ptr, .len = history.len }, .{ .ptr = @ptrCast(workspace.ptr), .len = workspace.len * @sizeOf(u32) }, zstd_options);
    check(encoded_len <= bound, "Bypass encode stays within its analytic bound");
    const decoded = try allocator.alloc(u8, input.len);
    const decoded_len = try bypass_module.zstdDecodeStream(.{ .ptr = output.ptr, .len = encoded_len }, .{ .ptr = decoded.ptr, .len = decoded.len }, .{ .ptr = history.ptr, .len = history.len }, zstd_options);
    check(decoded_len == input.len and std.mem.eql(u8, decoded, input), "Bypass encode and decode round trip");
}

pub fn main(init: std.process.Init) !void {
    if (comptime options.leaf_impl != .onprem) {
        try std.Io.File.stdout().writeStreamingAll(init.io, "compose_ab skipped: leaf_impl is not onprem\n");
        return;
    }
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    const allocator = arena.allocator();

    const corpus = try makeCorpus(allocator, 1 << 20);
    const compressed = try encodeCorpus(allocator, corpus);

    const kernel = try decodeKernel(allocator, compressed, .{}, false);
    const bypass = try decodeBypass(allocator, compressed);
    var kernel_ns: u64 = std.math.maxInt(u64);
    var bypass_ns: u64 = std.math.maxInt(u64);
    for (0..throughput_rounds) |_| {
        const kernel_start = nowNs(init.io);
        _ = try decodeKernel(allocator, compressed, .{}, false);
        kernel_ns = @min(kernel_ns, nowNs(init.io) - kernel_start);
        const bypass_start = nowNs(init.io);
        _ = try decodeBypass(allocator, compressed);
        bypass_ns = @min(bypass_ns, nowNs(init.io) - bypass_start);
    }
    const kernel_mb_per_s = @as(f64, @floatFromInt(corpus.len)) / @as(f64, @floatFromInt(kernel_ns)) * 1e3;
    const bypass_mb_per_s = @as(f64, @floatFromInt(corpus.len)) / @as(f64, @floatFromInt(bypass_ns)) * 1e3;
    std.debug.print("Bypass row (report only): kernel {d:.1} MB/s, bypass {d:.1} MB/s.\n", .{ kernel_mb_per_s, bypass_mb_per_s });
    check(kernel != null and bypass.steps == kernel.?.steps, "Kernel and bypass step counts match");
    check(std.mem.eql(u8, kernel.?.bytes, corpus), "Kernel decode matches the corpus");
    check(std.mem.eql(u8, bypass.bytes, corpus), "Bypass decode matches the corpus");
    check(std.mem.eql(u8, kernel.?.bytes, bypass.bytes), "Kernel and bypass output is byte-identical");

    var multi: std.ArrayList(u8) = .empty;
    try multi.appendSlice(allocator, compressed);
    try multi.appendSlice(allocator, compressed);
    var joined_corpus: std.ArrayList(u8) = .empty;
    try joined_corpus.appendSlice(allocator, corpus);
    try joined_corpus.appendSlice(allocator, corpus);
    const kernel_multi = try decodeKernel(allocator, multi.items, .{}, false);
    check(kernel_multi != null and std.mem.eql(u8, kernel_multi.?.bytes, joined_corpus.items), "Multi-member stream decodes to the joined corpus");

    const budget_limited = try decodeKernel(allocator, compressed, .{ .max_decoded = corpus.len - 1 }, true);
    check(budget_limited == null, "The decoded budget trips mid-stream");

    const storage = try allocStateStorage(allocator);
    var session = try drivers.gzipDecodeSession(storage, .{}, gzip.default_provider);
    session.destroy();
    session.destroy();
    const after_destroy = session.step(compressed, &.{}, false);
    var destroy_invalid_call = false;
    if (after_destroy.exception) |exception| {
        destroy_invalid_call = exception == error.CallException;
    }
    check(after_destroy.status == .failed and destroy_invalid_call, "A step after destroy returns invalid_call");

    var truncated_failed = false;
    _ = decodeKernel(allocator, compressed[0 .. compressed.len - 5], .{}, false) catch |err| {
        truncated_failed = err == error.UnexpectedFailure;
    };
    check(truncated_failed, "A truncated stream fails");

    var encode_history: [gzip.deflate_history_size]u8 = undefined;
    const bound = drivers.gzipEncodedSizeBound(corpus.len);
    const one_out = try allocator.alloc(u8, bound);
    const one_size = try drivers.gzipEncode(one_out, corpus, &encode_history, drivers.default_encode_options, .bounded);
    const two_out = try allocator.alloc(u8, one_size);
    const two_size = try drivers.gzipEncode(two_out, corpus, &encode_history, drivers.default_encode_options, .measured);
    check(one_size == two_size, "Both sizing modes produce identical sizes");
    check(std.mem.eql(u8, one_out[0..one_size], two_out[0..two_size]), "Bounded encode is byte-identical to measured encode");
    check(one_size <= bound, "The bounded encode stays within the analytic bound");
    const tight_two = try allocator.alloc(u8, two_size);
    const tight_size = try drivers.gzipEncode(tight_two, corpus, &encode_history, drivers.default_encode_options, .measured);
    check(tight_size == two_size, "Measured mode accepts an exact-size sink");
    const undersized = drivers.gzipEncode(one_out[0 .. bound - 1], corpus, &encode_history, drivers.default_encode_options, .bounded);
    check(undersized == error.CapacityException, "Bounded mode enforces capacity before encoding");
    const roundtrip = try decodeKernel(allocator, one_out[0..one_size], .{}, false);
    check(roundtrip != null and std.mem.eql(u8, roundtrip.?.bytes, corpus), "Bounded-mode output decodes through the session");

    try checkBypassMapping(allocator);

    {
        const pipe_storage = try allocStateStorage(allocator);
        var pipe_session = try drivers.gzipDecodeSession(pipe_storage, .{}, gzip.default_provider);
        var upper: std.ArrayList(u8) = .empty;
        var pos: usize = 0;
        var steps: usize = 0;
        while (steps < 100000) : (steps += 1) {
            const take = @min(65536, compressed.len - pos);
            var scratch: [98304]u8 = undefined;
            const result = pipe_session.step(compressed[pos..][0..take], &scratch, pos + take == compressed.len);
            for (scratch[0..result.produced]) |byte| {
                try upper.append(allocator, if (byte >= 'a' and byte <= 'z') byte - 32 else byte);
            }
            if (result.status == .failed) return error.UnexpectedFailure;
            if (result.status == .done) break;
            if (result.consumed == 0 and result.produced == 0) return error.NoProgress;
            pos += result.consumed;
        }
        if (steps == 100000) return error.NoProgress;
        var expected_upper: std.ArrayList(u8) = .empty;
        for (corpus) |byte| {
            try expected_upper.append(allocator, if (byte >= 'a' and byte <= 'z') byte - 32 else byte);
        }
        check(std.mem.eql(u8, upper.items, expected_upper.items), "A caller-built filter pipeline matches the transformed corpus");
    }
    {
        const cancel_storage = try allocStateStorage(allocator);
        var cancel_session = try drivers.gzipDecodeSession(cancel_storage, .{}, gzip.default_provider);
        var prefix: std.ArrayList(u8) = .empty;
        var pos: usize = 0;
        var steps: usize = 0;
        while (steps < 5) {
            steps += 1;
            const take = @min(65536, compressed.len - pos);
            var scratch: [98304]u8 = undefined;
            const result = cancel_session.step(compressed[pos..][0..take], &scratch, false);
            try prefix.appendSlice(allocator, scratch[0..result.produced]);
            if (result.status == .failed) return error.UnexpectedFailure;
            pos += result.consumed;
        }
        cancel_session.destroy();
        check(std.mem.eql(u8, prefix.items, corpus[0..prefix.items.len]), "A mid-stream cancel yields an exact corpus prefix");
        const after = cancel_session.step(compressed, &.{}, false);
        check(after.status == .failed, "A cancelled session rejects further steps");
    }
    {
        const reent_a = try allocStateStorage(allocator);
        const reent_b = try allocStateStorage(allocator);
        var session_a = try drivers.gzipDecodeSession(reent_a, .{}, gzip.default_provider);
        const state_b = try drivers.gzipDecodeInit(reent_b, .{}, gzip.default_provider);
        var out_a: std.ArrayList(u8) = .empty;
        var out_b: std.ArrayList(u8) = .empty;
        var pos_a: usize = 0;
        var pos_b: usize = 0;
        var guard: usize = 0;
        while (guard < 100000) {
            guard += 1;
            const take_a = @min(32768, compressed.len - pos_a);
            const take_b = @min(32768, compressed.len - pos_b);
            var scratch: [65536]u8 = undefined;
            const ra = session_a.step(compressed[pos_a..][0..take_a], &scratch, pos_a + take_a == compressed.len);
            try out_a.appendSlice(allocator, scratch[0..ra.produced]);
            pos_a += ra.consumed;
            var scratch_b: [65536]u8 = undefined;
            const rb = drivers.gzipDecodeStep(state_b, compressed[pos_b..][0..take_b], &scratch_b, pos_b + take_b == compressed.len);
            try out_b.appendSlice(allocator, scratch_b[0..rb.produced]);
            pos_b += rb.consumed;
            if (ra.status == .done and rb.status == .done) break;
        }
        check(std.mem.eql(u8, out_a.items, corpus) and std.mem.eql(u8, out_b.items, corpus), "Interleaved sessions stay isolated");
    }

    if (failures != 0) std.process.exit(1);
    std.debug.print("Compose AB suite: all checks passed.\n", .{});
}

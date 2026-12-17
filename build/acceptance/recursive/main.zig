const std = @import("std");

const build_options = @import("build_options");
const libstd = @import("libstd");

const assembly = libstd.assembly;
const drivers = assembly.drivers;
const deflate = assembly.seam.deflate;

fn expectedOrdinal(mode: []const u8) !u8 {
    if (std.mem.eql(u8, mode, "onprem")) return 0;
    if (std.mem.eql(u8, mode, "offprem")) return 1;
    if (std.mem.eql(u8, mode, "vendor")) return 2;
    if (std.mem.eql(u8, mode, "system")) return 3;
    if (std.mem.eql(u8, mode, "mergeable")) return 0;
    return error.UnknownMode;
}

fn expectIdentity(mode: []const u8) !void {
    const want = try expectedOrdinal(mode);
    const got: u8 = @backingInt(deflate.default_provider);
    if (got != want) {
        std.debug.print("consumer: provider default {d}, expected {d} for {s}.\n", .{ got, want, mode });
        return error.ProviderDefault;
    }
    const served = [_]deflate.Provider{ .onprem, .offprem, .vendor, .system };
    const expected = if (std.mem.eql(u8, mode, "mergeable"))
        [_]bool{ true, true, true, false }
    else if (std.mem.eql(u8, mode, "onprem"))
        [_]bool{ true, false, false, false }
    else if (std.mem.eql(u8, mode, "offprem"))
        [_]bool{ false, true, false, false }
    else if (std.mem.eql(u8, mode, "vendor"))
        [_]bool{ false, false, true, false }
    else
        [_]bool{ false, false, false, true };
    for (served, expected) |provider, wanted| {
        if (deflate.decodeServed(provider) != wanted) {
            std.debug.print("consumer: decodeServed({s}) is {}, expected {} for {s}.\n", .{
                @tagName(provider), !wanted, wanted, mode,
            });
            return error.ProviderServed;
        }
    }
    if (std.mem.eql(u8, mode, "vendor")) {
        if (!deflate.encodeServed(.vendor) or deflate.encodeServed(.onprem)) return error.ProviderEncode;
    } else if (std.mem.eql(u8, mode, "system")) {
        if (!deflate.encodeServed(.system) or deflate.encodeServed(.onprem)) return error.ProviderEncode;
    } else if (std.mem.eql(u8, mode, "onprem")) {
        if (!deflate.encodeServed(.onprem)) return error.ProviderEncode;
    } else if (std.mem.eql(u8, mode, "offprem")) {
        if (!deflate.encodeServed(.offprem)) return error.ProviderEncode;
    } else {
        if (!deflate.encodeServed(.onprem) or !deflate.encodeServed(.offprem) or !deflate.encodeServed(.vendor)) return error.ProviderEncode;
    }
}

fn fillCorpus(buffer: []u8) void {
    var state: u64 = 0x9e3779b97f4a7c15;
    var index: usize = 0;
    while (index < buffer.len) : (index += 8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        const word = std.mem.toBytes(state);
        const take = @min(@as(usize, 8), buffer.len - index);
        @memcpy(buffer[index..][0..take], word[0..take]);
    }
}

fn gzipRoundTrip(allocator: std.mem.Allocator, corpus: []const u8) !usize {
    const compressed = try allocator.alloc(u8, drivers.gzipEncodedSizeBound(corpus.len));
    defer allocator.free(compressed);
    var history: [assembly.grammar.gzip.deflate_history_size]u8 = undefined;
    const compressed_len = try drivers.gzipEncode(compressed, corpus, &history, drivers.default_encode_options, .bounded);
    if (compressed_len < 2 or compressed[0] != 0x1f or compressed[1] != 0x8b) return error.GzipFraming;

    const storage_plan = drivers.gzipDecodeStorage();
    const raw_storage = try allocator.alloc(u8, storage_plan + @alignOf(drivers.GzipDecode));
    defer allocator.free(raw_storage);
    const base = @intFromPtr(raw_storage.ptr);
    const aligned = std.mem.alignForward(usize, base, @alignOf(drivers.GzipDecode));
    const storage = raw_storage[aligned - base ..][0..storage_plan];
    var session = try drivers.gzipDecodeSession(storage, .{}, deflate.default_provider);

    const decoded = try allocator.alloc(u8, corpus.len);
    defer allocator.free(decoded);
    var position: usize = 0;
    var produced: usize = 0;
    var guard: usize = 0;
    while (guard < 1_000_000) {
        guard += 1;
        var scratch: [98304]u8 = undefined;
        const take = @min(@as(usize, 65536), compressed_len - position);
        const step = session.step(compressed[position..][0..take], &scratch, position + take == compressed_len);
        if (step.status == .failed) return error.GzipFailed;
        @memcpy(decoded[produced..][0..step.produced], scratch[0..step.produced]);
        produced += step.produced;
        position += step.consumed;
        if (step.status == .done) break;
        if (step.consumed == 0 and step.produced == 0) return error.NoProgress;
    }
    if (position != compressed_len) return error.GzipConsumed;
    if (produced != corpus.len) return error.GzipLength;
    if (!std.mem.eql(u8, decoded, corpus)) return error.GzipContent;
    return compressed_len;
}

pub fn main() !void {
    var safe_allocator: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();
    const mode = build_options.impl;

    try expectIdentity(mode);

    var corpus: [1 << 16]u8 = undefined;
    fillCorpus(&corpus);
    const compressed_len = try gzipRoundTrip(allocator, &corpus);
    std.debug.print("consumer: {s} provider={d} gzip {d} -> {d} bytes roundtrip ok\n", .{
        mode, @backingInt(deflate.default_provider), corpus.len, compressed_len,
    });
}

const std = @import("std");

const bench_shim = @import("bench_shim");

const runner = @import("runner.zig");

const bcj = bench_shim.bcj;
const brotli = bench_shim.brotli;
const checksum = bench_shim.checksum;
const crypto = bench_shim.crypto;
const Sha256Mb = crypto.Sha256Mb;
const delta = bench_shim.delta;
const kernels = bench_shim.kernels;

const buffer_len_bytes = 1 << 20;

fn HashCase(comptime Hash: type, comptime mode: enum { simple, seeded, crypto }) type {
    return struct {
        input: []const u8,
        pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
            _ = allocator;
            var hash = switch (mode) {
                .simple => Hash.bind(checksum.default_provider, {}),
                .seeded => Hash.bind(checksum.default_provider, 0),
                .crypto => Hash.bind(crypto.default_provider, .{}),
            };
            hash.update(self.input);
            std.mem.doNotOptimizeAway(switch (mode) {
                .simple, .seeded => hash.final({}),
                .crypto => hash.finalResult(),
            });
        }
    };
}

const Adler32Case = HashCase(checksum.Adler32, .simple);
const Crc32Case = HashCase(checksum.Crc32, .simple);
const XzCrc64Case = HashCase(checksum.XzCrc64, .simple);
const Bzip2Crc32Case = HashCase(checksum.Bzip2Crc32, .simple);
const XxHash64Case = HashCase(checksum.XxHash64, .seeded);
const XxHash32Case = HashCase(checksum.XxHash32, .seeded);
const Sha1Case = HashCase(crypto.Sha1, .crypto);
const Sha256Case = HashCase(crypto.Sha256, .crypto);

fn sequentialKey(comptime n: usize) [n]u8 {
    var key: [n]u8 = undefined;
    for (&key, 0..) |*byte, index| byte.* = @intCast(index);
    return key;
}

const aes_key256 = sequentialKey(32);
const aes_batch_bytes: usize = 4096;

const AesBlockCase = struct {
    input: []const u8,
    output: []u8,
    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        var offset: usize = 0;
        while (offset < self.input.len) : (offset += crypto.block_length) {
            const block = self.input[offset..][0..crypto.block_length].*;
            const transformed = crypto.aesEncryptBlock(crypto.default_provider, &aes_key256, block) catch @panic("aes block case failed");
            @memcpy(self.output[offset..][0..crypto.block_length], &transformed);
        }
        std.mem.doNotOptimizeAway(self.output[self.output.len - 1]);
    }
};

const AesCipherCase = struct {
    input: []const u8,
    output: []u8,
    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        const cipher = crypto.AesEncryptor.init(crypto.default_provider, &aes_key256) catch @panic("aes cipher case failed");
        var buffer: [aes_batch_bytes]u8 = undefined;
        var offset: usize = 0;
        while (offset < self.input.len) {
            const count = @min(buffer.len, self.input.len - offset);
            var done: usize = 0;
            while (done < count) : (done += crypto.block_length) {
                cipher.cryptBlock(buffer[done..][0..crypto.block_length], self.input[offset + done ..][0..crypto.block_length]);
            }
            @memcpy(self.output[offset..][0..count], buffer[0..count]);
            offset += count;
        }
        std.mem.doNotOptimizeAway(self.output[self.output.len - 1]);
    }
};

const AesCtrCase = struct {
    input: []const u8,
    output: []u8,
    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        crypto.winzipCtr(crypto.default_provider, &aes_key256, self.output, self.input) catch @panic("aes ctr case failed");
        std.mem.doNotOptimizeAway(self.output[self.output.len - 1]);
    }
};

const CopyMatchCase = struct {
    window: []u8,
    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        const distances = [_]u32{ 1, 2, 3, 4, 5, 8, 15, 16, 17, 64, 4096, 32768 };
        const lengths = [_]u32{ 4, 8, 16, 32, 273, 300 };
        var produced: usize = @min(65536, self.window.len / 2);
        var mix: usize = 0;
        outer: while (produced + 400 < self.window.len) {
            for (distances) |distance| {
                for (lengths) |length| {
                    if (produced + length > self.window.len) break :outer;
                    kernels.copyMatch(self.window, produced, distance, length);
                    produced += length;
                    mix += self.window[produced - 1];
                }
            }
        }
        std.mem.doNotOptimizeAway(mix);
    }
};

const BrotliDecodeCase = struct {
    encoded: []const u8,
    output: []u8,
    scratch: []u8,
    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        const n = brotli.decode(self.encoded, self.output, self.scratch, .{}) catch
            @panic("brotli decode case failed");
        std.mem.doNotOptimizeAway(n);
    }
};

const DeltaCase = struct {
    work: []u8,
    distance: delta.Distance,
    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        delta.encode(self.work, self.distance);
        delta.decode(self.work, self.distance);
        std.mem.doNotOptimizeAway(self.work[self.work.len - 1]);
    }
};

const BcjArm64Case = struct {
    work: []u8,
    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        bcj.encode(.arm64, 0, self.work);
        bcj.decode(.arm64, 0, self.work);
        std.mem.doNotOptimizeAway(self.work[self.work.len - 1]);
    }
};

const Sha256Mb4Case = struct {
    inputs: [4][]const u8,
    digests: [4][32]u8 = undefined,
    pub fn run(self: *@This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        var lanes = Sha256Mb(4).init();
        inline for (0..4) |lane| lanes.update(lane, self.inputs[lane]);
        var mix: u32 = 0;
        inline for (0..4) |lane| {
            lanes.final(lane, &self.digests[lane]);
            mix ^= std.mem.readInt(u32, self.digests[lane][0..4], .little);
        }
        std.mem.doNotOptimizeAway(mix);
    }
};

const lane_unit_bytes: usize = 4096;

const LaneSource = struct {
    pub const Exception = error{
        CallException,
        UnsupportedException,
        CapacityException,
        ResourceException,
        InternalException,
    };

    total: u32,

    pub fn nextUnit(self: *LaneSource, ordinal: u32, staging: []u8) Exception!?bench_shim.lanes.Unit {
        if (ordinal >= self.total) return null;
        if (staging.len < lane_unit_bytes) return error.CapacityException;
        return .{
            .ordinal = ordinal,
            .input = &.{},
            .output = staging[0..lane_unit_bytes],
            .decoded_size = lane_unit_bytes,
        };
    }

    pub fn decode(_: *LaneSource, unit: bench_shim.lanes.Unit, scratch: []u8) Exception!usize {
        _ = scratch;
        @memset(unit.output, @truncate(unit.ordinal));
        return unit.output.len;
    }
};

const LaneDriverCase = struct {
    staging: [bench_shim.lanes.max_lanes][]u8,
    units: u32,
    threaded: ?*bench_shim.threaded.Threaded = null,
    lanes: u8 = 1,

    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        var buffers: [bench_shim.lanes.max_lanes]bench_shim.lanes.Lane = @splat(.{});
        for (&buffers, 0..) |*buffer, index| buffer.staging = self.staging[index];
        var options: bench_shim.lanes.Options = .{ .lanes = self.lanes };
        if (self.threaded) |pool| {
            options.executor = pool.handle();
            options.join = pool.join();
        }
        var decoder = bench_shim.lanes.Decoder(LaneSource).init(
            .{ .total = self.units },
            options,
            buffers,
        ) catch |err| std.debug.panic("lane driver case failed: {s}", .{@errorName(err)});
        var delivered: u32 = 0;
        while (decoder.next() catch |err| std.debug.panic("lane driver case failed: {s}", .{@errorName(err)})) |_| delivered += 1;
        std.mem.doNotOptimizeAway(delivered);
    }
};

var noop_context: u8 = 0;

fn noopWait(_: *anyopaque) callconv(.c) u32 {
    return bench_shim.executor.status.ok;
}

fn inlineJoin() bench_shim.lanes.Join {
    return .{ .context = &noop_context, .wait = noopWait };
}

const seekable_options: bench_shim.zstd_seekable.Options = .{ .frame_size = 1 << 17, .tuning = .{ .window_size = 1 << 17 } };

const SeekableFixture = struct {
    encoded_storage: []u8,
    encoded_len: usize,
    output: []u8,
    workspace: []u8,

    fn init(allocator: std.mem.Allocator, payload: []const u8) !SeekableFixture {
        const frame_options = bench_shim.zstd_seekable.frameOptions(seekable_options);
        const history = try allocator.alloc(u8, bench_shim.zstd_seekable.historySize(seekable_options));
        defer allocator.free(history);
        const encoder_workspace = try allocator.alloc(u32, bench_shim.zstd.encoderWorkspaceU32Count(0, seekable_options.frame_size, frame_options));
        defer allocator.free(encoder_workspace);
        const entries = try allocator.alloc(bench_shim.zstd_seekable.Record, bench_shim.zstd_seekable.frameCountFor(payload.len, seekable_options));
        defer allocator.free(entries);
        const storage = try allocator.alloc(u8, payload.len * 2 + 65536);
        errdefer allocator.free(storage);
        const encoded_len = try bench_shim.zstd_seekable.encode(payload, storage, history, encoder_workspace, entries, seekable_options);
        const output = try allocator.alloc(u8, payload.len);
        errdefer allocator.free(output);
        const workspace = try allocator.alloc(u8, bench_shim.zstd_seekable.workspaceSize(seekable_options, bench_shim.lanes.max_lanes));
        return .{ .encoded_storage = storage, .encoded_len = encoded_len, .output = output, .workspace = workspace };
    }

    fn deinit(self: *SeekableFixture, allocator: std.mem.Allocator) void {
        allocator.free(self.encoded_storage);
        allocator.free(self.output);
        allocator.free(self.workspace);
    }

    fn encoded(self: *const SeekableFixture) []const u8 {
        return self.encoded_storage[0..self.encoded_len];
    }
};

const SeekableLanesCase = struct {
    fixture: *const SeekableFixture,
    lanes: u8,
    threaded: ?*bench_shim.threaded.Threaded = null,

    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        var options: bench_shim.lanes.Options = .{ .lanes = self.lanes, .join = inlineJoin() };
        if (self.threaded) |pool| {
            options.executor = pool.handle();
            options.join = pool.join();
        }
        const total = bench_shim.zstd_seekable.decodeLanes(
            self.fixture.encoded(),
            self.fixture.output,
            self.fixture.workspace,
            seekable_options,
            options,
        ) catch |err| std.debug.panic("seekable lanes case failed: {s}", .{@errorName(err)});
        std.mem.doNotOptimizeAway(total);
    }
};

const XzFixture = struct {
    encoded_storage: []u8,
    encoded_len: usize,
    output: []u8,
    workspace: []u8,

    fn init(allocator: std.mem.Allocator, payload: []const u8) !XzFixture {
        const scratch = try allocator.alloc(
            u8,
            bench_shim.xz.encodeWorkspaceSizeBt(xz_options.dictionary_size) +
                bench_shim.xz.blockRecordScratchSize(payload.len, xz_options.block_size) + 64,
        );
        defer allocator.free(scratch);
        const storage = try allocator.alloc(u8, try bench_shim.xz.requiredSize(payload, scratch, xz_options));
        errdefer allocator.free(storage);
        const encoded_len = try bench_shim.xz.encode(payload, storage, scratch, xz_options);
        const output = try allocator.alloc(u8, payload.len);
        errdefer allocator.free(output);
        const workspace = try allocator.alloc(u8, bench_shim.xz.workspaceSize(xz_options.dictionary_size, bench_shim.lanes.max_lanes));
        return .{ .encoded_storage = storage, .encoded_len = encoded_len, .output = output, .workspace = workspace };
    }

    fn deinit(self: *XzFixture, allocator: std.mem.Allocator) void {
        allocator.free(self.encoded_storage);
        allocator.free(self.output);
        allocator.free(self.workspace);
    }

    fn encoded(self: *const XzFixture) []const u8 {
        return self.encoded_storage[0..self.encoded_len];
    }
};

const XzLanesCase = struct {
    fixture: *const XzFixture,
    lanes: u8,
    threaded: ?*bench_shim.threaded.Threaded = null,

    pub fn run(self: *const @This(), allocator: std.mem.Allocator) void {
        _ = allocator;
        var options: bench_shim.lanes.Options = .{ .lanes = self.lanes, .join = inlineJoin() };
        if (self.threaded) |pool| {
            options.executor = pool.handle();
            options.join = pool.join();
        }
        if (comptime @import("options").leaf_impl == .system) {
            std.debug.print("xz lanes case skipped: the system leaf implementation is not built.\n", .{});
            return;
        }
        const total = bench_shim.xz.decodeLanes(
            self.fixture.encoded(),
            self.fixture.output,
            self.fixture.workspace,
            options,
            bench_shim.xz.default_provider,
        ) catch |err| std.debug.panic("xz lanes case failed: {s}", .{@errorName(err)});
        std.mem.doNotOptimizeAway(total);
    }
};

const xz_options: bench_shim.xz.Options = .{ .dictionary_size = 1 << 17, .check = .crc64, .block_size = 1 << 17 };

pub fn runMicro(init: std.process.Init, config: runner.Config, name_filter: ?[]const u8) !void {
    const allocator = init.gpa;

    const input = try allocator.alloc(u8, buffer_len_bytes);
    defer allocator.free(input);
    const window = try allocator.alloc(u8, buffer_len_bytes);
    defer allocator.free(window);
    var random = std.Random.DefaultPrng.init(0x5eed);
    random.random().bytes(input);
    random.random().bytes(window);

    var benchmark = runner.Benchmark.init(allocator, config);
    defer benchmark.deinit();

    const adler32_case: Adler32Case = .{ .input = input };
    const crc32_case: Crc32Case = .{ .input = input };
    const xz_crc64_case: XzCrc64Case = .{ .input = input };
    const bzip2_crc32_case: Bzip2Crc32Case = .{ .input = input };
    const xxhash64_case: XxHash64Case = .{ .input = input };

    const xxh32_case: XxHash32Case = .{ .input = input };
    const sha1_case: Sha1Case = .{ .input = input };
    const sha256_case: Sha256Case = .{ .input = input };
    const aes_output = try allocator.alloc(u8, buffer_len_bytes);
    defer allocator.free(aes_output);
    const aes_block_case: AesBlockCase = .{ .input = input, .output = aes_output };
    const aes_cipher_case: AesCipherCase = .{ .input = input, .output = aes_output };
    const aes_ctr_case: AesCtrCase = .{ .input = input, .output = aes_output };
    const copy_match_case: CopyMatchCase = .{ .window = window };

    const sentence = "The quick brown fox jumps over the lazy dog. ";
    const compressible = try allocator.alloc(u8, input.len);
    defer allocator.free(compressible);
    var filled: usize = 0;
    while (filled + 65536 <= compressible.len) : (filled += 65536) {
        @memcpy(compressible[filled..][0..sentence.len], sentence);
        var rest = filled + sentence.len;
        while (rest + sentence.len <= filled + 65536) : (rest += sentence.len) {
            @memcpy(compressible[rest..][0..sentence.len], sentence);
        }
        @memcpy(compressible[filled + 32768 ..][0..8192], input[filled .. filled + 8192]);
    }
    @memcpy(compressible[filled..], input[filled..]);

    const bcj_work = try allocator.alloc(u8, buffer_len_bytes);
    defer allocator.free(bcj_work);
    {
        var word_index: usize = 0;
        while (word_index + 4 <= bcj_work.len) : (word_index += 4) {
            const word: u32 = switch (word_index % 16) {
                0 => 0x94000000 | (random.random().int(u32) & 0x03FFFFFF),
                8 => 0x90000000 | (random.random().int(u32) & 0x00FFFFFF),
                else => random.random().int(u32),
            };
            std.mem.writeInt(u32, bcj_work[word_index..][0..4], word, .little);
        }
    }
    const delta_work = try allocator.alloc(u8, buffer_len_bytes);
    defer allocator.free(delta_work);
    @memcpy(delta_work, input);

    const delta_d1_case: DeltaCase = .{ .work = delta_work, .distance = delta.Distance.fromWire(0) };
    const delta_d4_case: DeltaCase = .{ .work = delta_work, .distance = delta.Distance.fromWire(3) };
    const delta_d32_case: DeltaCase = .{ .work = delta_work, .distance = delta.Distance.fromWire(31) };
    const bcj_arm64_case: BcjArm64Case = .{ .work = bcj_work };
    var sha256_mb4_case: Sha256Mb4Case = .{ .inputs = .{ input, window, compressible, input } };

    const lane_staging_bytes = try allocator.alloc(u8, bench_shim.lanes.max_lanes * lane_unit_bytes);
    defer allocator.free(lane_staging_bytes);
    var lane_staging: [bench_shim.lanes.max_lanes][]u8 = undefined;
    for (&lane_staging, 0..) |*slice, index| slice.* = lane_staging_bytes[index * lane_unit_bytes ..][0..lane_unit_bytes];
    var threaded = try bench_shim.threaded.Threaded.init(allocator, 8);
    defer threaded.deinit();
    const lane_driver_case: LaneDriverCase = .{
        .staging = lane_staging,
        .units = 64,
        .threaded = &threaded,
        .lanes = 4,
    };

    var seekable_fixture = try SeekableFixture.init(allocator, compressible);
    defer seekable_fixture.deinit(allocator);
    const seekable_1: SeekableLanesCase = .{ .fixture = &seekable_fixture, .lanes = 1 };
    const seekable_2: SeekableLanesCase = .{ .fixture = &seekable_fixture, .lanes = 2, .threaded = &threaded };
    const seekable_4: SeekableLanesCase = .{ .fixture = &seekable_fixture, .lanes = 4, .threaded = &threaded };
    const seekable_8: SeekableLanesCase = .{ .fixture = &seekable_fixture, .lanes = 8, .threaded = &threaded };

    var xz_fixture = try XzFixture.init(allocator, compressible);
    defer xz_fixture.deinit(allocator);
    const xz_1: XzLanesCase = .{ .fixture = &xz_fixture, .lanes = 1 };
    const xz_2: XzLanesCase = .{ .fixture = &xz_fixture, .lanes = 2, .threaded = &threaded };
    const xz_4: XzLanesCase = .{ .fixture = &xz_fixture, .lanes = 4, .threaded = &threaded };
    const xz_8: XzLanesCase = .{ .fixture = &xz_fixture, .lanes = 8, .threaded = &threaded };

    const compressed = try allocator.alloc(u8, brotli.encodedSizeBound(compressible.len));
    defer allocator.free(compressed);
    const enc_ws = try allocator.alloc(u8, brotli.encode_workspace_size);
    defer allocator.free(enc_ws);
    const brotli_out = try allocator.alloc(u8, compressible.len);
    defer allocator.free(brotli_out);
    const dec_ws = try allocator.alloc(u8, brotli.decode_workspace_size);
    defer allocator.free(dec_ws);
    const enc_len = try brotli.encode(compressible, compressed, enc_ws, .{});
    const brotli_decode_case: BrotliDecodeCase = .{
        .encoded = compressed[0..enc_len],
        .output = brotli_out,
        .scratch = dec_ws,
    };

    const registry = .{
        .{ "checksum.adler32", &adler32_case },
        .{ "checksum.crc32", &crc32_case },
        .{ "checksum.xz_crc64", &xz_crc64_case },
        .{ "checksum.bzip2_crc32", &bzip2_crc32_case },
        .{ "checksum.xxh32", &xxh32_case },
        .{ "checksum.xxh64", &xxhash64_case },
        .{ "crypto.sha1", &sha1_case },
        .{ "crypto.sha256", &sha256_case },
        .{ "crypto.aes_block_enc256", &aes_block_case },
        .{ "crypto.aes_cipher_enc256", &aes_cipher_case },
        .{ "crypto.aes_ctr_256", &aes_ctr_case },
        .{ "kernels.copy_match", &copy_match_case },
        .{ "brotli.decode", &brotli_decode_case },
        .{ "leaf.delta_d1", &delta_d1_case },
        .{ "leaf.delta_d4", &delta_d4_case },
        .{ "leaf.delta_d32", &delta_d32_case },
        .{ "leaf.bcj_arm64", &bcj_arm64_case },
        .{ "crypto.sha256_mb4", &sha256_mb4_case },
        .{ "lanes.driver", &lane_driver_case },
        .{ "lanes.zstd_seekable_1", &seekable_1 },
        .{ "lanes.zstd_seekable_2", &seekable_2 },
        .{ "lanes.zstd_seekable_4", &seekable_4 },
        .{ "lanes.zstd_seekable_8", &seekable_8 },
        .{ "lanes.xz_1", &xz_1 },
        .{ "lanes.xz_2", &xz_2 },
        .{ "lanes.xz_4", &xz_4 },
        .{ "lanes.xz_8", &xz_8 },
    };
    inline for (registry) |entry| {
        if (name_filter == null or std.mem.find(u8, entry[0], name_filter.?) != null) {
            try benchmark.addParam(entry[0], entry[1]);
        }
    }

    try benchmark.run(init.io);
}

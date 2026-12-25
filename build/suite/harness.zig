const std = @import("std");

const options = @import("options");

const abi = @import("abi.zig");
pub const catalog = @import("catalog.zig");
pub const typed = @import("typed.zig");

pub const Id = abi.Id;
pub const Status = abi.Status;
pub const isIdEqual = abi.isIdEqual;

pub const Response = struct {
    byte_length: u64 = 0,
};

pub const param_family_crypto: u16 = 1;
pub const param_family_gzip: u16 = 3;
pub const param_family_zstd: u16 = 4;
pub const param_family_seekable: u16 = 13;
pub const param_family_bzip2: u16 = 5;
pub const param_family_lzma: u16 = 6;
pub const param_family_lz4: u16 = 12;
pub const param_family_deflate: u16 = 8;
pub const param_family_xz: u16 = 7;

const capability_impls = .{
    options.sha256_impl,  options.sha1_impl,       options.hmac_impl,
    options.pbkdf2_impl,  options.adler32_impl,    options.xxh32_impl,
    options.xxh64_impl,   options.aes_impl,        options.crc32_impl,
    options.crc64xz_impl, options.bzip2crc32_impl,
};

pub const offprem_servable = blk: {
    if (options.leaf_impl != .offprem and options.leaf_impl != .mergeable) break :blk false;
    for (capability_impls) |impl| {
        if (impl != .onprem) break :blk true;
    }
    break :blk false;
};

pub const onprem_servable = blk: {
    for (capability_impls) |impl| {
        if (impl != .offprem) break :blk true;
    }
    break :blk false;
};

pub const both_servable = offprem_servable and onprem_servable;

pub const leaf_offprem_default = options.leaf_impl != .onprem;

const system_leaf_default = options.leaf_system or options.leaf_impl == .mergeable;
pub const system_gzip_servable = system_leaf_default and options.system_zlib;
pub const system_bzip2_servable = system_leaf_default and options.system_bzip2;
pub const system_liblzma_servable = system_leaf_default and options.system_liblzma;
pub const system_zstd_servable = system_leaf_default and options.system_zstd;
pub const system_lz4_servable = system_leaf_default and options.system_lz4;
pub const grammar_offprem_default = options.grammar_impl != .onprem;

pub const param_family_filter: u16 = 10;
pub const delta_distance: u32 = 1;
pub const filter_kind: u32 = 2;
pub const bcj2_unpacked_size: u32 = 7;
pub const param_family_ppmd: u16 = 11;
pub const ppmd_order: u32 = 1;
pub const ppmd_memory: u32 = 2;
pub const ppmd_unpack_size: u32 = 3;
pub const zdict_sample_size: u32 = 2;
pub const zdict_dictionary_size: u32 = 3;
pub const gzip_modification_time: u32 = 1;
pub const gzip_extra_flags: u32 = 2;
pub const gzip_operating_system: u32 = 3;
pub const gzip_text: u32 = 4;
pub const gzip_header_crc: u32 = 5;
pub const gzip_extra: u32 = 6;
pub const gzip_name: u32 = 7;
pub const gzip_comment: u32 = 8;
pub const bzip2_block_size: u32 = 1;
pub const lzma_dictionary: u32 = 1;
pub const zstd_window: u32 = 1;
pub const zstd_dictionary: u32 = 2;
pub const zstd_hash_bits: u32 = 3;
pub const zstd_lazy: u32 = 7;
pub const zstd_skip_interior_insert: u32 = 8;
pub const lz4_search_depth: u32 = 5;
pub const zstd_double_hash: u32 = 9;
pub const zstd_row_match: u32 = 10;
pub const zstd_strategy: u32 = 11;
pub const zstd_entropy: u32 = 12;
pub const lzma_match_finder_depth: u32 = 2;
pub const lzma_lazy: u32 = 3;
pub const lzma_match_finder: u32 = 5;
pub const deflate_good: u32 = 1;
pub const deflate_nice: u32 = 2;
pub const deflate_lazy: u32 = 3;
pub const deflate_chain: u32 = 4;
pub const deflate_optimal: u32 = 5;
pub const xz_check: u32 = 1;
pub const xz_filters: u32 = 2;
pub var ids: catalog.Ids = undefined;
pub var catalog_descriptors: []const catalog.AbiDescriptor = &.{};
pub var oracle_io: std.Io = undefined;

pub fn loadCatalog(path: []const u8) !catalog.Catalog {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(oracle_io, path, std.heap.page_allocator, .limited(1 << 20));
    const parsed = try catalog.parse(std.heap.page_allocator, bytes);
    ids = try catalog.loadIds(&parsed);
    catalog.snapshotIds(ids);
    catalog_descriptors = parsed.descriptors;
    return parsed;
}

pub const Scenario = struct {
    name: []const u8,
    suite: []const u8,
    run: *const fn (r: *Runner) anyerror!void,
    workspace_size: usize,
    output_size: usize,
    encoded_size: usize,
    corpus: usize = 0,
};

pub const Plan = struct {
    label: []const u8,
    run: *const fn (r: *Runner) anyerror!void,
    workspace_size: usize,
    output_size: usize,
    encoded_size: usize,
};

pub const PlanRow = struct {
    label: []const u8,
    run: *const fn (r: *Runner) anyerror!void,
    workspace_size: ?usize = null,
    output_size: ?usize = null,
    encoded_size: ?usize = null,
};

pub fn planRows(comptime base: Plan, comptime rows: []const PlanRow) []const Plan {
    const built = comptime blk: {
        @setEvalBranchQuota(10_000);
        var list: [rows.len]Plan = undefined;
        for (rows, 0..) |row, i| {
            list[i] = .{
                .label = row.label,
                .run = row.run,
                .workspace_size = row.workspace_size orelse base.workspace_size,
                .output_size = row.output_size orelse base.output_size,
                .encoded_size = row.encoded_size orelse base.encoded_size,
            };
        }
        break :blk list;
    };
    return &built;
}

pub const Single = struct {
    name: []const u8,
    run: *const fn (r: *Runner) anyerror!void,
    workspace_size: usize,
    output_size: usize,
    encoded_size: usize,
    suite: ?[]const u8 = null,
    corpus: usize = 0,
};

pub fn scenarios(comptime suite: []const u8, comptime plans: []const Plan, comptime singles: []const Single) [plans.len * 4 + singles.len]Scenario {
    @setEvalBranchQuota(100_000);
    var list: [plans.len * 4 + singles.len]Scenario = undefined;
    var index: usize = 0;
    for (plans) |plan| {
        for (0..4) |i| {
            list[index] = .{
                .name = std.fmt.comptimePrint("{s} corpus_0{d}", .{ plan.label, i + 1 }),
                .suite = suite,
                .run = plan.run,
                .workspace_size = plan.workspace_size,
                .output_size = plan.output_size,
                .encoded_size = plan.encoded_size,
                .corpus = i,
            };
            index += 1;
        }
    }
    for (singles) |single| {
        list[index] = .{
            .name = single.name,
            .suite = single.suite orelse suite,
            .run = single.run,
            .workspace_size = single.workspace_size,
            .output_size = single.output_size,
            .encoded_size = single.encoded_size,
            .corpus = single.corpus,
        };
        index += 1;
    }
    return list;
}

pub const Runner = struct {
    gpa: std.mem.Allocator,
    scenario_name: []const u8,
    corpus_index: usize = 0,
    corpus_buffer: [32]u8,
    workspace: []u8 = &.{},
    output: []u8 = &.{},
    encoded: []u8 = &.{},
    response: Response = .{},
    status: u32 = 0,
    required: usize = 0,
    encoded_len: usize = 0,
    profile_id: Id = .{ .low = 0, .high = 0 },
    lzma_dictionary: u64 = 0,
    lzma_match_finder: ?u64 = null,
    sink_accept: u64 = 0,
    input: []const u8 = &.{},
    invalid: []const u8 = &.{},
    invalid_status: u32 = 0,
    corrupt_status: u32 = 0,
    write_exact: bool = false,
    unverified: ?[]const u8 = null,
    unverified_storage: [192]u8 = undefined,
    fault: typed.Fault = std.mem.zeroes(typed.Fault),
    resolution: typed.Resolution = std.mem.zeroes(typed.Resolution),
    progress: typed.Progress = std.mem.zeroes(typed.Progress),
};

pub fn unverified(r: *Runner, reason: []const u8) void {
    if (r.unverified != null) return;
    const length = @min(reason.len, r.unverified_storage.len);
    @memcpy(r.unverified_storage[0..length], reason[0..length]);
    r.unverified = r.unverified_storage[0..length];
}

pub fn unverifiedPrint(r: *Runner, comptime format: []const u8, args: anytype) void {
    var writer: std.Io.Writer = std.Io.Writer.fixed(&r.unverified_storage);
    writer.print(format, args) catch {};
    r.unverified = writer.buffered();
}

pub const leaf_vendor_only = options.leaf_impl == .vendor;

pub fn leafVendorSkip(r: *Runner, reason: []const u8) bool {
    if (!leaf_vendor_only) return false;
    unverified(r, reason);
    return true;
}

pub const grammar_vendor_only = options.grammar_impl == .vendor;

pub fn grammarVendorSkip(r: *Runner, reason: []const u8) bool {
    if (!grammar_vendor_only) return false;
    unverified(r, reason);
    return true;
}

pub const leaf_offprem_only = options.leaf_impl == .offprem;

pub fn leafOffpremSkip(r: *Runner, reason: []const u8) bool {
    if (!leaf_offprem_only) return false;
    unverified(r, reason);
    return true;
}

pub const grammar_offprem_only = options.grammar_impl == .offprem;

pub fn grammarOffpremSkip(r: *Runner, reason: []const u8) bool {
    if (!grammar_offprem_only) return false;
    unverified(r, reason);
    return true;
}

pub fn leafArmSkip(r: *Runner, reason: []const u8) bool {
    if (!leaf_offprem_default) return false;
    unverified(r, reason);
    return true;
}

pub fn requireStatus(r: *Runner, expected: u32) !void {
    if (r.status != expected) {
        std.debug.print("scenario \"{s}\" failed: unexpected status {d}, expected {d}.\n", .{ r.scenario_name, r.status, expected });
        return error.UnexpectedStatus;
    }
}

pub fn xorshiftFill(buffer: []u8, seed_base: u64) void {
    var seed = seed_base;
    for (buffer) |*byte| {
        byte.* = @truncate(seed >> 56);
        seed = seed *% 0x9e3779b97f4a7c15 +% 0x70d5e2f72d5a9c0b;
    }
}

pub fn allBytesEqual(bytes: []const u8, expected: u8) bool {
    for (bytes) |byte| {
        if (byte != expected) return false;
    }
    return true;
}

pub fn containsBytes(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    var index: usize = 0;
    while (index + needle.len <= haystack.len) : (index += 1) {
        if (std.mem.eql(u8, haystack[index .. index + needle.len], needle)) return true;
    }
    return false;
}

fn crcBitwise(comptime T: type, bytes: []const u8, comptime polynomial: T, comptime reflected: bool, comptime initial: T, comptime xor_out: T) T {
    const shift_one: std.math.Log2Int(T) = 1;
    const top_shift: std.math.Log2Int(T) = @intCast(@bitSizeOf(T) - 8);
    const high_shift: std.math.Log2Int(T) = @intCast(@bitSizeOf(T) - 1);
    var crc: T = initial;
    if (comptime reflected) {
        for (bytes) |byte| {
            crc ^= @as(T, byte);
            var bit: u5 = 0;
            while (bit < 8) : (bit += 1) {
                crc = if ((crc & @as(T, 1)) != 0) (crc >> shift_one) ^ polynomial else crc >> shift_one;
            }
        }
    } else {
        for (bytes) |byte| {
            crc ^= @as(T, byte) << top_shift;
            var bit: u5 = 0;
            while (bit < 8) : (bit += 1) {
                crc = if ((crc & (@as(T, 1) << high_shift)) != 0) (crc << shift_one) ^ polynomial else crc << shift_one;
            }
        }
    }
    return crc ^ xor_out;
}

pub fn crc32Ieee(bytes: []const u8) u32 {
    return crcBitwise(u32, bytes, 0xedb8_8320, true, 0xffff_ffff, 0xffff_ffff);
}

pub fn crc64xz(bytes: []const u8) u64 {
    return crcBitwise(u64, bytes, 0xc96c_5795_d787_0f42, true, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff);
}

pub fn bzip2Crc32(bytes: []const u8) u32 {
    return crcBitwise(u32, bytes, 0x04c1_1db7, false, 0xffff_ffff, 0xffff_ffff);
}

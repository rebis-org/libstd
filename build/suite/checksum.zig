const std = @import("std");

const checksum = @import("substrate").primitive.checksum;

const harness = @import("harness.zig");

const seed: u64 = 0x9e3779b97f4a7c15;

const alignments = [_]usize{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };

const fixed_lengths = [_]usize{
    127, 128, 129, 191, 192, 193, 254, 255, 256, 257, 258,
    271, 272, 319, 320, 321, 511, 512, 513,
};

const Family = struct {
    name: []const u8,
    check: *const fn ([]const u8) u64,
    reference: *const fn ([]const u8) u64,
    vector: u64,
};

fn crc32Check(input: []const u8) u64 {
    return checksum.crc32(input);
}

fn crc32Reference(input: []const u8) u64 {
    return harness.crc32Ieee(input);
}

fn crc64xzCheck(input: []const u8) u64 {
    var hash = checksum.XzCrc64.init({});
    hash.update(input);
    return hash.final({});
}

fn crc64xzReference(input: []const u8) u64 {
    return harness.crc64xz(input);
}

fn bzip2Crc32Check(input: []const u8) u64 {
    var hash = checksum.Bzip2Crc32.init({});
    hash.update(input);
    return hash.final({});
}

fn bzip2Crc32Reference(input: []const u8) u64 {
    return harness.bzip2Crc32(input);
}

const families = [_]Family{
    .{ .name = "crc32", .check = crc32Check, .reference = crc32Reference, .vector = 0xcbf4_3926 },
    .{ .name = "crc64xz", .check = crc64xzCheck, .reference = crc64xzReference, .vector = 0x995d_c9bb_df19_39fa },
    .{ .name = "bzip2crc32", .check = bzip2Crc32Check, .reference = bzip2Crc32Reference, .vector = 0xfc89_1918 },
};

fn fillPage(gpa: std.mem.Allocator, len: usize) ![]u8 {
    const page = try gpa.alloc(u8, len);
    harness.xorshiftFill(page, seed);
    return page;
}

fn expectMatch(family: Family, input: []const u8, length: usize, offset: usize, basis: ?usize) !void {
    const expected = family.reference(input);
    const got = family.check(input);
    if (got != expected) {
        std.debug.print("checksum mismatch: {s} size {d}, offset {d}, basis {any}: got {x}, want {x}.\n", .{ family.name, length, offset, basis, got, expected });
        return error.checksum_mismatch;
    }
}

fn runVectors() !void {
    const vector = "123456789";
    for (families) |family| {
        const reference = family.reference(vector);
        if (reference != family.vector or family.check(vector) != family.vector) {
            std.debug.print("checksum vector mismatch: {s}: got {x}, want {x}.\n", .{ family.name, reference, family.vector });
            return error.checksum_vector_mismatch;
        }
    }
}

fn runBasisWindow(family: Family, buffer: []u8, length: usize) !void {
    for (alignments) |offset| {
        const input = buffer[offset..][0..length];
        @memset(input, 0);
        try expectMatch(family, input, length, offset, null);
        for (0..length) |index| {
            for (0..8) |bit| {
                input[index] = @as(u8, 1) << @intCast(bit);
                try expectMatch(family, input, length, offset, index * 8 + bit);
            }
            input[index] = 0;
        }
    }
}

fn runBasis(family: Family, buffer: []u8) !void {
    for (0..65) |length| try runBasisWindow(family, buffer, length);
    for (fixed_lengths) |length| try runBasisWindow(family, buffer, length);
}

fn runSizes() !void {
    const gpa = std.heap.page_allocator;
    const page = try fillPage(gpa, 2 * 1024 * 1024 + 4096);
    defer gpa.free(page);

    const sizes = [_]usize{
        0,       1,   3,   7,   8,   15,  16,  31,   32,   33,   63,   64,   65,
        127,     128, 255, 256, 257, 511, 512, 1024, 4095, 4096, 4097, 8192, 65536,
        1048576,
    };
    for (families) |family| {
        for (sizes) |size| {
            for (alignments) |off| {
                if (off + size > page.len) continue;
                try expectMatch(family, page[off..][0..size], size, off, null);
            }
        }
    }
}

fn runSplitFamily(comptime Hash: type, family: Family, data: []const u8, chunk_size: usize) !void {
    var split = Hash.init({});
    var offset: usize = 0;
    while (offset < data.len) {
        const end = @min(offset + chunk_size, data.len);
        split.update(data[offset..end]);
        offset = end;
    }
    const split_digest: u64 = split.final({});

    var whole = Hash.init({});
    whole.update(data);
    const whole_digest: u64 = whole.final({});
    const expected = family.reference(data);

    if (split_digest != whole_digest or split_digest != expected) {
        std.debug.print("split/whole mismatch: {s} chunk {d}: split {x}, whole {x}, reference {x}.\n", .{ family.name, chunk_size, split_digest, whole_digest, expected });
        return error.split_mismatch;
    }
}

fn runSplitUpdates() !void {
    const gpa = std.heap.page_allocator;
    const data = try fillPage(gpa, 1048576);
    defer gpa.free(data);

    const chunk_sizes = [_]usize{ 7, 123, 257, 1000 };
    for (chunk_sizes) |chunk_size| {
        try runSplitFamily(checksum.Crc32, families[0], data, chunk_size);
        try runSplitFamily(checksum.XzCrc64, families[1], data, chunk_size);
        try runSplitFamily(checksum.Bzip2Crc32, families[2], data, chunk_size);
    }
}

pub fn run(_: *harness.Runner) anyerror!void {
    const gpa = std.heap.page_allocator;
    const basis_buffer = try gpa.alloc(u8, 528);
    defer gpa.free(basis_buffer);

    try runVectors();
    for (families) |family| try runBasis(family, basis_buffer);
    try runSizes();
    try runSplitUpdates();
}

pub const scenarios = harness.scenarios("checksum", &.{
    .{ .label = "checksum kernel equivalence", .run = run, .workspace_size = 0, .output_size = 0, .encoded_size = 0 },
}, &.{});

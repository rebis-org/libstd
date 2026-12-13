const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");

const Exception = exception_prim.Exception;

pub const Check = enum(u8) {
    none = 0,
    crc32 = 1,
    crc64 = 4,
    sha256 = 0x0A,

    pub fn fromWire(value: u8) Exception!Check {
        return std.enums.fromInt(Check, value) orelse error.UnsupportedException;
    }

    pub fn wire(self: Check) u8 {
        return @backingInt(self);
    }

    pub fn size(self: Check) usize {
        return switch (self) {
            .none => 0,
            .crc32 => 4,
            .crc64 => 8,
            .sha256 => 32,
        };
    }

    pub fn digest(self: Check) Digest {
        return Digest.init(self);
    }
};

pub const Digest = union(Check) {
    none: void,
    crc32: checksum.Crc32,
    crc64: checksum.XzCrc64,
    sha256: crypto.Sha256,

    pub fn init(check: Check) Digest {
        return switch (check) {
            .none => .{ .none = {} },
            .crc32 => .{ .crc32 = checksum.Crc32.bind(checksum.default_provider, {}) },
            .crc64 => .{ .crc64 = checksum.XzCrc64.bind(checksum.default_provider, {}) },
            .sha256 => .{ .sha256 = crypto.Sha256.bind(checksum.default_provider, .{}) },
        };
    }

    pub fn update(self: *Digest, bytes: []const u8) void {
        switch (self.*) {
            .none => {},
            .crc32 => |*hash| hash.update(bytes),
            .crc64 => |*hash| hash.update(bytes),
            .sha256 => |*hash| hash.update(bytes),
        }
    }

    pub fn verify(self: *Digest, expected: []const u8) Exception!void {
        const check: Check = std.meta.activeTag(self.*);
        if (expected.len != check.size()) return error.IntegrityException;
        switch (self.*) {
            .none => {},
            .crc32 => |*hash| {
                if (hash.final({}) != std.mem.readInt(u32, expected[0..4], .little))
                    return error.IntegrityException;
            },
            .crc64 => |*hash| {
                if (hash.final({}) != std.mem.readInt(u64, expected[0..8], .little))
                    return error.IntegrityException;
            },
            .sha256 => |*hash| {
                const actual = hash.finalResult();
                if (!std.mem.eql(u8, &actual, expected)) return error.IntegrityException;
            },
        }
    }

    pub fn write(self: *Digest, writer: *std.Io.Writer) Exception!void {
        switch (self.*) {
            .none => {},
            .crc32 => |*hash| {
                var bytes: [4]u8 = undefined;
                std.mem.writeInt(u32, &bytes, hash.final({}), .little);
                try io.writeBytes(writer, &bytes);
            },
            .crc64 => |*hash| {
                var bytes: [8]u8 = undefined;
                std.mem.writeInt(u64, &bytes, hash.final({}), .little);
                try io.writeBytes(writer, &bytes);
            },
            .sha256 => |*hash| {
                const bytes = hash.finalResult();
                try io.writeBytes(writer, &bytes);
            },
        }
    }
};

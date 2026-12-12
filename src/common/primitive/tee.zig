const std = @import("std");

const seam = @import("seam");

const checksum = @import("checksum.zig");
const exception = @import("exception.zig");

const Exception = exception.Exception;

pub const Kinds = packed struct {
    crc32: bool = false,
    crc64: bool = false,
    adler32: bool = false,
    xxh64: bool = false,
};

fn Kind(comptime name: []const u8) type {
    if (comptime std.mem.eql(u8, name, "crc32")) return checksum.Crc32;
    if (comptime std.mem.eql(u8, name, "crc64")) return checksum.XzCrc64;
    if (comptime std.mem.eql(u8, name, "adler32")) return checksum.Adler32;
    if (comptime std.mem.eql(u8, name, "xxh64")) return checksum.XxHash64;
    @compileError("unknown tally: " ++ name);
}

fn bindTally(
    comptime name: []const u8,
    comptime enabled: bool,
    provider: seam.Provider,
    seed: anytype,
) (if (enabled) Kind(name) else void) {
    if (comptime enabled) return Kind(name).bind(provider, seed);
    return {};
}

pub fn CountingTee(comptime kinds: Kinds) type {
    return struct {
        writer: std.Io.Writer,
        downstream: ?*std.Io.Writer,
        poisoned: bool,
        crc32: if (kinds.crc32) Kind("crc32") else void,
        crc64: if (kinds.crc64) Kind("crc64") else void,
        adler32: if (kinds.adler32) Kind("adler32") else void,
        xxh64: if (kinds.xxh64) Kind("xxh64") else void,
        size: u64,

        pub fn init(downstream: ?*std.Io.Writer) @This() {
            return initWithProvider(downstream, seam.default_provider);
        }

        pub fn initWithProvider(downstream: ?*std.Io.Writer, provider: seam.Provider) @This() {
            return .{
                .writer = .{ .vtable = &vtable, .buffer = &.{}, .end = 0 },
                .downstream = downstream,
                .poisoned = false,
                .crc32 = bindTally("crc32", kinds.crc32, provider, {}),
                .crc64 = bindTally("crc64", kinds.crc64, provider, {}),
                .adler32 = bindTally("adler32", kinds.adler32, provider, {}),
                .xxh64 = bindTally("xxh64", kinds.xxh64, provider, 0),
                .size = 0,
            };
        }

        pub fn written(self: *const @This()) Exception!u64 {
            if (self.poisoned) return error.CapacityException;
            return self.size;
        }

        pub fn crc32Value(self: *const @This()) Exception!u32 {
            if (comptime !kinds.crc32) @compileError("the crc32 tally is not enabled");
            if (self.poisoned) return error.CapacityException;
            return self.crc32.final({});
        }

        pub fn adler32Value(self: *const @This()) Exception!u32 {
            if (comptime !kinds.adler32) @compileError("the adler32 tally is not enabled");
            if (self.poisoned) return error.CapacityException;
            return self.adler32.final({});
        }

        pub fn crc64Value(self: *const @This()) Exception!u64 {
            if (comptime !kinds.crc64) @compileError("the crc64 tally is not enabled");
            if (self.poisoned) return error.CapacityException;
            return self.crc64.final({});
        }

        pub fn xxh64Value(self: *const @This()) Exception!u64 {
            if (comptime !kinds.xxh64) @compileError("the xxh64 tally is not enabled");
            if (self.poisoned) return error.CapacityException;
            return self.xxh64.final({});
        }

        fn feed(self: *@This(), part: []const u8) std.Io.Writer.Error!void {
            if (self.downstream) |out| out.writeAll(part) catch {
                self.poisoned = true;
                return error.WriteFailed;
            };
            inline for (comptime @typeInfo(Kinds).@"struct".field_names) |name| {
                if (comptime @field(kinds, name)) @field(self, name).update(part);
            }
        }

        fn drain(writer: *std.Io.Writer, chunks: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("writer", writer));
            if (chunks.len == 0) return 0;
            var total: usize = 0;
            for (chunks[0 .. chunks.len - 1]) |part| {
                total = std.math.add(usize, total, part.len) catch return error.WriteFailed;
            }
            const tail = std.math.mul(usize, chunks[chunks.len - 1].len, splat) catch return error.WriteFailed;
            total = std.math.add(usize, total, tail) catch return error.WriteFailed;
            if (total == 0) return 0;
            for (chunks[0 .. chunks.len - 1]) |part| try self.feed(part);
            const last = chunks[chunks.len - 1];
            for (0..splat) |_| try self.feed(last);
            self.size = std.math.add(u64, self.size, total) catch return error.WriteFailed;
            return total;
        }

        pub const vtable = std.Io.Writer.VTable{
            .drain = drain,
            .flush = std.Io.Writer.noopFlush,
            .rebase = std.Io.Writer.failingRebase,
        };
    };
}

pub const Tee = CountingTee(.{ .crc32 = true, .crc64 = true });

const FailingSink = struct {
    writer: std.Io.Writer,

    fn drain(writer: *std.Io.Writer, chunks: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        _ = writer;
        _ = chunks;
        _ = splat;
        return error.WriteFailed;
    }

    const vtable = std.Io.Writer.VTable{
        .drain = drain,
        .flush = std.Io.Writer.noopFlush,
        .rebase = std.Io.Writer.failingRebase,
    };
};

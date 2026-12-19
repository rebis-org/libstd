const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");

const Exception = exception_prim.Exception;

pub const fixed_header_size = 10;
pub const trailer_size = 8;

const magic_1 = 0x1f;
const magic_2 = 0x8b;
const compression_method_deflate = 8;

pub const Flags = packed struct(u8) {
    text: bool = false,
    header_crc: bool = false,
    extra: bool = false,
    name: bool = false,
    comment: bool = false,
    reserved: u3 = 0,
};

pub const Header = struct {
    flags: Flags,
    modification_time: u32,
    extra_flags: u8,
    operating_system: u8,
    byte_length: usize,
};

pub const HeaderFields = struct {
    modification_time: u32 = 0,
    extra_flags: u8 = 0,
    operating_system: u8 = 255,
    text: bool = false,
    header_crc: bool = false,
    extra: []const u8 = &.{},
    name: []const u8 = &.{},
    comment: []const u8 = &.{},
};

pub const HeaderLayout = struct {
    fields: HeaderFields,
    encoded_len: usize,

    pub fn init(fields: HeaderFields) HeaderLayout {
        return .{ .fields = fields, .encoded_len = encodedLength(fields) };
    }

    pub fn write(self: HeaderLayout, writer: *std.Io.Writer) Exception!void {
        if (self.fields.extra.len > std.math.maxInt(u16)) return error.CallException;
        if (std.mem.findScalar(u8, self.fields.name, 0) != null) return error.CallException;
        if (std.mem.findScalar(u8, self.fields.comment, 0) != null) return error.CallException;

        var fixed: [fixed_header_size]u8 = undefined;
        fixed[0] = magic_1;
        fixed[1] = magic_2;
        fixed[2] = compression_method_deflate;
        fixed[3] = @bitCast(flagsOf(self.fields));
        std.mem.writeInt(u32, fixed[4..8], self.fields.modification_time, .little);
        fixed[8] = self.fields.extra_flags;
        fixed[9] = self.fields.operating_system;

        var hasher = checksum.Crc32.init({});
        hasher.update(&fixed);
        try io.writeBytes(writer, &fixed);
        if (self.fields.extra.len != 0) {
            var xlen: [2]u8 = undefined;
            std.mem.writeInt(u16, &xlen, @intCast(self.fields.extra.len), .little);
            hasher.update(&xlen);
            hasher.update(self.fields.extra);
            try io.writeBytes(writer, &xlen);
            try io.writeBytes(writer, self.fields.extra);
        }
        for ([_][]const u8{ self.fields.name, self.fields.comment }) |field| {
            if (field.len == 0) continue;
            hasher.update(field);
            try io.writeBytes(writer, field);
            try io.writeByte(writer, 0);
            hasher.update(&[_]u8{0});
        }
        if (self.fields.header_crc) {
            var crc: [2]u8 = undefined;
            std.mem.writeInt(u16, &crc, @truncate(hasher.final({})), .little);
            try io.writeBytes(writer, &crc);
        }
    }
};

fn flagsOf(fields: HeaderFields) Flags {
    return .{
        .text = fields.text,
        .header_crc = fields.header_crc,
        .extra = fields.extra.len != 0,
        .name = fields.name.len != 0,
        .comment = fields.comment.len != 0,
    };
}

fn encodedLength(fields: HeaderFields) usize {
    const flags = flagsOf(fields);
    var total: usize = fixed_header_size;
    if (flags.extra) total +|= 2 +| fields.extra.len;
    if (flags.name) total +|= fields.name.len +| 1;
    if (flags.comment) total +|= fields.comment.len +| 1;
    if (flags.header_crc) total +|= 2;
    return total;
}

pub const HeaderScanner = struct {
    phase: Phase = .fixed,
    fixed: [fixed_header_size]u8 = undefined,
    fixed_len: u8 = 0,
    flags: Flags = .{},
    crc: checksum.Crc32 = checksum.Crc32.init({}),
    extra_low: u8 = 0,
    extra_remaining: usize = 0,
    header_crc: [2]u8 = undefined,
    header_crc_len: u8 = 0,
    consumed: usize = 0,

    const Phase = enum {
        fixed,
        extra_size,
        extra_size_high,
        extra,
        name,
        comment,
        header_crc,
        done,
    };

    pub fn init() HeaderScanner {
        return .{};
    }

    pub fn feed(
        self: *HeaderScanner,
        input: []const u8,
        at: *usize,
    ) Exception!?Header {
        while (at.* < input.len and self.phase != .done) {
            switch (self.phase) {
                .fixed => {
                    const take = @min(fixed_header_size - self.fixed_len, input.len - at.*);
                    @memcpy(self.fixed[self.fixed_len..][0..take], input[at.*..][0..take]);
                    self.fixed_len += @intCast(take);
                    self.consumed += take;
                    at.* += take;
                    if (self.fixed_len < fixed_header_size) continue;
                    self.crc.update(&self.fixed);
                    if (self.fixed[0] != magic_1 or self.fixed[1] != magic_2) {
                        return error.DataException;
                    }
                    if (self.fixed[2] != compression_method_deflate) {
                        return error.UnsupportedException;
                    }
                    const flags: Flags = @bitCast(self.fixed[3]);
                    if (flags.reserved != 0) return error.DataException;
                    self.flags = flags;
                    self.afterFixed();
                },
                .extra_size => {
                    self.extra_low = input[at.*];
                    at.* += 1;
                    self.consumed += 1;
                    self.crc.update(&[_]u8{self.extra_low});
                    self.phase = .extra_size_high;
                },
                .extra_size_high => {
                    const high = input[at.*];
                    at.* += 1;
                    self.consumed += 1;
                    self.crc.update(&[_]u8{high});
                    self.extra_remaining = @as(usize, self.extra_low) | (@as(usize, high) << 8);
                    if (self.extra_remaining == 0) self.afterExtra() else self.phase = .extra;
                },
                .extra => {
                    const take = @min(self.extra_remaining, input.len - at.*);
                    self.crc.update(input[at.*..][0..take]);
                    self.extra_remaining -= take;
                    self.consumed += take;
                    at.* += take;
                    if (self.extra_remaining == 0) self.afterExtra();
                },
                .name => {
                    const rest = input[at.*..];
                    if (std.mem.findScalar(u8, rest, 0)) |end| {
                        const take = end + 1;
                        self.crc.update(rest[0..take]);
                        self.consumed += take;
                        at.* += take;
                        self.afterName();
                    } else {
                        self.crc.update(rest);
                        self.consumed += rest.len;
                        at.* = input.len;
                    }
                },
                .comment => {
                    const rest = input[at.*..];
                    if (std.mem.findScalar(u8, rest, 0)) |end| {
                        const take = end + 1;
                        self.crc.update(rest[0..take]);
                        self.consumed += take;
                        at.* += take;
                        self.afterComment();
                    } else {
                        self.crc.update(rest);
                        self.consumed += rest.len;
                        at.* = input.len;
                    }
                },
                .header_crc => {
                    self.header_crc[self.header_crc_len] = input[at.*];
                    at.* += 1;
                    self.consumed += 1;
                    self.header_crc_len += 1;
                    if (self.header_crc_len == 2) {
                        const stored = std.mem.readInt(u16, &self.header_crc, .little);
                        if (stored != @as(u16, @truncate(self.crc.final({})))) {
                            return error.IntegrityException;
                        }
                        self.settle();
                    }
                },
                .done => unreachable,
            }
        }
        return if (self.phase == .done) self.makeHeader() else null;
    }

    fn afterFixed(self: *HeaderScanner) void {
        if (self.flags.extra) {
            self.phase = .extra_size;
        } else if (self.flags.name) {
            self.phase = .name;
        } else if (self.flags.comment) {
            self.phase = .comment;
        } else if (self.flags.header_crc) {
            self.phase = .header_crc;
        } else {
            self.settle();
        }
    }

    fn afterExtra(self: *HeaderScanner) void {
        if (self.flags.name) {
            self.phase = .name;
        } else if (self.flags.comment) {
            self.phase = .comment;
        } else if (self.flags.header_crc) {
            self.phase = .header_crc;
        } else {
            self.settle();
        }
    }

    fn afterName(self: *HeaderScanner) void {
        if (self.flags.comment) {
            self.phase = .comment;
        } else if (self.flags.header_crc) {
            self.phase = .header_crc;
        } else {
            self.settle();
        }
    }

    fn afterComment(self: *HeaderScanner) void {
        if (self.flags.header_crc) {
            self.phase = .header_crc;
        } else {
            self.settle();
        }
    }

    fn settle(self: *HeaderScanner) void {
        self.phase = .done;
    }

    fn makeHeader(self: *const HeaderScanner) Header {
        return .{
            .flags = self.flags,
            .modification_time = std.mem.readInt(u32, self.fixed[4..8], .little),
            .extra_flags = self.fixed[8],
            .operating_system = self.fixed[9],
            .byte_length = self.consumed,
        };
    }
};

pub fn parseHeader(input: []const u8) Exception!Header {
    var scanner = HeaderScanner.init();
    var at: usize = 0;
    return try scanner.feed(input, &at) orelse error.DataException;
}

pub const Trailer = struct {
    crc32: u32,
    size: u32,

    pub fn parse(bytes: []const u8) Exception!Trailer {
        if (bytes.len < trailer_size) return error.DataException;
        return .{
            .crc32 = std.mem.readInt(u32, bytes[0..4], .little),
            .size = std.mem.readInt(u32, bytes[4..8], .little),
        };
    }

    pub fn matches(self: Trailer, crc32: u32, decoded_size: u64) bool {
        return self.crc32 == crc32 and self.size == @as(u32, @truncate(decoded_size));
    }
};

pub fn writeTrailer(writer: *std.Io.Writer, crc32: u32, decoded_size: u64) Exception!void {
    writer.writeInt(u32, crc32, .little) catch return error.IoException;
    writer.writeInt(u32, @truncate(decoded_size), .little) catch return error.IoException;
}

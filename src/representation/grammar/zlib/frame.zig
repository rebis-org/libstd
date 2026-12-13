const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");

const Exception = exception_prim.Exception;

pub const header_size: usize = 2;
pub const trailer_size: usize = 4;
pub const window_size_max: u16 = 32768;

const dictionary_id_size: usize = 4;
const cinfo_max: u4 = 7;
const compression_method_deflate = 8;
const flag_dictionary = 0x20;
const level_default: u2 = 2;

pub const Header = struct {
    window_size: u16,
    dictionary_id: ?u32 = null,

    pub fn parse(input: []const u8) Exception!?Header {
        if (input.len < header_size) return null;
        const cmf = input[0];
        const flg = input[1];
        if (cmf & 0x0f != compression_method_deflate) return error.UnsupportedException;
        const cinfo = cmf >> 4;
        if (cinfo > cinfo_max) return error.UnsupportedException;
        if ((@as(u32, cmf) << 8 | flg) % 31 != 0) return error.DataException;
        const dictionary_id: ?u32 = if (flg & flag_dictionary != 0) blk: {
            if (input.len < header_size + dictionary_id_size) return null;
            break :blk std.mem.readInt(u32, input[header_size..][0..dictionary_id_size], .big);
        } else null;
        return .{
            .window_size = @as(u16, 1) << @intCast(cinfo + 8),
            .dictionary_id = dictionary_id,
        };
    }

    pub fn encodedLength(self: Header) usize {
        return header_size + if (self.dictionary_id != null) dictionary_id_size else 0;
    }

    pub fn hasDictionary(self: Header) bool {
        return self.dictionary_id != null;
    }

    pub fn write(self: Header, writer: *std.Io.Writer) Exception!void {
        const cinfo = cinfoOf(self.window_size) orelse return error.CallException;
        const cmf: u8 = cinfo << 4 | compression_method_deflate;
        var flg: u8 = @as(u8, level_default) << 6;
        if (self.hasDictionary()) flg |= flag_dictionary;
        const remainder = (@as(u32, cmf) << 8 | flg) % 31;
        if (remainder != 0) flg += @intCast(31 - remainder);
        try io.writeBytes(writer, &.{ cmf, flg });
        if (self.dictionary_id) |id| {
            var bytes: [dictionary_id_size]u8 = undefined;
            std.mem.writeInt(u32, &bytes, id, .big);
            try io.writeBytes(writer, &bytes);
        }
    }
};

fn cinfoOf(window_size: u16) ?u8 {
    if (window_size < 256 or window_size > window_size_max) return null;
    if (!std.math.isPowerOfTwo(window_size)) return null;
    const bits: u8 = @intCast(std.math.log2_int(u16, window_size));
    return bits - 8;
}

pub const Trailer = struct {
    adler32: u32,

    pub fn parse(input: []const u8) Exception!Trailer {
        if (input.len < trailer_size) return error.DataException;
        return .{ .adler32 = std.mem.readInt(u32, input[0..trailer_size], .big) };
    }

    pub fn matches(self: Trailer, computed: u32) bool {
        return self.adler32 == computed;
    }

    pub fn write(self: Trailer, writer: *std.Io.Writer) Exception!void {
        writer.writeInt(u32, self.adler32, .big) catch return error.IoException;
    }
};

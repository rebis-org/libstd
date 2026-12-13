const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const bits = @import("bits.zig");

const Exception = exception_prim.Exception;

pub const Map = struct {
    seq_to_unseq: [256]u8 = undefined,
    unseq_to_seq: [256]u8 = undefined,
    in_use: [256]bool = @splat(false),
    count: u32 = 0,

    pub fn parse(reader: *bits.Reader) Exception!Map {
        var map = Map{};
        const present: u16 = @intCast(try reader.readBits(16));
        var group: u32 = 0;
        while (group < 16) : (group += 1) {
            if ((present >> @intCast(15 - group)) & 1 == 0) continue;
            const members: u16 = @intCast(try reader.readBits(16));
            var bit: u32 = 0;
            while (bit < 16) : (bit += 1) {
                if ((members >> @intCast(15 - bit)) & 1 == 0) continue;
                map.add(@intCast(group * 16 + bit));
            }
        }
        if (map.count == 0) return error.DataException;
        return map;
    }

    pub fn of(block: []const u8) Exception!Map {
        var map = Map{};
        for (block) |byte| map.in_use[byte] = true;
        var value: u32 = 0;
        while (value < 256) : (value += 1) {
            if (map.in_use[value]) map.add(@intCast(value));
        }
        if (map.count == 0) return error.InternalException;
        return map;
    }

    fn add(self: *Map, value: u8) void {
        self.in_use[value] = true;
        self.seq_to_unseq[self.count] = value;
        self.unseq_to_seq[value] = @intCast(self.count);
        self.count += 1;
    }

    pub fn write(self: *const Map, writer: *bits.Writer) Exception!void {
        var members: [16]u16 = @splat(0);
        var present: u16 = 0;
        for (0..16) |group| {
            var word: u16 = 0;
            for (0..16) |bit| {
                if (self.in_use[group * 16 + bit]) word |= @as(u16, 1) << @intCast(15 - bit);
            }
            members[group] = word;
            if (word != 0) present |= @as(u16, 1) << @intCast(15 - group);
        }
        try writer.writeBits(16, present);
        for (members) |word| {
            if (word != 0) try writer.writeBits(16, word);
        }
    }
};

pub const List = struct {
    bytes: [256]u8,
    len: u32,

    pub fn init(len: u32) List {
        var list = List{ .bytes = undefined, .len = len };
        var index: u32 = 0;
        while (index < len) : (index += 1) list.bytes[index] = @intCast(index);
        return list;
    }

    pub fn move(self: *List, index: u32) u8 {
        const symbol = self.bytes[index];
        var at = index;
        while (at >= 8) {
            const word = std.mem.readInt(u64, self.bytes[at - 8 ..][0..8], .little);
            std.mem.writeInt(u64, self.bytes[at - 7 ..][0..8], word, .little);
            at -= 8;
        }
        while (at > 0) : (at -= 1) self.bytes[at] = self.bytes[at - 1];
        self.bytes[0] = symbol;
        return symbol;
    }

    pub fn find(self: *const List, symbol: u8) u16 {
        var index: usize = 0;
        const len: usize = self.len;
        while (index + 32 <= len) {
            const chunk: @Vector(32, u8) = self.bytes[index..][0..32].*;
            const hits: u32 = @bitCast(chunk == @as(@Vector(32, u8), @splat(symbol)));
            if (hits != 0) return @intCast(index + @ctz(hits));
            index += 32;
        }
        while (index < len and self.bytes[index] != symbol) index += 1;
        return @intCast(index);
    }
};

const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const bcj = @import("../../leaf/bcj/onprem.zig");
const delta = @import("../../leaf/delta/onprem.zig");

const Exception = exception_prim.Exception;

pub const FilterChoice = enum(u8) {
    none = 0,
    delta = 0x03,
    x86 = 0x04,
    ppc = 0x05,
    ia64 = 0x06,
    arm = 0x07,
    armt = 0x08,
    sparc = 0x09,
    arm64 = 0x0A,
    riscv = 0x0B,

    pub fn bcjKind(self: FilterChoice) ?bcj.Kind {
        return bcj.fromId(@backingInt(self));
    }

    pub fn applyEncode(self: FilterChoice, distance: u16, block: []u8) Exception!void {
        switch (self) {
            .none => {},
            .delta => {
                const value = delta.Distance.fromSpan(distance) orelse return error.CallException;
                delta.encode(block, value);
            },
            else => bcj.encode(self.bcjKind().?, 0, block),
        }
    }

    pub fn write(self: FilterChoice, cursor: *binary.WriteCursor, distance: u16) Exception!void {
        if (self == .none) return;
        cursor.writeUleb128(@backingInt(self)) catch return error.InternalException;
        switch (self) {
            .delta => {
                cursor.writeUleb128(1) catch return error.InternalException;
                const value = delta.Distance.fromSpan(distance) orelse return error.CallException;
                cursor.writeU8(value.wire()) catch return error.InternalException;
            },
            else => cursor.writeUleb128(0) catch return error.InternalException,
        }
    }
};

pub const Filter = union(enum) {
    lzma2: u8,
    delta: delta.Distance,
    bcj: struct { kind: bcj.Kind, start_offset: u32 },
};

pub const FilterChain = struct {
    items: [4]Filter,
    len: u8,

    pub fn parse(cursor: *binary.ReadCursor, count: usize) Exception!FilterChain {
        if (count == 0 or count > 4) return error.DataException;
        var chain: FilterChain = .{ .items = undefined, .len = 0 };
        var lzma2_seen = false;
        for (0..count) |_| {
            const filter_id = try cursor.readUleb128();
            const props_size = try cursor.readUleb128();
            if (props_size > @as(u64, cursor.remaining())) return error.DataException;
            const id: u8 = std.math.cast(u8, filter_id) orelse {
                try cursor.advance(props_size);
                return error.UnsupportedException;
            };
            const item: Filter = switch (id) {
                0x21 => blk: {
                    if (props_size != 1 or lzma2_seen) return error.UnsupportedException;
                    lzma2_seen = true;
                    break :blk .{ .lzma2 = try cursor.readU8() };
                },
                @backingInt(FilterChoice.delta) => blk: {
                    if (props_size != 1) return error.UnsupportedException;
                    break :blk .{ .delta = delta.Distance.fromWire(try cursor.readU8()) };
                },
                0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B => blk: {
                    const kind = bcj.fromId(id).?;
                    const start_offset: u32 = if (props_size == 0)
                        0
                    else if (props_size == 4) inner: {
                        const props = try cursor.readBytes(4);
                        break :inner std.mem.readInt(u32, &props, .little);
                    } else return error.UnsupportedException;
                    if (start_offset % bcj.alignment(kind) != 0) return error.DataException;
                    break :blk .{ .bcj = .{ .kind = kind, .start_offset = start_offset } };
                },
                else => {
                    try cursor.advance(props_size);
                    return error.UnsupportedException;
                },
            };
            const slot: usize = chain.len;
            if (slot >= chain.items.len) return error.UnsupportedException;
            chain.items[slot] = item;
            chain.len += 1;
        }
        if (chain.len == 0) return error.UnsupportedException;
        const last: usize = @as(usize, chain.len) - 1;
        if (chain.items[last] != .lzma2) return error.UnsupportedException;
        return chain;
    }

    pub fn lzma2Props(self: FilterChain) u8 {
        std.debug.assert(self.len != 0);
        return switch (self.items[@as(usize, self.len) - 1]) {
            .lzma2 => |props| props,
            else => unreachable,
        };
    }

    pub fn decode(self: FilterChain, block: []u8) void {
        var index: usize = @as(usize, self.len);
        while (index > 1) {
            index -= 1;
            switch (self.items[index - 1]) {
                .delta => |distance| delta.decode(block, distance),
                .bcj => |options| bcj.decode(options.kind, options.start_offset, block),
                .lzma2 => return,
            }
        }
    }
};

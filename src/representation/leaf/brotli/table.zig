const std = @import("std");

const bits = @import("bits.zig");
const errors = @import("errors.zig");
const spec = @import("spec.zig");

const DecodeError = errors.DecodeError;

pub const Table = struct {
    count: [16]u32 = @splat(0),
    symbols: []u16 = &.{},
    single: u16 = std.math.maxInt(u16),

    pub fn decode(self: *const Table, reader: *bits.Slice) DecodeError!u16 {
        if (self.single != std.math.maxInt(u16)) return self.single;
        var code: u32 = 0;
        var first: u32 = 0;
        var index: u32 = 0;
        var len: u32 = 1;
        while (len <= 15) : (len += 1) {
            code |= try reader.readBit();
            const n = self.count[len];
            if (code -% first < n) {
                const slot = index + (code - first);
                if (slot >= self.symbols.len) return error.DataException;
                return self.symbols[slot];
            }
            index += n;
            first = (first + n) << 1;
            code <<= 1;
        }
        return error.DataException;
    }
};

pub fn canonicalOffsets(counts: [16]u32) [16]u32 {
    var offset: [16]u32 = undefined;
    offset[1] = 0;
    for (1..15) |len| offset[len + 1] = offset[len] + counts[len];
    return offset;
}

pub const Scratch = struct {
    tables: []Table,
    symbols: []u16,
    trees_used: usize = 0,
    cmapl: []u8,
    cmapd: []u8,
    cl_table: Table = .{},
    cl_symbols: [18]u16 = undefined,

    pub fn alloc(self: *Scratch, alphabet: usize) DecodeError!struct { table: *Table, symbols: []u16 } {
        if (alphabet > spec.max_alphabet) return error.DataException;
        if (self.trees_used >= self.tables.len) return error.ResourceException;
        const index = self.trees_used;
        const base = index * spec.max_alphabet;
        self.trees_used += 1;
        const tree = &self.tables[index];
        tree.* = .{};
        tree.symbols = self.symbols[base..][0..alphabet];
        return .{ .table = tree, .symbols = tree.symbols };
    }

    pub const storage_bytes = spec.max_trees * @sizeOf(Table) +
        spec.max_trees * spec.max_alphabet * @sizeOf(u16) +
        64 * 256 + 4 * 256;
    pub const storage_reserve = storage_bytes + @alignOf(Table) - 1;

    pub const Carved = struct { scratch: Scratch, used: usize };

    pub fn carve(storage: []u8) DecodeError!Carved {
        const base = @intFromPtr(storage.ptr);
        const offset = std.mem.alignForward(usize, base, @alignOf(Table)) - base;
        if (storage.len < offset + storage_bytes) return error.ResourceException;
        const body = storage[offset..];
        const tables_bytes = spec.max_trees * @sizeOf(Table);
        const symbols_bytes = spec.max_trees * spec.max_alphabet * @sizeOf(u16);
        const maps_bytes = 64 * 256 + 4 * 256;
        return .{
            .scratch = .{
                .tables = std.mem.bytesAsSlice(Table, @as([]align(@alignOf(Table)) u8, @alignCast(body[0..tables_bytes]))),
                .symbols = std.mem.bytesAsSlice(u16, @as([]align(@alignOf(u16)) u8, @alignCast(body[tables_bytes..][0..symbols_bytes]))),
                .cmapl = body[tables_bytes + symbols_bytes ..][0 .. 64 * 256],
                .cmapd = body[tables_bytes + symbols_bytes ..][64 * 256 ..][0 .. 4 * 256],
            },
            .used = offset + tables_bytes + symbols_bytes + maps_bytes,
        };
    }
};

const std = @import("std");

const bits = @import("bits.zig");
const errors = @import("errors.zig");
const spec = @import("spec.zig");

const DecodeError = errors.DecodeError;

pub const Table = struct {
    pub const root_bits: u6 = 8;
    pub const root_size: usize = 1 << root_bits;

    count: [16]u32 = @splat(0),
    symbols: []u16 = &.{},
    single: u16 = std.math.maxInt(u16),
    root: [root_size]u32 = @splat(0),

    pub fn buildRoot(self: *Table) void {
        self.root = @splat(0);
        if (self.single != std.math.maxInt(u16)) return;
        var code: u32 = 0;
        var index: u32 = 0;
        for (1..16) |len| {
            const n = self.count[len];
            if (len <= root_bits) {
                const base_shift: u5 = @intCast(16 - len);
                const step: u32 = @as(u32, 1) << @intCast(len);
                for (0..n) |k| {
                    const symbol_code: u32 = code + @as(u32, @intCast(k));
                    const reversed: u32 = @bitReverse(@as(u16, @intCast(symbol_code)));
                    const base: u32 = reversed >> base_shift;
                    const entry: u32 = @as(u32, self.symbols[index + k]) | (@as(u32, @intCast(len)) << 16) | (1 << 24);
                    var slot = base;
                    while (slot < root_size) : (slot += step) self.root[slot] = entry;
                }
            }
            code = (code + n) << 1;
            index += n;
        }
    }

    pub fn peekDecode(self: *const Table, reader: anytype) DecodeError!?u16 {
        const root_peek = reader.peekUpTo(root_bits);
        const root_entry = self.root[@intCast(root_peek.bits & (root_size - 1))];
        if (root_entry & (1 << 24) != 0) {
            const root_len: u6 = @intCast((root_entry >> 16) & 0x3f);
            if (root_len <= root_peek.n) {
                reader.drop(root_len);
                return @truncate(root_entry);
            }
        }
        const peeked = reader.peekUpTo(15);
        const peeked_bits: u64 = peeked.bits;
        var code: u32 = 0;
        var first: u32 = 0;
        var index: u32 = 0;
        var len: u32 = 1;
        while (len <= 15 and len <= peeked.n) : (len += 1) {
            const shift: u5 = @intCast(len - 1);
            code = (code << 1) | @as(u32, @intCast((peeked_bits >> shift) & 1));
            const n = self.count[len];
            if (code -% first < n) {
                const slot = index + (code - first);
                if (slot >= self.symbols.len) return error.DataException;
                reader.drop(@intCast(len));
                return self.symbols[slot];
            }
            index += n;
            first = (first + n) << 1;
        }
        if (peeked.n == 15) return error.DataException;
        return null;
    }

    pub fn decode(self: *const Table, reader: *bits.Slice) DecodeError!u16 {
        if (self.single != std.math.maxInt(u16)) return self.single;
        const symbol = try self.peekDecode(reader);
        return symbol orelse return error.DataException;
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

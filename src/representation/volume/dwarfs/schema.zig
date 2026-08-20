const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const root = struct {
    pub const chunks: i16 = 1;
    pub const directories: i16 = 2;
    pub const inodes: i16 = 3;
    pub const chunk_table: i16 = 4;
    pub const symlink_table: i16 = 6;
    pub const uids: i16 = 7;
    pub const gids: i16 = 8;
    pub const modes: i16 = 9;
    pub const names: i16 = 10;
    pub const symlinks: i16 = 11;
    pub const timestamp_base: i16 = 12;
    pub const block_size: i16 = 15;
    pub const total_size: i16 = 16;
    pub const options: i16 = 18;
    pub const dir_entries: i16 = 19;
    pub const shared_files: i16 = 20;
    pub const compact_names: i16 = 24;
    pub const compact_symlinks: i16 = 25;
    pub const hole_block_index: i16 = 34;
};

pub const chunk = struct {
    pub const block: i16 = 1;
    pub const offset: i16 = 2;
    pub const size: i16 = 3;
};

pub const directory = struct {
    pub const parent_entry: i16 = 1;
    pub const first_entry: i16 = 2;
    pub const self_entry: i16 = 3;
};

pub const inode = struct {
    pub const mode_index: i16 = 2;
};

pub const dirent = struct {
    pub const name_index: i16 = 1;
    pub const inode_num: i16 = 2;
};

pub const vector = struct {
    pub const dist: i16 = 1;
    pub const count: i16 = 2;
    pub const item: i16 = 3;
};

pub const string_table = struct {
    pub const buffer: i16 = 1;
    pub const symtab: i16 = 2;
    pub const index: i16 = 3;
    pub const packed_index: i16 = 4;
};

pub const options = struct {
    pub const packed_chunk_table: i16 = 3;
    pub const packed_directories: i16 = 4;
};

const schema_field = struct {
    const relax_type_checks: i16 = 1;
    const layouts: i16 = 2;
    const root_layout: i16 = 3;
    const file_version: i16 = 4;
};

const layout_field = struct {
    const size: i16 = 1;
    const bits: i16 = 2;
    const fields: i16 = 3;
    const type_name: i16 = 4;
};

const member_field = struct {
    const layout: i16 = 1;
    const offset: i16 = 2;
};

pub const Field = struct {
    id: i16,
    layout: i16,
    offset: i16,
};

pub const Layout = struct {
    size: u32,
    bits: u16,
    fields: []const Field,
};

pub const Schema = struct {
    layouts: []const Layout,
    root: i16,

    pub fn layout(self: Schema, id: i16) Exception!Layout {
        if (id < 0) return error.DataException;
        const index: usize = @intCast(id);
        if (index >= self.layouts.len) return error.DataException;
        return self.layouts[index];
    }

    pub fn width(self: Schema, layout_id: i16) Exception!u16 {
        const found = try self.layout(layout_id);
        if (found.bits > 64) return error.DataException;
        return found.bits;
    }
};

pub fn findField(where: Layout, id: i16) ?Field {
    for (where.fields) |candidate| {
        if (candidate.id == id) return candidate;
    }
    return null;
}

pub fn at(base: usize, offset: i16) Exception!usize {
    if (offset < 0) {
        const bits: usize = @intCast(-@as(i32, offset));
        return std.math.add(usize, base, bits) catch error.DataException;
    }
    const bytes: usize = @intCast(offset);
    const bits = std.math.mul(usize, bytes, 8) catch return error.DataException;
    return std.math.add(usize, base, bits) catch error.DataException;
}

pub fn strided(dist: u64, index: usize, stride: u16) Exception!usize {
    const base_bytes = std.math.cast(usize, dist) orelse return error.DataException;
    const base = std.math.mul(usize, base_bytes, 8) catch return error.DataException;
    const step = std.math.mul(usize, index, stride) catch return error.DataException;
    return std.math.add(usize, base, step) catch return error.DataException;
}

pub const Bits = struct {
    data: []const u8,

    pub fn read(self: Bits, pos: usize, width: u16) Exception!u64 {
        if (width == 0) return 0;
        if (width > 64) return error.DataException;
        const total = std.math.mul(usize, self.data.len, 8) catch return error.DataException;
        const end = std.math.add(usize, pos, width) catch return error.DataException;
        if (end > total) return error.DataException;
        const byte_at = pos >> 3;
        const shift: u7 = @intCast(pos & 7);
        const span = (@as(usize, shift) + width + 7) >> 3;
        if (byte_at + span <= self.data.len) {
            var word: u128 = 0;
            for (0..span) |i| {
                word |= @as(u128, self.data[byte_at + i]) << @intCast(8 * i);
            }
            const mask = (@as(u128, 1) << @intCast(width)) - 1;
            return @intCast((word >> shift) & mask);
        }
        var value: u64 = 0;
        for (0..width) |i| {
            const bit = pos + i;
            value |= @as(u64, (self.data[bit >> 3] >> @intCast(bit & 7)) & 1) << @intCast(i);
        }
        return value;
    }
};

pub const Packer = struct {
    data: []u8,

    pub fn write(self: Packer, pos: usize, value: u64, width: u16) Exception!void {
        if (width == 0) return;
        if (width > 64) return error.DataException;
        const total = std.math.mul(usize, self.data.len, 8) catch return error.DataException;
        const end = std.math.add(usize, pos, width) catch return error.DataException;
        if (end > total) return error.DataException;
        const byte_at = pos >> 3;
        const shift: u7 = @intCast(pos & 7);
        const span = (@as(usize, shift) + width + 7) >> 3;
        var word: u128 = 0;
        for (0..span) |i| {
            word |= @as(u128, self.data[byte_at + i]) << @intCast(8 * i);
        }
        const mask = (@as(u128, 1) << @intCast(width)) - 1;
        word = (word & ~(mask << shift)) | ((@as(u128, value) & mask) << shift);
        for (0..span) |i| {
            self.data[byte_at + i] = @truncate(word >> @intCast(8 * i));
        }
    }
};

const Cursor = struct {
    data: []const u8,
    pos: usize = 0,

    fn byte(self: *Cursor) Exception!u8 {
        if (self.pos >= self.data.len) return error.DataException;
        const value = self.data[self.pos];
        self.pos += 1;
        return value;
    }

    fn varint(self: *Cursor) Exception!u64 {
        var shift: u6 = 0;
        var value: u64 = 0;
        while (true) {
            const current = try self.byte();
            if (shift == 63 and (current & 0x7f) > 1) return error.DataException;
            value |= @as(u64, current & 0x7f) << shift;
            if (current & 0x80 == 0) return value;
            if (shift == 63) return error.DataException;
            shift += 7;
        }
    }

    fn zigzag(self: *Cursor) Exception!i64 {
        const value = try self.varint();
        return @bitCast((value >> 1) ^ (0 -% (value & 1)));
    }

    fn i16Value(self: *Cursor) Exception!i16 {
        return std.math.cast(i16, try self.zigzag()) orelse error.DataException;
    }

    fn i32Value(self: *Cursor) Exception!i32 {
        return std.math.cast(i32, try self.zigzag()) orelse error.DataException;
    }

    fn count(self: *Cursor) Exception!usize {
        const raw = try self.varint();
        const value = std.math.cast(usize, raw) orelse return error.DataException;
        if (value > self.data.len - self.pos) return error.DataException;
        return value;
    }

    fn string(self: *Cursor) Exception![]const u8 {
        const length = try self.count();
        const slice = self.data[self.pos..][0..length];
        self.pos += length;
        return slice;
    }

    fn skip(self: *Cursor, kind: u8) Exception!void {
        switch (kind) {
            1, 2 => {},
            3 => _ = try self.byte(),
            4, 5, 6 => _ = try self.varint(),
            8 => _ = try self.string(),
            else => return error.UnsupportedException,
        }
    }
};

const Header = struct {
    id: i16,
    kind: u8,
};

fn nextField(cursor: *Cursor, last: *i16) Exception!?Header {
    const header = try cursor.byte();
    if (header == 0) return null;
    const kind = header & 0x0f;
    if (kind == 0) return error.DataException;
    const delta = header >> 4;
    if (delta != 0) {
        last.* = std.math.add(i16, last.*, @intCast(delta)) catch return error.DataException;
    } else {
        last.* = try cursor.i16Value();
    }
    return .{ .id = last.*, .kind = kind };
}

pub fn parse(raw: []const u8, arena: std.mem.Allocator) Exception!Schema {
    var cursor = Cursor{ .data = raw };
    var last: i16 = 0;
    var layouts: []const Layout = &.{};
    var root_id: i16 = -1;
    while (try nextField(&cursor, &last)) |header| {
        switch (header.id) {
            schema_field.relax_type_checks => {
                if (header.kind != 1 and header.kind != 2) return error.DataException;
            },
            schema_field.layouts => {
                if (header.kind != 11) return error.DataException;
                layouts = try parseLayouts(&cursor, arena);
            },
            schema_field.root_layout => {
                if (header.kind != 4) return error.DataException;
                root_id = try cursor.i16Value();
            },
            schema_field.file_version => {
                if (header.kind != 5) return error.DataException;
                _ = try cursor.i32Value();
            },
            else => try cursor.skip(header.kind),
        }
    }
    if (root_id < 0) return error.DataException;
    const root_index: usize = @intCast(root_id);
    if (root_index >= layouts.len) return error.DataException;
    return .{ .layouts = layouts, .root = root_id };
}

fn parseLayouts(cursor: *Cursor, arena: std.mem.Allocator) Exception![]const Layout {
    const count = try cursor.count();
    if (count == 0) return &.{};
    const header = try cursor.byte();
    if (header >> 4 != 4 or header & 0x0f != 12) return error.UnsupportedException;
    const layouts = arena.alloc(Layout, count) catch return error.ResourceException;
    for (layouts, 0..) |*layout, index| {
        const key = try cursor.i16Value();
        if (key != @as(i16, @intCast(index))) return error.DataException;
        layout.* = try parseLayout(cursor, arena);
    }
    return layouts;
}

fn parseLayout(cursor: *Cursor, arena: std.mem.Allocator) Exception!Layout {
    var size: u32 = 0;
    var bits: u16 = 0;
    var fields: []const Field = &.{};
    var last: i16 = 0;
    while (try nextField(cursor, &last)) |header| {
        switch (header.id) {
            layout_field.size => {
                if (header.kind != 5) return error.DataException;
                const value = try cursor.i32Value();
                if (value < 0) return error.DataException;
                size = @intCast(value);
            },
            layout_field.bits => {
                if (header.kind != 4) return error.DataException;
                const value = try cursor.i16Value();
                if (value < 0) return error.DataException;
                bits = @intCast(value);
            },
            layout_field.fields => {
                if (header.kind != 11) return error.DataException;
                fields = try parseFields(cursor, arena);
            },
            layout_field.type_name => {
                if (header.kind != 8) return error.DataException;
                _ = try cursor.string();
            },
            else => try cursor.skip(header.kind),
        }
    }
    return .{ .size = size, .bits = bits, .fields = fields };
}

fn parseFields(cursor: *Cursor, arena: std.mem.Allocator) Exception![]const Field {
    const count = try cursor.count();
    if (count == 0) return &.{};
    const header = try cursor.byte();
    if (header >> 4 != 4 or header & 0x0f != 12) return error.UnsupportedException;
    const fields = arena.alloc(Field, count) catch return error.ResourceException;
    for (fields) |*field| {
        const key = try cursor.i16Value();
        var layout: i16 = 0;
        var offset: i16 = 0;
        var last: i16 = 0;
        while (try nextField(cursor, &last)) |member| {
            switch (member.id) {
                member_field.layout => {
                    if (member.kind != 4) return error.DataException;
                    layout = try cursor.i16Value();
                },
                member_field.offset => {
                    if (member.kind != 4) return error.DataException;
                    offset = try cursor.i16Value();
                },
                else => try cursor.skip(member.kind),
            }
        }
        field.* = .{ .id = key, .layout = layout, .offset = offset };
    }
    std.mem.sort(Field, fields, {}, struct {
        fn less(_: void, left: Field, right: Field) bool {
            return left.id < right.id;
        }
    }.less);
    for (fields, 0..) |field, index| {
        if (index == 0) continue;
        if (fields[index - 1].id == field.id) return error.DataException;
    }
    return fields;
}

pub fn author(value: Schema, alloc: std.mem.Allocator) Exception![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var writer = Builder{ .out = &out, .alloc = alloc };
    try writer.byte((1 << 4) | 1);
    try writer.byte((1 << 4) | 11);
    try writer.varint(value.layouts.len);
    if (value.layouts.len != 0) try writer.byte(0x4c);
    for (value.layouts, 0..) |layout, index| {
        try writer.zigzag(index);
        try writer.byte((1 << 4) | 5);
        try writer.zigzag(layout.size);
        try writer.byte((1 << 4) | 4);
        try writer.zigzag(layout.bits);
        try writer.byte((1 << 4) | 11);
        try writer.varint(layout.fields.len);
        if (layout.fields.len != 0) try writer.byte(0x4c);
        for (layout.fields) |field| {
            try writer.zigzag(field.id);
            try writer.byte((1 << 4) | 4);
            try writer.zigzag(field.layout);
            try writer.byte((1 << 4) | 4);
            try writer.zigzag(field.offset);
            try writer.byte(0);
        }
        try writer.byte((1 << 4) | 8);
        try writer.varint(0);
        try writer.byte(0);
    }
    try writer.byte((1 << 4) | 4);
    try writer.zigzag(value.root);
    try writer.byte((1 << 4) | 5);
    try writer.zigzag(1);
    try writer.byte(0);
    return out.items;
}

const Builder = struct {
    out: *std.ArrayList(u8),
    alloc: std.mem.Allocator,

    fn byte(self: *Builder, value: u8) Exception!void {
        self.out.append(self.alloc, value) catch return error.ResourceException;
    }

    fn varint(self: *Builder, value: u64) Exception!void {
        var rest = value;
        while (rest >= 0x80) {
            try self.byte(@as(u8, @truncate(rest)) | 0x80);
            rest >>= 7;
        }
        try self.byte(@intCast(rest));
    }

    fn zigzag(self: *Builder, value: anytype) Exception!void {
        const wide: i64 = @intCast(value);
        try self.varint(@as(u64, @bitCast((wide << 1) ^ (wide >> 63))));
    }
};

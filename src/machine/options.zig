const std = @import("std");

pub const kind_scalar: u32 = 0;
pub const kind_bytes: u32 = 1;
pub const kind_chain: u32 = 2;

pub const max_records: usize = 48;
pub const max_depth: usize = 4;

pub const Record = struct {
    tag: u32,
    kind: u32,
    scalar: u64 = 0,
    bytes: []const u8 = &.{},
    chain: []const Record = &.{},
};

pub const ParseError = error{ MalformedOptions, DuplicateOption, TooManyOptions };

fn align8(value: usize) usize {
    return std.mem.alignForward(usize, value, 8);
}

const Cursor = struct {
    buf: []const u8,
    pos: usize = 0,

    fn word(self: *Cursor) ParseError!u32 {
        if (self.pos + 4 > self.buf.len) return error.MalformedOptions;
        const value = std.mem.readInt(u32, self.buf[self.pos..][0..4], .little);
        self.pos += 4;
        return value;
    }

    fn long(self: *Cursor) ParseError!u64 {
        if (self.pos + 8 > self.buf.len) return error.MalformedOptions;
        const value = std.mem.readInt(u64, self.buf[self.pos..][0..8], .little);
        self.pos += 8;
        return value;
    }
};

fn hasPeerTag(records: []const Record, count: usize, tag: u32) bool {
    var index: usize = 0;
    while (index < count) {
        const record = records[index];
        if (record.tag == tag) return true;
        index += if (record.kind == kind_chain) 1 + record.chain.len else 1;
    }
    return false;
}

fn parseInto(cursor: *Cursor, out: []Record, depth: usize) ParseError!struct { count: usize, terminated: bool } {
    var count: usize = 0;
    while (cursor.pos < cursor.buf.len) {
        const start = cursor.pos;
        const tag = try cursor.word();
        const kind = try cursor.word();
        if (tag == 0) {
            if (kind != 0 or depth == 0) return error.MalformedOptions;
            if (start % 8 != 0) return error.MalformedOptions;
            return .{ .count = count, .terminated = true };
        }
        if (count >= out.len) return error.TooManyOptions;
        if (depth == 0 and hasPeerTag(out, count, tag)) return error.DuplicateOption;
        var record: Record = .{ .tag = tag, .kind = kind };
        switch (kind) {
            kind_scalar => {
                record.scalar = try cursor.long();
            },
            kind_bytes => {
                const len64 = try cursor.long();
                const len: usize = std.math.cast(usize, len64) orelse return error.MalformedOptions;
                if (len > cursor.buf.len - cursor.pos) return error.MalformedOptions;
                record.bytes = cursor.buf[cursor.pos..][0..len];
                cursor.pos += len;
                const aligned = align8(cursor.pos);
                if (aligned > cursor.buf.len and len != cursor.buf.len - (start + 16)) return error.MalformedOptions;
                cursor.pos = @min(aligned, cursor.buf.len);
            },
            kind_chain => {
                if (depth >= max_depth) return error.MalformedOptions;
                const sub = try parseInto(cursor, out[count + 1 ..], depth + 1);
                if (!sub.terminated) return error.MalformedOptions;
                record.chain = out[count + 1 ..][0..sub.count];
                out[count] = record;
                count += 1 + sub.count;
                continue;
            },
            else => return error.MalformedOptions,
        }
        out[count] = record;
        count += 1;
    }
    return .{ .count = count, .terminated = false };
}

pub fn parse(buf: []const u8, out: []Record) ParseError![]Record {
    var cursor = Cursor{ .buf = buf };
    const result = try parseInto(&cursor, out, 0);
    if (result.terminated or cursor.pos != buf.len) return error.MalformedOptions;
    return out[0..result.count];
}

pub fn find(records: []const Record, tag: u32) ?Record {
    for (records) |record| {
        if (record.tag == tag) return record;
    }
    return null;
}

pub fn scalar(records: []const Record, tag: u32) ?u64 {
    const record = find(records, tag) orelse return null;
    if (record.kind != kind_scalar) return null;
    return record.scalar;
}

pub fn bytesOf(records: []const Record, tag: u32) ?[]const u8 {
    const record = find(records, tag) orelse return null;
    if (record.kind != kind_bytes) return null;
    return record.bytes;
}

pub fn has(records: []const Record, tag: u32) bool {
    return find(records, tag) != null;
}

pub fn tagOf(family: u32, ordinal: u32) u32 {
    return (family << 16) | ordinal;
}

pub fn encodedSize(records: []const Record) usize {
    var size: usize = 0;
    for (records) |record| {
        size += 16;
        switch (record.kind) {
            kind_scalar => size += 8,
            kind_bytes => size += align8(record.bytes.len),
            kind_chain => size += encodedSize(record.chain) + 8,
            else => unreachable,
        }
        if (record.kind != kind_chain) size = align8(size);
    }
    return size;
}

pub fn encode(records: []const Record, out: []u8) usize {
    var pos: usize = 0;
    for (records) |record| {
        std.mem.writeInt(u32, out[pos..][0..4], record.tag, .little);
        std.mem.writeInt(u32, out[pos + 4 ..][0..4], record.kind, .little);
        pos += 8;
        switch (record.kind) {
            kind_scalar => {
                std.mem.writeInt(u64, out[pos..][0..8], record.scalar, .little);
                pos += 8;
            },
            kind_bytes => {
                std.mem.writeInt(u64, out[pos..][0..8], record.bytes.len, .little);
                pos += 8;
                @memcpy(out[pos..][0..record.bytes.len], record.bytes);
                pos += record.bytes.len;
                const aligned = align8(pos);
                @memset(out[pos..aligned], 0);
                pos = aligned;
            },
            kind_chain => {
                pos += encode(record.chain, out[pos..]);
                std.mem.writeInt(u32, out[pos..][0..4], 0, .little);
                std.mem.writeInt(u32, out[pos + 4 ..][0..4], 0, .little);
                pos += 8;
            },
            else => unreachable,
        }
    }
    return pos;
}

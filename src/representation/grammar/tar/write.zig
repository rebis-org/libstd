const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const header = @import("header.zig");

const Exception = exception_prim.Exception;

fn writeHeader(sink: anytype, format: header.Format, spec: header.HeaderSpec) Exception!void {
    var block: [512]u8 = undefined;
    try header.formatHeader(format, spec, &block);
    try sink.write(&block);
}

fn writeZeros(sink: anytype, count: u64) Exception!void {
    if (count == 0) return;
    try sink.write(header.zero_block[0..@intCast(count)]);
}

fn writeLongEntry(sink: anytype, typeflag: u8, value: []const u8) Exception!void {
    const size: u64 = @as(u64, @intCast(value.len)) + 1;
    try writeHeader(sink, .gnu, .{ .name = "././@LongLink", .typeflag = typeflag, .size = size });
    try sink.write(value);
    try sink.write(&header.nul_byte);
    try writeZeros(sink, header.padding(size));
}

fn encodePosix(entry: header.Entry, parts: header.NameParts, data_size: u64, sink: anytype) Exception!void {
    var numbers: [5][32]u8 = undefined;
    const plan = try header.buildPaxPlan(entry, data_size, parts, &numbers);
    const group = if (plan.len == 0) header.block_size else try bounds.addU64(try bounds.addU64(header.block_size, try header.aligned(plan.len)), header.block_size);
    try sink.beginGroup(group);
    if (plan.len != 0) {
        try writeHeader(sink, .posix, .{ .name = "././@PaxHeader", .typeflag = header.typeflag_pax, .size = plan.len });
        for (plan.records[0..plan.count]) |record| try header.paxWriteRecord(sink, record.key, record.text);
        try writeZeros(sink, header.padding(plan.len));
    }
    try writeHeader(sink, .posix, .{
        .name = parts.name,
        .prefix = parts.prefix,
        .link_name = if (entry.link_name.len > header.max_name_field) &.{} else entry.link_name,
        .mode = if (header.overflows(entry.mode, 8)) 0 else entry.mode,
        .uid = if (header.overflows(entry.uid, 8)) 0 else entry.uid,
        .gid = if (header.overflows(entry.gid, 8)) 0 else entry.gid,
        .modification_time = if (header.overflows(entry.modification_time, 12)) 0 else entry.modification_time,
        .typeflag = entry.typeflag,
        .size = if (header.overflows(data_size, 12)) 0 else data_size,
        .devmajor = entry.devmajor,
        .devminor = entry.devminor,
    });
    try sink.endGroup();
    try sink.writeMember(entry.name, entry.data);
}

fn encodeGnuEntry(entry: header.Entry, parts: header.NameParts, data_size: u64, sink: anytype) Exception!void {
    const long_name = entry.name.len > header.max_name_field;
    const long_link = entry.link_name.len > header.max_name_field;
    const name_size: u64 = @as(u64, @intCast(entry.name.len)) + 1;
    const link_size: u64 = @as(u64, @intCast(entry.link_name.len)) + 1;
    var group: u64 = header.block_size;
    if (long_name) group = try bounds.addU64(group, try bounds.addU64(header.block_size, try header.aligned(name_size)));
    if (long_link) group = try bounds.addU64(group, try bounds.addU64(header.block_size, try header.aligned(link_size)));
    try sink.beginGroup(group);
    if (long_name) try writeLongEntry(sink, header.typeflag_gnu_long_name, entry.name);
    if (long_link) try writeLongEntry(sink, header.typeflag_gnu_long_link, entry.link_name);
    try writeHeader(sink, .gnu, .{
        .name = parts.name,
        .link_name = if (long_link) &.{} else entry.link_name,
        .mode = entry.mode,
        .uid = entry.uid,
        .gid = entry.gid,
        .modification_time = entry.modification_time,
        .typeflag = entry.typeflag,
        .size = data_size,
        .devmajor = entry.devmajor,
        .devminor = entry.devminor,
    });
    try sink.endGroup();
    try sink.writeMember(entry.name, entry.data);
}

fn encodeEntries(format: header.Format, entries: []const header.Entry, sink: anytype) Exception!void {
    for (entries) |entry| {
        const parts = try header.nameParts(entry.name);
        if (std.mem.findScalar(u8, entry.link_name, 0) != null) return error.CallException;
        if ((entry.typeflag == '1' or entry.typeflag == '2') and entry.link_name.len == 0) return error.CallException;
        const data_size = try header.dataSize(entry.typeflag, entry.data);
        switch (format) {
            .posix => try encodePosix(entry, parts, data_size, sink),
            .gnu => try encodeGnuEntry(entry, parts, data_size, sink),
        }
    }
    try sink.finish();
}

pub const SliceSink = struct {
    output: []u8,
    pos: usize = 0,

    fn beginGroup(self: *SliceSink, size: u64) Exception!void {
        _ = self;
        _ = size;
    }

    fn endGroup(self: *SliceSink) Exception!void {
        _ = self;
    }

    pub fn write(self: *SliceSink, bytes: []const u8) Exception!void {
        if (bytes.len > self.output.len - self.pos) return error.CapacityException;
        @memcpy(self.output[self.pos..][0..bytes.len], bytes);
        self.pos += bytes.len;
    }

    fn writeMember(self: *SliceSink, name: []const u8, data: []const u8) Exception!void {
        _ = name;
        try self.write(data);
        try self.pad(@intCast(data.len));
    }

    fn pad(self: *SliceSink, size: u64) Exception!void {
        const count = header.padding(size);
        if (count != 0) try self.write(header.zero_block[0..@intCast(count)]);
    }

    fn finish(self: *SliceSink) Exception!void {
        try self.write(header.zero_block[0..header.block_bytes]);
        try self.write(header.zero_block[0..header.block_bytes]);
    }
};

const CountSink = struct {
    total: u64 = 0,

    fn beginGroup(self: *CountSink, size: u64) Exception!void {
        _ = self;
        _ = size;
    }

    fn endGroup(self: *CountSink) Exception!void {
        _ = self;
    }

    pub fn write(self: *CountSink, bytes: []const u8) Exception!void {
        self.total = try bounds.addU64(self.total, @intCast(bytes.len));
    }

    fn writeMember(self: *CountSink, name: []const u8, data: []const u8) Exception!void {
        _ = name;
        try self.write(data);
        self.total = try bounds.addU64(self.total, header.padding(@intCast(data.len)));
    }

    fn finish(self: *CountSink) Exception!void {
        self.total = try bounds.addU64(self.total, 2 * header.block_size);
    }
};

const SplitSink = struct {
    output: ?[]u8,
    lengths: ?[]u64,
    volume_size: u64,
    pos: u64 = 0,
    cursor: u64 = 0,
    index: u64 = 0,
    count: u64 = 1,
    total: u64 = 0,
    group_remaining: u64 = 0,

    fn beginGroup(self: *SplitSink, size: u64) Exception!void {
        if (size > self.volume_size) return error.ResourceException;
        if (self.cursor + size > self.volume_size) {
            try self.closeVolume();
            try self.openVolume();
        }
        self.group_remaining = size;
    }

    fn endGroup(self: *SplitSink) Exception!void {
        if (self.group_remaining != 0) return error.InternalException;
    }

    pub fn write(self: *SplitSink, bytes: []const u8) Exception!void {
        const count: u64 = @intCast(bytes.len);
        if (self.group_remaining != 0) {
            if (count > self.group_remaining) return error.InternalException;
            self.group_remaining -= count;
        } else if (count > self.volume_size - self.cursor) {
            return error.InternalException;
        }
        try self.copy(bytes);
    }

    fn copy(self: *SplitSink, bytes: []const u8) Exception!void {
        const count: u64 = @intCast(bytes.len);
        if (self.output) |out| {
            const out_len: u64 = @intCast(out.len);
            if (self.pos + count > out_len) return error.CapacityException;
            const start: usize = @intCast(self.pos);
            @memcpy(out[start..][0..bytes.len], bytes);
        }
        self.pos += count;
        self.cursor += count;
        self.total += count;
    }

    fn writeMember(self: *SplitSink, name: []const u8, data: []const u8) Exception!void {
        if (self.group_remaining != 0) return error.InternalException;
        var written: usize = 0;
        while (written < data.len) {
            const remaining = data.len - written;
            const remaining_u64: u64 = @intCast(remaining);
            const room = self.volume_size - self.cursor;
            if (try header.aligned(remaining_u64) <= room) {
                try self.writeRaw(data[written..]);
                try self.padRaw(remaining_u64);
                return;
            }
            var take: u64 = @min(room, remaining_u64);
            take -= take % header.block_size;
            if (take != 0) {
                const take_usize: usize = @intCast(take);
                try self.writeRaw(data[written..][0..take_usize]);
                written += take_usize;
            }
            try self.closeVolume();
            try self.openVolume();
            try self.writeContinuation(name, @intCast(data.len - written), @intCast(written));
        }
        try self.padRaw(@intCast(data.len));
    }

    fn writeRaw(self: *SplitSink, bytes: []const u8) Exception!void {
        const count: u64 = @intCast(bytes.len);
        if (count > self.volume_size - self.cursor) return error.InternalException;
        try self.copy(bytes);
    }

    fn padRaw(self: *SplitSink, size: u64) Exception!void {
        const count = header.padding(size);
        if (count != 0) try self.writeRaw(header.zero_block[0..@intCast(count)]);
    }

    fn writeContinuation(self: *SplitSink, name: []const u8, remaining: u64, written: u64) Exception!void {
        var block: [512]u8 = undefined;
        const shown = name[0..@min(name.len, header.max_name_field)];
        try header.formatHeader(.gnu, .{ .name = shown, .mode = 0o644, .typeflag = header.typeflag_gnu_multivol, .size = remaining }, &block);
        try header.writeNumber(block[header.GnuLayout.multivol_offset..][0..12], written);
        header.sealHeader(&block);
        try self.writeRaw(&block);
    }

    fn closeVolume(self: *SplitSink) Exception!void {
        if (self.lengths) |slots| {
            if (self.index >= slots.len) return error.CapacityException;
            slots[@intCast(self.index)] = self.cursor;
        }
        self.index += 1;
        self.cursor = 0;
    }

    fn openVolume(self: *SplitSink) Exception!void {
        self.count += 1;
        if (self.count > std.math.maxInt(u32)) return error.ResourceException;
    }

    fn finish(self: *SplitSink) Exception!void {
        if (self.group_remaining != 0) return error.InternalException;
        if (self.volume_size - self.cursor < 2 * header.block_size) {
            try self.closeVolume();
            try self.openVolume();
        }
        try self.writeRaw(header.zero_block[0..@intCast(2 * header.block_size)]);
        try self.closeVolume();
    }
};

pub const VolumeSegment = struct { volume: u32, offset: u64, len: u64 };
pub const VolumePlan = struct { count: usize, total: u64 };

pub const VolumeSink = struct {
    segments: []VolumeSegment,
    count: usize = 0,

    pub fn add(self: *VolumeSink, volume: u32, offset: u64, len: u64) Exception!void {
        if (len == 0) return;
        if (self.count >= self.segments.len) return error.CapacityException;
        self.segments[self.count] = .{ .volume = volume, .offset = offset, .len = len };
        self.count += 1;
    }
};

pub fn archiveSize(entries: []const header.Entry) Exception!u64 {
    return archiveSizeWith(.posix, entries);
}

pub fn archiveSizeGnu(entries: []const header.Entry) Exception!u64 {
    return archiveSizeWith(.gnu, entries);
}

fn archiveSizeWith(format: header.Format, entries: []const header.Entry) Exception!u64 {
    var sink = CountSink{};
    try encodeEntries(format, entries, &sink);
    return sink.total;
}

pub fn encode(entries: []const header.Entry, output: []u8) Exception!usize {
    return encodeWith(.posix, entries, output);
}

pub fn encodeGnu(entries: []const header.Entry, output: []u8) Exception!usize {
    return encodeWith(.gnu, entries, output);
}

fn encodeWith(format: header.Format, entries: []const header.Entry, output: []u8) Exception!usize {
    var sink = SliceSink{ .output = output };
    try encodeEntries(format, entries, &sink);
    return sink.pos;
}

pub fn volumeSizeGnu(entries: []const header.Entry, volume_size: u64) Exception!VolumePlan {
    return splitWith(entries, null, null, volume_size);
}

pub fn volumeEncodeGnu(entries: []const header.Entry, output: []u8, lengths: []u64, volume_size: u64) Exception!VolumePlan {
    return splitWith(entries, output, lengths, volume_size);
}

fn splitWith(entries: []const header.Entry, output: ?[]u8, lengths: ?[]u64, volume_size: u64) Exception!VolumePlan {
    if (volume_size == 0 or volume_size % header.block_size != 0 or volume_size < 2 * header.block_size) return error.CallException;
    var sink = SplitSink{ .output = output, .lengths = lengths, .volume_size = volume_size };
    try encodeEntries(.gnu, entries, &sink);
    const count = std.math.cast(usize, sink.count) orelse return error.ResourceException;
    return .{ .count = count, .total = sink.total };
}

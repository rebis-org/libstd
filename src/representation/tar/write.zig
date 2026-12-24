const std = @import("std");

const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const header = @import("header.zig");

const Exception = exception_prim.Exception;

fn entryName(entry: entry_mod.Manifest) []const u8 {
    return if (entry.flags.name) entry.name else &.{};
}

fn entryData(entry: entry_mod.Manifest) []const u8 {
    return if (entry.flags.data) entry.data else &.{};
}

fn entryLinkName(entry: entry_mod.Manifest) []const u8 {
    return if (entry.flags.link_name) entry.link_name else &.{};
}

fn entryTypeflag(entry: entry_mod.Manifest) Exception!u8 {
    return if (entry.flags.typeflag) entry_mod.narrow(u8, entry.typeflag) else entry_mod.typeflag_regular;
}

fn entryMode(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.mode) entry_mod.narrow(u32, entry.mode) else 0o644;
}

fn entryUid(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.uid) entry_mod.narrow(u32, entry.uid) else 0;
}

fn entryGid(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.gid) entry_mod.narrow(u32, entry.gid) else 0;
}

fn entryMtime(entry: entry_mod.Manifest) u64 {
    return if (entry.flags.mtime) entry.mtime else 0;
}

fn entryDevmajor(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.devmajor) entry_mod.narrow(u32, entry.devmajor) else 0;
}

fn entryDevminor(entry: entry_mod.Manifest) Exception!u32 {
    return if (entry.flags.devminor) entry_mod.narrow(u32, entry.devminor) else 0;
}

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

fn encodePosix(entry: entry_mod.Manifest, parts: header.NameParts, data_size: u64, sink: anytype) Exception!void {
    const name = entryName(entry);
    const data = entryData(entry);
    const link_name = entryLinkName(entry);
    const typeflag = try entryTypeflag(entry);
    const mode = try entryMode(entry);
    const uid = try entryUid(entry);
    const gid = try entryGid(entry);
    const mtime = entryMtime(entry);
    const devmajor = try entryDevmajor(entry);
    const devminor = try entryDevminor(entry);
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
        .link_name = if (link_name.len > header.max_name_field) &.{} else link_name,
        .mode = if (header.overflows(mode, 8)) 0 else mode,
        .uid = if (header.overflows(uid, 8)) 0 else uid,
        .gid = if (header.overflows(gid, 8)) 0 else gid,
        .modification_time = if (header.overflows(mtime, 12)) 0 else mtime,
        .typeflag = typeflag,
        .size = if (header.overflows(data_size, 12)) 0 else data_size,
        .devmajor = devmajor,
        .devminor = devminor,
    });
    try sink.endGroup();
    try sink.writeMember(name, data);
}

fn encodeGnuEntry(entry: entry_mod.Manifest, parts: header.NameParts, data_size: u64, sink: anytype) Exception!void {
    const name = entryName(entry);
    const data = entryData(entry);
    const link_name = entryLinkName(entry);
    const typeflag = try entryTypeflag(entry);
    const mode = try entryMode(entry);
    const uid = try entryUid(entry);
    const gid = try entryGid(entry);
    const mtime = entryMtime(entry);
    const devmajor = try entryDevmajor(entry);
    const devminor = try entryDevminor(entry);
    const long_name = name.len > header.max_name_field;
    const long_link = link_name.len > header.max_name_field;
    const name_size: u64 = @as(u64, @intCast(name.len)) + 1;
    const link_size: u64 = @as(u64, @intCast(link_name.len)) + 1;
    var group: u64 = header.block_size;
    if (long_name) group = try bounds.addU64(group, try bounds.addU64(header.block_size, try header.aligned(name_size)));
    if (long_link) group = try bounds.addU64(group, try bounds.addU64(header.block_size, try header.aligned(link_size)));
    try sink.beginGroup(group);
    if (long_name) try writeLongEntry(sink, header.typeflag_gnu_long_name, name);
    if (long_link) try writeLongEntry(sink, header.typeflag_gnu_long_link, link_name);
    try writeHeader(sink, .gnu, .{
        .name = parts.name,
        .link_name = if (long_link) &.{} else link_name,
        .mode = mode,
        .uid = uid,
        .gid = gid,
        .modification_time = mtime,
        .typeflag = typeflag,
        .size = data_size,
        .devmajor = devmajor,
        .devminor = devminor,
    });
    try sink.endGroup();
    try sink.writeMember(name, data);
}

fn encodeEntries(format: header.Format, entries: []const entry_mod.Manifest, sink: anytype) Exception!void {
    for (entries) |entry| {
        const name = entryName(entry);
        const link_name = entryLinkName(entry);
        const typeflag = try entryTypeflag(entry);
        const parts = try header.nameParts(name);
        if (std.mem.findScalar(u8, link_name, 0) != null) return error.CallException;
        if ((typeflag == '1' or typeflag == '2') and link_name.len == 0) return error.CallException;
        const data_size = try header.dataSize(typeflag, entryData(entry));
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

pub fn archiveSize(entries: []const entry_mod.Manifest) Exception!u64 {
    return archiveSizeWith(.posix, entries);
}

pub fn archiveSizeGnu(entries: []const entry_mod.Manifest) Exception!u64 {
    return archiveSizeWith(.gnu, entries);
}

fn archiveSizeWith(format: header.Format, entries: []const entry_mod.Manifest) Exception!u64 {
    var sink = CountSink{};
    try encodeEntries(format, entries, &sink);
    return sink.total;
}

pub fn encode(entries: []const entry_mod.Manifest, output: []u8) Exception!usize {
    return encodeWith(.posix, entries, output);
}

pub fn encodeGnu(entries: []const entry_mod.Manifest, output: []u8) Exception!usize {
    return encodeWith(.gnu, entries, output);
}

fn encodeWith(format: header.Format, entries: []const entry_mod.Manifest, output: []u8) Exception!usize {
    var sink = SliceSink{ .output = output };
    try encodeEntries(format, entries, &sink);
    return sink.pos;
}

pub fn volumeSizeGnu(entries: []const entry_mod.Manifest, volume_size: u64) Exception!VolumePlan {
    return splitWith(entries, null, null, volume_size);
}

pub fn volumeEncodeGnu(entries: []const entry_mod.Manifest, output: []u8, lengths: []u64, volume_size: u64) Exception!VolumePlan {
    return splitWith(entries, output, lengths, volume_size);
}

fn splitWith(entries: []const entry_mod.Manifest, output: ?[]u8, lengths: ?[]u64, volume_size: u64) Exception!VolumePlan {
    if (volume_size == 0 or volume_size % header.block_size != 0 or volume_size < 2 * header.block_size) return error.CallException;
    var sink = SplitSink{ .output = output, .lengths = lengths, .volume_size = volume_size };
    try encodeEntries(.gnu, entries, &sink);
    const count = std.math.cast(usize, sink.count) orelse return error.ResourceException;
    return .{ .count = count, .total = sink.total };
}

const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const header = @import("header.zig");
const write = @import("write.zig");

const Exception = exception_prim.Exception;

const Cursor = struct {
    volumes: []const []const u8,
    volume: usize = 0,
    offset: u64 = 0,
    ordinal: u64 = 0,
    long_name: ?[]const u8 = null,
    long_link: ?[]const u8 = null,
    global_pax: header.Pax = .{},
    local_pax: header.Pax = .{},
    target: ?u64 = null,
    segments: ?*write.VolumeSink = null,

    fn init(volumes: []const []const u8) Cursor {
        return .{ .volumes = volumes };
    }

    fn current(self: *const Cursor) []const u8 {
        return self.volumes[self.volume];
    }

    fn readBlock(self: *Cursor) Exception![]const u8 {
        while (true) {
            const bytes = self.current();
            const len: u64 = @intCast(bytes.len);
            if (self.offset > len) return error.DataException;
            const offset: usize = @intCast(self.offset);
            if (bytes.len - offset >= header.block_bytes) return bytes[offset..][0..header.block_bytes];
            if (offset != bytes.len) return error.DataException;
            if (self.volume + 1 >= self.volumes.len) return error.DataException;
            self.volume += 1;
            self.offset = 0;
        }
    }

    fn readAux(self: *Cursor, size: u64) Exception![]const u8 {
        const bytes = self.current();
        const len: u64 = @intCast(bytes.len);
        const data_offset = try bounds.addU64(self.offset, header.block_size);
        const end = try bounds.addU64(data_offset, size);
        if (end > len) return error.DataException;
        const start: usize = @intCast(data_offset);
        const count: usize = @intCast(size);
        const data = bytes[start..][0..count];
        const aligned_end = try bounds.addU64(data_offset, try header.alignedData(size));
        if (aligned_end > len) return error.DataException;
        self.offset = aligned_end;
        return data;
    }

    fn recordSegment(self: *Cursor, ordinal: u64, offset: u64, len: u64) Exception!void {
        if (len == 0) return;
        const sink = self.segments orelse return;
        if (self.target) |target| {
            if (ordinal != target) return;
        }
        const volume = std.math.cast(u32, self.volume) orelse return error.ResourceException;
        try sink.add(volume, offset, len);
    }

    fn consumeData(self: *Cursor, entry: header.EntryInfo, stored_size: u64, sparse: bool) Exception!void {
        const bytes = self.current();
        const len: u64 = @intCast(bytes.len);
        const data_offset = entry.data_offset;
        const data_end = try bounds.addU64(data_offset, try header.alignedData(stored_size));
        if (data_end <= len) {
            try self.recordSegment(entry.ordinal, data_offset, stored_size);
            self.offset = data_end;
            return;
        }
        if (self.volumes.len == 1) return error.DataException;
        if (sparse) return error.UnsupportedException;
        if (data_offset > len) return error.DataException;
        const first_len = len - data_offset;
        if (first_len % header.block_size != 0) return error.DataException;
        try self.recordSegment(entry.ordinal, data_offset, first_len);
        var written = first_len;
        self.offset = len;
        while (written < stored_size) {
            if (self.volume + 1 >= self.volumes.len) return error.DataException;
            self.volume += 1;
            self.offset = 0;
            const volume = self.current();
            if (volume.len < header.block_bytes) return error.DataException;
            const block = volume[0..header.block_bytes];
            const con = try header.parseHeader(block);
            if (con.typeflag != header.typeflag_gnu_multivol) return error.DataException;
            const remaining = stored_size - written;
            if (con.size != remaining) return error.DataException;
            const offset_field = block[header.GnuLayout.multivol_offset..][0..12];
            const already = try header.readNumber(offset_field);
            if (already != written) return error.DataException;
            const shown = header.fieldSlice(block[0..header.max_name_field]);
            const expected = entry.name[0..@min(entry.name.len, header.max_name_field)];
            if (!std.mem.eql(u8, shown, expected)) return error.DataException;
            const available: u64 = @intCast(volume.len - header.block_bytes);
            const take = @min(remaining, available);
            if (take == 0) return error.DataException;
            try self.recordSegment(entry.ordinal, header.block_size, take);
            written += take;
            if (written == stored_size) {
                const end = try bounds.addU64(header.block_size, try header.alignedData(take));
                if (end > @as(u64, @intCast(volume.len))) return error.DataException;
                self.offset = end;
            } else {
                self.offset = @intCast(volume.len);
            }
        }
    }

    fn oldGnuSparse(self: *Cursor, entry: *header.EntryInfo, physical_size: u64) Exception!header.Sparse {
        const bytes = self.current();
        const header_block = try bounds.slice(bytes, entry.header_offset, header.block_size);
        const realsize_field = try header.readNumber(header_block[header.GnuLayout.real_size..][0..12]);
        var flag = header_block[header.GnuLayout.extended_flag];
        var extension_offset = try bounds.addU64(entry.header_offset, header.block_size);
        while (flag != 0) {
            const extension = try bounds.slice(bytes, extension_offset, header.block_size);
            flag = extension[header.GnuLayout.extension_flag];
            extension_offset = try bounds.addU64(extension_offset, header.block_size);
        }
        var sparse = header.Sparse{ .old_gnu = .{
            .header_offset = entry.header_offset,
            .stored_size = physical_size,
            .realsize = realsize_field,
        } };
        var sink = header.SparseSink{
            .realsize = realsize_field,
            .compute_realsize = realsize_field == 0,
            .archive = bytes,
            .data_offset = extension_offset,
        };
        try sparse.forEach(&sink);
        if (sink.stored != physical_size) return error.DataException;
        sparse = .{ .old_gnu = .{
            .header_offset = entry.header_offset,
            .stored_size = physical_size,
            .realsize = sink.realsize,
        } };
        entry.data_offset = extension_offset;
        entry.size = sink.realsize;
        return sparse;
    }

    fn sparseFromPax(self: *Cursor, entry: *header.EntryInfo, total_size: u64, pax: header.Pax) Exception!SparsePlan {
        const realsize = pax.sparse_realsize orelse pax.sparse_size orelse return error.DataException;
        var sparse: header.Sparse = if (pax.sparse_map) |map|
            .{ .pax_map = .{ .map = map, .realsize = realsize } }
        else if (pax.sparse_pax) |records|
            .{ .pax_pairs = .{ .records = records, .realsize = realsize } }
        else
            .{ .empty = realsize };
        var stored_size = total_size;
        if (pax.sparse_major) |major| {
            if (major != 1) return error.UnsupportedException;
            const minor = pax.sparse_minor orelse return error.DataException;
            if (minor != 0) return error.UnsupportedException;
            const start_u64 = try bounds.addU64(entry.header_offset, header.block_size);
            const start = std.math.cast(usize, start_u64) orelse return error.ResourceException;
            var offset = start;
            const count = try header.readSparseLine(self.current(), &offset);
            const count_usize = std.math.cast(usize, count) orelse return error.UnsupportedException;
            if (count_usize > header.max_sparse_segments) return error.UnsupportedException;
            var index: u64 = 0;
            while (index < count) : (index += 1) {
                _ = try header.readSparseLine(self.current(), &offset);
                _ = try header.readSparseLine(self.current(), &offset);
            }
            const map_len = offset - start;
            const map_padded = try header.alignedData(@intCast(map_len));
            if (total_size < map_padded) return error.DataException;
            entry.data_offset = try bounds.addU64(start_u64, map_padded);
            stored_size = total_size - map_padded;
            sparse = .{ .pax_1_0 = .{ .map = self.current()[start..][0..map_len], .realsize = realsize } };
        }
        var sink = header.SparseSink{
            .realsize = realsize,
            .archive = self.current(),
            .data_offset = entry.data_offset,
        };
        try sparse.forEach(&sink);
        if (pax.sparse_numblocks) |count| {
            if (count != @as(u64, @intCast(sink.count))) return error.DataException;
        }
        entry.size = realsize;
        return .{ .sparse = sparse, .stored_size = stored_size };
    }

    fn resolveName(self: *Cursor, entry: *header.EntryInfo) void {
        if (self.long_name) |name| {
            entry.name = name;
            entry.prefix = &.{};
        }
        if (self.long_link) |link| entry.link_name = link;
    }

    fn clearPending(self: *Cursor) void {
        self.long_name = null;
        self.long_link = null;
        self.local_pax = .{};
    }

    fn finishEntry(self: *Cursor, entry: header.EntryInfo, stored_size: u64, sparse: bool) Exception!header.EntryInfo {
        var complete = entry;
        self.resolveName(&complete);
        try header.validateEntryName(complete);
        complete.ordinal = self.ordinal;
        try self.consumeData(complete, stored_size, sparse);
        self.ordinal = try bounds.addU64(self.ordinal, 1);
        self.clearPending();
        return complete;
    }

    fn next(self: *Cursor) Exception!?header.EntryInfo {
        while (true) {
            const block = try self.readBlock();
            if (header.isZeroBlock(block)) {
                if (self.volume + 1 != self.volumes.len) return error.DataException;
                const bytes = self.current();
                const start: usize = @intCast(self.offset);
                const remaining = bytes[start..];
                if (remaining.len < 2 * header.block_bytes or !header.isZeroBlock(remaining)) return error.DataException;
                if (self.long_name != null or self.long_link != null or !header.paxEmpty(self.local_pax)) return error.DataException;
                return null;
            }
            var entry = try header.parseHeader(block);
            entry.header_offset = self.offset;
            entry.data_offset = try bounds.addU64(self.offset, header.block_size);
            switch (entry.typeflag) {
                header.typeflag_gnu_long_name => {
                    if (self.long_name != null) return error.DataException;
                    const data = try self.readAux(entry.size);
                    self.long_name = header.fieldSlice(data);
                },
                header.typeflag_gnu_long_link => {
                    if (self.long_link != null) return error.DataException;
                    const data = try self.readAux(entry.size);
                    self.long_link = header.fieldSlice(data);
                },
                header.typeflag_pax => {
                    if (!header.paxEmpty(self.local_pax)) return error.DataException;
                    const data = try self.readAux(entry.size);
                    self.local_pax = try header.parsePax(data);
                },
                header.typeflag_global_pax => {
                    const data = try self.readAux(entry.size);
                    header.paxMerge(&self.global_pax, try header.parsePax(data));
                },
                header.typeflag_gnu_volume_label => {
                    if (entry.size != 0) return error.DataException;
                    _ = try self.readAux(0);
                },
                header.typeflag_gnu_multivol => return error.DataException,
                header.typeflag_gnu_sparse => {
                    const physical_size = entry.size;
                    try header.applyPax(&entry, self.global_pax);
                    try header.applyPax(&entry, self.local_pax);
                    entry.sparse = try self.oldGnuSparse(&entry, physical_size);
                    return try self.finishEntry(entry, physical_size, true);
                },
                else => {
                    try header.validateType(entry.typeflag);
                    try header.applyPax(&entry, self.global_pax);
                    try header.applyPax(&entry, self.local_pax);
                    var stored_size = entry.size;
                    var sparse: ?header.Sparse = null;
                    if (header.sparseWanted(self.local_pax)) {
                        const plan = try self.sparseFromPax(&entry, entry.size, self.local_pax);
                        sparse = plan.sparse;
                        stored_size = plan.stored_size;
                    } else if (header.sparseWanted(self.global_pax)) {
                        const plan = try self.sparseFromPax(&entry, entry.size, self.global_pax);
                        sparse = plan.sparse;
                        stored_size = plan.stored_size;
                    }
                    if (sparse) |value| entry.sparse = value;
                    return try self.finishEntry(entry, stored_size, sparse != null);
                },
            }
        }
    }
};

const SparsePlan = struct { sparse: header.Sparse, stored_size: u64 };

pub fn inspectCount(archive: []const u8) Exception!u64 {
    var cursor = Cursor.init(&.{archive});
    var count: u64 = 0;
    while (try cursor.next()) |_| count = try bounds.addU64(count, 1);
    return count;
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64) Exception!header.EntryInfo {
    var cursor = Cursor.init(&.{archive});
    while (try cursor.next()) |entry| {
        if (entry.ordinal == ordinal) return entry;
    }
    return error.DataException;
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8) Exception!usize {
    var cursor = Cursor.init(&.{archive});
    while (try cursor.next()) |entry| {
        if (entry.ordinal != ordinal) continue;
        const size = std.math.cast(usize, entry.size) orelse return error.ResourceException;
        if (output.len < size) return error.CapacityException;
        if (entry.sparse) |sparse| {
            try sparse.decode(archive, entry.data_offset, output[0..size]);
        } else {
            const data = try bounds.slice(archive, entry.data_offset, entry.size);
            @memcpy(output[0..size], data);
        }
        return size;
    }
    return error.DataException;
}

pub fn volumeInspectCount(volumes: []const []const u8) Exception!u64 {
    if (volumes.len == 0) return error.DataException;
    var cursor = Cursor.init(volumes);
    var count: u64 = 0;
    while (try cursor.next()) |_| count = try bounds.addU64(count, 1);
    return count;
}

pub fn volumeInspectOrdinal(volumes: []const []const u8, ordinal: u64) Exception!header.EntryInfo {
    if (volumes.len == 0) return error.DataException;
    var cursor = Cursor.init(volumes);
    while (try cursor.next()) |entry| {
        if (entry.ordinal == ordinal) return entry;
    }
    return error.DataException;
}

pub fn volumeDecodeOrdinal(volumes: []const []const u8, ordinal: u64, output: []u8, segments: []write.VolumeSegment) Exception!usize {
    if (volumes.len == 0) return error.DataException;
    if (segments.len < volumes.len) return error.CapacityException;
    var cursor = Cursor.init(volumes);
    cursor.target = ordinal;
    var sink = write.VolumeSink{ .segments = segments };
    cursor.segments = &sink;
    while (try cursor.next()) |entry| {
        if (entry.ordinal != ordinal) continue;
        if (entry.sparse != null) return error.UnsupportedException;
        const size = std.math.cast(usize, entry.size) orelse return error.ResourceException;
        if (output.len < size) return error.CapacityException;
        var filled: usize = 0;
        for (segments[0..sink.count]) |segment| {
            const source = try bounds.slice(volumes[segment.volume], segment.offset, segment.len);
            const take = std.math.cast(usize, segment.len) orelse return error.ResourceException;
            if (take > size - filled) return error.DataException;
            @memcpy(output[filled..][0..take], source);
            filled += take;
        }
        if (filled != size) return error.DataException;
        return size;
    }
    return error.DataException;
}

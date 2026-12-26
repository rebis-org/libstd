const std = @import("std");

const binary = @import("substrate").binary;
const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const gzip = @import("../gzip/onprem.zig");
const zlib = @import("../zlib/onprem.zig");
const envelope = @import("envelope.zig");
const toc = @import("toc.zig");

const Exception = exception_prim.Exception;
const history_size = zlib.deflate_history_size;

pub const scratch_size: usize = 1 << 20;

const directory_typeflag: u8 = '5';
const min_toc_area = 4096;

const Located = struct {
    name: []const u8,
    typeflag: u8,
    link_name: []const u8,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    modification_time: u64,
    data_offset: u64,
    data_length: u64,
    stored: bool,
};

fn kindTypeflag(kind: []const u8) u8 {
    if (std.mem.eql(u8, kind, "directory")) return '5';
    if (std.mem.eql(u8, kind, "symlink")) return '2';
    if (std.mem.eql(u8, kind, "hardlink")) return '1';
    if (std.mem.eql(u8, kind, "character special")) return '3';
    if (std.mem.eql(u8, kind, "block special")) return '4';
    if (std.mem.eql(u8, kind, "fifo")) return '6';
    return '0';
}

fn trim(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \t\r\n");
}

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

fn validateEntry(entry: entry_mod.Manifest) Exception!void {
    const name = entryName(entry);
    const data = entryData(entry);
    const link_name = entryLinkName(entry);
    const typeflag = try entryTypeflag(entry);
    _ = try entryMode(entry);
    _ = try entryUid(entry);
    _ = try entryGid(entry);
    try entry_mod.validateName(name);
    if (!std.unicode.utf8ValidateSlice(name)) return error.CallException;
    var segments = std.mem.splitScalar(u8, name, '/');
    while (segments.next()) |segment| {
        if (segment.len == 0) return error.CallException;
        for (segment) |byte| if (byte < 0x20) return error.CallException;
    }
    if (typeflag != '0' and typeflag != '1' and typeflag != '2' and typeflag != '3' and typeflag != '4' and typeflag != '5' and typeflag != '6') return error.UnsupportedException;
    if (typeflag == directory_typeflag and data.len != 0) return error.CallException;
    if (typeflag != '0' and typeflag != directory_typeflag and data.len != 0) return error.CallException;
    if (link_name.len != 0) {
        if (typeflag != '1' and typeflag != '2') return error.CallException;
        if (!std.unicode.utf8ValidateSlice(link_name)) return error.CallException;
        for (link_name) |byte| if (byte < 0x20) return error.CallException;
    }
}

fn isAncestor(prefix: []const u8, name: []const u8) bool {
    return name.len > prefix.len and name[prefix.len] == '/' and std.mem.startsWith(u8, name, prefix);
}

fn indexLessThan(entries: []const entry_mod.Manifest, left: u32, right: u32) bool {
    const left_name = entryName(entries[left]);
    const right_name = entryName(entries[right]);
    var left_at: usize = 0;
    var right_at: usize = 0;
    while (true) {
        const left_end = std.mem.findScalarPos(u8, left_name, left_at, '/') orelse left_name.len;
        const right_end = std.mem.findScalarPos(u8, right_name, right_at, '/') orelse right_name.len;
        const left_component = left_name[left_at..left_end];
        const right_component = right_name[right_at..right_end];
        if (!std.mem.eql(u8, left_component, right_component)) {
            return std.mem.lessThan(u8, left_component, right_component);
        }
        const left_done = left_end == left_name.len;
        const right_done = right_end == right_name.len;
        if (left_done or right_done) return left_done and !right_done;
        left_at = left_end + 1;
        right_at = right_end + 1;
    }
}

const Indices = struct {
    order: []u32,
    rest: []u8,
};

fn sortedIndices(entries: []const entry_mod.Manifest, storage: []u8) Exception!Indices {
    const pad = std.mem.alignForward(usize, @intFromPtr(storage.ptr), @alignOf(u32)) - @intFromPtr(storage.ptr);
    const bytes = std.math.mul(usize, entries.len, @sizeOf(u32)) catch return error.ResourceException;
    const used = try bounds.addUsize(pad, bytes);
    if (storage.len < used) return error.CapacityException;
    const indices = std.mem.bytesAsSlice(u32, @as([]align(4) u8, @alignCast(storage[pad..][0..bytes])));
    for (indices, 0..) |*slot, position| slot.* = @intCast(position);
    std.mem.sortUnstable(u32, indices, entries, indexLessThan);
    return .{ .order = indices, .rest = storage[used..] };
}

const digest_placeholder: [envelope.digest_length * 2]u8 = @splat('0');

fn writeSyntheticDir(sink: *toc.Writer, component: []const u8, id: u64) Exception!void {
    try sink.write("<file id=\"");
    try toc.writeNumber(sink, "{d}", id);
    try sink.write("\">\n<name>");
    try toc.writeText(sink, component);
    try sink.write("</name>\n<type>directory</type>\n");
}

fn writeTocXml(sink: *toc.Writer, entries: []const entry_mod.Manifest, order: []const u32) Exception!void {
    try sink.write(toc.prolog);
    var offset: u64 = envelope.digest_length;
    var open: [toc.depth_max][]const u8 = undefined;
    var depth: usize = 0;
    var id: u64 = 0;
    for (order, 0..) |entry_index, position| {
        const entry = entries[entry_index];
        try validateEntry(entry);
        const name = entryName(entry);
        const data = entryData(entry);
        const link_name = entryLinkName(entry);
        const typeflag = try entryTypeflag(entry);
        const mode = try entryMode(entry);
        const uid = try entryUid(entry);
        const gid = try entryGid(entry);
        const mtime = entryMtime(entry);
        const next_name: ?[]const u8 = if (position + 1 < order.len) entryName(entries[order[position + 1]]) else null;
        while (depth > 0 and !isAncestor(open[depth - 1], name)) : (depth -= 1) {
            try sink.write("</file>\n");
        }
        var segment: usize = if (depth == 0) 0 else open[depth - 1].len + 1;
        while (std.mem.findScalarPos(u8, name, segment, '/')) |slash| {
            if (depth == toc.depth_max) return error.UnsupportedException;
            id += 1;
            try writeSyntheticDir(sink, name[segment..slash], id);
            open[depth] = name[0..slash];
            depth += 1;
            segment = slash + 1;
        }
        const is_dir = typeflag == directory_typeflag or
            (next_name != null and isAncestor(name, next_name.?));
        if (is_dir and data.len != 0) return error.CallException;
        id += 1;
        try sink.write("<file id=\"");
        try toc.writeNumber(sink, "{d}", id);
        try sink.write("\">\n<name>");
        try toc.writeText(sink, name[segment..]);
        try sink.write("</name>\n<type>");
        try sink.write(if (is_dir) "directory" else switch (typeflag) {
            '1' => "hardlink",
            '2' => "symlink",
            '3' => "character special",
            '4' => "block special",
            '6' => "fifo",
            else => "file",
        });
        try sink.write("</type>\n");
        if (!is_dir and (typeflag == '1' or typeflag == '2')) {
            try sink.write("<link>");
            try toc.writeText(sink, link_name);
            try sink.write("</link>\n");
        }
        try sink.write("<mode>");
        try toc.writeNumber(sink, "{o}", mode);
        try sink.write("</mode>\n<uid>");
        try toc.writeNumber(sink, "{d}", uid);
        try sink.write("</uid>\n<gid>");
        try toc.writeNumber(sink, "{d}", gid);
        try sink.write("</gid>\n<mtime>");
        try toc.writeTime(sink, mtime);
        try sink.write("</mtime>\n");
        if (!is_dir and typeflag == '0') {
            var digest: [envelope.digest_length * 2]u8 = undefined;
            const digest_text: []const u8 = if (sink.buffer != null) blk: {
                envelope.sha1Hex(&digest, data);
                break :blk &digest;
            } else &digest_placeholder;
            try sink.write("<data>\n<encoding style=\"application/octet-stream\"/>\n<offset>");
            try toc.writeNumber(sink, "{d}", offset);
            try sink.write("</offset>\n<length>");
            try toc.writeNumber(sink, "{d}", data.len);
            try sink.write("</length>\n<size>");
            try toc.writeNumber(sink, "{d}", data.len);
            try sink.write("</size>\n<archived-checksum style=\"sha1\">");
            try sink.write(digest_text);
            try sink.write("</archived-checksum>\n<extracted-checksum style=\"sha1\">");
            try sink.write(digest_text);
            try sink.write("</extracted-checksum>\n</data>\n");
            offset = try bounds.addU64(offset, data.len);
        }
        if (depth == toc.depth_max) return error.UnsupportedException;
        open[depth] = name;
        depth += 1;
    }
    while (depth > 0) : (depth -= 1) try sink.write("</file>\n");
    try sink.write(toc.epilog);
}

const Layout = struct {
    order: []const u32,
    xml: []const u8,
    total: u64,
};

fn layout(entries: []const entry_mod.Manifest, order: []const u32, xml_area: ?[]u8) Exception!Layout {
    var writer = toc.Writer{ .buffer = xml_area };
    try writeTocXml(&writer, entries, order);
    const xml: []const u8 = if (xml_area) |area| area[0..writer.pos] else &.{};
    var total = try bounds.addU64(envelope.header_size, try envelope.storedTocLen(@intCast(writer.pos)));
    total = try bounds.addU64(total, envelope.digest_length);
    for (entries) |entry| total = try bounds.addU64(total, entryData(entry).len);
    return .{ .order = order, .xml = xml, .total = total };
}

pub fn archiveSize(entries: []const entry_mod.Manifest, scratch: []u8) Exception!u64 {
    const indices = try sortedIndices(entries, scratch);
    return (try layout(entries, indices.order, null)).total;
}

pub fn encode(entries: []const entry_mod.Manifest, output: []u8, scratch: []u8) Exception!usize {
    const indices = try sortedIndices(entries, scratch);
    const plan = try layout(entries, indices.order, indices.rest);
    if (plan.total > @as(u64, output.len)) return error.CapacityException;
    var sink = binary.WriteCursor{ .buffer = output };
    try envelope.writeToc(&sink, plan.xml);
    for (plan.order) |entry_index| try sink.write(entryData(entries[entry_index]));
    if (@as(u64, sink.pos) != plan.total) return error.InternalException;
    return sink.pos;
}

fn splitScratch(scratch: []u8) Exception!struct { history: []u8, toc: []u8 } {
    const minimum = try bounds.addUsize(history_size, min_toc_area);
    if (scratch.len < minimum) return error.CapacityException;
    return .{ .history = scratch[0..history_size], .toc = scratch[history_size..] };
}

fn inflateInto(source: []const u8, destination: []u8, history: []u8) Exception!usize {
    var sink = std.Io.Writer.fixed(destination);
    if (source.len >= 2 and source[0] == 0x1f and source[1] == 0x8b) {
        return gzip.decode(source, &sink, history, gzip.default_provider);
    }
    return zlib.decode(source, &sink, history, zlib.default_provider);
}

fn verifyToc(xml: []const u8, algorithm: u32, compressed: []const u8, heap: []const u8) Exception!void {
    const declared = try toc.parseChecksum(xml);
    if (algorithm == envelope.algorithm_none) {
        if (declared) |declaration| {
            if (!std.mem.eql(u8, declaration.style, "none")) return error.DataException;
        }
        return;
    }
    const declaration = declared orelse return error.DataException;
    if (!std.mem.eql(u8, declaration.style, "sha1")) return error.DataException;
    if (declaration.size != envelope.digest_length) return error.DataException;
    const stored = try bounds.slice(heap, declaration.offset, envelope.digest_length);
    var digest: [envelope.digest_length]u8 = undefined;
    envelope.sha1Digest(&digest, compressed);
    if (!std.mem.eql(u8, stored, &digest)) return error.DataException;
}

const Reader = struct {
    xml: []const u8,
    heap: []const u8,
    heap_start: u64,
    names: []u8,
    history: []u8,

    fn init(archive: []const u8, scratch: []u8) Exception!Reader {
        const parsed = try envelope.parse(archive);
        const parts = try splitScratch(scratch);
        const uncompressed = std.math.cast(usize, parsed.header.toc_xml) orelse return error.ResourceException;
        if (parts.toc.len < uncompressed) return error.CapacityException;
        const xml_length = try inflateInto(parsed.toc, parts.toc[0..uncompressed], parts.history);
        if (xml_length != uncompressed) return error.DataException;
        const xml = parts.toc[0..xml_length];
        try verifyToc(xml, parsed.header.algorithm, parsed.toc, parsed.heap);
        return .{
            .xml = xml,
            .heap = parsed.heap,
            .heap_start = @intCast(archive.len - parsed.heap.len),
            .names = parts.toc[xml_length..],
            .history = parts.history,
        };
    }

    fn join(self: *const Reader, walker: *const toc.Walker, file: toc.File) Exception![]const u8 {
        const raw_name = file.fields.name orelse return error.DataException;
        var length = raw_name.len;
        for (walker.segments[0..file.depth]) |segment| {
            length = try bounds.addUsize(length, try bounds.addUsize(segment.len, 1));
        }
        if (length > self.names.len) return error.CapacityException;
        var write: usize = 0;
        for (walker.segments[0..file.depth], 0..) |segment, index| {
            const start = write;
            write += try toc.unescapeInto(self.names[write..], segment);
            try toc.validateDecodedComponent(self.names[start..write], index == 0);
            self.names[write] = '/';
            write += 1;
        }
        const start = write;
        write += try toc.unescapeInto(self.names[write..], raw_name);
        try toc.validateDecodedComponent(self.names[start..write], file.depth == 0);
        const name = self.names[0..write];
        entry_mod.validateName(name) catch return error.DataException;
        return name;
    }

    fn validateFileNames(walker: *const toc.Walker, file: toc.File) Exception!void {
        const raw_name = file.fields.name orelse return error.DataException;
        for (walker.segments[0..file.depth], 0..) |segment, index| try toc.validateEncodedComponent(segment, index == 0);
        try toc.validateEncodedComponent(raw_name, file.depth == 0);
    }

    fn decodeLinkName(self: *const Reader, raw: []const u8, after: usize) Exception![]const u8 {
        if (after > self.names.len) return error.CapacityException;
        const length = try toc.unescapeInto(self.names[after..], raw);
        const decoded = self.names[after..][0..length];
        if (!std.unicode.utf8ValidateSlice(decoded)) return error.DataException;
        return decoded;
    }

    fn payload(self: *const Reader, info: Located) Exception![]const u8 {
        return bounds.slice(self.heap, info.data_offset, info.data_length);
    }

    fn absolute(self: *const Reader, info: Located) Exception!DataRange {
        return .{ .offset = try bounds.addU64(self.heap_start, info.data_offset), .length = info.data_length };
    }
};

fn baseInfo(file: toc.File) Exception!Located {
    const fields = file.fields;
    if (fields.name == null) return error.DataException;
    const kind = trim(fields.kind orelse "file");
    var info = Located{
        .name = &.{},
        .typeflag = kindTypeflag(kind),
        .link_name = fields.link orelse &.{},
        .mode = 0,
        .uid = 0,
        .gid = 0,
        .size = 0,
        .modification_time = 0,
        .data_offset = 0,
        .data_length = 0,
        .stored = true,
    };
    if (fields.mode) |text| info.mode = try toc.parseMode(trim(text));
    if (fields.uid) |text| info.uid = std.math.cast(u32, try toc.parseNumber(trim(text))) orelse return error.DataException;
    if (fields.gid) |text| info.gid = std.math.cast(u32, try toc.parseNumber(trim(text))) orelse return error.DataException;
    if (fields.mtime) |text| info.modification_time = toc.parseTime(trim(text));
    if (std.mem.eql(u8, kind, "file") and fields.data.present) {
        info.data_offset = try toc.parseNumber(trim(fields.data.offset orelse return error.DataException));
        info.data_length = try toc.parseNumber(trim(fields.data.length orelse return error.DataException));
        info.size = try toc.parseNumber(trim(fields.data.size orelse return error.DataException));
        info.stored = std.mem.eql(u8, trim(fields.data.encoding), "application/octet-stream");
    }
    return info;
}

const Found = struct {
    file: toc.File,
    info: Located,
};

fn seek(walker: *toc.Walker, ordinal: u64) Exception!Found {
    var index: u64 = 0;
    while (try walker.next()) |file| {
        if (index == ordinal) return .{ .file = file, .info = try baseInfo(file) };
        index += 1;
    }
    return error.DataException;
}

fn seekName(reader: *Reader, wanted: []const u8) Exception!Found {
    var walker = try toc.Walker.init(reader.xml);
    while (try walker.next()) |file| {
        var info = try baseInfo(file);
        const name = try reader.join(&walker, file);
        if (std.mem.eql(u8, name, wanted)) {
            info.name = name;
            return .{ .file = file, .info = info };
        }
    }
    return error.DataException;
}

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    const reader = try Reader.init(archive, scratch);
    var walker = try toc.Walker.init(reader.xml);
    var count: u64 = 0;
    while (try walker.next()) |file| {
        try Reader.validateFileNames(&walker, file);
        count += 1;
    }
    return count;
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!entry_mod.Info {
    var reader = try Reader.init(archive, scratch);
    var walker = try toc.Walker.init(reader.xml);
    const found = try seek(&walker, ordinal);
    var info = found.info;
    info.name = try reader.join(&walker, found.file);
    if (found.file.fields.link) |raw| info.link_name = try reader.decodeLinkName(raw, info.name.len);
    return .{
        .size = info.size,
        .name = info.name,
        .mtime = info.modification_time,
        .uid = info.uid,
        .typeflag = info.typeflag,
        .link_name = info.link_name,
        .method = if (info.stored) .store else .deflate,
        .encrypted = false,
        .encoding = .utf8,
    };
}

fn decodeHexDigest(text: []const u8, out: *[envelope.digest_length]u8) Exception!void {
    if (text.len != envelope.digest_length * 2) return error.DataException;
    for (out, 0..) |*byte, index| {
        const high: u8 = std.fmt.charToDigit(text[index * 2], 16) catch return error.DataException;
        const low: u8 = std.fmt.charToDigit(text[index * 2 + 1], 16) catch return error.DataException;
        byte.* = (high << 4) | low;
    }
}

fn verifyChecksum(declaration: toc.ChecksumText, data: []const u8) Exception!void {
    if (!std.mem.eql(u8, declaration.style, "sha1")) return error.UnsupportedException;
    var expected: [envelope.digest_length]u8 = undefined;
    try decodeHexDigest(declaration.hex, &expected);
    var actual: [envelope.digest_length]u8 = undefined;
    envelope.sha1Digest(&actual, data);
    if (!std.mem.eql(u8, &expected, &actual)) return error.IntegrityException;
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    var reader = try Reader.init(archive, scratch);
    var walker = try toc.Walker.init(reader.xml);
    const found = try seek(&walker, ordinal);
    _ = try reader.join(&walker, found.file);
    const size = std.math.cast(usize, found.info.size) orelse return error.ResourceException;
    if (output.len < size) return error.CapacityException;
    const source = try reader.payload(found.info);
    if (found.file.fields.data.archived_checksum) |declaration| try verifyChecksum(declaration, source);
    if (found.info.stored) {
        if (source.len != size) return error.DataException;
        @memcpy(output[0..size], source);
        if (found.file.fields.data.extracted_checksum) |declaration| try verifyChecksum(declaration, output[0..size]);
        return size;
    }
    const written = try inflateInto(source, output[0..size], reader.history);
    if (written != size) return error.DataException;
    if (found.file.fields.data.extracted_checksum) |declaration| try verifyChecksum(declaration, output[0..size]);
    return written;
}

const outer_scratch_size: usize = scratch_size;

pub const Outer = struct {
    const Self = @This();

    pub const scratch_size: usize = outer_scratch_size;

    reader: Reader,

    pub fn init(archive: []const u8, scratch: []u8) Exception!Self {
        return .{ .reader = try Reader.init(archive, scratch) };
    }

    pub fn member(self: *Self, name: []const u8) Exception![]const u8 {
        const found = try seekName(&self.reader, name);
        if (!found.info.stored) return error.UnsupportedException;
        const payload = try self.reader.payload(found.info);
        if (found.file.fields.data.archived_checksum) |declaration| try verifyChecksum(declaration, payload);
        if (found.file.fields.data.extracted_checksum) |declaration| try verifyChecksum(declaration, payload);
        return payload;
    }
};

pub const DataRange = struct { offset: u64, length: u64 };

pub fn findDataRange(archive: []const u8, name: []const u8, scratch: []u8) Exception!DataRange {
    const range = try declaredRange(archive, name, scratch);
    _ = try bounds.slice(archive, range.offset, range.length);
    return range;
}

pub fn declaredRange(archive: []const u8, name: []const u8, scratch: []u8) Exception!DataRange {
    var reader = try Reader.init(archive, scratch);
    const found = try seekName(&reader, name);
    if (!found.info.stored) return error.UnsupportedException;
    return reader.absolute(found.info);
}

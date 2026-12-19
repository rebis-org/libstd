const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const depth_max = 64;

pub const prolog =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xar>\n <toc>\n  <checksum style=\"sha1\">\n   <offset>0</offset>\n   <size>20</size>\n  </checksum>\n";
pub const epilog = " </toc>\n</xar>\n";

pub const Writer = struct {
    buffer: ?[]u8,
    pos: usize = 0,

    pub fn write(self: *Writer, bytes: []const u8) Exception!void {
        if (self.buffer) |buffer| {
            if (bytes.len > buffer.len - self.pos) return error.CapacityException;
            @memcpy(buffer[self.pos..][0..bytes.len], bytes);
        } else if (bytes.len > std.math.maxInt(usize) - self.pos) {
            return error.ResourceException;
        }
        self.pos += bytes.len;
    }
};

pub fn writeNumber(sink: anytype, comptime fmt: []const u8, value: anytype) Exception!void {
    var buffer: [24]u8 = undefined;
    const text = std.mem.print(&buffer, fmt, .{value}) catch return error.CapacityException;
    try sink.write(text);
}

pub fn writeText(sink: anytype, text: []const u8) Exception!void {
    var start: usize = 0;
    for (text, 0..) |byte, at| {
        const replacement: ?[]const u8 = switch (byte) {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&apos;",
            else => null,
        };
        if (replacement) |escaped| {
            try sink.write(text[start..at]);
            try sink.write(escaped);
            start = at + 1;
        }
    }
    try sink.write(text[start..]);
}

const epoch_max = 253402300799;

pub fn writeTime(sink: anytype, epoch: u64) Exception!void {
    if (epoch > epoch_max) return error.CallException;
    const seconds = std.time.epoch.EpochSeconds{ .secs = epoch };
    const year_day = seconds.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_seconds = seconds.getDaySeconds();
    var buffer: [20]u8 = undefined;
    const text = std.mem.print(&buffer, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year_day.year,
        month_day.month.numeric(),
        @as(u6, month_day.day_index) + 1,
        day_seconds.getHoursIntoDay(),
        day_seconds.getMinutesIntoHour(),
        day_seconds.getSecondsIntoMinute(),
    }) catch return error.CapacityException;
    try sink.write(text);
}

pub fn parseTime(text: []const u8) u64 {
    if (text.len == 20 and text[4] == '-' and text[7] == '-' and text[10] == 'T' and
        text[13] == ':' and text[16] == ':' and text[19] == 'Z')
    {
        const year = parseBase(text[0..4], 10) catch return 0;
        const month = parseBase(text[5..7], 10) catch return 0;
        const day = parseBase(text[8..10], 10) catch return 0;
        const hour = parseBase(text[11..13], 10) catch return 0;
        const minute = parseBase(text[14..16], 10) catch return 0;
        const second = parseBase(text[17..19], 10) catch return 0;
        if (month < 1 or month > 12 or day < 1 or day > daysInMonth(year, month)) return 0;
        if (hour > 23 or minute > 59 or second > 59) return 0;
        return civilToEpoch(year, month, day, hour, minute, second);
    }
    return parseNumber(text) catch 0;
}

fn daysInMonth(year: u64, month: u64) u64 {
    return switch (month) {
        4, 6, 9, 11 => 30,
        2 => if ((year % 4 == 0 and year % 100 != 0) or year % 400 == 0) 29 else 28,
        else => 31,
    };
}

fn civilToEpoch(year: u64, month: u64, day: u64, hour: u64, minute: u64, second: u64) u64 {
    const y: i64 = if (month <= 2) @as(i64, @intCast(year)) - 1 else @intCast(year);
    const era = @divFloor(y, 400);
    const year_of_era = y - era * 400;
    const shifted_month: i64 = if (month > 2) @as(i64, @intCast(month)) - 3 else @as(i64, @intCast(month)) + 9;
    const day_of_year = @divFloor(153 * shifted_month + 2, 5) + @as(i64, @intCast(day)) - 1;
    const day_of_era = year_of_era * 365 + @divFloor(year_of_era, 4) - @divFloor(year_of_era, 100) + day_of_year;
    const days = era * 146097 + day_of_era - 719468;
    const epoch = days * 86400 + @as(i64, @intCast(hour)) * 3600 +
        @as(i64, @intCast(minute)) * 60 + @as(i64, @intCast(second));
    if (epoch < 0) return 0;
    return @intCast(epoch);
}

pub fn parseNumber(text: []const u8) Exception!u64 {
    return parseBase(text, 10);
}

pub fn parseMode(text: []const u8) Exception!u32 {
    return std.math.cast(u32, try parseBase(text, 8)) orelse return error.DataException;
}

fn parseBase(text: []const u8, comptime base: u64) Exception!u64 {
    if (text.len == 0) return error.DataException;
    var value: u64 = 0;
    for (text) |byte| {
        const digit: u64 = switch (byte) {
            '0'...'9' => byte - '0',
            'a'...'f' => byte - 'a' + 10,
            'A'...'F' => byte - 'A' + 10,
            else => return error.DataException,
        };
        if (digit >= base) return error.DataException;
        value = std.math.mul(u64, value, base) catch return error.DataException;
        value = std.math.add(u64, value, digit) catch return error.DataException;
    }
    return value;
}

fn entityBytes(entity: []const u8, out: *[4]u8) Exception!usize {
    if (entity.len > 1 and entity[0] == '#') {
        const value = if (entity[1] == 'x' or entity[1] == 'X')
            try parseBase(entity[2..], 16)
        else
            try parseBase(entity[1..], 10);
        const code_point = std.math.cast(u21, value) orelse return error.DataException;
        return std.unicode.utf8Encode(code_point, out) catch return error.DataException;
    }
    out[0] = if (std.mem.eql(u8, entity, "amp")) '&' else if (std.mem.eql(u8, entity, "lt")) '<' else if (std.mem.eql(u8, entity, "gt")) '>' else if (std.mem.eql(u8, entity, "quot")) '"' else if (std.mem.eql(u8, entity, "apos")) '\'' else return error.DataException;
    return 1;
}

pub fn unescapeInto(destination: []u8, source: []const u8) Exception!usize {
    if (destination.len < source.len) return error.CapacityException;
    var read: usize = 0;
    var write: usize = 0;
    while (read < source.len) {
        if (source[read] != '&') {
            destination[write] = source[read];
            write += 1;
            read += 1;
            continue;
        }
        const semicolon = std.mem.findScalarPos(u8, source, read + 1, ';') orelse return error.DataException;
        var decoded: [4]u8 = undefined;
        const length = try entityBytes(source[read + 1 .. semicolon], &decoded);
        if (length > destination.len - write) return error.CapacityException;
        @memcpy(destination[write..][0..length], decoded[0..length]);
        write += length;
        read = semicolon + 1;
    }
    return write;
}

const NameValidator = struct {
    first: bool,
    count: usize = 0,
    byte_zero: u8 = 0,
    byte_one: u8 = 0,
    dotdot: bool = true,

    fn feed(self: *NameValidator, byte: u8) Exception!void {
        if (byte < 0x20 or byte == '/' or byte == '\\') return error.DataException;
        if (self.count == 0) {
            self.byte_zero = byte;
            if (byte != '.') self.dotdot = false;
        } else if (self.count == 1) {
            self.byte_one = byte;
            if (byte != '.') self.dotdot = false;
        } else {
            self.dotdot = false;
        }
        self.count += 1;
    }

    fn finish(self: *NameValidator) Exception!void {
        if (self.count == 0) return error.DataException;
        if (self.dotdot and self.count == 2) return error.DataException;
        if (self.first and self.count >= 2 and std.ascii.isAlphabetic(self.byte_zero) and self.byte_one == ':') return error.DataException;
    }
};

pub fn validateDecodedComponent(bytes: []const u8, first: bool) Exception!void {
    if (!std.unicode.utf8ValidateSlice(bytes)) return error.DataException;
    var validator = NameValidator{ .first = first };
    for (bytes) |byte| try validator.feed(byte);
    try validator.finish();
}

pub fn validateEncodedComponent(source: []const u8, first: bool) Exception!void {
    var validator = NameValidator{ .first = first };
    var read: usize = 0;
    while (read < source.len) {
        if (source[read] == '&') {
            const semicolon = std.mem.findScalarPos(u8, source, read + 1, ';') orelse return error.DataException;
            var decoded: [4]u8 = undefined;
            const length = try entityBytes(source[read + 1 .. semicolon], &decoded);
            for (decoded[0..length]) |byte| try validator.feed(byte);
            read = semicolon + 1;
            continue;
        }
        const next = std.mem.findScalarPos(u8, source, read, '&') orelse source.len;
        const literal = source[read..next];
        if (!std.unicode.utf8ValidateSlice(literal)) return error.DataException;
        for (literal) |byte| try validator.feed(byte);
        read = next;
    }
    try validator.finish();
}

const Tag = struct {
    start: usize,
    content: usize,
};

fn startsWithAt(haystack: []const u8, at: usize, needle: []const u8) bool {
    return at <= haystack.len and needle.len <= haystack.len - at and
        std.mem.eql(u8, haystack[at..][0..needle.len], needle);
}

fn isNameByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '-' or byte == ':' or byte == '_';
}

fn nameEnd(xml: []const u8, from: usize, limit: usize) usize {
    var at = from;
    while (at < limit and isNameByte(xml[at])) : (at += 1) {}
    return at;
}

fn findOpenTag(xml: []const u8, from: usize, limit: usize, name: []const u8) ?Tag {
    var at = from;
    while (std.mem.findScalarPos(u8, xml[0..limit], at, '<')) |open| {
        const after = open + 1 + name.len;
        if (after < limit and startsWithAt(xml[0..limit], open + 1, name) and
            (xml[after] == '>' or xml[after] == '/' or std.ascii.isWhitespace(xml[after])))
        {
            const close = std.mem.findScalarPos(u8, xml[0..limit], after, '>') orelse return null;
            return .{ .start = open, .content = close + 1 };
        }
        at = open + 1;
    }
    return null;
}

fn findCloseTag(xml: []const u8, from: usize, limit: usize, name: []const u8) ?usize {
    var at = from;
    while (std.mem.findPos(u8, xml[0..limit], at, "</")) |close| {
        if (close + 2 + name.len < limit and startsWithAt(xml[0..limit], close + 2, name) and
            xml[close + 2 + name.len] == '>')
        {
            return close;
        }
        at = close + 2;
    }
    return null;
}

fn skipElement(xml: []const u8, from: usize, limit: usize, name: []const u8) Exception!usize {
    const close = findCloseTag(xml, from, limit, name) orelse return error.DataException;
    return close + 2 + name.len + 1;
}

fn isXmlSpace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n';
}

fn attribute(tag: []const u8, comptime name: []const u8) ?[]const u8 {
    var at: usize = 0;
    while (at < tag.len) {
        const byte = tag[at];
        if (byte == '"' or byte == '\'') {
            const close = std.mem.findScalarPos(u8, tag, at + 1, byte) orelse return null;
            at = close + 1;
            continue;
        }
        if (!isXmlSpace(byte)) {
            at += 1;
            continue;
        }
        var start = at + 1;
        while (start < tag.len and isXmlSpace(tag[start])) start += 1;
        if (start + name.len <= tag.len and std.mem.eql(u8, tag[start..][0..name.len], name)) {
            var cursor = start + name.len;
            while (cursor < tag.len and isXmlSpace(tag[cursor])) cursor += 1;
            if (cursor < tag.len and tag[cursor] == '=') {
                cursor += 1;
                while (cursor < tag.len and isXmlSpace(tag[cursor])) cursor += 1;
                if (cursor < tag.len) {
                    const quote = tag[cursor];
                    if (quote == '"' or quote == '\'') {
                        const end = std.mem.findScalarPos(u8, tag, cursor + 1, quote) orelse return null;
                        return tag[cursor + 1 .. end];
                    }
                }
            }
        }
        at = start;
    }
    return null;
}

pub const Data = struct {
    present: bool = false,
    offset: ?[]const u8 = null,
    length: ?[]const u8 = null,
    size: ?[]const u8 = null,
    encoding: []const u8 = "application/octet-stream",
    archived_checksum: ?ChecksumText = null,
    extracted_checksum: ?ChecksumText = null,
};

pub const ChecksumText = struct {
    style: []const u8,
    hex: []const u8,
};

pub const Fields = struct {
    name: ?[]const u8 = null,
    kind: ?[]const u8 = null,
    link: ?[]const u8 = null,
    mode: ?[]const u8 = null,
    uid: ?[]const u8 = null,
    gid: ?[]const u8 = null,
    mtime: ?[]const u8 = null,
    data: Data = .{},
};

const Element = struct {
    name: []const u8,
    tag: []const u8,
    content: usize,
    close: ?usize,
};

const Elements = struct {
    xml: []const u8,
    at: usize,
    end: usize,

    fn next(self: *Elements) Exception!?Element {
        while (self.at < self.end) {
            const open = std.mem.findScalarPos(u8, self.xml[0..self.end], self.at, '<') orelse return null;
            if (open + 1 >= self.end) return null;
            if (self.xml[open + 1] == '!' or self.xml[open + 1] == '?') {
                self.at = try skipMarkup(self.xml, open, self.end);
                continue;
            }
            const tag_end = nameEnd(self.xml, open + 1, self.end);
            if (tag_end == open + 1) return error.DataException;
            const tag_close = std.mem.findScalarPos(u8, self.xml[0..self.end], tag_end, '>') orelse return error.DataException;
            const tag = self.xml[open..][0 .. tag_close - open + 1];
            const name = self.xml[open + 1 .. tag_end];
            const content = tag_close + 1;
            if (tag_close > open and self.xml[tag_close - 1] == '/') {
                self.at = content;
                return .{ .name = name, .tag = tag, .content = content, .close = null };
            }
            const close = findCloseTag(self.xml, content, self.end, name) orelse return error.DataException;
            self.at = close + 2 + name.len + 1;
            return .{ .name = name, .tag = tag, .content = content, .close = close };
        }
        return null;
    }
};

fn skipMarkup(xml: []const u8, open: usize, end: usize) Exception!usize {
    if (startsWithAt(xml[0..end], open, "<!--")) {
        const close = std.mem.findPos(u8, xml[0..end], open + 4, "-->") orelse return error.DataException;
        return close + 3;
    }
    if (startsWithAt(xml[0..end], open, "<![CDATA[")) {
        const close = std.mem.findPos(u8, xml[0..end], open + 9, "]]>") orelse return error.DataException;
        return close + 3;
    }
    const terminator: []const u8 = if (xml[open + 1] == '?') "?>" else ">";
    const close = std.mem.findPos(u8, xml[0..end], open + 2, terminator) orelse return error.DataException;
    return close + terminator.len;
}

fn textOf(xml: []const u8, element: Element) Exception![]const u8 {
    const close = element.close orelse return error.DataException;
    return xml[element.content..close];
}

fn parseData(xml: []const u8, start: usize, end: usize) Exception!Data {
    var data = Data{ .present = true };
    var elements = Elements{ .xml = xml, .at = start, .end = end };
    while (try elements.next()) |element| {
        if (std.mem.eql(u8, element.name, "encoding")) {
            if (attribute(element.tag, "style")) |style| data.encoding = style;
        } else if (std.mem.eql(u8, element.name, "archived-checksum")) {
            data.archived_checksum = try parseChecksumElement(xml, element);
        } else if (std.mem.eql(u8, element.name, "extracted-checksum")) {
            data.extracted_checksum = try parseChecksumElement(xml, element);
        } else if (std.mem.eql(u8, element.name, "offset")) {
            data.offset = try textOf(xml, element);
        } else if (std.mem.eql(u8, element.name, "length")) {
            data.length = try textOf(xml, element);
        } else if (std.mem.eql(u8, element.name, "size")) {
            data.size = try textOf(xml, element);
        }
    }
    return data;
}

fn parseChecksumElement(xml: []const u8, element: Element) Exception!ChecksumText {
    const text = try textOf(xml, element);
    return .{
        .style = std.mem.trim(u8, attribute(element.tag, "style") orelse "none", " \t\r\n"),
        .hex = std.mem.trim(u8, text, " \t\r\n"),
    };
}

fn parseFields(xml: []const u8, start: usize, end: usize) Exception!Fields {
    var fields = Fields{};
    var elements = Elements{ .xml = xml, .at = start, .end = end };
    while (try elements.next()) |element| {
        if (std.mem.eql(u8, element.name, "file")) return error.DataException;
        if (std.mem.eql(u8, element.name, "data")) {
            if (element.close) |close| {
                fields.data = try parseData(xml, element.content, close);
            } else {
                fields.data.present = true;
            }
            continue;
        }
        const text = if (element.close != null) try textOf(xml, element) else &.{};
        if (std.mem.eql(u8, element.name, "name")) {
            fields.name = text;
        } else if (std.mem.eql(u8, element.name, "type")) {
            fields.kind = text;
        } else if (std.mem.eql(u8, element.name, "link")) {
            fields.link = text;
        } else if (std.mem.eql(u8, element.name, "mode")) {
            fields.mode = text;
        } else if (std.mem.eql(u8, element.name, "uid")) {
            fields.uid = text;
        } else if (std.mem.eql(u8, element.name, "gid")) {
            fields.gid = text;
        } else if (std.mem.eql(u8, element.name, "mtime")) {
            fields.mtime = text;
        }
    }
    return fields;
}

pub const File = struct {
    depth: usize,
    fields: Fields,
};

const Event = union(enum) {
    none,
    open: Tag,
    close: usize,
};

fn earliest(left: ?usize, right: ?usize) ?usize {
    return if (left) |l| if (right) |r| @min(l, r) else l else right;
}

fn scan(xml: []const u8, from: usize, limit: usize) Exception!Event {
    var at = from;
    while (at < limit) {
        const open = findOpenTag(xml, at, limit, "file");
        const close = findCloseTag(xml, at, limit, "file");
        const attribute_open = findOpenTag(xml, at, limit, "ea");
        const open_at: ?usize = if (open) |tag| tag.start else null;
        const attribute_at: ?usize = if (attribute_open) |tag| tag.start else null;
        if (attribute_at) |at_attribute| {
            if (earliest(open_at, close)) |structural| {
                if (at_attribute < structural) {
                    at = try skipElement(xml, attribute_open.?.content, limit, "ea");
                    continue;
                }
            } else {
                at = try skipElement(xml, attribute_open.?.content, limit, "ea");
                continue;
            }
        }
        if (open_at) |at_open| {
            if (close) |at_close| {
                if (at_close < at_open) return .{ .close = at_close };
            }
            return .{ .open = open.? };
        }
        if (close) |at_close| return .{ .close = at_close };
        return .none;
    }
    return .none;
}

pub const Walker = struct {
    xml: []const u8,
    pos: usize,
    limit: usize,
    depth: usize = 0,
    segments: [depth_max][]const u8 = undefined,

    pub fn init(xml: []const u8) Exception!Walker {
        const open = findOpenTag(xml, 0, xml.len, "toc") orelse return error.DataException;
        const close = findCloseTag(xml, open.content, xml.len, "toc") orelse return error.DataException;
        return .{ .xml = xml, .pos = open.content, .limit = close };
    }

    pub fn next(self: *Walker) Exception!?File {
        while (true) {
            if (self.pos >= self.limit) {
                if (self.depth != 0) return error.DataException;
                return null;
            }
            switch (try scan(self.xml, self.pos, self.limit)) {
                .none => {
                    if (self.depth != 0) return error.DataException;
                    return null;
                },
                .close => |at| {
                    if (self.depth == 0) return error.DataException;
                    self.depth -= 1;
                    self.pos = at + "</file>".len;
                },
                .open => |tag| {
                    const boundary = switch (try scan(self.xml, tag.content, self.limit)) {
                        .none => return error.DataException,
                        .open => |child| child.start,
                        .close => |at| at,
                    };
                    const fields = try parseFields(self.xml, tag.content, boundary);
                    const raw_name = fields.name orelse return error.DataException;
                    if (self.depth == depth_max) return error.UnsupportedException;
                    const file = File{ .depth = self.depth, .fields = fields };
                    self.segments[self.depth] = raw_name;
                    self.depth += 1;
                    self.pos = boundary;
                    return file;
                },
            }
        }
    }
};

pub const Checksum = struct {
    style: []const u8,
    offset: u64 = 0,
    size: u64 = 0,
};

fn textElement(xml: []const u8, start: usize, end: usize, name: []const u8) Exception!?[]const u8 {
    const open = findOpenTag(xml, start, end, name) orelse return null;
    const close = findCloseTag(xml, open.content, end, name) orelse return error.DataException;
    return xml[open.content..close];
}

pub fn parseChecksum(xml: []const u8) Exception!?Checksum {
    const open = findOpenTag(xml, 0, xml.len, "checksum") orelse return null;
    const close = findCloseTag(xml, open.content, xml.len, "checksum") orelse return error.DataException;
    var checksum = Checksum{ .style = attribute(xml[open.start..open.content], "style") orelse "none" };
    if (try textElement(xml, open.content, close, "offset")) |text| {
        checksum.offset = try parseNumber(std.mem.trim(u8, text, " \t\r\n"));
    }
    if (try textElement(xml, open.content, close, "size")) |text| {
        checksum.size = try parseNumber(std.mem.trim(u8, text, " \t\r\n"));
    }
    return checksum;
}

const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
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
        if (month < 1 or month > 12 or day < 1 or day > 31) return 0;
        if (hour > 23 or minute > 59 or second > 60) return 0;
        return civilToEpoch(year, month, day, hour, minute, second);
    }
    return parseNumber(text) catch 0;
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

pub fn unescapeInto(destination: []u8, source: []const u8) Exception!usize {
    if (destination.len < source.len) return error.CapacityException;
    @memcpy(destination[0..source.len], source);
    var read: usize = 0;
    var write: usize = 0;
    while (read < source.len) {
        if (destination[read] != '&') {
            destination[write] = destination[read];
            write += 1;
            read += 1;
            continue;
        }
        const semicolon = std.mem.findScalarPos(u8, destination[0..source.len], read, ';') orelse return error.DataException;
        const entity = destination[read + 1 .. semicolon];
        if (entity.len > 1 and entity[0] == '#') {
            const value = if (entity[1] == 'x' or entity[1] == 'X')
                try parseBase(entity[2..], 16)
            else
                try parseBase(entity[1..], 10);
            const code_point = std.math.cast(u21, value) orelse return error.DataException;
            const length = std.unicode.utf8Encode(code_point, destination[write..]) catch return error.DataException;
            write += length;
        } else {
            const byte: u8 = if (std.mem.eql(u8, entity, "amp")) '&' else if (std.mem.eql(u8, entity, "lt")) '<' else if (std.mem.eql(u8, entity, "gt")) '>' else if (std.mem.eql(u8, entity, "quot")) '"' else if (std.mem.eql(u8, entity, "apos")) '\'' else return error.DataException;
            destination[write] = byte;
            write += 1;
        }
        read = semicolon + 1;
    }
    return write;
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
    while (std.mem.find(u8, tag[at..], name)) |relative| {
        const start = at + relative;
        if (start == 0 or !isXmlSpace(tag[start - 1])) {
            at = start + name.len;
            continue;
        }
        var cursor = start + name.len;
        while (cursor < tag.len and isXmlSpace(tag[cursor])) cursor += 1;
        if (cursor >= tag.len or tag[cursor] != '=') {
            at = start + name.len;
            continue;
        }
        cursor += 1;
        while (cursor < tag.len and isXmlSpace(tag[cursor])) cursor += 1;
        if (cursor >= tag.len) return null;
        const quote = tag[cursor];
        if (quote != '"' and quote != '\'') {
            at = start + name.len;
            continue;
        }
        const end = std.mem.findScalarPos(u8, tag, cursor + 1, quote) orelse return null;
        return tag[cursor + 1 .. end];
    }
    return null;
}

pub const Data = struct {
    present: bool = false,
    offset: ?[]const u8 = null,
    length: ?[]const u8 = null,
    size: ?[]const u8 = null,
    encoding: []const u8 = "application/octet-stream",
};

pub const Fields = struct {
    name: ?[]const u8 = null,
    kind: ?[]const u8 = null,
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
                self.at = (std.mem.findScalarPos(u8, self.xml[0..self.end], open, '>') orelse return error.DataException) + 1;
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

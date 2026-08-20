const std = @import("std");

pub const max_path_bytes = std.Io.Dir.max_path_bytes;

pub const Arity = enum { one, many, flag };

pub const Spec = struct {
    flag: []const u8,
    field: []const u8,
    arity: Arity = .one,
    required: bool = false,
};

pub fn Parsed(comptime T: type) type {
    return struct { args: T, positionals: []const []const u8 };
}

pub fn parseProcess(
    comptime T: type,
    comptime specs: []const Spec,
    allocator: std.mem.Allocator,
    arguments: std.process.Args,
    skip: usize,
) !Parsed(T) {
    var iterator = try std.process.Args.Iterator.initAllocator(arguments, allocator);
    defer iterator.deinit();
    for (0..skip) |_| _ = iterator.next();
    return parse(T, specs, allocator, &iterator);
}

pub fn parse(
    comptime T: type,
    comptime specs: []const Spec,
    allocator: std.mem.Allocator,
    iterator: *std.process.Args.Iterator,
) !Parsed(T) {
    comptime validate(T, specs);
    var parsers: Parsed(T) = .{ .args = .{}, .positionals = &.{} };
    var positionals: std.ArrayList([]const u8) = .empty;
    while (iterator.next()) |token| {
        if (!std.mem.startsWith(u8, token, "--")) {
            try positionals.append(allocator, token);
            continue;
        }
        if (!try apply(T, specs, &parsers.args, token, iterator, allocator)) {
            std.debug.print("unknown argument: {s}.\n", .{token});
            return error.unknown_argument;
        }
    }
    inline for (specs) |spec| {
        if (spec.required and isEmpty(T, parsers.args, spec.field)) {
            std.debug.print("missing required argument --{s}.\n", .{spec.flag});
            return error.missing_argument;
        }
    }
    parsers.positionals = try positionals.toOwnedSlice(allocator);
    return parsers;
}

fn apply(
    comptime T: type,
    comptime specs: []const Spec,
    target: *T,
    token: []const u8,
    iterator: *std.process.Args.Iterator,
    allocator: std.mem.Allocator,
) !bool {
    inline for (specs) |spec| {
        if (std.mem.eql(u8, "--" ++ spec.flag, token)) {
            switch (spec.arity) {
                .flag => @field(target.*, spec.field) = true,
                .one, .many => {
                    const value = iterator.next() orelse {
                        std.debug.print("missing value for {s}.\n", .{token});
                        return error.missing_value;
                    };
                    if (spec.arity == .one) {
                        @field(target.*, spec.field) = value;
                    } else {
                        @field(target.*, spec.field).append(allocator, value) catch @panic("command-line values are out of memory.");
                    }
                },
            }
            return true;
        }
    }
    return false;
}

fn validate(comptime T: type, comptime specs: []const Spec) void {
    comptime {
        for (specs) |spec| {
            if (!hasField(T, spec.field)) @compileError("no field " ++ spec.field ++ " on " ++ @typeName(T));
            const info = @typeInfo(@TypeOf(@field(@as(T, undefined), spec.field)));
            switch (spec.arity) {
                .flag => if (info != .bool) @compileError(spec.field ++ " must be bool"),
                .one => if (info != .pointer) @compileError(spec.field ++ " must be a string slice"),
                .many => if (info != .@"struct") @compileError(spec.field ++ " must be an ArrayList"),
            }
        }
    }
}

fn hasField(comptime T: type, comptime name: []const u8) bool {
    const info = @typeInfo(T).@"struct";
    inline for (info.field_names) |field_name| {
        if (std.mem.eql(u8, field_name, name)) return true;
    }
    return false;
}

fn isEmpty(comptime T: type, value: T, comptime field: []const u8) bool {
    return @field(value, field).len == 0;
}

pub fn enumValue(comptime E: type, text: []const u8) !E {
    return std.meta.stringToEnum(E, text) orelse {
        std.debug.print("unknown value: {s}.\n", .{text});
        return error.invalid_enum;
    };
}

pub const Text = struct {
    list: std.ArrayList(u8) = .empty,

    pub fn add(self: *Text, allocator: std.mem.Allocator, comptime format: []const u8, values: anytype) !void {
        try self.list.appendSlice(allocator, try allocator.print(format, values));
    }

    pub fn raw(self: *Text, allocator: std.mem.Allocator, bytes: []const u8) !void {
        try self.list.appendSlice(allocator, bytes);
    }

    pub fn quoted(self: *Text, allocator: std.mem.Allocator, bytes: []const u8) !void {
        try self.list.append(allocator, '"');
        for (bytes) |byte| {
            if (byte == '"' or byte == '\\') try self.list.append(allocator, '\\');
            if (byte < 0x20 or byte > 0x7e) {
                try self.list.append(allocator, '?');
                continue;
            }
            try self.list.append(allocator, byte);
        }
        try self.list.append(allocator, '"');
    }

    pub fn done(self: *Text) []const u8 {
        return self.list.items;
    }
};

pub const Json = struct {
    out: *Text,
    allocator: std.mem.Allocator,
    stack: std.ArrayList(bool) = .empty,
    pending: bool = false,

    pub fn object(self: *Json) !void {
        try self.separator();
        try self.out.raw(self.allocator, "{");
        try self.stack.append(self.allocator, false);
    }

    pub fn endObject(self: *Json) !void {
        _ = self.stack.pop();
        try self.out.raw(self.allocator, "}");
    }

    pub fn array(self: *Json) !void {
        try self.separator();
        try self.out.raw(self.allocator, "[");
        try self.stack.append(self.allocator, false);
    }

    pub fn endArray(self: *Json) !void {
        _ = self.stack.pop();
        try self.out.raw(self.allocator, "]");
    }

    pub fn string(self: *Json, value: []const u8) !void {
        try self.separator();
        try self.out.quoted(self.allocator, value);
    }

    pub fn int(self: *Json, value: anytype) !void {
        try self.separator();
        try self.out.add(self.allocator, "{d}", .{value});
    }

    pub fn boolean(self: *Json, value: bool) !void {
        try self.separator();
        try self.out.raw(self.allocator, if (value) "true" else "false");
    }

    pub fn key(self: *Json, name: []const u8) !void {
        try self.separator();
        try self.out.quoted(self.allocator, name);
        try self.out.raw(self.allocator, ":");
        self.pending = true;
    }

    pub fn keyString(self: *Json, name: []const u8, value: []const u8) !void {
        try self.key(name);
        try self.string(value);
    }

    pub fn keyInt(self: *Json, name: []const u8, value: anytype) !void {
        try self.key(name);
        try self.int(value);
    }

    pub fn keyBool(self: *Json, name: []const u8, value: bool) !void {
        try self.key(name);
        try self.boolean(value);
    }

    fn separator(self: *Json) !void {
        if (self.pending) {
            self.pending = false;
            return;
        }
        if (self.stack.items.len == 0) return;
        const top = self.stack.items.len - 1;
        if (self.stack.items[top]) try self.out.raw(self.allocator, ",");
        self.stack.items[top] = true;
    }
};

pub fn join(allocator: std.mem.Allocator, parts: []const []const u8) ![]const u8 {
    return std.Io.Dir.path.join(allocator, parts);
}

pub fn writeFile(io: std.Io, path: []const u8, bytes: []const u8) !void {
    if (std.Io.Dir.path.dirname(path)) |dir| try std.Io.Dir.cwd().createDirPath(io, dir);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = bytes });
}

pub fn readFile(io: std.Io, allocator: std.mem.Allocator, path: []const u8, limit: usize) ![]const u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(limit));
}

pub fn exists(io: std.Io, path: []const u8) bool {
    std.Io.Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

pub const Lines = struct {
    text: []const u8,
    at: usize = 0,

    pub fn next(self: *Lines) ?[]const u8 {
        if (self.at >= self.text.len) return null;
        const end = std.mem.findScalarPos(u8, self.text, self.at, '\n') orelse self.text.len;
        const line = self.text[self.at..end];
        self.at = if (end < self.text.len) end + 1 else self.text.len;
        return line;
    }
};

pub fn lines(text: []const u8) Lines {
    return .{ .text = text };
}

pub fn dataLines(allocator: std.mem.Allocator, text: []const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    var cursor = lines(text);
    while (cursor.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        try list.append(allocator, line);
    }
    return list.toOwnedSlice(allocator);
}

pub const MapEntry = struct {
    symbol: []const u8,
    owner: ?[]const u8,
};

pub const Map = struct {
    entries: std.ArrayList(MapEntry) = .empty,
    dependencies: std.ArrayList([]const u8) = .empty,
    index: std.StringHashMap(usize),

    pub fn parse(allocator: std.mem.Allocator, text: []const u8) !Map {
        var map: Map = .{ .index = std.StringHashMap(usize).init(allocator) };
        var owner: ?[]const u8 = null;
        var cursor = lines(text);
        while (cursor.next()) |raw| {
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            if (std.mem.startsWith(u8, line, "!dep ")) {
                const name = std.mem.trim(u8, line["!dep ".len..], " \t");
                if (name.len == 0) return error.invalid_dependency;
                owner = name;
                if (!containsString(map.dependencies.items, name)) try map.dependencies.append(allocator, name);
                continue;
            }
            if (!isIdentifier(line)) return error.invalid_symbol;
            if (map.index.contains(line)) return error.duplicate_symbol;
            try map.index.put(line, map.entries.items.len);
            try map.entries.append(allocator, .{ .symbol = line, .owner = owner });
        }
        return map;
    }

    pub fn lookup(self: *const Map, symbol: []const u8) ?MapEntry {
        const at = self.index.get(symbol) orelse return null;
        return self.entries.items[at];
    }

    pub fn own(self: *const Map, allocator: std.mem.Allocator) ![][]const u8 {
        var list: std.ArrayList([]const u8) = .empty;
        for (self.entries.items) |entry| {
            if (entry.owner == null) try list.append(allocator, entry.symbol);
        }
        return list.toOwnedSlice(allocator);
    }

    pub fn renderHeader(self: *const Map, allocator: std.mem.Allocator, library: []const u8, comment: []const u8) ![]const u8 {
        var out: Text = .{};
        try out.add(allocator, "/* {s} */\n", .{comment});
        try out.add(allocator, "#ifndef STDK_VENDOR_{s}_MAP_H\n#define STDK_VENDOR_{s}_MAP_H\n", .{ try upperSnake(allocator, library), try upperSnake(allocator, library) });
        for (self.entries.items) |entry| {
            try out.add(allocator, "#define {s} stdk_vendor_{s}_{s}\n", .{ entry.symbol, entry.owner orelse library, entry.symbol });
        }
        try out.raw(allocator, "#endif\n");
        return out.done();
    }
};

pub fn renderBridge(allocator: std.mem.Allocator, library: []const u8, stem: []const u8, headers: []const []const u8, angle: bool) ![]const u8 {
    var out: Text = .{};
    try out.add(allocator, "/* Generated declaration bridge for the stdk_vendor_{s}_ closure. */\n", .{library});
    try out.add(allocator, "#include \"{s}/map.h\"\n", .{stem});
    for (headers) |header| {
        if (angle) try out.add(allocator, "#include <{s}>\n", .{header}) else try out.add(allocator, "#include \"{s}\"\n", .{header});
    }
    return out.done();
}

pub fn upperSnake(allocator: std.mem.Allocator, name: []const u8) ![]const u8 {
    const result = try allocator.dupe(u8, name);
    for (result) |*character| {
        character.* = if (character.* == '/') '_' else std.ascii.toUpper(character.*);
    }
    return result;
}

pub fn isIdentifier(name: []const u8) bool {
    if (name.len == 0) return false;
    if (!std.ascii.isAlphabetic(name[0]) and name[0] != '_') return false;
    for (name[1..]) |character| {
        if (!std.ascii.isAlphanumeric(character) and character != '_') return false;
    }
    return true;
}

pub fn containsString(list: []const []const u8, needle: []const u8) bool {
    for (list) |item| if (std.mem.eql(u8, item, needle)) return true;
    return false;
}

pub fn run(allocator: std.mem.Allocator, io: std.Io, argv: []const []const u8, cwd: ?[]const u8) !std.process.RunResult {
    return std.process.run(allocator, io, .{
        .argv = argv,
        .cwd = if (cwd) |path| .{ .path = path } else .inherit,
    });
}

pub fn succeeded(result: std.process.RunResult) bool {
    return switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
}

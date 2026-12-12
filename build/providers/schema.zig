const std = @import("std");

const d = @import("descriptor.zig");
const model = @import("model.zig");
const support = @import("support.zig");

const HeaderImport = d.HeaderImport;

const max_file_bytes = 1 << 27;
const max_macro_files = 4096;

const Specs = [_]support.Spec{
    .{ .flag = "library", .field = "library", .required = true },
    .{ .flag = "provider", .field = "provider", .required = true },
    .{ .flag = "target", .field = "target", .required = true },
    .{ .flag = "revision", .field = "revision", .required = true },
    .{ .flag = "source", .field = "source" },
    .{ .flag = "analyzer", .field = "analyzer" },
    .{ .flag = "symbols", .field = "symbols", .arity = .many },
    .{ .flag = "header-import", .field = "header_imports", .arity = .many },
    .{ .flag = "symbol-prefix", .field = "symbol_prefix" },
    .{ .flag = "translated-import", .field = "translated_import" },
    .{ .flag = "link-library", .field = "link_library" },
    .{ .flag = "owned-file", .field = "owned_files", .arity = .many },
    .{ .flag = "excluded-function", .field = "excluded_functions", .arity = .many },
    .{ .flag = "excluded-reason", .field = "excluded_reason" },
    .{ .flag = "unsupported-item", .field = "unsupported_items", .arity = .many },
    .{ .flag = "header", .field = "headers", .arity = .many },
    .{ .flag = "quote-header", .field = "quote_headers", .arity = .many },
    .{ .flag = "include", .field = "includes", .arity = .many },
    .{ .flag = "define", .field = "defines", .arity = .many },
};

const Args = struct {
    library: []const u8 = "",
    provider: []const u8 = "",
    target: []const u8 = "",
    revision: []const u8 = "",
    source: []const u8 = "",
    analyzer: []const u8 = "",
    symbols: std.ArrayList([]const u8) = .empty,
    header_imports: std.ArrayList([]const u8) = .empty,
    symbol_prefix: []const u8 = "",
    translated_import: []const u8 = "",
    link_library: []const u8 = "",
    owned_files: std.ArrayList([]const u8) = .empty,
    excluded_functions: std.ArrayList([]const u8) = .empty,
    excluded_reason: []const u8 = "",
    unsupported_items: std.ArrayList([]const u8) = .empty,
    headers: std.ArrayList([]const u8) = .empty,
    quote_headers: std.ArrayList([]const u8) = .empty,
    includes: std.ArrayList([]const u8) = .empty,
    defines: std.ArrayList([]const u8) = .empty,
};

const UnsupportedItem = struct { kind: d.Kind, name: []const u8, reason: []const u8 };

fn parseHeaderImport(text: []const u8) !HeaderImport {
    const first = std.mem.findScalar(u8, text, '=') orelse return error.invalid_header_import;
    const header = text[0..first];
    const rest = text[first + 1 ..];
    const second = std.mem.findScalar(u8, rest, '=');
    const module = if (second) |index| rest[0..index] else rest;
    const prefix = if (second) |index| rest[index + 1 ..] else "";
    if (header.len == 0 or module.len == 0) return error.invalid_header_import;
    return .{ .header = header, .module = module, .prefix = prefix };
}

fn parseUnsupportedItem(text: []const u8) !UnsupportedItem {
    const first = std.mem.findScalar(u8, text, ':') orelse return error.invalid_unsupported_item;
    const rest = text[first + 1 ..];
    const second = std.mem.findScalar(u8, rest, ':') orelse return error.invalid_unsupported_item;
    const kind = std.meta.stringToEnum(d.Kind, text[0..first]) orelse return error.invalid_unsupported_kind;
    const item = UnsupportedItem{ .kind = kind, .name = rest[0..second], .reason = rest[second + 1 ..] };
    if (item.name.len == 0 or item.reason.len == 0) return error.invalid_unsupported_item;
    return item;
}

fn join(allocator: std.mem.Allocator, root: []const u8, name: []const u8) ![]const u8 {
    if (root.len == 0) return allocator.dupe(u8, name);
    return allocator.print("{s}/{s}", .{ root, name });
}

const ToolResult = struct {
    stdout: []const u8,
    stderr: []const u8,
    ok: bool,
};

fn runTool(allocator: std.mem.Allocator, io: std.Io, argv: []const []const u8) !ToolResult {
    const result = try std.process.run(allocator, io, .{ .argv = argv });
    const ok = switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
    return .{ .stdout = result.stdout, .stderr = result.stderr, .ok = ok };
}

fn analyzerArgs(allocator: std.mem.Allocator, args: Args) !std.ArrayList([]const u8) {
    var list: std.ArrayList([]const u8) = .empty;
    const analyzer = if (args.analyzer.len != 0) args.analyzer else "clang";
    try list.append(allocator, analyzer);
    try list.appendSlice(allocator, &.{ "-x", "c", "-std=c11", "-fno-color-diagnostics" });
    for (args.includes.items) |include| try list.appendSlice(allocator, &.{ "-I", include });
    for (args.defines.items) |define| try list.append(allocator, define);
    return list;
}

fn includeLines(allocator: std.mem.Allocator, args: Args) ![]const u8 {
    var text: std.ArrayList(u8) = .empty;
    for (args.headers.items) |header| try text.appendSlice(allocator, try allocator.print("#include <{s}>\n", .{header}));
    for (args.quote_headers.items) |header| try text.appendSlice(allocator, try allocator.print("#include \"{s}\"\n", .{header}));
    return text.toOwnedSlice(allocator);
}

fn fail(tool: ToolResult, name: []const u8) anyerror {
    std.debug.print("the {s} step failed:\n{s}\n", .{ name, tool.stderr });
    return error.analyzer_failed;
}

const Origin = struct { file: []const u8, line: u32, col: u32 };

const LineMap = struct {
    starts: []const usize,
    files: []const []const u8,
    lines: []const u32,
    text: []const u8,

    fn originAt(self: *const LineMap, offset: usize, col: u32) ?Origin {
        if (offset >= self.text.len or self.starts.len == 0) return null;
        var low: usize = 0;
        var high: usize = self.starts.len;
        while (low + 1 < high) {
            const middle = low + (high - low) / 2;
            if (self.starts[middle] <= offset) low = middle else high = middle;
        }
        return .{ .file = self.files[low], .line = self.lines[low], .col = col };
    }
};

fn buildLineMap(allocator: std.mem.Allocator, text: []const u8) !LineMap {
    var starts: std.ArrayList(usize) = .empty;
    var files: std.ArrayList([]const u8) = .empty;
    var lines: std.ArrayList(u32) = .empty;
    var current_file: []const u8 = "";
    var current_line: u32 = 1;
    var line_start: usize = 0;
    var index: usize = 0;
    while (index <= text.len) : (index += 1) {
        if (index != text.len and text[index] != '\n') continue;
        const line = text[line_start..index];
        if (std.mem.startsWith(u8, line, "# ") or std.mem.startsWith(u8, line, "#line ")) {
            const rest = if (std.mem.startsWith(u8, line, "#line")) line["#line".len..] else line[1..];
            var tokens = std.mem.tokenizeAny(u8, rest, " \t");
            const number = tokens.next();
            const marker_file = tokens.next();
            if (number) |digits| current_line = std.fmt.parseInt(u32, digits, 10) catch current_line;
            if (marker_file) |quoted| {
                if (quoted.len >= 2 and quoted[0] == '"') {
                    const end = std.mem.findScalarLast(u8, quoted, '"') orelse quoted.len;
                    if (end > 1) current_file = quoted[1..end];
                }
            }
            try starts.append(allocator, line_start);
            try files.append(allocator, current_file);
            try lines.append(allocator, current_line);
            line_start = index + 1;
            continue;
        }
        try starts.append(allocator, line_start);
        try files.append(allocator, current_file);
        try lines.append(allocator, current_line);
        current_line += 1;
        line_start = index + 1;
    }
    return .{ .starts = starts.items, .files = files.items, .lines = lines.items, .text = text };
}

fn underDir(path: []const u8, dir: []const u8) bool {
    if (std.mem.eql(u8, path, dir)) return true;
    if (!std.mem.startsWith(u8, path, dir)) return false;
    return path.len > dir.len and path[dir.len] == '/';
}

fn ownedKey(path: []const u8, args: Args) ?[]const u8 {
    const base = std.Io.Dir.path.basename(path);
    for (args.owned_files.items) |owned| {
        if (std.mem.eql(u8, owned, path)) return owned;
        if (std.mem.findScalar(u8, owned, '/') != null) {
            if (std.mem.endsWith(u8, path, owned) and path.len > owned.len and path[path.len - owned.len - 1] == '/') return owned;
        } else if (std.mem.eql(u8, base, owned)) return owned;
    }
    return null;
}

fn isOwned(origin: Origin, args: Args) bool {
    if (args.owned_files.items.len != 0) return ownedKey(origin.file, args) != null;
    for (args.includes.items) |include| {
        if (underDir(origin.file, include)) return true;
    }
    return false;
}

fn isOwnedName(path: []const u8, args: Args) bool {
    if (args.owned_files.items.len == 0) return true;
    return ownedKey(path, args) != null;
}

const Parameter = struct { name: []const u8, type_name: []const u8 };

const FunctionDecl = struct {
    name: []const u8,
    return_type: []const u8,
    parameters: []const Parameter,
    variadic: bool,
    inline_only: bool,
    internal: bool,
    origin_header: []const u8 = "",
    linked: bool = true,
    excluded_reason: []const u8 = "",
};

const FieldDecl = struct {
    name: []const u8,
    type_name: []const u8,
    bit_width: ?u32,
    anonymous: bool,
};

const RecordDecl = struct {
    tag: []const u8,
    is_union: bool,
    alias: []const u8,
    origin: Origin,
    fields: []const FieldDecl,
    anonymous_member: bool,
};

const EnumMember = struct { name: []const u8, value: i64 };

const EnumDecl = struct {
    tag: []const u8,
    alias: []const u8,
    members: []const EnumMember,
    anonymous: bool,
    origin: Origin,
};

const DataDecl = struct { name: []const u8 };

fn valueField(object: std.json.Value, key: []const u8) ?std.json.Value {
    if (object != .object) return null;
    return object.object.get(key);
}

fn stringField(object: std.json.Value, key: []const u8) ?[]const u8 {
    const value = valueField(object, key) orelse return null;
    if (value != .string) return null;
    return value.string;
}

fn boolField(object: std.json.Value, key: []const u8) bool {
    const value = valueField(object, key) orelse return false;
    return value == .bool and value.bool;
}

fn intField(object: std.json.Value, key: []const u8) ?i64 {
    const value = valueField(object, key) orelse return null;
    if (value != .integer) return null;
    return value.integer;
}

fn arrayField(object: std.json.Value, key: []const u8) []const std.json.Value {
    const value = valueField(object, key) orelse return &.{};
    if (value != .array) return &.{};
    return value.array.items;
}

const Collected = struct {
    functions: std.ArrayList(FunctionDecl) = .empty,
    records: std.ArrayList(RecordDecl) = .empty,
    enums: std.ArrayList(EnumDecl) = .empty,
    data: std.ArrayList(DataDecl) = .empty,
};

fn collect(allocator: std.mem.Allocator, root: std.json.Value, line_map: *const LineMap, args: Args) !Collected {
    var collected: Collected = .{};
    const children = arrayField(root, "inner");
    var index: usize = 0;
    while (index < children.len) : (index += 1) {
        const child = children[index];
        const kind = stringField(child, "kind") orelse continue;
        const loc = valueField(child, "loc") orelse continue;
        const offset = intField(loc, "offset") orelse continue;
        const col: u32 = @intCast(@max(intField(loc, "col") orelse 0, 0));
        const origin = line_map.originAt(@intCast(offset), col) orelse continue;
        if (!isOwned(origin, args)) continue;
        if (std.mem.eql(u8, kind, "FunctionDecl")) {
            const origin_header: []const u8 = if (args.owned_files.items.len != 0)
                (ownedKey(origin.file, args) orelse std.Io.Dir.path.basename(origin.file))
            else
                std.Io.Dir.path.basename(origin.file);
            try collected.functions.append(allocator, try functionDecl(allocator, child, origin_header));
        } else if (std.mem.eql(u8, kind, "RecordDecl")) {
            if (!boolField(child, "completeDefinition")) continue;
            try collected.records.append(allocator, try recordDecl(allocator, child, children, index, origin));
        } else if (std.mem.eql(u8, kind, "EnumDecl")) {
            try collected.enums.append(allocator, try enumDecl(allocator, child, children, index, origin));
        } else if (std.mem.eql(u8, kind, "VarDecl")) {
            const name = stringField(child, "name") orelse continue;
            if (name.len == 0) continue;
            const storage = stringField(child, "storageClass") orelse "";
            if (std.mem.eql(u8, storage, "static")) continue;
            try collected.data.append(allocator, .{ .name = name });
        }
    }
    return collected;
}

fn followingAlias(children: []const std.json.Value, index: usize) []const u8 {
    if (index + 1 >= children.len) return "";
    const next = children[index + 1];
    if (!std.mem.eql(u8, stringField(next, "kind") orelse "", "TypedefDecl")) return "";
    return stringField(next, "name") orelse "";
}

fn followingAliasFor(children: []const std.json.Value, index: usize, tag: []const u8) []const u8 {
    const alias = followingAlias(children, index);
    if (alias.len == 0 or tag.len == 0) return alias;
    const next = children[index + 1];
    const type_value = valueField(next, "type") orelse return "";
    const qualified = stringField(type_value, "desugaredQualType") orelse stringField(type_value, "qualType") orelse return "";
    var probe: [256]u8 = undefined;
    for ([_][]const u8{ "struct ", "union " }) |prefix| {
        const name = std.mem.print(&probe, "{s}{s}", .{ prefix, tag }) catch return "";
        if (std.mem.find(u8, qualified, name) != null) return alias;
    }
    return "";
}

fn qualifiedType(node: std.json.Value) []const u8 {
    const type_value = valueField(node, "type") orelse return "";
    return stringField(type_value, "qualType") orelse "";
}

fn functionDecl(allocator: std.mem.Allocator, node: std.json.Value, origin_header: []const u8) !FunctionDecl {
    var parameters: std.ArrayList(Parameter) = .empty;
    for (arrayField(node, "inner")) |child| {
        if (!std.mem.eql(u8, stringField(child, "kind") orelse "", "ParmVarDecl")) continue;
        const type_name = qualifiedType(child);
        const name = stringField(child, "name") orelse "";
        if (parameters.items.len == 0 and name.len == 0 and std.mem.eql(u8, type_name, "void")) continue;
        try parameters.append(allocator, .{ .name = name, .type_name = type_name });
    }
    const qualified = qualifiedType(node);
    const open = std.mem.findScalar(u8, qualified, '(') orelse qualified.len;
    return .{
        .name = stringField(node, "name") orelse "",
        .return_type = std.mem.trim(u8, qualified[0..open], " "),
        .parameters = parameters.items,
        .variadic = boolField(node, "variadic"),
        .inline_only = boolField(node, "inline"),
        .internal = std.mem.eql(u8, stringField(node, "storageClass") orelse "", "static"),
        .origin_header = origin_header,
    };
}

fn recordDecl(allocator: std.mem.Allocator, node: std.json.Value, children: []const std.json.Value, index: usize, origin: Origin) !RecordDecl {
    var fields: std.ArrayList(FieldDecl) = .empty;
    var anonymous_member = false;
    for (arrayField(node, "inner")) |child| {
        const kind = stringField(child, "kind") orelse "";
        if (std.mem.eql(u8, kind, "FieldDecl")) {
            const name = stringField(child, "name") orelse "";
            if (boolField(child, "isImplicit")) {
                anonymous_member = true;
                continue;
            }
            if (name.len == 0 and !boolField(child, "isBitfield")) anonymous_member = true;
            try fields.append(allocator, .{
                .name = name,
                .type_name = qualifiedType(child),
                .bit_width = if (boolField(child, "isBitfield")) bitWidth(child) else null,
                .anonymous = name.len == 0,
            });
        } else if (std.mem.eql(u8, kind, "RecordDecl") or std.mem.eql(u8, kind, "EnumDecl")) {
            const nested_name = stringField(child, "name") orelse "";
            if (nested_name.len == 0 and followingAlias(arrayField(child, "inner"), 0).len == 0) {
                anonymous_member = true;
            }
        }
    }
    return .{
        .tag = stringField(node, "name") orelse "",
        .is_union = std.mem.eql(u8, stringField(node, "tagUsed") orelse "struct", "union"),
        .alias = followingAliasFor(children, index, stringField(node, "name") orelse ""),
        .origin = origin,
        .fields = fields.items,
        .anonymous_member = anonymous_member,
    };
}

fn bitWidth(node: std.json.Value) ?u32 {
    for (arrayField(node, "inner")) |child| {
        const value = valueField(child, "value") orelse continue;
        if (value != .integer) continue;
        if (value.integer < 0 or value.integer > 255) return null;
        return @intCast(value.integer);
    }
    return null;
}

fn enumValue(node: std.json.Value) ?i64 {
    var stack: std.ArrayList(std.json.Value) = .empty;
    const allocator = std.heap.page_allocator;
    defer stack.deinit(allocator);
    stack.append(allocator, node) catch return null;
    while (stack.pop()) |current| {
        if (stringField(current, "value")) |text| {
            if (enumValueOf(text)) |parsed| return parsed;
        }
        for (arrayField(current, "inner")) |child| stack.append(allocator, child) catch return null;
    }
    return null;
}

fn enumValueOf(text: []const u8) ?i64 {
    const signed: ?i64 = std.fmt.parseInt(i64, text, 10) catch null;
    if (signed) |parsed| return parsed;
    const unsigned: ?u64 = std.fmt.parseInt(u64, text, 10) catch null;
    return if (unsigned) |parsed| @bitCast(parsed) else null;
}

const DumpField = struct { offset: u32, bit_offset: u8, bit_width: u8, type_name: []const u8, name: []const u8 };

const DumpLayout = struct { size: u32, alignment: u32, fields: []const DumpField, nested: bool };

const DumpEntry = struct { key: []const u8, layout: DumpLayout };

fn parseUnsigned(text: []const u8) ?u32 {
    var end: usize = 0;
    while (end < text.len and std.ascii.isDigit(text[end])) end += 1;
    if (end == 0) return null;
    return std.fmt.parseInt(u32, text[0..end], 10) catch null;
}

fn parseLayouts(allocator: std.mem.Allocator, text: []const u8) ![]DumpEntry {
    var entries: std.ArrayList(DumpEntry) = .empty;
    var key: []const u8 = "";
    var size: u32 = 0;
    var alignment: u32 = 0;
    var fields: std.ArrayList(DumpField) = .empty;
    var nested = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "*** Dumping AST Record Layout")) {
            if (key.len != 0) try entries.append(allocator, .{ .key = key, .layout = .{ .size = size, .alignment = alignment, .fields = fields.items, .nested = nested } });
            key = "";
            size = 0;
            alignment = 0;
            fields = .empty;
            nested = false;
            continue;
        }
        const bar = std.mem.findScalar(u8, line, '|') orelse continue;
        const before = std.mem.trim(u8, line[0..bar], " ");
        const after = line[bar + 1 ..];
        const trimmed_after = std.mem.trim(u8, after, " ");
        if (std.mem.startsWith(u8, trimmed_after, "[sizeof=")) {
            const size_at = std.mem.find(u8, trimmed_after, "sizeof=") orelse continue;
            const size_text = trimmed_after[size_at + "sizeof=".len ..];
            var tokens = std.mem.splitScalar(u8, size_text, ',');
            if (tokens.next()) |value| size = parseUnsigned(value) orelse 0;
            if (tokens.next()) |value| {
                const align_at = std.mem.find(u8, value, "align=") orelse continue;
                alignment = parseUnsigned(value[align_at + "align=".len ..]) orelse 0;
            }
            continue;
        }
        if (key.len == 0) {
            key = try allocator.dupe(u8, trimmed_after);
            continue;
        }
        var spaces: usize = 0;
        while (spaces < after.len and after[spaces] == ' ') spaces += 1;
        if (spaces == 1) {
            if (fields.items.len != 0) try entries.append(allocator, .{ .key = key, .layout = .{ .size = size, .alignment = alignment, .fields = fields.items, .nested = nested } });
            key = try allocator.dupe(u8, trimmed_after);
            fields = .empty;
            nested = false;
            continue;
        }
        if (spaces != 3) {
            nested = true;
            continue;
        }
        var offset: u32 = 0;
        var bit_offset: u8 = 0;
        var bit_width: u8 = 0;
        if (std.mem.findScalar(u8, before, ':')) |colon| {
            offset = parseUnsigned(before[0..colon]) orelse 0;
            const range = before[colon + 1 ..];
            const dash = std.mem.findScalar(u8, range, '-') orelse continue;
            bit_offset = @intCast(parseUnsigned(range[0..dash]) orelse 0);
            const end = parseUnsigned(range[dash + 1 ..]) orelse 0;
            if (end + 1 < bit_offset) continue;
            bit_width = @intCast(end + 1 - bit_offset);
        } else {
            offset = parseUnsigned(before) orelse 0;
        }
        const content = std.mem.trim(u8, after[spaces..], " ");
        const last_space = std.mem.findScalarLast(u8, content, ' ');
        const type_name = if (last_space) |at| std.mem.trim(u8, content[0..at], " ") else content;
        const name = if (last_space) |at| content[at + 1 ..] else "";
        try fields.append(allocator, .{ .offset = offset, .bit_offset = bit_offset, .bit_width = bit_width, .type_name = type_name, .name = name });
    }
    if (key.len != 0) try entries.append(allocator, .{ .key = key, .layout = .{ .size = size, .alignment = alignment, .fields = fields.items, .nested = nested } });
    return entries.items;
}

fn dumpTag(record: RecordDecl) []const u8 {
    return if (record.is_union) "union" else "struct";
}

fn anonymousKeyMatches(entry: DumpEntry, record: RecordDecl) bool {
    if (record.tag.len != 0) return false;
    const marker = std.mem.find(u8, entry.key, "(unnamed at ") orelse return false;
    const location = entry.key[marker + "(unnamed at ".len ..];
    const close = std.mem.findScalarLast(u8, location, ')') orelse return false;
    const body = location[0..close];
    const last_colon = std.mem.findScalarLast(u8, body, ':') orelse return false;
    const col = std.fmt.parseInt(u32, body[last_colon + 1 ..], 10) catch return false;
    if (col != record.origin.col) return false;
    const before_col = body[0..last_colon];
    const second_colon = std.mem.findScalarLast(u8, before_col, ':') orelse return false;
    const line = std.fmt.parseInt(u32, before_col[second_colon + 1 ..], 10) catch return false;
    if (line != record.origin.line) return false;
    const basename = std.Io.Dir.path.basename(before_col[0..second_colon]);
    return std.mem.endsWith(u8, record.origin.file, basename);
}

fn matchLayout(entries: []const DumpEntry, record: RecordDecl) ?*const DumpLayout {
    const prefix: []const u8 = if (record.is_union) "union " else "struct ";
    for (entries) |*entry| {
        if (record.tag.len != 0 and std.mem.startsWith(u8, entry.key, prefix) and std.mem.eql(u8, entry.key[prefix.len..], record.tag)) return &entry.layout;
        if (anonymousKeyMatches(entry.*, record)) return &entry.layout;
    }
    return null;
}

fn buildLayouts(allocator: std.mem.Allocator, records: []const RecordDecl, entries: []const DumpEntry) ![]d.Layout {
    var layouts: std.ArrayList(d.Layout) = .empty;
    for (records) |record| {
        const name = if (record.alias.len != 0) record.alias else record.tag;
        if (name.len == 0) continue;
        const dump = matchLayout(entries, record) orelse {
            try layouts.append(allocator, unavailableLayout(name, record.is_union, 0, 0, "the analyzer did not report a matching layout."));
            continue;
        };
        if (dump.nested or record.anonymous_member) {
            try layouts.append(allocator, unavailableLayout(name, record.is_union, dump.size, dump.alignment, "the layout has an anonymous member."));
            continue;
        }
        if (dump.fields.len != record.fields.len) {
            try layouts.append(allocator, unavailableLayout(name, record.is_union, dump.size, dump.alignment, "the layout fields do not match the declaration."));
            continue;
        }
        var fields: std.ArrayList(d.Field) = .empty;
        var mismatch = false;
        for (record.fields, 0..) |field, index| {
            const dumped = dump.fields[index];
            if (field.name.len != 0 and !std.mem.eql(u8, field.name, dumped.name)) mismatch = true;
            const end: u32 = if (index + 1 < dump.fields.len) dump.fields[index + 1].offset else dump.size;
            if (end < dumped.offset) mismatch = true;
            try fields.append(allocator, .{
                .name = field.name,
                .type_name = field.type_name,
                .offset = dumped.offset,
                .size = if (dumped.bit_width != 0) 0 else end - dumped.offset,
                .bit_offset = dumped.bit_offset,
                .bit_width = dumped.bit_width,
            });
        }
        if (mismatch) {
            try layouts.append(allocator, unavailableLayout(name, record.is_union, dump.size, dump.alignment, "the layout fields do not match the declaration."));
            continue;
        }
        try layouts.append(allocator, .{
            .id = 0,
            .name = name,
            .is_union = record.is_union,
            .size = dump.size,
            .alignment = dump.alignment,
            .fields = fields.items,
            .availability = .available,
        });
    }
    return layouts.items;
}

fn unavailableLayout(name: []const u8, is_union: bool, size: u32, alignment: u32, reason: []const u8) d.Layout {
    return .{ .id = 0, .name = name, .is_union = is_union, .size = size, .alignment = alignment, .fields = &.{}, .availability = .{ .unsupported = reason } };
}

const Macro = struct { name: []const u8, function_like: bool };

const ScanFrame = struct { path: []const u8, dir: []const u8 };

fn resolveHeader(allocator: std.mem.Allocator, io: std.Io, args: Args, name: []const u8, current_dir: []const u8) !?[]const u8 {
    if (current_dir.len != 0) {
        const candidate = try join(allocator, current_dir, name);
        if (support.exists(io, candidate)) return candidate;
    }
    for (args.includes.items) |include| {
        const candidate = try join(allocator, include, name);
        if (support.exists(io, candidate)) return candidate;
    }
    return null;
}

fn logicalLines(allocator: std.mem.Allocator, text: []const u8) ![]const []const u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    var current: std.ArrayList(u8) = .empty;
    var iterator = std.mem.splitScalar(u8, text, '\n');
    while (iterator.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len != 0 and line[line.len - 1] == '\\') {
            try current.appendSlice(allocator, line[0 .. line.len - 1]);
            continue;
        }
        try current.appendSlice(allocator, line);
        try lines.append(allocator, try allocator.dupe(u8, current.items));
        current = .empty;
    }
    if (current.items.len != 0) try lines.append(allocator, try allocator.dupe(u8, current.items));
    return lines.items;
}

fn macroName(line: []const u8) ?struct { name: []const u8, function_like: bool } {
    const trimmed = std.mem.trimStart(u8, line, " \t");
    if (!std.mem.startsWith(u8, trimmed, "#define")) return null;
    const after = trimmed["#define".len..];
    if (after.len == 0 or (after[0] != ' ' and after[0] != '\t')) return null;
    var rest = std.mem.trimStart(u8, after, " \t");
    var end: usize = 0;
    while (end < rest.len and (std.ascii.isAlphanumeric(rest[end]) or rest[end] == '_')) end += 1;
    if (end == 0) return null;
    const name = rest[0..end];
    rest = rest[end..];
    return .{ .name = name, .function_like = rest.len != 0 and rest[0] == '(' };
}

fn isGuard(name: []const u8) bool {
    if (std.mem.startsWith(u8, name, "__")) return true;
    return std.mem.endsWith(u8, name, "_H") or std.mem.endsWith(u8, name, "_H_") or
        std.mem.endsWith(u8, name, "_INCLUDED") or std.mem.endsWith(u8, name, "_H_INCLUDED");
}

fn includeName(line: []const u8) ?[]const u8 {
    const trimmed = std.mem.trimStart(u8, line, " \t");
    if (!std.mem.startsWith(u8, trimmed, "#include")) return null;
    const rest = std.mem.trimStart(u8, trimmed["#include".len..], " \t");
    if (rest.len < 2) return null;
    if (rest[0] == '<') {
        const end = std.mem.findScalar(u8, rest, '>') orelse return null;
        return rest[1..end];
    }
    if (rest[0] == '"') {
        const end = std.mem.findScalarPos(u8, rest, 1, '"') orelse return null;
        return rest[1..end];
    }
    return null;
}

fn scanMacros(allocator: std.mem.Allocator, io: std.Io, args: Args, output: []const u8) ![]Macro {
    var macros: std.ArrayList(Macro) = .empty;
    var seen = std.StringHashMap(void).init(allocator);
    var visited = std.StringHashMap(void).init(allocator);
    var stack: std.ArrayList(ScanFrame) = .empty;
    for (args.headers.items) |header| {
        if (try resolveHeader(allocator, io, args, header, "")) |path| try stack.append(allocator, .{ .path = path, .dir = "" });
    }
    for (args.quote_headers.items) |header| {
        if (try resolveHeader(allocator, io, args, header, "")) |path| try stack.append(allocator, .{ .path = path, .dir = "" });
    }
    while (stack.pop()) |frame| {
        if (visited.contains(frame.path)) continue;
        if (visited.count() >= max_macro_files) break;
        try visited.put(frame.path, {});
        const text = support.readFile(io, allocator, frame.path, 8 << 20) catch continue;
        const dir = frame.dir;
        for (try logicalLines(allocator, text)) |line| {
            if (includeName(line)) |name| {
                if (try resolveHeader(allocator, io, args, name, dir)) |path| {
                    if (isOwnedName(path, args)) try stack.append(allocator, .{ .path = path, .dir = std.Io.Dir.path.dirname(frame.path) orelse "" });
                }
                continue;
            }
            if (macroName(line)) |found| {
                if (isGuard(found.name)) continue;
                if (seen.contains(found.name)) continue;
                try seen.put(found.name, {});
                try macros.append(allocator, .{ .name = found.name, .function_like = found.function_like });
            }
        }
    }
    var defined = std.StringHashMap(bool).init(allocator);
    var table_args = try analyzerArgs(allocator, args);
    try table_args.appendSlice(allocator, &.{ "-E", "-dM" });
    const wrapper_path = try join(allocator, output, "wrapper.c");
    try table_args.append(allocator, wrapper_path);
    const table = try runTool(allocator, io, table_args.items);
    if (!table.ok) return fail(table, "macro table");
    var lines = std.mem.splitScalar(u8, table.stdout, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (!std.mem.startsWith(u8, trimmed, "#define ")) continue;
        const rest = trimmed["#define ".len..];
        var end: usize = 0;
        while (end < rest.len and (std.ascii.isAlphanumeric(rest[end]) or rest[end] == '_')) end += 1;
        if (end == 0) continue;
        try defined.put(rest[0..end], end < rest.len and rest[end] == '(');
    }
    var filtered: std.ArrayList(Macro) = .empty;
    for (macros.items) |macro| {
        if (defined.get(macro.name)) |function_like| try filtered.append(allocator, .{ .name = macro.name, .function_like = function_like });
    }
    return filtered.items;
}

const ConstantFailure = struct { name: []const u8, reason: []const u8 };

fn constantValue(allocator: std.mem.Allocator, json: []const u8, values: []?i64) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, json, .{});
    var stack: std.ArrayList(std.json.Value) = .empty;
    try stack.append(allocator, parsed.value);
    while (stack.pop()) |node| {
        if (valueField(node, "kind")) |kind| {
            if (kind == .string and std.mem.eql(u8, kind.string, "EnumConstantDecl")) {
                const name = stringField(node, "name") orelse "";
                if (std.mem.startsWith(u8, name, "stdk_c")) {
                    const index = std.fmt.parseInt(usize, name["stdk_c".len..], 10) catch continue;
                    if (index >= values.len) continue;
                    if (enumValue(node)) |value| values[index] = value;
                }
            }
        }
        for (arrayField(node, "inner")) |child| try stack.append(allocator, child);
    }
}

fn evaluateConstants(allocator: std.mem.Allocator, io: std.Io, args: Args, output: []const u8, macros: []const Macro, values: []?i64, failures: *std.ArrayList(ConstantFailure)) !void {
    var indices: std.ArrayList(usize) = .empty;
    for (macros, 0..) |macro, index| {
        if (!macro.function_like) try indices.append(allocator, index);
    }
    var work: std.ArrayList(struct { start: usize, end: usize }) = .empty;
    try work.append(allocator, .{ .start = 0, .end = indices.items.len });
    const probe_path = try join(allocator, output, "constants.c");
    while (work.pop()) |range| {
        if (range.start == range.end) continue;
        var text: std.ArrayList(u8) = .empty;
        for (args.headers.items) |header| try text.appendSlice(allocator, try allocator.print("#include <{s}>\n", .{header}));
        for (args.quote_headers.items) |header| try text.appendSlice(allocator, try allocator.print("#include \"{s}\"\n", .{header}));
        try text.appendSlice(allocator, "enum stdk_constants {\n");
        for (indices.items[range.start..range.end]) |index| {
            try text.appendSlice(allocator, try allocator.print("    stdk_c{d} = ({s}),\n", .{ index, macros[index].name }));
        }
        try text.appendSlice(allocator, "};\n");
        try support.writeFile(io, probe_path, text.items);
        var argv = try analyzerArgs(allocator, args);
        try argv.appendSlice(allocator, &.{ "-fsyntax-only", "-Xclang", "-ast-dump=json", "-Xclang", "-ast-dump-filter=stdk_constants", probe_path });
        const run = try runTool(allocator, io, argv.items);
        if (run.ok) {
            try constantValue(allocator, run.stdout, values);
        } else if (range.end - range.start == 1) {
            try failures.append(allocator, .{ .name = macros[indices.items[range.start]].name, .reason = "the macro is not an integer constant." });
        } else {
            const middle = range.start + (range.end - range.start) / 2;
            try work.append(allocator, .{ .start = middle, .end = range.end });
            try work.append(allocator, .{ .start = range.start, .end = middle });
        }
    }
}

fn markSymbols(allocator: std.mem.Allocator, io: std.Io, args: Args, collected: *Collected) !void {
    if (args.symbols.items.len == 0) return;
    var defined = std.StringHashMap(void).init(allocator);
    for (args.symbols.items) |path| {
        const text = try support.readFile(io, allocator, path, 8 << 20);
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |raw| {
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            try defined.put(line, {});
        }
    }
    for (collected.functions.items) |*function| function.linked = defined.contains(function.name);
}

fn functionAvailability(allocator: std.mem.Allocator, function: FunctionDecl, args: Args, imports: []const HeaderImport) !d.Availability {
    if (function.excluded_reason.len != 0) return .{ .unsupported = function.excluded_reason };
    if (function.internal) return .{ .unsupported = "the declaration has internal linkage." };
    if (function.inline_only) return .{ .unsupported = "the declaration is inline-only." };
    if (function.variadic) return .{ .unsupported = "the function is variadic." };
    if (!function.linked) {
        if (std.mem.eql(u8, args.provider, "system")) {
            const link = if (args.link_library.len != 0) args.link_library else args.library;
            return .{ .unsupported = try allocator.print("the target library lib{s} does not export {s}.", .{ link, function.name }) };
        }
        return .{ .unsupported = "the closure does not link the symbol." };
    }
    if (args.translated_import.len == 0 and imports.len != 0) {
        if (d.headerImportOf(imports, function.origin_header) == null) return .{ .unsupported = "the declaration's header has no translated module." };
    }
    return .available;
}

fn parsedImports(allocator: std.mem.Allocator, args: Args) ![]HeaderImport {
    const imports = try allocator.alloc(HeaderImport, args.header_imports.items.len);
    for (args.header_imports.items, 0..) |text, index| imports[index] = try parseHeaderImport(text);
    return imports;
}

fn enumDecl(allocator: std.mem.Allocator, node: std.json.Value, children: []const std.json.Value, index: usize, origin: Origin) !EnumDecl {
    var members: std.ArrayList(EnumMember) = .empty;
    var next_value: i64 = 0;
    for (arrayField(node, "inner")) |child| {
        if (!std.mem.eql(u8, stringField(child, "kind") orelse "", "EnumConstantDecl")) continue;
        const name = stringField(child, "name") orelse "";
        if (name.len == 0) continue;
        const value = enumValue(child) orelse next_value;
        next_value = value + 1;
        try members.append(allocator, .{ .name = name, .value = value });
    }
    const tag = stringField(node, "name") orelse "";
    const alias = followingAlias(children, index);
    return .{ .tag = tag, .alias = alias, .members = members.items, .anonymous = tag.len == 0 and alias.len == 0, .origin = origin };
}

fn lessFunction(_: void, a: FunctionDecl, b: FunctionDecl) bool {
    return std.mem.order(u8, a.name, b.name) == .lt;
}

fn lessLayout(_: void, a: d.Layout, b: d.Layout) bool {
    return std.mem.order(u8, a.name, b.name) == .lt;
}

fn lessEnum(_: void, a: EnumDecl, b: EnumDecl) bool {
    const a_name = if (a.alias.len != 0) a.alias else a.tag;
    const b_name = if (b.alias.len != 0) b.alias else b.tag;
    return std.mem.order(u8, a_name, b_name) == .lt;
}

fn lessConstant(_: void, a: d.Constant, b: d.Constant) bool {
    return std.mem.order(u8, a.name, b.name) == .lt;
}

fn lessUnsupported(_: void, a: d.Unsupported, b: d.Unsupported) bool {
    const by_name = std.mem.order(u8, a.name, b.name);
    if (by_name != .eq) return by_name == .lt;
    const by_kind = std.mem.order(u8, @tagName(a.kind), @tagName(b.kind));
    if (by_kind != .eq) return by_kind == .lt;
    return std.mem.order(u8, a.reason, b.reason) == .lt;
}

fn buildDocument(
    allocator: std.mem.Allocator,
    args: Args,
    meta: d.Meta,
    collected: Collected,
    layouts_in: []const d.Layout,
    macros: []const Macro,
    values: []const ?i64,
    failures: []const ConstantFailure,
    imports: []const HeaderImport,
) !d.Document {
    var unsupported: std.ArrayList(d.Unsupported) = .empty;
    var dropped: std.ArrayList(d.Unsupported) = .empty;
    var synthesized: usize = 0;

    var functions: std.ArrayList(FunctionDecl) = .empty;
    try functions.appendSlice(allocator, collected.functions.items);
    for (args.excluded_functions.items) |name| {
        if (name.len == 0) continue;
        var present = false;
        for (functions.items) |function| {
            if (std.mem.eql(u8, function.name, name)) {
                present = true;
                break;
            }
        }
        if (present) continue;
        synthesized += 1;
        try functions.append(allocator, .{
            .name = name,
            .return_type = "void",
            .parameters = &.{},
            .variadic = false,
            .inline_only = false,
            .internal = false,
            .excluded_reason = args.excluded_reason,
        });
    }
    for (args.unsupported_items.items) |text| {
        const item = try parseUnsupportedItem(text);
        if (item.kind == .function) {
            var present = false;
            for (functions.items) |*function| {
                if (!std.mem.eql(u8, function.name, item.name)) continue;
                present = true;
                if (function.excluded_reason.len == 0) function.excluded_reason = item.reason;
                break;
            }
            if (!present) {
                synthesized += 1;
                try functions.append(allocator, .{
                    .name = item.name,
                    .return_type = "void",
                    .parameters = &.{},
                    .variadic = false,
                    .inline_only = false,
                    .internal = false,
                    .excluded_reason = item.reason,
                });
            }
            continue;
        }
        synthesized += 1;
        try unsupported.append(allocator, .{ .kind = item.kind, .name = item.name, .reason = item.reason });
    }

    std.mem.sort(FunctionDecl, functions.items, {}, lessFunction);
    var rows: std.ArrayList(d.Function) = .empty;
    var index: usize = 0;
    while (index < functions.items.len) {
        const function = functions.items[index];
        var end = index + 1;
        while (end < functions.items.len and std.mem.eql(u8, function.name, functions.items[end].name)) end += 1;
        for (functions.items[index + 1 .. end]) |duplicate| {
            try dropped.append(allocator, .{ .kind = .function, .name = duplicate.name, .reason = "the declaration duplicates an earlier definition." });
        }
        index = end;
        const availability = try functionAvailability(allocator, function, args, imports);
        try rows.append(allocator, .{
            .id = @intCast(rows.items.len + 1),
            .name = function.name,
            .return_type = function.return_type,
            .parameters = try parameterRows(allocator, function.parameters),
            .variadic = function.variadic,
            .availability = availability,
            .origin_header = function.origin_header,
        });
        switch (availability) {
            .available => {},
            .unsupported => |reason| try unsupported.append(allocator, .{ .kind = .function, .name = function.name, .reason = reason }),
        }
    }

    var layouts: std.ArrayList(d.Layout) = .empty;
    try layouts.appendSlice(allocator, layouts_in);
    std.mem.sort(d.Layout, layouts.items, {}, lessLayout);
    var layout_rows: std.ArrayList(d.Layout) = .empty;
    index = 0;
    while (index < layouts.items.len) {
        const layout = layouts.items[index];
        var end = index + 1;
        while (end < layouts.items.len and std.mem.eql(u8, layout.name, layouts.items[end].name)) end += 1;
        for (layouts.items[index + 1 .. end]) |duplicate| {
            try dropped.append(allocator, .{ .kind = .layout, .name = duplicate.name, .reason = "the declaration duplicates an earlier definition." });
        }
        index = end;
        var row = layout;
        row.id = @intCast(layout_rows.items.len + 1);
        try layout_rows.append(allocator, row);
        switch (row.availability) {
            .available => {},
            .unsupported => |reason| try unsupported.append(allocator, .{ .kind = .layout, .name = row.name, .reason = reason }),
        }
    }

    var enums: std.ArrayList(EnumDecl) = .empty;
    for (collected.enums.items) |enumeration| {
        if (enumeration.anonymous) {
            try dropped.append(allocator, .{
                .kind = .enumeration,
                .name = try allocator.print("anonymous:{s}:{d}", .{ std.Io.Dir.path.basename(enumeration.origin.file), enumeration.origin.line }),
                .reason = "the enumeration has no public name.",
            });
            continue;
        }
        try enums.append(allocator, enumeration);
    }
    std.mem.sort(EnumDecl, enums.items, {}, lessEnum);
    var enum_rows: std.ArrayList(d.Enumeration) = .empty;
    index = 0;
    while (index < enums.items.len) {
        const enumeration = enums.items[index];
        const name = if (enumeration.alias.len != 0) enumeration.alias else enumeration.tag;
        var end = index + 1;
        while (end < enums.items.len) {
            const candidate = enums.items[end];
            const candidate_name = if (candidate.alias.len != 0) candidate.alias else candidate.tag;
            if (!std.mem.eql(u8, name, candidate_name)) break;
            end += 1;
        }
        for (enums.items[index + 1 .. end]) |_| {
            try dropped.append(allocator, .{ .kind = .enumeration, .name = name, .reason = "the declaration duplicates an earlier definition." });
        }
        index = end;
        try enum_rows.append(allocator, .{ .id = @intCast(enum_rows.items.len + 1), .name = name, .members = try memberRows(allocator, enumeration.members) });
    }

    var constants: std.ArrayList(d.Constant) = .empty;
    for (macros, 0..) |macro, macro_index| {
        if (macro.function_like) {
            try unsupported.append(allocator, .{ .kind = .declaration, .name = macro.name, .reason = "the macro is function-like." });
            continue;
        }
        if (values[macro_index]) |value| {
            try constants.append(allocator, .{ .id = 0, .name = macro.name, .value = value });
        } else {
            var resolved = false;
            for (failures) |failure| {
                if (std.mem.eql(u8, failure.name, macro.name)) resolved = true;
            }
            if (!resolved) try dropped.append(allocator, .{ .kind = .constant, .name = macro.name, .reason = "the constant evaluator returned no value." });
        }
    }
    for (failures) |failure| try unsupported.append(allocator, .{ .kind = .constant, .name = failure.name, .reason = failure.reason });
    std.mem.sort(d.Constant, constants.items, {}, lessConstant);
    var constant_rows: std.ArrayList(d.Constant) = .empty;
    index = 0;
    while (index < constants.items.len) {
        const constant = constants.items[index];
        var end = index + 1;
        while (end < constants.items.len and std.mem.eql(u8, constant.name, constants.items[end].name)) end += 1;
        for (constants.items[index + 1 .. end]) |duplicate| {
            try dropped.append(allocator, .{ .kind = .constant, .name = duplicate.name, .reason = "the declaration duplicates an earlier definition." });
        }
        index = end;
        var row = constant;
        row.id = @intCast(constant_rows.items.len + 1);
        try constant_rows.append(allocator, row);
    }

    for (collected.data.items) |data| try unsupported.append(allocator, .{ .kind = .declaration, .name = data.name, .reason = "the declaration is a data object." });
    for (collected.records.items) |record| {
        if (record.tag.len == 0 and record.alias.len == 0) {
            try unsupported.append(allocator, .{ .kind = .layout, .name = try allocator.print("anonymous:{s}:{d}", .{ std.Io.Dir.path.basename(record.origin.file), record.origin.line }), .reason = "the record has no public name." });
        }
    }

    std.mem.sort(d.Unsupported, unsupported.items, {}, lessUnsupported);
    var unique: std.ArrayList(d.Unsupported) = .empty;
    for (unsupported.items) |entry| {
        if (unique.items.len != 0) {
            const previous = unique.items[unique.items.len - 1];
            if (std.mem.eql(u8, entry.name, previous.name) and entry.kind == previous.kind) continue;
        }
        try unique.append(allocator, entry);
    }
    std.mem.sort(d.Unsupported, dropped.items, {}, lessUnsupported);

    const declarations = collected.functions.items.len + collected.records.items.len + collected.enums.items.len + collected.data.items.len + macros.len + synthesized;
    var emitted: usize = enum_rows.items.len + constant_rows.items.len;
    for (rows.items) |row| {
        if (row.availability == .available) emitted += 1;
    }
    for (layout_rows.items) |row| {
        if (row.availability == .available) emitted += 1;
    }
    const total = emitted + unique.items.len + dropped.items.len;
    if (declarations != total) {
        std.debug.print("schema: {s} declares {d} items but only classifies {d}: {d} emitted, {d} unsupported, {d} dropped.\n", .{
            args.library, declarations, total, emitted, unique.items.len, dropped.items.len,
        });
        return error.unclassified_declaration;
    }

    return .{
        .meta = meta,
        .functions = rows.items,
        .layouts = layout_rows.items,
        .enumerations = enum_rows.items,
        .constants = constant_rows.items,
        .unsupported = unique.items,
        .census = .{
            .declarations = declarations,
            .emitted = emitted,
            .unsupported = unique.items.len,
            .dropped = dropped.items.len,
            .dropped_entries = dropped.items,
        },
    };
}

fn parameterRows(allocator: std.mem.Allocator, parameters: []const Parameter) ![]const d.Parameter {
    const rows = try allocator.alloc(d.Parameter, parameters.len);
    for (parameters, 0..) |parameter, index| rows[index] = .{ .name = parameter.name, .type_name = parameter.type_name };
    return rows;
}

fn memberRows(allocator: std.mem.Allocator, members: []const EnumMember) ![]const d.Member {
    const rows = try allocator.alloc(d.Member, members.len);
    for (members, 0..) |member, index| rows[index] = .{ .name = member.name, .value = member.value };
    return rows;
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const io = init.io;
    const parsed = try support.parseProcess(Args, &Specs, allocator, init.minimal.args);
    const args = parsed.args;
    if (parsed.positionals.len == 0) return error.missing_output;
    const output = parsed.positionals[0];

    const library = model.byName(args.library) orelse {
        std.debug.print("unknown library: {s}.\n", .{args.library});
        return error.unknown_library;
    };
    const identity = model.identity(library);
    const meta: d.Meta = .{
        .id = identity.id,
        .name = args.library,
        .provider = args.provider,
        .target = args.target,
        .source = args.source,
        .revision = args.revision,
    };

    const exclusion_only = args.headers.items.len == 0 and args.quote_headers.items.len == 0;
    if (exclusion_only and args.excluded_functions.items.len == 0 and args.unsupported_items.items.len == 0) return error.missing_header;
    if (args.excluded_functions.items.len != 0 and args.excluded_reason.len == 0) return error.missing_excluded_reason;
    for (args.unsupported_items.items, 0..) |text, index| {
        const item = try parseUnsupportedItem(text);
        for (args.unsupported_items.items[0..index]) |previous_text| {
            const previous = try parseUnsupportedItem(previous_text);
            if (previous.kind == item.kind and std.mem.eql(u8, previous.name, item.name)) return error.duplicate_unsupported_item;
        }
    }
    const imports = try parsedImports(allocator, args);
    for (imports, 0..) |entry, index| {
        for (imports[0..index]) |previous| {
            if (std.mem.eql(u8, previous.header, entry.header)) return error.duplicate_header_import;
        }
    }

    try std.Io.Dir.cwd().createDirPath(io, output);
    var collected: Collected = .{};
    var layouts: []const d.Layout = &.{};
    var macros: []const Macro = &.{};
    var values: []const ?i64 = &.{};
    var failures: std.ArrayList(ConstantFailure) = .empty;
    if (!exclusion_only) {
        const wrapper_path = try join(allocator, output, "wrapper.c");
        try support.writeFile(io, wrapper_path, try includeLines(allocator, args));
        const flat_path = try join(allocator, output, "flat.i");
        var preprocess_argv = try analyzerArgs(allocator, args);
        try preprocess_argv.appendSlice(allocator, &.{ "-E", wrapper_path, "-o", flat_path });
        const preprocessed = runTool(allocator, io, preprocess_argv.items) catch |err| {
            std.debug.print("the C analyzer {s} could not run: {s}.\n", .{ args.analyzer, @errorName(err) });
            return err;
        };
        if (!preprocessed.ok) return fail(preprocessed, "preprocess");
        const flat = try support.readFile(io, allocator, flat_path, max_file_bytes);
        const line_map = try buildLineMap(allocator, flat);

        var ast_argv = try analyzerArgs(allocator, args);
        try ast_argv.appendSlice(allocator, &.{ "-fsyntax-only", "-Xclang", "-ast-dump=json", flat_path });
        const ast = try runTool(allocator, io, ast_argv.items);
        if (!ast.ok) return fail(ast, "AST dump");
        const parsed_ast = try std.json.parseFromSlice(std.json.Value, allocator, ast.stdout, .{});
        collected = try collect(allocator, parsed_ast.value, &line_map, args);
        try markSymbols(allocator, io, args, &collected);

        const force_path = try join(allocator, output, "layouts.c");
        var force_text: std.ArrayList(u8) = .empty;
        try force_text.appendSlice(allocator, try includeLines(allocator, args));
        try force_text.appendSlice(allocator, "static const unsigned long long stdk_force_layouts[] = {\n");
        for (collected.records.items) |record| {
            const expression = if (record.alias.len != 0) record.alias else if (record.tag.len != 0) try allocator.print("{s} {s}", .{ dumpTag(record), record.tag }) else continue;
            try force_text.appendSlice(allocator, try allocator.print("    sizeof({s}),\n", .{expression}));
        }
        try force_text.appendSlice(allocator, "};\n");
        try support.writeFile(io, force_path, force_text.items);
        var layout_argv = try analyzerArgs(allocator, args);
        try layout_argv.appendSlice(allocator, &.{ "-fsyntax-only", "-Xclang", "-fdump-record-layouts-complete", force_path });
        const layout_run = try runTool(allocator, io, layout_argv.items);
        if (!layout_run.ok) return fail(layout_run, "record layout");
        const dump_entries = try parseLayouts(allocator, layout_run.stdout);
        layouts = try buildLayouts(allocator, collected.records.items, dump_entries);

        macros = try scanMacros(allocator, io, args, output);
        const constant_values = try allocator.alloc(?i64, macros.len);
        @memset(constant_values, null);
        try evaluateConstants(allocator, io, args, output, macros, constant_values, &failures);
        values = constant_values;
    }

    const document = try buildDocument(allocator, args, meta, collected, layouts, macros, values, failures.items, imports);
    const sections = try d.renderSections(allocator, document);
    const json = try d.renderJson(allocator, document);
    try support.writeFile(io, try allocator.print("{s}/{s}.json", .{ output, args.library }), json);
    try support.writeFile(io, try allocator.print("{s}/{s}.fragment.zig", .{ output, args.library }), try d.renderZig(allocator, document, sections[0..]));
    const adapter_spec: d.Adapter = if (args.translated_import.len != 0)
        .{ .single = .{ .translated_import = args.translated_import, .symbol_prefix = args.symbol_prefix } }
    else if (args.header_imports.items.len != 0)
        .{ .merged = .{ .imports = imports } }
    else
        .none;
    const adapter = try d.renderAdapter(allocator, document, adapter_spec);
    if (adapter.len != 0) try support.writeFile(io, try allocator.print("{s}/{s}.adapter.zig", .{ output, args.library }), adapter);
}

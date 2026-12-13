const std = @import("std");

const descriptor = @import("descriptor");
const generated = @import("foreign_descriptors");

const RegistryRow = struct {
    provider: []const u8,
    library: []const u8,
    kind: []const u8,
    name: []const u8,
};

const Expected = struct {
    libraries: usize = 0,
    functions: usize = 0,
    unsupported: usize = 0,
};

const known_providers = [_][]const u8{ "vendor", "system" };
const known_kinds = [_][]const u8{ "function", "layout", "enumeration", "constant", "declaration", "capability" };

fn fail(comptime format: []const u8, values: anytype) error{ForeignCheckFailed} {
    std.debug.print("foreign: " ++ format ++ "\n", values);
    return error.ForeignCheckFailed;
}

fn require(condition: bool, comptime format: []const u8, values: anytype) !void {
    if (condition) return;
    return fail(format, values);
}

fn isKnown(list: []const []const u8, value: []const u8) bool {
    for (list) |candidate| if (std.mem.eql(u8, candidate, value)) return true;
    return false;
}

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
    if (value != .bool) return false;
    return value.bool;
}

fn usizeField(object: std.json.Value, key: []const u8) ?usize {
    const value = valueField(object, key) orelse return null;
    return switch (value) {
        .integer => |integer| if (integer < 0) null else @intCast(integer),
        else => null,
    };
}

fn arrayField(object: std.json.Value, key: []const u8) ?[]const std.json.Value {
    const value = valueField(object, key) orelse return null;
    if (value != .array) return null;
    return value.array.items;
}

fn parseSection(allocator: std.mem.Allocator, text: []const u8, subject: []const u8, section: []const u8) !std.json.Value {
    if (text.len == 0) return fail("library {s} carries an empty {s} section.", .{ subject, section });
    return (std.json.parseFromSlice(std.json.Value, allocator, text, .{}) catch {
        return fail("library {s} carries a {s} section that is not JSON.", .{ subject, section });
    }).value;
}

fn parseRegistry(allocator: std.mem.Allocator, text: []const u8) ![]RegistryRow {
    var rows: std.ArrayList(RegistryRow) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    var line_number: usize = 0;
    while (lines.next()) |raw| {
        line_number += 1;
        const line = std.mem.trimEnd(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var fields: [4][]const u8 = undefined;
        var count: usize = 0;
        var iterator = std.mem.splitScalar(u8, line, '|');
        while (iterator.next()) |field| {
            if (count == fields.len) return fail("registry line {d} has more than four fields.", .{line_number});
            fields[count] = field;
            count += 1;
        }
        if (count != fields.len) return fail("registry line {d} does not have four fields.", .{line_number});
        const row = RegistryRow{ .provider = fields[0], .library = fields[1], .kind = fields[2], .name = fields[3] };
        if (row.provider.len == 0 or row.library.len == 0 or row.kind.len == 0 or row.name.len == 0) {
            return fail("registry line {d} leaves a field empty.", .{line_number});
        }
        if (!isKnown(&known_providers, row.provider)) return fail("registry line {d} names an unknown provider: {s}.", .{ line_number, row.provider });
        if (!isKnown(&known_kinds, row.kind)) return fail("registry line {d} names an unknown unsupported kind: {s}.", .{ line_number, row.kind });
        for (rows.items) |previous| {
            if (std.mem.eql(u8, previous.provider, row.provider) and
                std.mem.eql(u8, previous.library, row.library) and
                std.mem.eql(u8, previous.kind, row.kind) and
                std.mem.eql(u8, previous.name, row.name))
            {
                return fail("registry line {d} repeats {s}|{s}|{s}|{s}.", .{ line_number, row.provider, row.library, row.kind, row.name });
            }
        }
        try rows.append(allocator, row);
    }
    return rows.items;
}

fn checkRegistry(rows: []const RegistryRow, provider: []const u8, library: []const u8, served: []const std.json.Value) !void {
    for (served, 0..) |entry, index| {
        const kind = stringField(entry, "kind") orelse return fail("{s}/{s} serves an unsupported row without a kind.", .{ provider, library });
        const name = stringField(entry, "name") orelse return fail("{s}/{s} serves an unsupported row without a name.", .{ provider, library });
        const reason = stringField(entry, "reason") orelse return fail("{s}/{s} serves {s} without a reason.", .{ provider, library, name });
        if (reason.len == 0) return fail("{s}/{s} serves {s} with an empty reason.", .{ provider, library, name });
        if (!isKnown(&known_kinds, kind)) return fail("{s}/{s} serves an unknown unsupported kind: {s}.", .{ provider, library, kind });
        for (served[0..index]) |previous| {
            if (std.mem.eql(u8, stringField(previous, "kind") orelse "", kind) and std.mem.eql(u8, stringField(previous, "name") orelse "", name)) {
                return fail("{s}/{s} serves {s} more than once.", .{ provider, library, name });
            }
        }
        var registered = false;
        for (rows) |row| {
            if (!std.mem.eql(u8, row.provider, provider) or !std.mem.eql(u8, row.library, library)) continue;
            if (!std.mem.eql(u8, row.kind, kind) or !std.mem.eql(u8, row.name, name)) continue;
            registered = true;
        }
        if (!registered) return fail("{s}/{s} serves {s} without a registry row.", .{ provider, library, name });
    }
    for (rows) |row| {
        if (!std.mem.eql(u8, row.provider, provider) or !std.mem.eql(u8, row.library, library)) continue;
        var found = false;
        for (served) |entry| {
            if (std.mem.eql(u8, stringField(entry, "kind") orelse "", row.kind) and std.mem.eql(u8, stringField(entry, "name") orelse "", row.name)) found = true;
        }
        if (!found) return fail("{s}/{s} registers {s} but does not serve it.", .{ provider, library, row.name });
    }
}

fn checkLibrary(allocator: std.mem.Allocator, rows: []const RegistryRow, library: descriptor.Library) !void {
    try require(library.id != 0, "every library has an id.", .{});
    try require(library.name.len != 0 and library.provider.len != 0 and library.target.len != 0, "every library names itself, its provider, and its target.", .{});
    try require(library.revision.len != 0, "every library carries its source revision.", .{});
    try require(isKnown(&known_providers, library.provider), "library {s} names an unknown provider: {s}.", .{ library.name, library.provider });

    const summary = try parseSection(allocator, library.sections.summary, library.name, "summary");
    const functions = try parseSection(allocator, library.sections.functions, library.name, "functions");
    const layouts = try parseSection(allocator, library.sections.layouts, library.name, "layouts");
    const enums = try parseSection(allocator, library.sections.enumerations, library.name, "enumerations");
    const constants = try parseSection(allocator, library.sections.constants, library.name, "constants");
    const unsupported = try parseSection(allocator, library.sections.unsupported, library.name, "unsupported");
    try require(functions == .array and layouts == .array and enums == .array and constants == .array and unsupported == .array, "library {s} renders a non-array section.", .{library.name});
    const functions_list = functions.array.items;
    const layouts_list = layouts.array.items;
    const enums_list = enums.array.items;
    const constants_list = constants.array.items;
    const unsupported_list = unsupported.array.items;

    const summary_functions = usizeField(summary, "functions") orelse return fail("library {s} summary omits the function count.", .{library.name});
    const summary_layouts = usizeField(summary, "layouts") orelse return fail("library {s} summary omits the layout count.", .{library.name});
    const summary_enums = usizeField(summary, "enums") orelse return fail("library {s} summary omits the enumeration count.", .{library.name});
    const summary_constants = usizeField(summary, "constants") orelse return fail("library {s} summary omits the constant count.", .{library.name});
    const summary_unsupported = usizeField(summary, "unsupported") orelse return fail("library {s} summary omits the unsupported count.", .{library.name});
    try require(summary_functions == functions_list.len, "library {s} summary counts {d} functions but serves {d}.", .{ library.name, summary_functions, functions_list.len });
    try require(summary_layouts == layouts_list.len, "library {s} summary counts {d} layouts but serves {d}.", .{ library.name, summary_layouts, layouts_list.len });
    try require(summary_enums == enums_list.len, "library {s} summary counts {d} enumerations but serves {d}.", .{ library.name, summary_enums, enums_list.len });
    try require(summary_constants == constants_list.len, "library {s} summary counts {d} constants but serves {d}.", .{ library.name, summary_constants, constants_list.len });
    try require(summary_unsupported == unsupported_list.len, "library {s} summary counts {d} unsupported rows but serves {d}.", .{ library.name, summary_unsupported, unsupported_list.len });

    const census = valueField(summary, "census") orelse return fail("library {s} summary omits the census.", .{library.name});
    const declarations = usizeField(census, "declarations") orelse return fail("library {s} census omits the declaration count.", .{library.name});
    const emitted = usizeField(census, "emitted") orelse return fail("library {s} census omits the emitted count.", .{library.name});
    const census_unsupported = usizeField(census, "unsupported") orelse return fail("library {s} census omits the unsupported count.", .{library.name});
    const dropped = usizeField(census, "dropped") orelse return fail("library {s} census omits the dropped count.", .{library.name});
    const dropped_list = arrayField(census, "dropped_entries") orelse return fail("library {s} census omits the dropped list.", .{library.name});
    var available_functions: usize = 0;
    for (functions_list) |entry| {
        if (boolField(entry, "available")) available_functions += 1;
    }
    var available_layouts: usize = 0;
    for (layouts_list) |entry| {
        if (boolField(entry, "available")) available_layouts += 1;
    }
    const served_emitted = available_functions + available_layouts + enums_list.len + constants_list.len;
    try require(emitted == served_emitted, "library {s} census emits {d} rows but serves {d}.", .{ library.name, emitted, served_emitted });
    try require(census_unsupported == unsupported_list.len, "library {s} census counts {d} unsupported but serves {d}.", .{ library.name, census_unsupported, unsupported_list.len });
    try require(dropped == dropped_list.len, "library {s} census counts {d} dropped but lists {d}.", .{ library.name, dropped, dropped_list.len });
    try require(declarations == emitted + census_unsupported + dropped, "library {s} census classifies {d} of {d} declarations.", .{ library.name, emitted + census_unsupported + dropped, declarations });
    for (dropped_list) |entry| {
        const kind = stringField(entry, "kind") orelse return fail("library {s} census drops an entry without a kind.", .{library.name});
        const name = stringField(entry, "name") orelse return fail("library {s} census drops an entry without a name.", .{library.name});
        const reason = stringField(entry, "reason") orelse return fail("library {s} census drops {s} without a reason.", .{ library.name, name });
        try require(kind.len != 0 and name.len != 0 and reason.len != 0, "library {s} census drops an entry without kind, name, and reason.", .{library.name});
    }

    try require(library.sections.summary.len != 0, "library {s} carries no rendered summary.", .{library.name});
    try require(functions_list.len != 0 or unsupported_list.len != 0, "library {s} serves neither functions nor unsupported rows.", .{library.name});
    for (library.functions) |function| {
        try require(function.id != 0 and function.name.len != 0, "library {s} carries an unnamed function row.", .{library.name});
        try require(function.availability.available == (function.availability.reason.len == 0), "library {s} function {s} carries a reason exactly when it is unavailable.", .{ library.name, function.name });
    }
    for (library.layouts) |layout| {
        try require(layout.name.len != 0, "library {s} carries an unnamed layout.", .{library.name});
        try require(layout.availability.available == (layout.availability.reason.len == 0), "library {s} layout {s} carries a reason exactly when it is unavailable.", .{ library.name, layout.name });
        for (layout.fields) |field| {
            if (field.bit_width != 0) continue;
            try require(@as(u64, field.offset) + field.size <= layout.size, "library {s} layout {s} has a field outside its size.", .{ library.name, layout.name });
        }
    }
    var function_id: u32 = 1;
    for (library.functions) |function| {
        try require(function.id == function_id, "library {s} function ids do not ascend from one.", .{library.name});
        function_id += 1;
    }
    var constant_id: u32 = 1;
    for (library.constants) |constant| {
        try require(constant.id == constant_id and constant.name.len != 0, "library {s} constant ids do not ascend from one.", .{library.name});
        constant_id += 1;
    }
    for (library.unsupported) |entry| try require(entry.reason.len != 0, "library {s} carries an unsupported entry without a reason.", .{library.name});

    try checkRegistry(rows, library.provider, library.name, unsupported_list);
}

fn readFile(init: std.process.Init, allocator: std.mem.Allocator, path: []const u8) ![]const u8 {
    return std.Io.Dir.cwd().readFileAlloc(init.io, path, allocator, .limited(8 << 20)) catch return fail("cannot read {s}.", .{path});
}

fn readExpected(iterator: *std.process.Args.Iterator) !Expected {
    var counts: [3]usize = undefined;
    for (&counts) |*count| {
        const text = iterator.next() orelse return fail("a pinned row needs three counts.", .{});
        count.* = std.fmt.parseInt(usize, text, 10) catch return fail("a pinned row count is not a number: {s}.", .{text});
    }
    return .{ .libraries = counts[0], .functions = counts[1], .unsupported = counts[2] };
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var expect_empty = false;
    var expect_vendor: ?Expected = null;
    var expect_system: ?Expected = null;
    var registry_path: ?[]const u8 = null;
    var args = std.process.Args.Iterator.init(init.minimal.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--expect-empty")) {
            expect_empty = true;
        } else if (std.mem.eql(u8, arg, "--expect-leaf-vendor")) {
            expect_vendor = try readExpected(&args);
        } else if (std.mem.eql(u8, arg, "--expect-system")) {
            expect_system = try readExpected(&args);
        } else if (std.mem.eql(u8, arg, "--registry")) {
            registry_path = args.next() orelse return fail("--registry needs a path.", .{});
        } else {
            return fail("unknown argument: {s}.", .{arg});
        }
    }

    var registry: []const RegistryRow = &.{};
    if (registry_path) |path| {
        const text = try readFile(init, allocator, path);
        registry = try parseRegistry(allocator, text);
    }

    const table: descriptor.Table = generated.table;
    if (expect_empty) {
        try require(table.libraries.len == 0, "a build without a linked provider embeds no descriptor library.", .{});
    } else {
        try require(table.libraries.len != 0, "a build with a linked provider embeds its descriptor libraries.", .{});
    }
    var vendor: Expected = .{};
    var system: Expected = .{};
    for (table.libraries, 0..) |library, index| {
        for (table.libraries[0..index]) |other| {
            if (std.mem.eql(u8, other.provider, library.provider)) try require(other.id != library.id, "library ids are unique per provider.", .{});
        }
        try checkLibrary(allocator, registry, library);
        if (std.mem.eql(u8, library.provider, "vendor")) {
            vendor.libraries += 1;
            vendor.functions += library.functions.len;
            vendor.unsupported += library.unsupported.len;
        } else {
            system.libraries += 1;
            system.functions += library.functions.len;
            system.unsupported += library.unsupported.len;
        }
    }
    if (expect_vendor) |expected| {
        try require(vendor.libraries == expected.libraries and vendor.functions == expected.functions and vendor.unsupported == expected.unsupported, "the vendor row serves {d} libraries/{d} functions/{d} unsupported rows; the pinned row is {d}/{d}/{d}.", .{ vendor.libraries, vendor.functions, vendor.unsupported, expected.libraries, expected.functions, expected.unsupported });
    }
    if (expect_system) |expected| {
        try require(system.libraries == expected.libraries and system.functions == expected.functions and system.unsupported == expected.unsupported, "the system row serves {d} libraries/{d} functions/{d} unsupported rows; the pinned row is {d}/{d}/{d}.", .{ system.libraries, system.functions, system.unsupported, expected.libraries, expected.functions, expected.unsupported });
    }
    if (expect_empty) try require(vendor.libraries == 0 and system.libraries == 0, "an empty build serves no descriptor library.", .{});
    std.debug.print("foreign: vendor {d} libraries, {d} functions, {d} unsupported rows.\n", .{ vendor.libraries, vendor.functions, vendor.unsupported });
    std.debug.print("foreign: system {d} libraries, {d} functions, {d} unsupported rows.\n", .{ system.libraries, system.functions, system.unsupported });
    std.debug.print("foreign: {d} descriptor libraries checked, {d} registry rows loaded.\n", .{ table.libraries.len, registry.len });
}

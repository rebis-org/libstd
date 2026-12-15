const std = @import("std");

const descriptor = @import("descriptor");
const generated = @import("foreign_descriptors");

const PinnedUnsupported = struct {
    provider: []const u8,
    library: []const u8,
    digest: []const u8,
};

const pinned_unsupported = [_]PinnedUnsupported{
    .{ .provider = "system", .library = "bzip2", .digest = "b1e9367a57e94c682e709e6dc95906ccf1423e6fb5bfc38bc8e58e7a6353c1a1" },
    .{ .provider = "system", .library = "libarchive", .digest = "e7fe833b5fcdde30cc5493dea5a9de1dc3788e55ee12b69fe91913af83fc855d" },
    .{ .provider = "system", .library = "liblzma", .digest = "9e1c732951343890ec0cbed4e8a83f01a9f6dc54021a587103d152215b670417" },
    .{ .provider = "system", .library = "zlib", .digest = "02491133e7b2900f080ba03c3829a8d06925b7cfd4a7518417e6a2e35db04f36" },
    .{ .provider = "vendor", .library = "bzip2", .digest = "fd3a571a355c025a756e808371508e2984da1cfcfa0eba651c092b7a03e740a8" },
    .{ .provider = "vendor", .library = "fast_lzma2", .digest = "7a125fd7a15c6c616de66e80ae109490ed5191c3d695151b1574ca45eb86bfac" },
    .{ .provider = "vendor", .library = "libarchive", .digest = "eddc80cf16c1a5d9f84ab290ee3b7c1ac8ed8c3bf566fd8bab8d29396077514d" },
    .{ .provider = "vendor", .library = "liblzma", .digest = "e023d73b1f1ee71ad8d3a8cf5d8fd9102e6d19ece955df1d19b9f7e7941ef503" },
    .{ .provider = "vendor", .library = "libzip", .digest = "b2b37c37e957c74b8937ae27d5e679c8cc3d3a5973ee0562e47baec380843fa7" },
    .{ .provider = "vendor", .library = "lz4", .digest = "b72bf6817556430b7176b351b71ecb5f6739b7278460d90f64aa6d203acf1cf4" },
    .{ .provider = "vendor", .library = "openssl", .digest = "9a5339734358e49b9a44924d53d2ee17cb126ce390bbfa327f324352311743ef" },
    .{ .provider = "vendor", .library = "sevenzip", .digest = "0fb86b6560ee7fce781bdfb18b937e4bae433f32eb040dd2c42754dab946d5d2" },
    .{ .provider = "vendor", .library = "zlib", .digest = "02491133e7b2900f080ba03c3829a8d06925b7cfd4a7518417e6a2e35db04f36" },
    .{ .provider = "vendor", .library = "zstd", .digest = "fe66ca95907784a11fd663fd16b8aa4ac1882043500c51e5c9b56346458913cf" },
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

fn lessString(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn checkUnsupportedPin(allocator: std.mem.Allocator, provider: []const u8, library: []const u8, served: []const std.json.Value) !void {
    var rows: std.ArrayList([]const u8) = .empty;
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
        try rows.append(allocator, try allocator.print("{s}|{s}", .{ kind, name }));
    }
    var pinned: ?[]const u8 = null;
    for (pinned_unsupported) |entry| {
        if (std.mem.eql(u8, entry.provider, provider) and std.mem.eql(u8, entry.library, library)) pinned = entry.digest;
    }
    if (pinned) |expected| {
        std.mem.sort([]const u8, rows.items, {}, lessString);
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        for (rows.items) |row| {
            hasher.update(row);
            hasher.update("\n");
        }
        var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
        hasher.final(&digest);
        const actual = std.fmt.bytesToHex(digest, .lower);
        if (!std.mem.eql(u8, &actual, expected)) return fail("{s}/{s} serves unsupported rows outside the pinned set.", .{ provider, library });
    } else if (served.len != 0) {
        return fail("{s}/{s} serves unsupported rows without a pinned digest.", .{ provider, library });
    }
}

fn checkLibrary(allocator: std.mem.Allocator, library: descriptor.Library) !void {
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

    try checkUnsupportedPin(allocator, library.provider, library.name, unsupported_list);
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

    var expect_vendor: ?Expected = null;
    var expect_system: ?Expected = null;
    var args = std.process.Args.Iterator.init(init.minimal.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--expect-leaf-vendor")) {
            expect_vendor = try readExpected(&args);
        } else if (std.mem.eql(u8, arg, "--expect-system")) {
            expect_system = try readExpected(&args);
        } else {
            return fail("unknown argument: {s}.", .{arg});
        }
    }

    const table: descriptor.Table = generated.table;
    try require(table.libraries.len != 0, "a build with a linked provider embeds its descriptor libraries.", .{});
    var vendor: Expected = .{};
    var system: Expected = .{};
    for (table.libraries, 0..) |library, index| {
        for (table.libraries[0..index]) |other| {
            if (std.mem.eql(u8, other.provider, library.provider)) try require(other.id != library.id, "library ids are unique per provider.", .{});
        }
        try checkLibrary(allocator, library);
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
    std.debug.print("foreign: vendor {d} libraries, {d} functions, {d} unsupported rows.\n", .{ vendor.libraries, vendor.functions, vendor.unsupported });
    std.debug.print("foreign: system {d} libraries, {d} functions, {d} unsupported rows.\n", .{ system.libraries, system.functions, system.unsupported });
    std.debug.print("foreign: {d} descriptor libraries checked.\n", .{table.libraries.len});
}

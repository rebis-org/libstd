const std = @import("std");

const symbols = @import("symbols");

const support = @import("support.zig");

pub const Format = enum {
    macho,
    elf,
    coff,

    fn demangle(self: Format, name: []const u8) []const u8 {
        if (self == .macho and std.mem.startsWith(u8, name, "_")) return name[1..];
        return name;
    }

    fn prefix(self: Format, allocator: std.mem.Allocator, library: []const u8) ![]const u8 {
        return if (self == .macho)
            allocator.print("_stdk_vendor_{s}_", .{library})
        else
            allocator.print("stdk_vendor_{s}_", .{library});
    }
};

const Symbol = struct { name: []const u8, kind: []const u8 };

const Symbols = struct {
    defined: std.ArrayList(Symbol) = .empty,
    undefined: std.ArrayList([]const u8) = .empty,
};

fn runNm(io: std.Io, allocator: std.mem.Allocator, path: []const u8, defined_only: bool) ![]u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.append(allocator, "nm");
    try argv.append(allocator, "-g");
    if (defined_only) try argv.append(allocator, "--defined-only");
    try argv.append(allocator, path);
    const result = try support.run(allocator, io, argv.items, null);
    if (!support.succeeded(result)) {
        std.debug.print("nm failed for {s}.\n{s}\n", .{ path, result.stderr });
        return error.nm_failed;
    }
    return result.stdout;
}

fn collect(allocator: std.mem.Allocator, output: []const u8, found: *Symbols) !void {
    var lines = support.lines(output);
    while (lines.next()) |line| {
        var tokens: [8][]const u8 = undefined;
        var count: usize = 0;
        var iterator = std.mem.tokenizeAny(u8, line, " \t\r");
        while (iterator.next()) |token| {
            if (count == tokens.len) break;
            tokens[count] = token;
            count += 1;
        }
        if (count >= 3) {
            const name = tokens[count - 1];
            if (!support.isIdentifier(name)) continue;
            try found.defined.append(allocator, .{ .name = name, .kind = tokens[1] });
        } else if (count == 2) {
            if (std.mem.eql(u8, tokens[0], "w") or std.mem.eql(u8, tokens[0], "v")) continue;
            try found.undefined.append(allocator, tokens[1]);
        }
    }
}

fn readMap(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]const []const u8 {
    var map = try support.Map.parse(allocator, try support.readFile(io, allocator, path, 1 << 22));
    return map.own(allocator);
}

fn findDependency(dependencies: []const Dependency, library: []const u8) ?Dependency {
    for (dependencies) |dependency| if (std.mem.eql(u8, dependency.library, library)) return dependency;
    return null;
}

fn readCxxSection(allocator: std.mem.Allocator, io: std.Io, path: []const u8, format: Format) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    var want = std.mem.eql(u8, @tagName(format), "macho");
    var in_any = false;
    var cursor = support.lines(try support.readFile(io, allocator, path, 1 << 22));
    while (cursor.next()) |raw| {
        const trimmed = std.mem.trim(u8, raw, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;
        if (trimmed[0] == '[') {
            const close = std.mem.findScalar(u8, trimmed, ']') orelse return error.invalid_cxx_manifest;
            const section = trimmed[1..close];
            want = std.mem.eql(u8, section, "common") or std.mem.eql(u8, section, @tagName(format));
            in_any = true;
            continue;
        }
        if (!in_any or !want) continue;
        try list.append(allocator, trimmed);
    }
    if (!in_any) return error.invalid_cxx_manifest;
    return list.toOwnedSlice(allocator);
}

fn fail(comptime message: []const u8, args: anytype) error{AuditFailed} {
    std.debug.print(message ++ "\n", args);
    return error.AuditFailed;
}

const Dependency = struct { library: []const u8, map_path: []const u8 };

const CxxExpectation = struct {
    defined: ?[]const []const u8 = null,
    externals: ?[]const []const u8 = null,
    exact: bool = false,
};

fn auditArchive(
    io: std.Io,
    allocator: std.mem.Allocator,
    format: Format,
    library: []const u8,
    map_path: []const u8,
    system_path: []const u8,
    archive_path: []const u8,
    dependencies: []const Dependency,
    cxx: CxxExpectation,
) !void {
    const defined_output = try runNm(io, allocator, archive_path, true);
    const all_output = try runNm(io, allocator, archive_path, false);
    var found: Symbols = .{};
    try collect(allocator, defined_output, &found);
    try collect(allocator, all_output, &found);
    const expected_prefix = try format.prefix(allocator, library);
    const own = try readMap(allocator, io, map_path);
    var own_set = std.StringHashMap(void).init(allocator);
    for (own) |name| try own_set.put(name, {});

    var demangled_defined = std.StringHashMap(void).init(allocator);
    var cxx_defined = std.StringHashMap(void).init(allocator);
    var declared_cxx = std.StringHashMap(void).init(allocator);
    if (cxx.defined) |manifest| {
        for (manifest) |declared| try declared_cxx.put(declared, {});
    }
    const map_file = try support.Map.parse(allocator, try support.readFile(io, allocator, map_path, 1 << 22));
    for (found.defined.items) |symbol| {
        if (!std.mem.startsWith(u8, symbol.name, expected_prefix)) {
            const canonical = format.demangle(symbol.name);
            if (!declared_cxx.contains(canonical)) return fail("unexpected unprefixed definition: {s}.", .{symbol.name});
            try cxx_defined.put(canonical, {});
            continue;
        }
        const source_name = symbol.name[expected_prefix.len..];
        if (!own_set.contains(source_name)) return fail("definition {s} is absent from the checked-in map.", .{source_name});
        try demangled_defined.put(source_name, {});
    }
    if (cxx.exact) {
        if (cxx.defined) |manifest| {
            for (manifest) |declared| {
                if (!cxx_defined.contains(declared)) return fail("declared C++ definition {s} is absent from the archive.", .{declared});
            }
        }
    }
    for (map_file.dependencies.items) |declared| {
        if (findDependency(dependencies, declared) == null) return fail("map declares dependency {s} without an audit map.", .{declared});
    }
    const DependencySet = struct { prefix: []const u8, own: std.StringHashMap(void) };
    var dependency_sets: std.ArrayList(DependencySet) = .empty;
    for (dependencies) |dependency| {
        if (!support.containsString(map_file.dependencies.items, dependency.library)) return fail("dependency edge {s} is not declared in the map.", .{dependency.library});
        const dependency_own = try readMap(allocator, io, dependency.map_path);
        var set = std.StringHashMap(void).init(allocator);
        for (dependency_own) |name| try set.put(name, {});
        try dependency_sets.append(allocator, .{ .prefix = try format.prefix(allocator, dependency.library), .own = set });
    }
    var system = std.StringHashMap(void).init(allocator);
    for (try support.dataLines(allocator, try support.readFile(io, allocator, system_path, 1 << 22))) |name| try system.put(name, {});

    var missing = std.ArrayList([]const u8).empty;
    for (found.undefined.items) |name| {
        if (std.mem.startsWith(u8, name, expected_prefix)) {
            const internal = name[expected_prefix.len..];
            if (demangled_defined.contains(internal)) continue;
            return fail("unresolved private reference: {s}.", .{name});
        }
        var resolved = false;
        for (dependency_sets.items) |dependency| {
            if (!std.mem.startsWith(u8, name, dependency.prefix)) continue;
            const source_name = name[dependency.prefix.len..];
            if (!dependency.own.contains(source_name)) return fail("symbol {s} is absent from the dependency map.", .{source_name});
            resolved = true;
            break;
        }
        if (resolved) continue;
        const demangled = format.demangle(name);
        if (demangled_defined.contains(demangled)) continue;
        if (cxx_defined.contains(demangled)) continue;
        if (cxx.externals) |externals| {
            if (support.containsString(externals, demangled)) continue;
        }
        if (system.contains(demangled)) continue;
        try missing.append(allocator, demangled);
    }
    if (missing.items.len > 0) {
        for (missing.items) |name| std.debug.print("undefined symbol {s} is not a platform runtime symbol.\n", .{name});
        return error.AuditFailed;
    }
}

fn auditContains(io: std.Io, allocator: std.mem.Allocator, archive_path: []const u8, prefixes: []const []const u8) !void {
    const defined_output = try runNm(io, allocator, archive_path, true);
    var found: Symbols = .{};
    try collect(allocator, defined_output, &found);
    for (prefixes) |prefix| {
        var matched = false;
        for (found.defined.items) |symbol| {
            const demangled = if (std.mem.startsWith(u8, symbol.name, "_")) symbol.name[1..] else symbol.name;
            if (std.mem.startsWith(u8, demangled, prefix)) {
                matched = true;
                break;
            }
        }
        if (!matched) return fail("archive {s} carries no {s} definition.", .{ archive_path, prefix });
    }
}

fn auditExports(io: std.Io, allocator: std.mem.Allocator, format: Format, library_path: []const u8) !void {
    const output = try runNm(io, allocator, library_path, true);
    var found: Symbols = .{};
    try collect(allocator, output, &found);
    var expected = std.StringHashMap(void).init(allocator);
    for (symbols.exports) |name| try expected.put(format.demangle(name), {});
    var exported = std.StringHashMap(void).init(allocator);
    for (found.defined.items) |symbol| {
        const demangled = format.demangle(symbol.name);
        if (std.mem.find(u8, demangled, "stdk_vendor_") != null) return fail("private vendor symbol leaked from {s}: {s}.", .{ library_path, symbol.name });
        if (!std.mem.eql(u8, symbol.kind, "T")) continue;
        try exported.put(demangled, {});
    }
    var iterator = expected.keyIterator();
    while (iterator.next()) |name| {
        if (!exported.contains(name.*)) return fail("missing export {s}.", .{name.*});
    }
    iterator = exported.keyIterator();
    while (iterator.next()) |name| {
        if (!expected.contains(name.*)) return fail("unexpected export {s}.", .{name.*});
    }
}

const ArchiveSpecs = [_]support.Spec{
    .{ .flag = "dep", .field = "dependencies", .arity = .many },
    .{ .flag = "cxx-manifest", .field = "cxx_manifest" },
    .{ .flag = "cxx-externals", .field = "cxx_externals" },
    .{ .flag = "cxx-exact", .field = "cxx_exact", .arity = .flag },
};

const ArchiveArgs = struct {
    dependencies: std.ArrayList([]const u8) = .empty,
    cxx_manifest: []const u8 = "",
    cxx_externals: []const u8 = "",
    cxx_exact: bool = false,
};

const Empty = struct {};

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const io = init.io;
    var iterator = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer iterator.deinit();
    for (0..skip) |_| _ = iterator.next();
    const command = iterator.next() orelse return error.missing_command;
    if (std.mem.eql(u8, command, "archive")) {
        const format = try formatValue(iterator.next() orelse return error.missing_format);
        const library = iterator.next() orelse return error.missing_library;
        const map_path = iterator.next() orelse return error.missing_map;
        const system_path = iterator.next() orelse return error.missing_system;
        const archive_path = iterator.next() orelse return error.missing_archive;
        const parsed = try support.parse(ArchiveArgs, &ArchiveSpecs, allocator, &iterator);
        var dependencies: std.ArrayList(Dependency) = .empty;
        for (parsed.args.dependencies.items) |value| {
            const separator = std.mem.findScalar(u8, value, '=') orelse return error.invalid_dependency;
            try dependencies.append(allocator, .{ .library = value[0..separator], .map_path = value[separator + 1 ..] });
        }
        var cxx: CxxExpectation = .{};
        if (parsed.args.cxx_manifest.len != 0) cxx.defined = try readCxxSection(allocator, io, parsed.args.cxx_manifest, format);
        if (parsed.args.cxx_externals.len != 0) cxx.externals = try support.dataLines(allocator, try support.readFile(io, allocator, parsed.args.cxx_externals, 1 << 22));
        cxx.exact = parsed.args.cxx_exact;
        try auditArchive(io, allocator, format, library, map_path, system_path, archive_path, dependencies.items, cxx);
    } else if (std.mem.eql(u8, command, "contains")) {
        const parsed = try support.parse(Empty, &.{}, allocator, &iterator);
        if (parsed.positionals.len < 2) return error.missing_prefix;
        try auditContains(io, allocator, parsed.positionals[0], parsed.positionals[1..]);
    } else if (std.mem.eql(u8, command, "exports")) {
        const format = try formatValue(iterator.next() orelse return error.missing_format);
        const library_path = iterator.next() orelse return error.missing_library;
        try auditExports(io, allocator, format, library_path);
    } else {
        std.debug.print("unknown audit command: {s}.\n", .{command});
        return error.unknown_command;
    }
}

fn formatValue(text: []const u8) !Format {
    return std.meta.stringToEnum(Format, text) orelse {
        std.debug.print("unknown object format: {s}.\n", .{text});
        return error.unknown_format;
    };
}

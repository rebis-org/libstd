const std = @import("std");

const known_suites = [_][]const u8{
    "abi",       "api",        "archive", "bound",    "boundary",  "catalog",
    "checksum",  "containers", "inflate", "interop",  "lzma",      "primitives",
    "protocol",  "provider",   "rar",     "registry", "seven_zip", "tar",
    "transform", "xz",         "zip",     "zstd",
};

const Kind = enum { docs, suite, global, providers, runtime, targets };

const Rule = struct {
    kind: Kind,
    prefix: []const u8,
    payload: []const u8,
};

const Selection = struct {
    changed: usize = 0,
    docs: bool = true,
    full: bool = false,
    providers: bool = false,
    runtime: bool = false,
    targets: bool = false,
    suites: std.ArrayList([]const u8) = .empty,

    fn addSuite(self: *Selection, allocator: std.mem.Allocator, name: []const u8) !void {
        for (self.suites.items) |present| {
            if (std.mem.eql(u8, present, name)) return;
        }
        try self.suites.append(allocator, name);
    }
};

pub fn main(init: std.process.Init) !void {
    return hostMain(init, 1);
}

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    for (0..skip) |_| _ = args.next();
    const program = "select";
    var changed_path: ?[]const u8 = null;
    var output_path: ?[]const u8 = null;
    var tracked_path: ?[]const u8 = null;
    var table_path: []const u8 = "build/plan/selection.tsv";
    var forced_full = false;
    var check = false;

    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--changed")) {
            changed_path = args.next() orelse return error.MissingChangedArgument;
        } else if (std.mem.eql(u8, arg, "--github-output")) {
            output_path = args.next() orelse return error.MissingOutputArgument;
        } else if (std.mem.eql(u8, arg, "--tracked")) {
            tracked_path = args.next() orelse return error.MissingTrackedArgument;
        } else if (std.mem.eql(u8, arg, "--table")) {
            table_path = args.next() orelse return error.MissingTableArgument;
        } else if (std.mem.eql(u8, arg, "--full")) {
            const value = args.next() orelse return error.MissingFullArgument;
            forced_full = std.mem.eql(u8, value, "true");
        } else if (std.mem.eql(u8, arg, "--check")) {
            check = true;
        } else {
            std.debug.print("usage: {s} [--changed <list>] [--full true|false] [--github-output <path>] [--table <path>] [--check --tracked <list>].\n", .{program});
            return error.UnexpectedArgument;
        }
    }

    const table = try std.Io.Dir.cwd().readFileAlloc(init.io, table_path, allocator, .limited(1 << 20));
    const rules = try parseTable(allocator, table);

    if (check) {
        if (!try checkTable(init.io, allocator, rules, tracked_path)) std.process.exit(1);
        return;
    }

    var selection = Selection{};
    if (forced_full) selection.full = true;
    if (changed_path) |path| {
        const list = try std.Io.Dir.cwd().readFileAlloc(init.io, path, allocator, .limited(16 << 20));
        var lines = std.mem.splitScalar(u8, list, '\n');
        while (lines.next()) |raw| {
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0) continue;
            try apply(&selection, allocator, rules, line);
        }
    }
    if (selection.changed == 0) selectEverything(&selection);
    if (selection.full) selection.suites.clearRetainingCapacity();

    try report(init, selection, output_path);
}

fn parseTable(allocator: std.mem.Allocator, table: []const u8) ![]Rule {
    var rules: std.ArrayList(Rule) = .empty;
    var lines = std.mem.splitScalar(u8, table, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var fields = std.mem.splitScalar(u8, line, '\t');
        const kind_name = fields.next() orelse return error.MalformedTable;
        const prefix = fields.next() orelse return error.MalformedTable;
        const payload = fields.next() orelse "";
        const kind = std.meta.stringToEnum(Kind, kind_name) orelse {
            std.debug.print("selection: unknown rule kind '{s}'.\n", .{kind_name});
            return error.MalformedTable;
        };
        if (kind == .suite) {
            var suites = std.mem.splitScalar(u8, payload, ',');
            while (suites.next()) |suite| {
                if (!isKnownSuite(suite)) {
                    std.debug.print("selection: unknown suite '{s}' for {s}.\n", .{ suite, prefix });
                    return error.MalformedTable;
                }
            }
        }
        try rules.append(allocator, .{ .kind = kind, .prefix = prefix, .payload = payload });
    }
    return rules.items;
}

fn isKnownSuite(name: []const u8) bool {
    for (known_suites) |known| {
        if (std.mem.eql(u8, known, name)) return true;
    }
    return false;
}

fn matchesAny(rules: []const Rule, path: []const u8) bool {
    for (rules) |rule| {
        if (std.mem.startsWith(u8, path, rule.prefix)) return true;
    }
    return false;
}

fn checkTable(io: std.Io, allocator: std.mem.Allocator, rules: []const Rule, tracked_path: ?[]const u8) !bool {
    const path = tracked_path orelse {
        std.debug.print("selection: --check needs the --tracked list.\n", .{});
        return false;
    };
    const list = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 << 20));
    var tracked: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.splitScalar(u8, list, '\n');
    while (lines.next()) |raw| {
        const entry = std.mem.trim(u8, raw, " \t\r");
        if (entry.len != 0) try tracked.append(allocator, entry);
    }

    var uncovered: usize = 0;
    for (tracked.items) |entry| {
        if (!std.mem.startsWith(u8, entry, "src/")) continue;
        if (matchesAny(rules, entry)) continue;
        std.debug.print("selection: no rule covers {s}.\n", .{entry});
        uncovered += 1;
    }

    var unused: usize = 0;
    for (rules) |rule| {
        if (coversSomeTracked(rule.prefix, tracked.items)) continue;
        std.debug.print("selection: no tracked path matches {s} {s}.\n", .{ @tagName(rule.kind), rule.prefix });
        unused += 1;
    }

    if (uncovered != 0) std.debug.print("selection: {d} source files have no rule.\n", .{uncovered});
    if (unused != 0) std.debug.print("selection: {d} rules reach no tracked path.\n", .{unused});
    if (uncovered == 0 and unused == 0) {
        std.debug.print("selection: every source file has a rule and every rule has a file.\n", .{});
        return true;
    }
    return false;
}

fn coversSomeTracked(prefix: []const u8, tracked: []const []const u8) bool {
    for (tracked) |entry| {
        if (std.mem.startsWith(u8, entry, prefix)) return true;
    }
    return false;
}

fn apply(selection: *Selection, allocator: std.mem.Allocator, rules: []const Rule, path: []const u8) !void {
    selection.changed += 1;
    var best: ?Rule = null;
    for (rules) |rule| {
        if (!std.mem.startsWith(u8, path, rule.prefix)) continue;
        if (best) |current| {
            if (rule.prefix.len <= current.prefix.len) continue;
        }
        best = rule;
    }
    const rule = best orelse {
        selectEverything(selection);
        return;
    };
    switch (rule.kind) {
        .docs => {},
        .suite => {
            selection.docs = false;
            selection.targets = true;
            var suites = std.mem.splitScalar(u8, rule.payload, ',');
            while (suites.next()) |suite| try selection.addSuite(allocator, suite);
        },
        .global => selectEverything(selection),
        .providers => {
            selection.docs = false;
            selection.providers = true;
            selection.runtime = true;
            selection.targets = true;
            selection.full = true;
        },
        .runtime => {
            selection.docs = false;
            selection.runtime = true;
            selection.targets = true;
            selection.full = true;
        },
        .targets => {
            selection.docs = false;
            selection.targets = true;
            selection.full = true;
        },
    }
}

fn selectEverything(selection: *Selection) void {
    selection.docs = false;
    selection.full = true;
    selection.providers = true;
    selection.runtime = true;
    selection.targets = true;
}

fn report(init: std.process.Init, selection: Selection, output_path: ?[]const u8) !void {
    var suites_buffer: [1024]u8 = undefined;
    var suites_writer: std.Io.Writer = .fixed(&suites_buffer);
    try writeSuites(&suites_writer, selection.suites.items);
    const suites = suites_writer.buffered();

    std.debug.print("docs={s} full={s} providers={s} runtime={s} targets={s} suites={s}.\n", .{
        boolean(selection.docs),
        boolean(selection.full),
        boolean(selection.providers),
        boolean(selection.runtime),
        boolean(selection.targets),
        suites,
    });

    const path = output_path orelse return;
    var buffer: [4096]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try writer.print(
        \\docs={s}
        \\full={s}
        \\providers={s}
        \\runtime={s}
        \\targets={s}
        \\suites={s}
        \\
    , .{
        boolean(selection.docs),
        boolean(selection.full),
        boolean(selection.providers),
        boolean(selection.runtime),
        boolean(selection.targets),
        suites,
    });
    var file = try std.Io.Dir.cwd().createFile(init.io, path, .{});
    defer file.close(init.io);
    try file.writeStreamingAll(init.io, writer.buffered());
}

fn writeSuites(writer: *std.Io.Writer, suites: []const []const u8) !void {
    if (suites.len == 0) return writer.writeAll("all");
    for (suites, 0..) |suite, index| {
        if (index != 0) try writer.writeByte(',');
        try writer.writeAll(suite);
    }
}

fn boolean(value: bool) []const u8 {
    return if (value) "true" else "false";
}

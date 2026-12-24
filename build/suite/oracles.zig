const std = @import("std");

const components = @import("components");
const digest = @import("digest");
const options = @import("options");

const api = @import("api.zig");
const archive = @import("archive.zig");
const bound = @import("bound.zig");
const boundary = @import("boundary.zig");
const checksum = @import("checksum.zig");
const containers = @import("containers.zig");
const harness = @import("harness.zig");
const inflate = @import("inflate.zig");
const interop = @import("interop.zig");
const lib = @import("lib.zig");
const lzma = @import("lzma.zig");
const primitives = @import("primitives.zig");
const protocol = @import("protocol.zig");
const provider = @import("provider.zig");
const rar = @import("rar.zig");
const registry_checks = @import("registry.zig");
const seven_zip = @import("sevenzip.zig");
const tar = @import("tar.zig");
const transform = @import("transform.zig");
const xz = @import("xz.zig");
const zip = @import("zip.zig");
const zstd = @import("zstd.zig");

comptime {
    const Pin = struct { component: []const u8, parameter: []const u8, family: u16, ordinal: u32 };
    const pins = [_]Pin{
        .{ .component = "gzip", .parameter = "modification_time", .family = 3, .ordinal = 1 },
        .{ .component = "gzip", .parameter = "extra_flags", .family = 3, .ordinal = 2 },
        .{ .component = "gzip", .parameter = "operating_system", .family = 3, .ordinal = 3 },
        .{ .component = "gzip", .parameter = "text", .family = 3, .ordinal = 4 },
        .{ .component = "gzip", .parameter = "header_crc", .family = 3, .ordinal = 5 },
        .{ .component = "gzip", .parameter = "extra", .family = 3, .ordinal = 6 },
        .{ .component = "gzip", .parameter = "name", .family = 3, .ordinal = 7 },
        .{ .component = "gzip", .parameter = "comment", .family = 3, .ordinal = 8 },
        .{ .component = "deflate", .parameter = "good", .family = 8, .ordinal = 1 },
        .{ .component = "deflate", .parameter = "nice", .family = 8, .ordinal = 2 },
        .{ .component = "deflate", .parameter = "lazy", .family = 8, .ordinal = 3 },
        .{ .component = "deflate", .parameter = "chain", .family = 8, .ordinal = 4 },
        .{ .component = "deflate", .parameter = "optimal", .family = 8, .ordinal = 5 },
        .{ .component = "zstd", .parameter = "window", .family = 4, .ordinal = 1 },
        .{ .component = "zstd", .parameter = "hash_bits", .family = 4, .ordinal = 3 },
        .{ .component = "zstd", .parameter = "skip_interior_insert", .family = 4, .ordinal = 8 },
        .{ .component = "zstd", .parameter = "double_hash", .family = 4, .ordinal = 9 },
        .{ .component = "zstd", .parameter = "row_match", .family = 4, .ordinal = 10 },
        .{ .component = "bzip2", .parameter = "block_size", .family = 5, .ordinal = 1 },
        .{ .component = "lzma", .parameter = "dictionary", .family = 6, .ordinal = 1 },
        .{ .component = "lzma", .parameter = "match_finder_depth", .family = 6, .ordinal = 2 },
        .{ .component = "lzma", .parameter = "match_finder", .family = 6, .ordinal = 5 },
        .{ .component = "xz", .parameter = "check", .family = 7, .ordinal = 1 },
        .{ .component = "xz", .parameter = "filters", .family = 7, .ordinal = 2 },
        .{ .component = "tar", .parameter = "ordinal", .family = 2, .ordinal = 1 },
        .{ .component = "tar", .parameter = "entry", .family = 2, .ordinal = 5 },
        .{ .component = "tar", .parameter = "entry_data", .family = 2, .ordinal = 6 },
        .{ .component = "tar", .parameter = "entry_method", .family = 2, .ordinal = 7 },
        .{ .component = "tar", .parameter = "entry_filter", .family = 2, .ordinal = 13 },
        .{ .component = "zstd-seekable", .parameter = "frame_size", .family = 13, .ordinal = 1 },
        .{ .component = "zdict", .parameter = "sample_size", .family = 13, .ordinal = 2 },
        .{ .component = "zdict", .parameter = "dictionary_size", .family = 13, .ordinal = 3 },
        .{ .component = "tar", .parameter = "entry_mode", .family = 2, .ordinal = 16 },
        .{ .component = "delta", .parameter = "distance", .family = 10, .ordinal = 1 },
        .{ .component = "bcj", .parameter = "kind", .family = 10, .ordinal = 2 },
        .{ .component = "bcj", .parameter = "start_offset", .family = 10, .ordinal = 3 },
        .{ .component = "bcj2", .parameter = "call_stream", .family = 10, .ordinal = 4 },
        .{ .component = "bcj2", .parameter = "jump_stream", .family = 10, .ordinal = 5 },
        .{ .component = "bcj2", .parameter = "rc_stream", .family = 10, .ordinal = 6 },
        .{ .component = "bcj2", .parameter = "unpacked_size", .family = 10, .ordinal = 7 },
        .{ .component = "ppmd", .parameter = "order", .family = 11, .ordinal = 1 },
        .{ .component = "ppmd", .parameter = "memory", .family = 11, .ordinal = 2 },
        .{ .component = "ppmd", .parameter = "unpack_size", .family = 11, .ordinal = 3 },
        .{ .component = "rar", .parameter = "recovery_percent", .family = 15, .ordinal = 2 },
        .{ .component = "zip", .parameter = "password", .family = 1, .ordinal = 1 },
        .{ .component = "zip", .parameter = "algorithm", .family = 1, .ordinal = 2 },
        .{ .component = "zip", .parameter = "kdf_rounds_limit", .family = 1, .ordinal = 3 },
        .{ .component = "zip", .parameter = "password_lifetime", .family = 1, .ordinal = 4 },
    };
    for (pins) |pin| {
        @setEvalBranchQuota(10_000);
        const component = for (components.descriptors) |descriptor| {
            if (std.mem.eql(u8, descriptor.name, pin.component)) break descriptor;
        } else @compileError("pin names unknown component: " ++ pin.component);
        const parameter = for (component.parameters) |parameter_entry| {
            if (std.mem.eql(u8, parameter_entry.name, pin.parameter)) break parameter_entry;
        } else @compileError("pin names unknown parameter: " ++ pin.component ++ "." ++ pin.parameter);
        if (parameter.family != pin.family or parameter.ordinal != pin.ordinal)
            @compileError("harness constant drifted from descriptor: " ++ pin.component ++ "." ++ pin.parameter);
    }
}

fn componentPresent(comptime name: []const u8) bool {
    for (components.descriptors) |descriptor| {
        if (std.mem.eql(u8, descriptor.name, name)) return true;
    }
    return false;
}

const format_groups = format_block: {
    const Group = struct {
        components: []const []const u8,
        scenarios: []const harness.Scenario,
    };
    const mapping = [_]Group{
        .{ .components = &.{ "deflate", "gzip", "bzip2" }, .scenarios = &transform.scenarios },
        .{ .components = &.{"deflate"}, .scenarios = &inflate.scenarios },
        .{ .components = &.{ "lzma", "lzma2", "lzma-file" }, .scenarios = &lzma.scenarios },
        .{ .components = &.{"xz"}, .scenarios = &xz.scenarios },
        .{ .components = &.{"zstd"}, .scenarios = &zstd.scenarios },
        .{ .components = &.{"tar"}, .scenarios = &tar.scenarios },
        .{ .components = &.{"zip"}, .scenarios = &zip.scenarios },
        .{ .components = &.{"sevenzip"}, .scenarios = &seven_zip.scenarios },
        .{ .components = &.{"rar"}, .scenarios = &archive.scenarios },
        .{ .components = &.{"rar"}, .scenarios = &rar.scenarios },
        .{ .components = &.{ "zlib", "lz4" }, .scenarios = &containers.scenarios },
    };
    var list: []const harness.Scenario = &.{};
    for (mapping) |group| {
        const present = for (group.components) |name| {
            if (componentPresent(name)) break true;
        } else false;
        if (present) list = list ++ group.scenarios;
    }
    if (options.grammar_impl == .vendor or options.grammar_impl == .mergeable) {
        list = list ++ zip.vendor_scenarios;
        list = list ++ seven_zip.vendor_scenarios;
    }
    if (options.grammar_system or options.grammar_impl == .mergeable) {
        list = list ++ zip.system_scenarios;
        list = list ++ seven_zip.system_scenarios;
    }
    break :format_block list;
};

const scenarios = scenario_block: {
    const groups = [_][]const harness.Scenario{
        &protocol.scenarios,
        &bound.scenarios,
        &boundary.scenarios,
        &.{registry_checks.scenario},
        &api.scenarios,
        &interop.scenarios,
        &.{primitives.scenario},
        &primitives.api_scenarios,
        &checksum.scenarios,
        &provider.scenarios,
        format_groups,
    };
    var total: usize = 0;
    for (groups) |group| total += group.len;
    var list: [total]harness.Scenario = undefined;
    var index: usize = 0;
    for (groups) |group| {
        @memcpy(list[index..][0..group.len], group);
        index += group.len;
    }
    break :scenario_block list;
};

pub fn main(init: std.process.Init) !void {
    harness.oracle_io = init.io;
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    const allocator = arena.allocator();
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next();
    var filter_suite: ?[]const u8 = null;
    var filter_scenario: ?[]const u8 = null;
    var catalog_path: ?[]const u8 = null;
    var strict = false;
    var inventory = false;
    var inventory_check: ?[]const u8 = null;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--suite")) {
            filter_suite = args.next() orelse return error.MissingSuiteArgument;
        } else if (std.mem.eql(u8, arg, "--scenario")) {
            filter_scenario = args.next() orelse return error.MissingScenarioArgument;
        } else if (std.mem.eql(u8, arg, "--strict")) {
            strict = true;
        } else if (std.mem.eql(u8, arg, "--inventory")) {
            inventory = true;
        } else if (std.mem.startsWith(u8, arg, "--inventory=")) {
            inventory_check = arg["--inventory=".len..];
        } else if (catalog_path == null) {
            catalog_path = arg;
        } else {
            return error.UnexpectedArgument;
        }
    }

    if (inventory) {
        var line_buffer: [512]u8 = undefined;
        for (scenarios) |scenario| {
            const line = std.mem.print(&line_buffer, "{s}\t{s}\n", .{ scenario.suite, scenario.name }) catch return error.InventoryNameTooLong;
            std.Io.File.stdout().writeStreamingAll(init.io, line) catch {};
        }
        return;
    }
    if (inventory_check) |path| {
        const text = try std.Io.Dir.cwd().readFileAlloc(init.io, path, allocator, .limited(1 << 24));
        var lines = std.mem.splitScalar(u8, text, '\n');
        var rows: usize = 0;
        var missing: usize = 0;
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            const tab = std.mem.findScalar(u8, line, '\t') orelse return error.InventoryRowMalformed;
            const suite = line[0..tab];
            const name = line[tab + 1 ..];
            var found = false;
            for (scenarios) |scenario| {
                if (std.mem.eql(u8, scenario.suite, suite) and std.mem.eql(u8, scenario.name, name)) {
                    found = true;
                    break;
                }
            }
            rows += 1;
            if (!found) {
                missing += 1;
                std.debug.print("inventory row lost: {s}\t{s}\n", .{ suite, name });
            }
        }
        if (missing != 0) {
            std.debug.print("inventory check failed: {d} of {d} rows are not in this configuration.\n", .{ missing, rows });
            std.process.exit(1);
        }
        std.debug.print("inventory check: {d} rows present.\n", .{rows});
        return;
    }

    std.debug.print("oracles start.\n", .{});
    const parsed = try harness.loadCatalog(catalog_path orelse return error.MissingCatalogArgument);
    std.debug.print("oracle catalog epoch: {d}.\n", .{parsed.version});
    var reference_buffer: [128]u8 = undefined;
    const reference_line = std.mem.print(&reference_buffer, "oracle reference digest: {s}.\n", .{digest.digest}) catch "oracle reference digest unavailable.\n";
    std.debug.print("{s}", .{reference_line});
    std.Io.File.stdout().writeStreamingAll(init.io, reference_line) catch {};
    if (!std.mem.eql(u8, digest.digest, lib.digest)) {
        std.debug.print("oracle reference digest mismatch: recorded {s}, observed {s}.\n", .{ lib.digest, digest.digest });
        std.process.exit(1);
    }
    for (lib.requiredStatuses()) |entry| {
        std.debug.print("oracle lib {s}: available.\n", .{entry.name});
    }
    std.debug.print("scenario block.\n", .{});
    var verified: usize = 0;
    var unverified: usize = 0;
    var skipped: usize = 0;
    for (scenarios) |scenario| {
        if (filter_suite) |name| {
            if (!std.mem.eql(u8, scenario.suite, name)) continue;
        }
        if (filter_scenario) |name| {
            if (!std.mem.eql(u8, scenario.name, name)) continue;
        }
        if (grammarExternal() and grammarOnly(scenario.suite) and !grammarArmedSuite(scenario.suite) and !grammarArmedScenario(scenario.name)) {
            unverified += 1;
            std.debug.print("scenario \"{s}\" unverified: the fixed external grammar provider serves no operation of this format.\n", .{scenario.name});
            continue;
        }
        const partial = runScenario(scenario) catch |err| {
            if (err == error.ReferenceToolUnavailable) {
                skipped += 1;
                std.debug.print("scenario \"{s}\" skipped: the reference tool is unavailable.\n", .{scenario.name});
                continue;
            }
            std.debug.print("scenario \"{s}\" failed: {s}.\n", .{ scenario.name, @errorName(err) });
            std.process.exit(1);
        };
        if (partial) {
            unverified += 1;
        } else {
            verified += 1;
        }
    }
    var verdict_buffer: [160]u8 = undefined;
    const verdict = std.mem.print(&verdict_buffer, "oracles end: verified={d}, unverified={d}, skipped={d}.\n", .{ verified, unverified, skipped }) catch "oracles end.\n";
    std.debug.print("{s}", .{verdict});
    std.Io.File.stdout().writeStreamingAll(init.io, verdict) catch {};
    if (strict and (unverified != 0 or skipped != 0)) {
        std.debug.print("strict run: {d} unverified and {d} skipped scenarios.\n", .{ unverified, skipped });
        std.process.exit(1);
    }
    if (filter_suite) |name| {
        if (!hasScenario("suite", name)) return error.UnknownSuiteFilter;
    }
    if (filter_scenario) |name| {
        if (!hasScenario("name", name)) return error.UnknownScenarioFilter;
    }
}

fn grammarExternal() bool {
    return options.grammar_impl == .vendor or options.grammar_impl == .system;
}

fn grammarArmedSuite(suite: []const u8) bool {
    return std.mem.eql(u8, suite, "zip") or std.mem.eql(u8, suite, "seven_zip");
}

fn grammarArmedScenario(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "archive squashfs ");
}

const grammar_only_suites = [_][]const u8{ "bound", "lzma", "xz", "tar", "zip", "seven_zip", "archive", "containers", "interop" };

fn grammarOnly(suite: []const u8) bool {
    for (grammar_only_suites) |name| {
        if (std.mem.eql(u8, suite, name)) return true;
    }
    return false;
}

fn hasScenario(comptime field: []const u8, name: []const u8) bool {
    for (scenarios) |scenario| {
        if (std.mem.eql(u8, @field(scenario, field), name)) return true;
    }
    return false;
}

fn runScenario(scenario: harness.Scenario) !bool {
    const allocator = std.heap.page_allocator;
    var runner = harness.Runner{
        .gpa = allocator,
        .scenario_name = scenario.name,
        .corpus_index = scenario.corpus,
        .corpus_buffer = undefined,
    };
    runner.workspace = try allocator.alloc(u8, @max(scenario.workspace_size, 1));
    runner.output = try allocator.alloc(u8, @max(scenario.output_size, 1));
    runner.encoded = try allocator.alloc(u8, @max(scenario.encoded_size, 1));
    const owned_workspace = runner.workspace;
    const owned_output = runner.output;
    const owned_encoded = runner.encoded;
    defer allocator.free(owned_workspace);
    defer allocator.free(owned_output);
    defer allocator.free(owned_encoded);
    try scenario.run(&runner);
    if (runner.unverified) |reason| {
        std.debug.print("{s} unverified: {s}.\n", .{ scenario.name, reason });
        return true;
    }
    std.debug.print("{s} done.\n", .{scenario.name});
    return false;
}

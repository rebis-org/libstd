const std = @import("std");

const components = @import("components");
const abi_catalog = @import("libstd").assembly.formats;
const contract = @import("substrate").contract;
const exception = @import("substrate").primitive.exception;
const io = @import("substrate").primitive.io;
const surface = @import("substrate").surface;

const abi = @import("abi.zig");
const catalog_abi = @import("catalog.zig");

const abi_types = abi_catalog.types;

const CatalogJson = struct {
    version: u32,
    count: u64,
    descriptors: []const catalog_abi.AbiDescriptor,
};

var failures: usize = 0;

fn check(ok_condition: bool, label: []const u8) void {
    if (ok_condition) {
        std.debug.print("ok {s}.\n", .{label});
    } else {
        std.debug.print("fail {s}.\n", .{label});
        failures += 1;
    }
}

fn findDescriptor(name: []const u8) ?*const contract.Descriptor {
    for (&components.descriptors) |*descriptor| {
        if (std.mem.eql(u8, descriptor.name, name)) return descriptor;
    }
    return null;
}

fn checkWorkspaceContract() void {
    var plan = io.WorkspacePlan.init(null);
    plan.take(u64, 1) catch unreachable;
    plan.take(u8, 1) catch unreachable;
    plan.take(u64, 1) catch unreachable;
    check(plan.required() == 24 + @alignOf(u64) - 1, "workspace plan reports worst-case alignment slack");
    var storage: [64]u8 align(@alignOf(u64)) = undefined;
    var covered = true;
    var residue: usize = 0;
    while (residue < @alignOf(u64)) : (residue += 1) {
        var workspace = io.Workspace.init(storage[residue..].ptr, plan.required()) catch {
            covered = false;
            continue;
        };
        _ = workspace.take(u64, 1) catch {
            covered = false;
            continue;
        };
        _ = workspace.take(u8, 1) catch {
            covered = false;
            continue;
        };
        _ = workspace.take(u64, 1) catch {
            covered = false;
            continue;
        };
    }
    check(covered, "workspace plan capacity covers every unaligned base residue");
    var zero_plan = io.WorkspacePlan.init(null);
    zero_plan.take(u8, 1) catch unreachable;
    zero_plan.take(u64, 0) catch unreachable;
    zero_plan.take(u8, 1) catch unreachable;
    check(zero_plan.required() == 2, "zero-count plan take is a no-op");
    var zero_workspace = io.Workspace.init(null, 0) catch unreachable;
    _ = zero_workspace.take(u64, 0) catch unreachable;
    check(zero_workspace.cursor == 0 and zero_workspace.remaining() == 0, "zero-count workspace take is a no-op");
    var raw: [1]u8 = undefined;
    const zero_slice = io.checkedMutBytes(raw[0..].ptr, 0) catch unreachable;
    check(zero_slice.len == 0 and zero_slice.ptr == raw[0..].ptr, "zero-length checked slice preserves the supplied pointer");
}

fn checkIdContract(catalog: catalog_abi.AbiCatalog) void {
    const id: contract.Id = .{ .low = 3, .high = 7 };
    check(id.low == 3 and id.high == 7, "envelope id is the interface contract id");
    check(id.eql(contract.Id{ .low = 3, .high = 7 }) and contract.eql(id, contract.Id{ .low = 3, .high = 7 }), "id equality helpers agree");
    check(!id.isZero() and (contract.Id{ .low = 0, .high = 0 }).isZero(), "id zero detection");
    check((contract.Id{ .low = 1, .high = 2 }).lessThan(contract.Id{ .low = 9, .high = 2 }), "id order compares high then low");
    check(catalog.version == abi_types.catalog_version, "catalog version matches the abi catalog authority");

    const error_map = [_]struct { failure: exception.Exception, status: u32 }{
        .{ .failure = error.CallException, .status = 1 },
        .{ .failure = error.UnsupportedException, .status = 2 },
        .{ .failure = error.InternalException, .status = 8 },
        .{ .failure = error.ResourceException, .status = 7 },
        .{ .failure = error.CapacityException, .status = 3 },
        .{ .failure = error.DataException, .status = 4 },
        .{ .failure = error.IntegrityException, .status = 5 },
        .{ .failure = error.IoException, .status = 6 },
    };
    for (error_map) |row| {
        check(exception.statusFor(row.failure) == row.status, @errorName(row.failure));
    }

    const external_profiles = [_][]const u8{
        "adler32", "crc32", "deflate",  "gzip",     "zlib", "bzip2",  "lzma",      "lzma2",       "zstd",
        "lz4",     "zip",   "sevenzip", "squashfs", "sha1", "sha256", "hmac_sha1", "hmac_sha256", "pbkdf2",
        "aes",     "xxh32", "xxh64",
    };
    inline for (external_profiles) |name| {
        if (findDescriptor(name) != null) {
            check(components.providerPolicy(name) != null, name);
        } else {
            check(false, name);
        }
    }
    check(components.providerPolicy("tar") == null, "internal-only profile has no availability policy");
    inline for (.{ "test_echo", "test_read", "crypto", "lzma-file", "zstd-seekable", "rar", "xz" }) |name| {
        check(components.providerPolicy(name) == null, std.fmt.comptimePrint("internal profile has no provider policy: {s}", .{name}));
    }
    inline for (.{ "squashfs", "xxh32", "xxh64" }) |name| {
        if (components.providerPolicy(name)) |policy| {
            check(policy.target == .none and policy.capability == .none and !policy.onprem_only, std.fmt.comptimePrint("empty provider policy row: {s}", .{name}));
        } else {
            check(false, std.fmt.comptimePrint("empty provider policy row is missing: {s}", .{name}));
        }
    }
}

fn checkFacadeProjection() void {
    const projected = @import("libstd").assembly.descriptors;
    check(projected.len == 42, "facade descriptor count");
    const excluded = [_][]const u8{ "test_echo", "test_read", "crypto" };
    const primitives = [_][]const u8{ "adler32", "aes", "crc32", "hmac_sha1", "hmac_sha256", "pbkdf2", "sha1", "sha256", "xxh32", "xxh64" };
    var primitive_count: usize = 0;
    var excluded_present = false;
    for (projected) |entry| {
        for (excluded) |name| {
            if (std.mem.eql(u8, entry.name, name)) excluded_present = true;
        }
        for (primitives) |name| {
            if (std.mem.eql(u8, entry.name, name)) primitive_count += 1;
        }
    }
    check(!excluded_present, "facade descriptors exclude the three protocol fixtures");
    check(primitive_count == primitives.len, "facade descriptors include the ten primitives");
}

const LayoutPair = struct { label: []const u8, Actual: type, Mirror: type };

const abi_layout_pairs = [_]LayoutPair{
    .{ .label = "stdk_header", .Actual = abi_types.Header, .Mirror = abi.surface.Header },
    .{ .label = "stdk_stream", .Actual = abi_types.Stream, .Mirror = abi.surface.Stream },
    .{ .label = "stdk_allocator", .Actual = abi_types.Allocator, .Mirror = abi.surface.Allocator },
    .{ .label = "stdk_limits", .Actual = abi_types.Limits, .Mirror = abi.surface.Limits },
    .{ .label = "stdk_plan", .Actual = abi_types.Plan, .Mirror = abi.surface.Plan },
    .{ .label = "stdk_resolution", .Actual = abi_types.Resolution, .Mirror = abi.surface.Resolution },
    .{ .label = "stdk_progress", .Actual = abi_types.Progress, .Mirror = abi.surface.Progress },
    .{ .label = "stdk_fault", .Actual = abi_types.Fault, .Mirror = abi.surface.Fault },
    .{ .label = "stdk_metadata", .Actual = abi_types.Metadata, .Mirror = abi.surface.Metadata },
    .{ .label = "stdk_frame", .Actual = abi_types.Frame, .Mirror = abi.surface.Frame },
    .{ .label = "stdk_descriptor", .Actual = abi_types.Descriptor, .Mirror = abi.surface.Descriptor },
    .{ .label = "stdk_index", .Actual = abi_types.Index, .Mirror = abi.surface.Index },
    .{ .label = "stdk_abi", .Actual = abi_types.Abi, .Mirror = abi.surface.Abi },
};

fn countOccurrences(haystack: []const u8, needle: []const u8) usize {
    var count: usize = 0;
    var start: usize = 0;
    while (std.mem.findPos(u8, haystack, start, needle)) |found| {
        count += 1;
        start = found + needle.len;
    }
    return count;
}

fn containsMacro(header: []const u8, name: []const u8, value: anytype) bool {
    var buffer: [96]u8 = undefined;
    const line = std.mem.print(&buffer, "#define {s} UINT32_C({d})", .{ name, value }) catch return false;
    return std.mem.find(u8, header, line) != null;
}

fn checkAbiVocabulary(header: []const u8) void {
    @setEvalBranchQuota(1_000_000);
    if (comptime abi_types.groups.len != abi.surface.groups.len) @compileError("the ABI vocabulary mirror has a different group count.");
    inline for (abi_types.groups, abi.surface.groups) |group, mirror| {
        check(std.mem.eql(u8, group.prefix, mirror.prefix), "abi vocabulary mirror prefix");
        check(group.definitions.len == mirror.definitions.len, "abi vocabulary mirror definition count");
        for (group.definitions, 0..) |definition, definition_index| {
            if (definition_index >= mirror.definitions.len) break;
            const mirror_definition = mirror.definitions[definition_index];
            var macro_buffer: [96]u8 = undefined;
            const macro = std.mem.print(&macro_buffer, "{s}{s}", .{ group.prefix, definition.name }) catch unreachable;
            check(definition.value == mirror_definition.value and std.mem.eql(u8, definition.name, mirror_definition.name), macro);
            check(containsMacro(header, macro, definition.value), macro);
        }
    }
    for (abi_types.typedefs) |name| {
        var buffer: [96]u8 = undefined;
        const line = std.mem.print(&buffer, "typedef uint32_t {s};", .{name}) catch unreachable;
        check(std.mem.find(u8, header, line) != null, name);
    }
}

fn checkAbiLayouts() void {
    @setEvalBranchQuota(1_000_000);
    inline for (abi_layout_pairs) |pair| {
        check(@sizeOf(pair.Mirror) == @sizeOf(pair.Actual), std.fmt.comptimePrint("{s} mirror size", .{pair.label}));
        const actual_fields = @typeInfo(pair.Actual).@"struct".field_names;
        const mirror_fields = @typeInfo(pair.Mirror).@"struct".field_names;
        check(actual_fields.len == mirror_fields.len, std.fmt.comptimePrint("{s} mirror field count", .{pair.label}));
        inline for (actual_fields, 0..) |field_name, field_index| {
            if (comptime field_index < mirror_fields.len) {
                check(std.mem.eql(u8, field_name, mirror_fields[field_index]), std.fmt.comptimePrint("{s} mirror field order", .{pair.label}));
            }
            if (comptime @hasField(pair.Mirror, field_name)) {
                check(@offsetOf(pair.Actual, field_name) == @offsetOf(pair.Mirror, field_name), std.fmt.comptimePrint("{s}.{s} mirror offset", .{ pair.label, field_name }));
            } else {
                check(false, std.fmt.comptimePrint("{s}.{s} mirror field missing", .{ pair.label, field_name }));
            }
        }
    }
}

fn checkAbiCatalog(catalog: catalog_abi.AbiCatalog) void {
    const projected = abi_catalog;
    check(catalog.version == abi_types.catalog_version, "abi catalog version matches the ABI authority");
    check(catalog.version == projected.index.version, "abi catalog version matches the static index");
    check(catalog.count == projected.descriptor_count, "abi catalog count matches the registry projection");
    check(catalog.count == catalog.descriptors.len, "abi catalog count matches its row list");
    for (catalog.descriptors, 0..) |entry, index| {
        if (index >= projected.rows.len) break;
        const row = projected.rows[index];
        const descriptor = &projected.descriptors[index];
        check(std.mem.eql(u8, entry.name, row.name), "abi catalog row name");
        check(entry.format == row.format, "abi catalog row format");
        check(entry.family == row.family, "abi catalog row family");
        check(entry.verbs == row.verbs, "abi catalog row verbs");
        check(entry.capabilities == row.capabilities, "abi catalog row capabilities");
        check(entry.provider_mask == row.provider_mask, "abi catalog row provider mask");
        check(entry.option_count == row.option_count and entry.option_tags.len == row.option_count, "abi catalog row option count");
        const expected_tags = projected.rowTags(row);
        for (entry.option_tags, 0..) |tag, tag_index| {
            if (tag_index < expected_tags.len) check(tag == expected_tags[tag_index], "abi catalog option tag");
        }
        check(findDescriptor(entry.name) != null, "abi catalog row names a registry descriptor");
        const descriptor_name = std.mem.sliceTo(&descriptor.name, 0);
        check(std.mem.eql(u8, descriptor_name, entry.name), "abi static descriptor name");
        check(descriptor.header.structure_size == @sizeOf(abi_types.Descriptor) and descriptor.header.kind == abi_types.kind.descriptor, "abi static descriptor header");
        check(descriptor.family == entry.family and descriptor.verbs == entry.verbs and descriptor.option_count == entry.option_count and descriptor.capabilities == entry.capabilities and descriptor.provider_mask == entry.provider_mask, "abi static descriptor row");
        if (entry.option_count == 0) {
            check(descriptor.option_tags == null, "abi static descriptor has no option tags");
        } else if (descriptor.option_tags) |tags| {
            for (expected_tags, 0..) |tag, tag_index| check(tags[tag_index] == tag, "abi static descriptor option tag");
        } else {
            check(false, "abi static descriptor carries option tags");
        }
    }
    for (projected.formats) |format| {
        if (findDescriptor(format.name)) |registry| {
            check(std.mem.eql(u8, registry.name, format.name), "abi format names the registry descriptor");
            check(projected.rowForFormat(format.value) != null, "registered format has a catalog row");
        } else {
            check(projected.rowForFormat(format.value) == null, "unregistered format has no catalog row");
        }
    }
}

fn checkAbiSurface(catalog: catalog_abi.AbiCatalog, header: []const u8) void {
    const projected = abi_catalog;
    check(abi_types.op_reserved == 12 and abi_types.op.call + 1 == abi_types.op_reserved, "ops reserve values from 12");
    check(projected.format_reserved == 100, "formats reserve values from 100");
    check(abi_types.abi_version == projected.version_info.abi, "abi version matches the static version record");
    check(abi_types.catalog_version == projected.version_info.catalog, "catalog version matches the static version record");
    check(projected.index.header.structure_size == @sizeOf(abi_types.Index) and projected.index.header.kind == abi_types.kind.index, "static index header");
    check(projected.index.version == abi_types.catalog_version, "static index version");
    check(projected.index.count == projected.descriptor_count, "static index count");
    check(projected.descriptors.len == projected.rows.len, "static descriptor count");
    check(projected.formats.len == projected.rows.len + projected.missing_formats.len, "format vocabulary count");
    check(projected.formats.len < projected.format_reserved, "active formats stay below the reserved band");
    check(countOccurrences(header, "#define STDK_FORMAT_") == projected.formats.len, "header renders each format value");
    for (projected.formats) |format| check(containsMacro(header, format.macro, format.value), format.macro);
    for (projected.missing_formats) |format| check(projected.rowForFormat(format.value) == null, "unregistered format has no catalog row");
    const export_names = [_][]const u8{ "stdk_version(", "stdk_catalog(", "stdk_probe(", "stdk_open(", "stdk_advance(", "stdk_control(", "stdk_failure(", "stdk_entry(", "stdk_foreign(" };
    for (export_names) |export_name| check(std.mem.find(u8, header, export_name) != null, export_name);
    const reserved_names = [_][]const u8{ "stdk_primitive", "stdk_protocol", "stdk_event", "stdk_action" };
    for (reserved_names) |name| check(std.mem.find(u8, header, name) == null, name);
    checkAbiVocabulary(header);
    checkAbiLayouts();
    checkAbiCatalog(catalog);
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    const allocator = arena.allocator();

    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next();
    const catalog_path = args.next() orelse return error.missing_argument;
    const header_path = args.next() orelse return error.missing_argument;
    const text = try std.Io.Dir.cwd().readFileAlloc(init.io, catalog_path, allocator, .limited(1 << 24));
    const header = try std.Io.Dir.cwd().readFileAlloc(init.io, header_path, allocator, .limited(1 << 24));
    const parsed = try std.json.parseFromSliceLeaky(CatalogJson, allocator, text, .{ .ignore_unknown_fields = true });
    const catalog: catalog_abi.AbiCatalog = .{
        .version = parsed.version,
        .count = parsed.count,
        .descriptors = parsed.descriptors,
    };

    const all = &components.descriptors;
    check(all.len == 45, "descriptor count");
    for (all) |*descriptor| {
        var found: ?*const contract.Descriptor = null;
        for (all) |*candidate| {
            if (candidate.id.eql(descriptor.id)) found = candidate;
        }
        check(found == descriptor, "id lookup round trip");
    }

    for (all) |*descriptor| {
        var missing_non_encode = false;
        for (contract.verbsFor(descriptor.class)) |verb| {
            const encode_direction = verb == .encode or verb == .encode_stream or verb == .encode_ordinal;
            var present = false;
            for (descriptor.verbs) |declared| {
                if (declared == verb) present = true;
            }
            if (!present and !encode_direction) missing_non_encode = true;
        }
        check(!missing_non_encode, descriptor.name);
    }

    for (all) |*descriptor| {
        if (descriptor.volumes == 0) continue;
        var volumes_param = false;
        var volume_size_param = false;
        for (descriptor.parameters) |entry| {
            if (entry.family == 2 and entry.ordinal == 14) volumes_param = true;
            if (entry.family == 2 and entry.ordinal == 15) volume_size_param = true;
        }
        check(volumes_param, descriptor.name);
        check(volume_size_param, descriptor.name);
    }

    check(findDescriptor("absent-component") == null, "absent lookup omitted");

    check(surface.status_ok == abi_types.status.ok, "surface ok matches the abi status");
    check(surface.status_invalid_call == 1, "surface invalid_call carries status 1");
    check(surface.status_resource_limit == 7, "surface resource_limit carries status 7");

    checkWorkspaceContract();
    checkIdContract(catalog);
    checkFacadeProjection();
    checkAbiSurface(catalog, header);

    if (failures != 0) std.process.exit(1);
    std.debug.print("contract check: all checks passed.\n", .{});
}

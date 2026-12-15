const std = @import("std");

pub const components = @import("components");
const contract = @import("interface").contract;

const envelope = @import("envelope.zig");
const foreign = @import("foreign.zig");
const vocabulary = @import("vocabulary.zig");

pub const Id = envelope.Id;
pub const DescriptorKind = vocabulary.DescriptorKind;

pub const Descriptor = struct {
    id: Id,
    name: []const u8,
    kind: DescriptorKind,
    representation: vocabulary.Representation = .none,
    cardinality: vocabulary.Cardinality = .singleton,
    direction: vocabulary.Direction = .none,
    command_mask: u32 = 0,
    capability: vocabulary.ResourceCapability = .none,
    capability_mask: u32 = 0,
    sizing: vocabulary.SizingMode = .unavailable,
    commit: vocabulary.CommitMode = .irreversible,
    volumes: u32 = 0,
};

pub const CommandPolicy = struct {
    capabilities: u32,
    sizing: vocabulary.SizingMode,
    commit: vocabulary.CommitMode,
};

pub fn enumerate() []const contract.Descriptor {
    return &components.descriptors;
}

pub fn findByName(name: []const u8) ?*const contract.Descriptor {
    for (&components.descriptors) |*descriptor| {
        if (std.mem.eql(u8, descriptor.name, name)) return descriptor;
    }
    return null;
}

fn idOf(descriptor: *const contract.Descriptor) Id {
    return .{ .low = descriptor.id.low, .high = descriptor.id.high };
}

pub fn findById(id: contract.Id) ?*const contract.Descriptor {
    for (&components.descriptors) |*descriptor| {
        if (contract.eql(descriptor.id, id)) return descriptor;
    }
    return null;
}

pub fn parameter(comptime component_name: []const u8, comptime parameter_name: []const u8) contract.Parameter {
    const component = findByName(component_name) orelse
        @compileError("unknown component \"" ++ component_name ++ "\": no descriptor declares this name.");
    for (component.parameters) |entry| {
        if (std.mem.eql(u8, entry.name, parameter_name)) return entry;
    }
    @compileError("unknown parameter \"" ++ parameter_name ++ "\" for component \"" ++ component_name ++ "\".");
}

const all_commands_mask = vocabulary.command_mask_query | vocabulary.command_mask_read | vocabulary.command_mask_write;
const read_write_mask = vocabulary.command_mask_read | vocabulary.command_mask_write;
const query_write_mask = vocabulary.command_mask_query | vocabulary.command_mask_write;

fn commandRow(id: Id, name: []const u8) Descriptor {
    return .{
        .id = id,
        .name = name,
        .kind = .command,
        .representation = .node_chain,
        .command_mask = all_commands_mask,
    };
}

fn scalarRow(id: Id, name: []const u8, direction: vocabulary.Direction, command_mask: u32) Descriptor {
    return .{
        .id = id,
        .name = name,
        .kind = .parameter,
        .representation = .scalar_words,
        .direction = direction,
        .command_mask = command_mask,
    };
}

fn bytesRow(id: Id, name: []const u8, direction: vocabulary.Direction, command_mask: u32) Descriptor {
    return .{
        .id = id,
        .name = name,
        .kind = .parameter,
        .representation = .bytes,
        .direction = direction,
        .command_mask = command_mask,
    };
}

fn repeatedRow(id: Id, name: []const u8) Descriptor {
    return .{
        .id = id,
        .name = name,
        .kind = .parameter,
        .cardinality = .repeated,
        .direction = .in_out,
        .command_mask = all_commands_mask,
    };
}

fn resourceRow(id: Id, name: []const u8, capability: vocabulary.ResourceCapability) Descriptor {
    return .{
        .id = id,
        .name = name,
        .kind = .resource,
        .representation = .scalar_words,
        .capability = capability,
    };
}

fn diagnosticRow(id: Id, name: []const u8) Descriptor {
    return .{
        .id = id,
        .name = name,
        .kind = .diagnostic,
        .representation = .node_chain,
    };
}

pub const protocol_rows = [_]Descriptor{
    commandRow(vocabulary.ids.query, "query"),
    commandRow(vocabulary.ids.read, "read"),
    commandRow(vocabulary.ids.write, "write"),
    scalarRow(vocabulary.ids.diagnostic_required_capacity, "diagnostic_required_capacity", .out, 0),
    scalarRow(vocabulary.ids.diagnostic_available_capacity, "diagnostic_available_capacity", .out, 0),
    scalarRow(vocabulary.ids.diagnostic_downstream_status, "diagnostic_downstream_status", .out, 0),
    scalarRow(vocabulary.ids.diagnostic_subject, "diagnostic_subject", .out, 0),
    bytesRow(vocabulary.ids.source, "source", .in, all_commands_mask),
    bytesRow(vocabulary.ids.sink, "sink", .in, read_write_mask),
    scalarRow(vocabulary.ids.profile, "profile", .in, all_commands_mask),
    scalarRow(vocabulary.ids.target_command, "target_command", .in, vocabulary.command_mask_query),
    scalarRow(vocabulary.ids.size_bound, "size_bound", .in, query_write_mask),
    repeatedRow(vocabulary.ids.parameter, "parameter"),
    scalarRow(vocabulary.ids.crypto_profile, "crypto_profile", .in, all_commands_mask),
    resourceRow(vocabulary.ids.resource_read, "resource_read", .read),
    resourceRow(vocabulary.ids.resource_write, "resource_write", .write),
    resourceRow(vocabulary.ids.resource_size, "resource_size", .size),
    resourceRow(vocabulary.ids.resource_replay, "resource_replay", .replay),
    resourceRow(vocabulary.ids.resource_seek, "resource_seek", .seek),
    resourceRow(vocabulary.ids.resource_range, "resource_range", .range),
    diagnosticRow(vocabulary.ids.invalid_call, "invalid_call"),
    diagnosticRow(vocabulary.ids.unsupported, "unsupported"),
    diagnosticRow(vocabulary.ids.internal_failure, "internal_failure"),
    diagnosticRow(vocabulary.ids.diagnostic_resource_limit, "resource_limit"),
    diagnosticRow(vocabulary.ids.insufficient_capacity, "insufficient_capacity"),
    diagnosticRow(vocabulary.ids.invalid_data, "invalid_data"),
    diagnosticRow(vocabulary.ids.integrity_failure, "integrity_failure"),
    diagnosticRow(vocabulary.ids.io_failure, "io_failure"),
    diagnosticRow(vocabulary.ids.crypto_wrong_password, "crypto_wrong_password"),
    diagnosticRow(vocabulary.ids.crypto_kdf_limit, "crypto_kdf_limit"),
    diagnosticRow(vocabulary.ids.crypto_password_lifetime, "crypto_password_lifetime"),
    diagnosticRow(vocabulary.ids.crypto_unsupported_algorithm, "crypto_unsupported_algorithm"),
    diagnosticRow(vocabulary.ids.workspace_required_capacity, "workspace_required_capacity"),
    diagnosticRow(vocabulary.ids.workspace_available_capacity, "workspace_available_capacity"),
};

const profile_descriptors = blk: {
    @setEvalBranchQuota(50_000);
    var list: [components.descriptors.len]Descriptor = undefined;
    for (components.descriptors, 0..) |component, index| {
        list[index] = .{
            .id = .{ .low = component.id.low, .high = component.id.high },
            .name = component.name,
            .kind = .profile,
            .command_mask = component.command_mask,
            .capability_mask = component.capabilities,
            .sizing = component.sizing,
            .commit = component.commit,
            .volumes = component.volumes,
        };
    }
    break :blk list;
};

pub const sorted_descriptors = blk: {
    @setEvalBranchQuota(100_000);
    var result: [protocol_rows.len + profile_descriptors.len]Descriptor = undefined;
    for (protocol_rows, 0..) |row, index| result[index] = row;
    for (profile_descriptors, 0..) |row, index| result[protocol_rows.len + index] = row;
    for (1..result.len) |index| {
        const item = result[index];
        var cursor = index;
        while (cursor > 0 and item.id.lessThan(result[cursor - 1].id)) : (cursor -= 1) {
            result[cursor] = result[cursor - 1];
        }
        result[cursor] = item;
    }
    break :blk result;
};

comptime {
    for (sorted_descriptors[1..], 0..) |row, index| {
        if (!sorted_descriptors[index].id.lessThan(row.id))
            @compileError("kernel descriptor ids are not strictly ascending.");
    }
}

pub fn descriptorIndex(id: Id) ?usize {
    var low: usize = 0;
    var high: usize = sorted_descriptors.len;
    while (low < high) {
        const middle = low + (high - low) / 2;
        const row = sorted_descriptors[middle];
        if (row.id.eql(id)) return middle;
        if (row.id.lessThan(id)) low = middle + 1 else high = middle;
    }
    return null;
}

pub fn descriptorFor(id: Id) ?*const Descriptor {
    const index = descriptorIndex(id) orelse return null;
    return &sorted_descriptors[index];
}

pub fn isKnownId(id: Id) bool {
    if (id.isZero()) return true;
    return descriptorFor(id) != null;
}

const released = [_]struct { name: []const u8, ordinal: u8 }{
    .{ .name = "bzip2", .ordinal = 0x09 },
    .{ .name = "deflate", .ordinal = 0x03 },
    .{ .name = "gzip", .ordinal = 0x04 },
    .{ .name = "lzma", .ordinal = 0x0a },
    .{ .name = "lzma-file", .ordinal = 0x0b },
    .{ .name = "lzma2", .ordinal = 0x0c },
    .{ .name = "lz4", .ordinal = 0x15 },
    .{ .name = "rar", .ordinal = 0x0f },
    .{ .name = "sevenzip", .ordinal = 0x08 },
    .{ .name = "tar", .ordinal = 0x05 },
    .{ .name = "xz", .ordinal = 0x0d },
    .{ .name = "zip", .ordinal = 0x06 },
    .{ .name = "zlib", .ordinal = 0x14 },
    .{ .name = "zdict", .ordinal = 0x17 },
    .{ .name = "zstd", .ordinal = 0x07 },
    .{ .name = "zstd-seekable", .ordinal = 0x16 },
};

comptime {
    for (released) |entry| {
        const component = findByName(entry.name) orelse
            @compileError("released component has no descriptor: " ++ entry.name ++ ".");
        const expected = vocabulary.releasedId(0x0400 + @as(u16, entry.ordinal));
        if (!expected.eql(idOf(component)))
            @compileError("released component id drifted: " ++ entry.name ++ ".");
    }
}

pub fn idNamed(comptime name: []const u8) Id {
    const component = findByName(name) orelse
        @compileError("unknown component \"" ++ name ++ "\": no descriptor declares this name.");
    return idOf(component);
}

pub const named = struct {
    pub const deflate = idNamed("deflate");
    pub const gzip = idNamed("gzip");
    pub const zstd = idNamed("zstd");
    pub const bzip2 = idNamed("bzip2");
    pub const lzma = idNamed("lzma");
    pub const lzma2 = idNamed("lzma2");
    pub const zlib = idNamed("zlib");
    pub const lz4 = idNamed("lz4");
    pub const crc32 = idNamed("crc32");
    pub const adler32 = idNamed("adler32");
    pub const xxh32 = idNamed("xxh32");
    pub const xxh64 = idNamed("xxh64");
    pub const sha1 = idNamed("sha1");
    pub const sha256 = idNamed("sha256");
    pub const hmac_sha1 = idNamed("hmac_sha1");
    pub const hmac_sha256 = idNamed("hmac_sha256");
    pub const aes = idNamed("aes");
    pub const pbkdf2 = idNamed("pbkdf2");
    pub const zip = idNamed("zip");
    pub const sevenzip = idNamed("sevenzip");
    pub const squashfs = idNamed("squashfs");
    pub const tar = idNamed("tar");
    pub const test_echo = idNamed("test_echo");
    pub const test_read = idNamed("test_read");
    pub const crypto = idNamed("crypto");
};

const SelectorPair = struct { family: u16, ordinal: u32 };

const selector_pairs = blk: {
    var count: usize = vocabulary.protocol_parameter_max;
    for (components.descriptors) |component| count += component.parameters.len;
    var pairs: [count]SelectorPair = undefined;
    var index: usize = 0;
    var ordinal: u32 = 1;
    while (ordinal <= vocabulary.protocol_parameter_max) : (ordinal += 1) {
        pairs[index] = .{ .family = vocabulary.parameter_family_protocol, .ordinal = ordinal };
        index += 1;
    }
    for (components.descriptors) |component| {
        for (component.parameters) |entry| {
            pairs[index] = .{ .family = entry.family, .ordinal = entry.ordinal };
            index += 1;
        }
    }
    break :blk pairs;
};

const max_family = blk: {
    var maximum: u16 = 0;
    for (selector_pairs) |pair| {
        if (pair.family > maximum) maximum = pair.family;
    }
    break :blk maximum;
};

const max_ordinal = blk: {
    var result: [@as(usize, max_family) + 1]u32 = @splat(0);
    for (selector_pairs) |pair| {
        if (pair.ordinal > result[pair.family]) result[pair.family] = pair.ordinal;
    }
    break :blk result;
};

const selector_offset = blk: {
    var result: [@as(usize, max_family) + 1]u32 = @splat(0);
    var cursor: u32 = 0;
    for (0..result.len) |family| {
        result[family] = cursor;
        cursor += max_ordinal[family] + 1;
    }
    break :blk result;
};

pub const selector_slot_count: usize = blk: {
    var total: u32 = 0;
    for (max_ordinal) |maximum| total += maximum + 1;
    break :blk total;
};

const selector_known = blk: {
    var bits: [((selector_slot_count + 63) / 64)]u64 = @splat(0);
    for (selector_pairs) |pair| {
        const slot: usize = @intCast(selector_offset[pair.family] + pair.ordinal);
        bits[slot / 64] |= @as(u64, 1) << @intCast(slot % 64);
    }
    break :blk bits;
};

pub fn selectorSlot(family: u16, ordinal: u32) ?usize {
    if (family > max_family) return null;
    if (ordinal > max_ordinal[family]) return null;
    const slot: usize = @intCast(selector_offset[family] + ordinal);
    const mask = @as(u64, 1) << @intCast(slot % 64);
    if (selector_known[slot / 64] & mask == 0) return null;
    return slot;
}

pub fn isSelectorKnown(family: u16, ordinal: u32) bool {
    return selectorSlot(family, ordinal) != null;
}

pub const node_key_count = sorted_descriptors.len + selector_slot_count;

fn descriptorJson(descriptor: Descriptor, last: bool) []const u8 {
    return std.fmt.comptimePrint(
        "    {{" ++
            "\"id\":{{\"low\":\"0x{x:0>16}\",\"high\":\"0x{x:0>16}\"}}," ++
            "\"name\":\"{s}\"," ++
            "\"kind\":\"{s}\"," ++
            "\"representation\":\"{s}\"," ++
            "\"cardinality\":\"{s}\"," ++
            "\"direction\":\"{s}\"," ++
            "\"command_mask\":{d}," ++
            "\"capability\":\"{s}\"," ++
            "\"capability_mask\":{d}," ++
            "\"sizing\":\"{s}\"," ++
            "\"commit\":\"{s}\"," ++
            "\"volumes\":{d}}}{s}\n",
        .{
            descriptor.id.low,
            descriptor.id.high,
            descriptor.name,
            @tagName(descriptor.kind),
            @tagName(descriptor.representation),
            @tagName(descriptor.cardinality),
            @tagName(descriptor.direction),
            descriptor.command_mask,
            @tagName(descriptor.capability),
            descriptor.capability_mask,
            @tagName(descriptor.sizing),
            @tagName(descriptor.commit),
            descriptor.volumes,
            if (last) "" else ",",
        },
    );
}

const foreign_json = blk: {
    var library_json: []const u8 = "";
    for (foreign.libraries, 0..) |library, index| {
        library_json = library_json ++ std.fmt.comptimePrint(
            "      {{\"id\":{d},\"name\":\"{s}\"}}{s}\n",
            .{ @backingInt(library), library.name(), if (index + 1 == foreign.libraries.len) "" else "," },
        );
    }
    break :blk "  \"vendor\": {\n    \"descriptor_version\": " ++
        std.fmt.comptimePrint("{d}", .{foreign.descriptor_version}) ++
        ",\n    \"libraries\": [\n" ++ library_json ++ "    ]\n  }\n";
};

pub const catalog_json = blk: {
    @setEvalBranchQuota(500_000);
    var descriptor_json: []const u8 = "";
    for (sorted_descriptors, 0..) |descriptor, index| {
        descriptor_json = descriptor_json ++ descriptorJson(descriptor, index + 1 == sorted_descriptors.len);
    }
    break :blk "{\n  \"epoch\": 13,\n  \"parameter_selector\": \"value_high: family(16)|ordinal(32)|attrs(8)|flags(8); value_low: scalar value\",\n  \"descriptors\": [\n" ++
        descriptor_json ++ "  ],\n" ++ foreign_json ++ "}\n";
};

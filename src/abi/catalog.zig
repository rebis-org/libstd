const std = @import("std");

const components = @import("components");
const contract = @import("substrate").contract;

pub const types = @import("types.zig");

pub const format_reserved: types.Format = 100;
pub const max_format: types.Format = formats[formats.len - 1].value;

pub const FormatEntry = struct { name: []const u8, macro: []const u8, value: types.Format };

fn macroFor(comptime name: []const u8) []const u8 {
    var macro: []const u8 = "STDK_FORMAT_";
    for (name) |character| {
        macro = macro ++ [_]u8{if (character == '-') '_' else std.ascii.toUpper(character)};
    }
    return macro;
}

pub const formats: []const FormatEntry = blk: {
    var list: []const FormatEntry = &.{};
    for (components.abi_formats) |entry| {
        list = list ++ [_]FormatEntry{.{
            .name = entry.name,
            .macro = macroFor(entry.name),
            .value = entry.value,
        }};
    }
    break :blk list;
};

pub const Row = struct {
    name: []const u8,
    format: types.Format,
    family: types.Family,
    verbs: u32,
    capabilities: u32,
    provider_mask: u32,
    option_offset: usize,
    option_count: usize,
};

const Build = struct { rows: []const Row = &.{}, tags: []const u32 = &.{}, kinds: []const u8 = &.{} };

pub const optionKindScalar: u8 = 0;
pub const optionKindBytes: u8 = 1;
pub const optionKindChain: u8 = 2;

fn findDescriptor(comptime name: []const u8) ?usize {
    inline for (components.descriptors, 0..) |descriptor, slot| {
        if (comptime std.mem.eql(u8, descriptor.name, name)) return slot;
    }
    return null;
}

fn isTransformGrammar(comptime name: []const u8) bool {
    return std.mem.eql(u8, name, "gzip") or
        std.mem.eql(u8, name, "zlib") or
        std.mem.eql(u8, name, "xz") or
        std.mem.eql(u8, name, "lzma-file") or
        std.mem.eql(u8, name, "zstd-seekable");
}

fn familyFor(comptime descriptor: contract.Descriptor) types.Family {
    return switch (descriptor.class) {
        .volume => types.family.volume,
        .grammar => if (isTransformGrammar(descriptor.name)) types.family.transform else types.family.archive,
        .slice, .streaming, .filter => types.family.transform,
        .digest => types.family.primitive,
    };
}

fn verbsFor(comptime descriptor: contract.Descriptor, comptime family: types.Family) u32 {
    var result: u32 = 0;
    for (descriptor.verbs) |item| {
        if (family == types.family.transform) {
            switch (item) {
                .encode, .encode_stream, .encode_ordinal => result |= types.verb.encode,
                .decode, .decode_stream, .decode_ordinal => result |= types.verb.decode,
                .required_size, .decoded_size, .encoded_size_bound, .inspect => {},
            }
        } else {
            switch (item) {
                .inspect, .decode_ordinal => result |= types.verb.read,
                .encode_ordinal => result |= types.verb.write,
                .required_size, .decoded_size, .encoded_size_bound, .encode, .decode, .encode_stream, .decode_stream => {},
            }
        }
    }
    return result;
}

fn providerMaskFor(comptime name: []const u8) u32 {
    const onprem = @as(u32, 1) << @intCast(types.provider.onprem);
    const offprem = @as(u32, 1) << @intCast(types.provider.offprem);
    const policy = components.providerPolicy(name) orelse return onprem | offprem;
    if (policy.onprem_only) return onprem;
    if (policy.target == .none) return onprem | offprem;
    return onprem | offprem | (@as(u32, 1) << @intCast(types.provider.vendor)) | (@as(u32, 1) << @intCast(types.provider.system));
}

fn optionTag(comptime parameter: contract.Parameter) u32 {
    if (parameter.ordinal > 0xffff or parameter.family > 0xffff) @compileError("an option tag exceeds the packed family/ordinal width.");
    return (@as(u32, parameter.family) << 16) | @as(u32, parameter.ordinal);
}

fn build() Build {
    comptime {
        @setEvalBranchQuota(1_000_000);
        var row_list: []const Row = &.{};
        var tags: []const u32 = &.{};
        var kinds: []const u8 = &.{};
        for (formats) |format| {
            const descriptor_index = findDescriptor(format.name) orelse continue;
            const descriptor = components.descriptors[descriptor_index];
            if (descriptor.class == .digest) @compileError("digest profiles are not ABI format rows in catalog 1.");
            const family = familyFor(descriptor);
            const start = tags.len;
            for (descriptor.parameters) |parameter| {
                tags = tags ++ [_]u32{optionTag(parameter)};
                kinds = kinds ++ [_]u8{switch (parameter.representation) {
                    .scalar_words => optionKindScalar,
                    .bytes => optionKindBytes,
                    .node_chain => optionKindChain,
                    .none => optionKindScalar,
                }};
            }
            row_list = row_list ++ [_]Row{.{
                .name = format.name,
                .format = format.value,
                .family = family,
                .verbs = verbsFor(descriptor, family),
                .capabilities = descriptor.capabilities,
                .provider_mask = providerMaskFor(format.name),
                .option_offset = start,
                .option_count = tags.len - start,
            }};
        }
        return .{ .rows = row_list, .tags = tags, .kinds = kinds };
    }
}

const built = build();

pub const rows: []const Row = built.rows;
pub const option_tag_values: []const u32 = built.tags;
pub const option_kind_values: []const u8 = built.kinds;
pub const descriptor_count: usize = rows.len;

pub fn rowTags(row: Row) []const u32 {
    return option_tag_values[row.option_offset..][0..row.option_count];
}

pub fn rowKinds(row: Row) []const u8 {
    return option_kind_values[row.option_offset..][0..row.option_count];
}

pub fn optionKind(row: Row, tag: u32) ?u8 {
    for (rowTags(row), rowKinds(row)) |candidate, kind| {
        if (candidate == tag) return kind;
    }
    return null;
}

pub fn formatValue(name: []const u8) ?types.Format {
    for (formats) |format| {
        if (std.mem.eql(u8, format.name, name)) return format.value;
    }
    return null;
}

pub fn rowForFormat(value: types.Format) ?*const Row {
    for (rows) |*row| {
        if (row.format == value) return row;
    }
    return null;
}

pub const missing_formats = blk: {
    @setEvalBranchQuota(1_000_000);
    var list: []const FormatEntry = &.{};
    for (formats) |format| {
        if (findDescriptor(format.name) == null) list = list ++ [_]FormatEntry{format};
    }
    break :blk list;
};

fn paddedName(comptime name: []const u8) [types.max_name]u8 {
    var result: [types.max_name]u8 = @splat(0);
    if (name.len > types.max_name) @compileError("a format name exceeds stdk_descriptor.name.");
    for (name, 0..) |byte, position| result[position] = byte;
    return result;
}

pub const descriptors: [descriptor_count]types.Descriptor = blk: {
    @setEvalBranchQuota(1_000_000);
    var list: [descriptor_count]types.Descriptor = undefined;
    for (rows, 0..) |row, slot| {
        list[slot] = .{
            .header = .{ .structure_size = @sizeOf(types.Descriptor), .kind = types.kind.descriptor },
            .name = paddedName(row.name),
            .family = row.family,
            .verbs = row.verbs,
            .option_tags = if (row.option_count == 0) null else rowTags(row).ptr,
            .option_count = row.option_count,
            .capabilities = row.capabilities,
            .provider_mask = row.provider_mask,
        };
    }
    break :blk list;
};

pub const index: types.Index = .{
    .header = .{ .structure_size = @sizeOf(types.Index), .kind = types.kind.index },
    .version = types.catalog_version,
    .count = descriptors.len,
    .descriptors = &descriptors,
};

pub const version_info: types.Abi = .{
    .header = .{ .structure_size = @sizeOf(types.Abi), .kind = types.kind.abi },
    .abi = types.abi_version,
    .catalog = types.catalog_version,
};

pub const json: []const u8 = blk: {
    @setEvalBranchQuota(1_000_000);
    var text: []const u8 = "{\n    \"version\": " ++ std.fmt.comptimePrint("{d}", .{types.catalog_version}) ++ ",\n    \"count\": " ++ std.fmt.comptimePrint("{d}", .{rows.len}) ++ ",\n    \"descriptors\": [\n";
    for (rows, 0..) |row, row_index| {
        text = text ++ std.fmt.comptimePrint("      {{\"name\":\"{s}\",\"format\":{d},\"family\":{d},\"verbs\":{d},\"option_tags\":[", .{ row.name, row.format, row.family, row.verbs });
        for (rowTags(row), 0..) |tag, tag_index| {
            text = text ++ std.fmt.comptimePrint("{s}{d}", .{ if (tag_index == 0) "" else ",", tag });
        }
        text = text ++ std.fmt.comptimePrint("],\"option_count\":{d},\"capabilities\":{d},\"provider_mask\":{d}}}{s}\n", .{ row.option_count, row.capabilities, row.provider_mask, if (row_index + 1 == rows.len) "" else "," });
    }
    text = text ++ "    ]\n  }";
    break :blk text;
};

comptime {
    if (formats.len == 0) @compileError("the ABI format table is empty.");
    for (formats, 0..) |format, index_value| {
        if (format.value >= format_reserved) @compileError("active formats overlap the reserved format range.");
        if (index_value > 0 and format.value <= formats[index_value - 1].value) @compileError("format values must be strictly increasing.");
    }
    if (formats.len > format_reserved) @compileError("active formats overlap the reserved format range.");
    if (descriptors.len != rows.len) @compileError("the static descriptor table drifted from the catalog rows.");
}

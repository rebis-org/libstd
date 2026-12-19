const std = @import("std");

const contract = @import("interface").contract;

const ZonParameter = struct {
    name: []const u8,
    family: u16,
    ordinal: u8,
    representation: []const u8,
};

const ZonLimits = struct {
    window: u64 = 0,
    block: u64 = 0,
    history: u64 = 0,
};

const ZonTuningParam = struct { family: u16, ordinal: u32, value: u64 };

const ZonTuning = struct {
    name: []const u8 = "",
    params: []const ZonTuningParam = &.{},
    ref_params: []const u8 = "",
    cmd_args: []const []const u8 = &.{},
    lib_level: ?i32 = null,
    bypass: bool = false,
};

const ZonBenchmark = struct {
    row: []const u8,
    params: []const u8 = "",
    kind: []const u8,
    ext: []const u8,
    cmd: ?[]const u8 = null,
    lib: ?[]const u8 = null,
    bin: ?[]const u8 = null,
    fmt: u8 = 0,
    store: bool = false,
    archive: bool = false,
    method: bool = false,
    decode_only: bool = false,
    ref_params: []const u8 = "",
    tunings: []const ZonTuning = &.{},
};

const ZonId = struct {
    low: []const u8,
    high: []const u8,
};

const ZonDescriptor = struct {
    id: ZonId,
    name: []const u8,
    class: []const u8,
    verbs: []const []const u8,
    parameters: []const ZonParameter = &.{},
    parameters_profile: []const u8 = "",
    capabilities: []const []const u8 = &.{},
    volumes: []const []const u8 = &.{},
    sizing: []const u8 = "unavailable",
    commit: []const u8 = "irreversible",
    limits: ZonLimits = .{},
    benchmark: ?ZonBenchmark = null,
};

const archive_parameters = [_]ZonParameter{
    .{ .name = "ordinal", .family = 2, .ordinal = 1, .representation = "scalar_words" },
    .{ .name = "entry_count", .family = 2, .ordinal = 2, .representation = "scalar_words" },
    .{ .name = "entry_name", .family = 2, .ordinal = 3, .representation = "bytes" },
    .{ .name = "entry_size", .family = 2, .ordinal = 4, .representation = "scalar_words" },
    .{ .name = "entry", .family = 2, .ordinal = 5, .representation = "node_chain" },
    .{ .name = "entry_data", .family = 2, .ordinal = 6, .representation = "bytes" },
};

const archive_meta_parameters = archive_parameters ++ [_]ZonParameter{
    .{ .name = "entry_uid", .family = 2, .ordinal = 11, .representation = "scalar_words" },
    .{ .name = "entry_mtime", .family = 2, .ordinal = 12, .representation = "scalar_words" },
};

fn profileParameters(name: []const u8) ?[]const ZonParameter {
    if (std.mem.eql(u8, name, "archive")) return &archive_parameters;
    if (std.mem.eql(u8, name, "archive_meta")) return &archive_meta_parameters;
    return null;
}

const known_capabilities = [_][]const u8{ "read", "write", "size", "replay", "seek", "range" };

const known_volume_directions = [_][]const u8{ "read", "write" };

fn isKnown(comptime Enum: type, text: []const u8) bool {
    inline for (@typeInfo(Enum).@"enum".field_names) |name| {
        if (std.mem.eql(u8, name, text)) return true;
    }
    return false;
}

const sizing_verbs = [_][]const u8{ "required_size", "decoded_size", "encoded_size_bound", "inspect" };
const decode_verbs = [_][]const u8{ "decode", "decode_stream", "decode_ordinal" };
const encode_verbs = [_][]const u8{ "encode", "encode_stream", "encode_ordinal" };

fn commandBitForVerb(verb: []const u8) ?u32 {
    if (containsString(&sizing_verbs, verb)) return 1;
    if (containsString(&decode_verbs, verb)) return 2;
    if (containsString(&encode_verbs, verb)) return 4;
    return null;
}

fn containsString(haystack: []const []const u8, needle: []const u8) bool {
    for (haystack) |item| if (std.mem.eql(u8, item, needle)) return true;
    return false;
}

fn isSafeText(text: []const u8) bool {
    for (text) |character| {
        if (character == '"' or character == '\\' or character < 0x20) return false;
    }
    return true;
}

fn isSafeTag(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text, 0..) |character, index| {
        const is_word_char = character == '_' or character == '-' or
            (character >= 'a' and character <= 'z') or
            (character >= 'A' and character <= 'Z') or
            (index != 0 and character >= '0' and character <= '9');
        if (!is_word_char) return false;
    }
    return true;
}

fn isHexLiteral(text: []const u8) bool {
    if (!std.mem.startsWith(u8, text, "0x") or text.len < 3) return false;
    for (text[2..]) |character| {
        const digit = character >= '0' and character <= '9';
        const lower = character >= 'a' and character <= 'f';
        const upper = character >= 'A' and character <= 'F';
        if (!digit and !lower and !upper) return false;
    }
    return true;
}

fn quoteZonString(allocator: std.mem.Allocator, inner: []const u8) ![]const u8 {
    return allocator.print("\"{s}\"", .{inner});
}

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    const allocator = arena.allocator();

    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    for (0..skip) |_| _ = args.next();
    var descriptors: std.ArrayList(ZonDescriptor) = .empty;
    var output_override: ?[]const u8 = null;
    while (args.next()) |arg| {
        if (!std.mem.endsWith(u8, arg, ".descriptor.zon")) {
            output_override = arg;
            break;
        }
        const text = try std.Io.Dir.cwd().readFileAlloc(init.io, arg, allocator, .limited(1 << 20));
        const source = try allocator.dupeSentinel(u8, text, 0);
        var diagnostics: std.zon.parse.Diagnostics = undefined;
        var parsed = std.zon.parse.fromSlice(ZonDescriptor, .{
            .gpa = std.heap.page_allocator,
            .arena = allocator,
            .source = source,
            .diagnostics = &diagnostics,
        }) catch |err| {
            std.debug.print("failed to parse descriptor \"{s}\": {s}.\n", .{ arg, @errorName(err) });
            return err;
        };
        if (parsed.parameters_profile.len != 0) {
            if (parsed.parameters.len != 0) return error.profile_and_parameters;
            parsed.parameters = profileParameters(parsed.parameters_profile) orelse return error.unknown_parameters_profile;
        }
        try descriptors.append(allocator, parsed);
    }
    const output_path = output_override orelse return error.missing_argument;

    std.mem.sort(ZonDescriptor, descriptors.items, {}, struct {
        fn lessThan(_: void, left: ZonDescriptor, right: ZonDescriptor) bool {
            return std.mem.order(u8, left.name, right.name) == .lt;
        }
    }.lessThan);

    for (descriptors.items) |descriptor| {
        if (!isKnown(contract.Class, descriptor.class)) return error.unknown_class;
        for (descriptor.verbs) |verb| if (!isKnown(contract.Verb, verb)) return error.unknown_verb;
        for (descriptor.parameters) |parameter| {
            if (!isKnown(contract.Representation, parameter.representation)) return error.unknown_representation;
            if (!isSafeText(parameter.name)) return error.unsafe_text;
        }
        for (descriptor.capabilities) |capability| if (!containsString(&known_capabilities, capability)) return error.unknown_capability;
        for (descriptor.volumes) |direction| if (!containsString(&known_volume_directions, direction)) return error.unknown_volume_direction;
        if (!isKnown(contract.SizingMode, descriptor.sizing)) return error.unknown_sizing;
        if (!isKnown(contract.CommitMode, descriptor.commit)) return error.unknown_commit;
        if (!isSafeText(descriptor.name) or !isSafeTag(descriptor.name)) return error.unsafe_text;
        if (!isHexLiteral(descriptor.id.low) or !isHexLiteral(descriptor.id.high)) return error.unsafe_text;
        if (descriptor.benchmark) |benchmark| {
            if (!isSafeText(benchmark.row) or !isSafeText(benchmark.params)) return error.unsafe_text;
            if (!isSafeText(benchmark.kind) or !isSafeText(benchmark.ext) or !isSafeText(benchmark.ref_params)) return error.unsafe_text;
            if (benchmark.cmd) |text| if (!isSafeText(text)) return error.unsafe_text;
            if (benchmark.lib) |text| if (!isSafeText(text)) return error.unsafe_text;
            if (benchmark.bin) |text| if (!isSafeText(text)) return error.unsafe_text;
            for (benchmark.tunings) |tuning| {
                if (!isSafeText(tuning.name) or !isSafeText(tuning.ref_params)) return error.unsafe_text;
                for (tuning.cmd_args) |arg| if (!isSafeText(arg)) return error.unsafe_text;
            }
        }
    }
    for (descriptors.items, 0..) |descriptor, index| {
        for (descriptors.items[index + 1 ..]) |other| {
            if (std.mem.eql(u8, descriptor.name, other.name)) return error.duplicate_name;
            if (std.mem.eql(u8, descriptor.id.low, other.id.low) and std.mem.eql(u8, descriptor.id.high, other.id.high)) return error.duplicate_id;
        }
    }

    var output: std.ArrayList(u8) = .empty;
    try output.appendSlice(allocator, "const std = @import(\"std\");\nconst contract = @import(\"interface\").contract;\n\npub const descriptors = [_]contract.Descriptor{\n");
    for (descriptors.items) |descriptor| {
        try output.print(allocator, "    .{{ .id = .{{ .low = {s}, .high = {s} }}, .name = \"{s}\", .class = .{s}, .verbs = &.{{ ", .{ descriptor.id.low, descriptor.id.high, descriptor.name, descriptor.class });
        for (descriptor.verbs, 0..) |verb, verb_index| {
            if (verb_index != 0) try output.appendSlice(allocator, ", ");
            try output.print(allocator, ".{s}", .{verb});
        }
        try output.appendSlice(allocator, " }, .parameters = &.{ ");
        for (descriptor.parameters, 0..) |parameter, parameter_index| {
            if (parameter_index != 0) try output.appendSlice(allocator, ", ");
            try output.print(allocator, ".{{ .name = \"{s}\", .family = {d}, .ordinal = {d}, .representation = .{s} }}", .{ parameter.name, parameter.family, parameter.ordinal, parameter.representation });
        }
        try output.appendSlice(allocator, " }, .capabilities = ");
        var capability_bits: u32 = 0;
        for (descriptor.capabilities) |capability| {
            for (known_capabilities, 0..) |bit_name, bit_index| {
                if (std.mem.eql(u8, bit_name, capability)) {
                    capability_bits |= @as(u32, 1) << @intCast(bit_index);
                }
            }
        }
        var command_mask: u32 = 0;
        for (descriptor.verbs) |verb| {
            command_mask |= commandBitForVerb(verb) orelse return error.unknown_verb;
        }
        var volume_bits: u32 = 0;
        for (descriptor.volumes) |direction| {
            volume_bits |= if (std.mem.eql(u8, direction, "read")) 2 else 4;
        }
        try output.print(allocator, "{d}, .command_mask = {d}, .volumes = {d}, .sizing = .{s}, .commit = .{s}, .limits = .{{ .window = {d}, .block = {d}, .history = {d} }}", .{ capability_bits, command_mask, volume_bits, descriptor.sizing, descriptor.commit, descriptor.limits.window, descriptor.limits.block, descriptor.limits.history });
        if (descriptor.benchmark) |benchmark| {
            try output.print(allocator, ", .benchmark = .{{ .row = \"{s}\", .params = \"{s}\" }}", .{ benchmark.row, benchmark.params });
        }
        try output.appendSlice(allocator, " },\n");
    }
    try output.appendSlice(allocator, "};\n\n");
    try output.appendSlice(allocator, "pub const Param = struct { family: u16, ordinal: u32, value: u64 };\n");
    try output.appendSlice(allocator, "pub const Tuning = struct { name: []const u8, params: []const Param, ref_params: []const u8, cmd_args: []const []const u8, lib_level: ?i32, bypass: bool };\n");
    try output.appendSlice(allocator, "pub const Benchmark = struct { row: []const u8, params: []const u8, kind: []const u8, ext: []const u8, cmd: ?[]const u8, lib: ?[]const u8, bin: ?[]const u8, fmt: u8, store: bool, archive: bool, method: bool, decode_only: bool, ref_params: []const u8, tunings: []const Tuning };\n\n");
    try output.appendSlice(allocator, "pub const benchmarks = [_]Benchmark{");
    for (descriptors.items) |descriptor| {
        const benchmark = descriptor.benchmark orelse continue;
        try output.print(allocator, ".{{ .row = \"{s}\", .params = \"{s}\", .kind = \"{s}\", .ext = \"{s}\", .cmd = {s}, .lib = {s}, .bin = {s}, .fmt = {d}, .store = {}, .archive = {}, .method = {}, .decode_only = {}, .ref_params = \"{s}\", .tunings = &.{{ ", .{
            benchmark.row,
            benchmark.params,
            benchmark.kind,
            benchmark.ext,
            if (benchmark.cmd) |value| try quoteZonString(allocator, value) else "null",
            if (benchmark.lib) |value| try quoteZonString(allocator, value) else "null",
            if (benchmark.bin) |value| try quoteZonString(allocator, value) else "null",
            benchmark.fmt,
            benchmark.store,
            benchmark.archive,
            benchmark.method,
            benchmark.decode_only,
            benchmark.ref_params,
        });
        for (benchmark.tunings) |tuning| {
            try output.print(allocator, ".{{ .name = \"{s}\", .params = &.{{ ", .{tuning.name});
            for (tuning.params) |parameter| {
                try output.print(allocator, ".{{ .family = {d}, .ordinal = {d}, .value = {d} }}, ", .{ parameter.family, parameter.ordinal, parameter.value });
            }
            try output.appendSlice(allocator, "}, .ref_params = \"");
            try output.appendSlice(allocator, tuning.ref_params);
            try output.appendSlice(allocator, "\", .cmd_args = &.{ ");
            for (tuning.cmd_args) |arg| {
                try output.print(allocator, "\"{s}\", ", .{arg});
            }
            try output.print(allocator, "}}, .lib_level = {?}, .bypass = {} }}, ", .{ tuning.lib_level, tuning.bypass });
        }
        try output.appendSlice(allocator, "} },\n");
    }
    try output.appendSlice(allocator, "};\n");
    try emitTagTable(allocator, &output, descriptors.items);

    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = output_path, .data = output.items });
}

fn profileTag(allocator: std.mem.Allocator, name: []const u8) ![]const u8 {
    const tagged = try allocator.dupe(u8, name);
    for (tagged) |*character| {
        if (character.* == '-') character.* = '_';
    }
    return tagged;
}

fn emitTagTable(allocator: std.mem.Allocator, output: *std.ArrayList(u8), descriptors: []const ZonDescriptor) !void {
    const tags = try allocator.alloc([]const u8, descriptors.len);
    for (descriptors, 0..) |descriptor, index| tags[index] = try profileTag(allocator, descriptor.name);
    try output.appendSlice(allocator, "\npub const ProfileTag = enum {\n");
    for (tags) |tag| {
        try output.print(allocator, "    {s},\n", .{tag});
    }
    try output.appendSlice(allocator, "};\n\npub fn tagForName(name: []const u8) ?ProfileTag {\n");
    for (descriptors, 0..) |descriptor, index| {
        try output.print(allocator, "    if (std.mem.eql(u8, name, \"{s}\")) return .{s};\n", .{ descriptor.name, tags[index] });
    }
    try output.appendSlice(allocator, "    return null;\n}\n");
}

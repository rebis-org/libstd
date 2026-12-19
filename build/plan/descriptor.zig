const std = @import("std");

const versions = @import("version");

const support = @import("../tool/support.zig");

pub const descriptor_version: u32 = versions.descriptor_version;

pub const Availability = union(enum) {
    available,
    unsupported: []const u8,
};

pub const Kind = enum { function, layout, enumeration, constant, declaration, capability };

pub const Parameter = struct { name: []const u8, type_name: []const u8 };

pub const Function = struct {
    id: u32,
    name: []const u8,
    return_type: []const u8,
    parameters: []const Parameter,
    variadic: bool,
    availability: Availability,
    origin_header: []const u8 = "",
};

pub const Field = struct {
    name: []const u8,
    type_name: []const u8,
    offset: u32,
    size: u32,
    bit_offset: u8,
    bit_width: u8,
};

pub const Layout = struct {
    id: u32,
    name: []const u8,
    is_union: bool,
    size: u32,
    alignment: u32,
    fields: []const Field,
    availability: Availability,
};

pub const Member = struct { name: []const u8, value: i64 };

pub const Enumeration = struct {
    id: u32,
    name: []const u8,
    members: []const Member,
};

pub const Constant = struct { id: u32, name: []const u8, value: i64 };

pub const Unsupported = struct { kind: Kind, name: []const u8, reason: []const u8 };

pub const Census = struct {
    declarations: usize,
    emitted: usize,
    unsupported: usize,
    dropped: usize,
    dropped_entries: []const Unsupported,
};

pub const Meta = struct {
    id: u32,
    name: []const u8,
    provider: []const u8,
    target: []const u8,
    source: []const u8,
    revision: []const u8,
};

pub const Document = struct {
    meta: Meta,
    functions: []const Function,
    layouts: []const Layout,
    enumerations: []const Enumeration,
    constants: []const Constant,
    unsupported: []const Unsupported,
    census: Census,
};

pub const HeaderImport = struct { header: []const u8, module: []const u8, prefix: []const u8 };

pub const Adapter = union(enum) {
    none,
    single: struct { translated_import: []const u8, symbol_prefix: []const u8 },
    merged: struct { imports: []const HeaderImport },
};

pub fn renderJson(allocator: std.mem.Allocator, doc: Document) ![]const u8 {
    var text: support.Text = .{};
    var json: support.Json = .{ .out = &text, .allocator = allocator };
    try json.object();
    try json.keyInt("descriptor_version", descriptor_version);
    try json.key("library");
    try summary(&json, doc);
    try json.key("functions");
    try functionsJson(&json, doc.functions);
    try json.key("layouts");
    try layoutsJson(&json, doc.layouts);
    try json.key("enums");
    try enumsJson(&json, doc.enumerations);
    try json.key("constants");
    try constantsJson(&json, doc.constants);
    try json.key("unsupported");
    try unsupportedJson(&json, doc.unsupported);
    try json.endObject();
    try text.raw(allocator, "\n");
    return text.done();
}

fn summary(json: *support.Json, doc: Document) !void {
    try json.object();
    try json.keyInt("id", doc.meta.id);
    try json.keyString("name", doc.meta.name);
    try json.keyString("provider", doc.meta.provider);
    try json.keyString("target", doc.meta.target);
    try json.keyString("source", doc.meta.source);
    try json.keyString("revision", doc.meta.revision);
    try json.keyInt("descriptor_version", descriptor_version);
    try json.keyInt("functions", doc.functions.len);
    try json.keyInt("layouts", doc.layouts.len);
    try json.keyInt("enums", doc.enumerations.len);
    try json.keyInt("constants", doc.constants.len);
    try json.keyInt("unsupported", doc.census.unsupported);
    try json.key("census");
    try json.object();
    try json.keyInt("declarations", doc.census.declarations);
    try json.keyInt("emitted", doc.census.emitted);
    try json.keyInt("unsupported", doc.census.unsupported);
    try json.keyInt("dropped", doc.census.dropped);
    try json.key("dropped_entries");
    try unsupportedJson(json, doc.census.dropped_entries);
    try json.endObject();
    try json.endObject();
}

fn availabilityJson(json: *support.Json, availability: Availability) !void {
    switch (availability) {
        .available => try json.keyBool("available", true),
        .unsupported => |reason| {
            try json.keyBool("available", false);
            try json.keyString("reason", reason);
        },
    }
}

fn functionsJson(json: *support.Json, functions: []const Function) !void {
    try json.array();
    for (functions) |function| {
        try json.object();
        try json.keyInt("id", function.id);
        try json.keyString("name", function.name);
        try json.keyString("return", function.return_type);
        try json.keyBool("variadic", function.variadic);
        try availabilityJson(json, function.availability);
        try json.key("parameters");
        try json.array();
        for (function.parameters) |parameter| {
            try json.object();
            try json.keyString("name", parameter.name);
            try json.keyString("type", parameter.type_name);
            try json.endObject();
        }
        try json.endArray();
        try json.endObject();
    }
    try json.endArray();
}

fn layoutsJson(json: *support.Json, layouts: []const Layout) !void {
    try json.array();
    for (layouts) |layout| {
        try json.object();
        try json.keyInt("id", layout.id);
        try json.keyString("name", layout.name);
        try json.keyBool("union", layout.is_union);
        try json.keyInt("size", layout.size);
        try json.keyInt("alignment", layout.alignment);
        try availabilityJson(json, layout.availability);
        try json.key("fields");
        try json.array();
        for (layout.fields) |field| {
            try json.object();
            try json.keyString("name", field.name);
            try json.keyString("type", field.type_name);
            try json.keyInt("offset", field.offset);
            try json.keyInt("size", field.size);
            try json.keyInt("bit_offset", field.bit_offset);
            try json.keyInt("bit_width", field.bit_width);
            try json.endObject();
        }
        try json.endArray();
        try json.endObject();
    }
    try json.endArray();
}

fn enumsJson(json: *support.Json, enumerations: []const Enumeration) !void {
    try json.array();
    for (enumerations) |enumeration| {
        try json.object();
        try json.keyInt("id", enumeration.id);
        try json.keyString("name", enumeration.name);
        try json.key("members");
        try json.array();
        for (enumeration.members) |member| {
            try json.object();
            try json.keyString("name", member.name);
            try json.keyInt("value", member.value);
            try json.endObject();
        }
        try json.endArray();
        try json.endObject();
    }
    try json.endArray();
}

fn constantsJson(json: *support.Json, constants: []const Constant) !void {
    try json.array();
    for (constants) |constant| {
        try json.object();
        try json.keyInt("id", constant.id);
        try json.keyString("name", constant.name);
        try json.keyInt("value", constant.value);
        try json.endObject();
    }
    try json.endArray();
}

fn unsupportedJson(json: *support.Json, entries: []const Unsupported) !void {
    try json.array();
    for (entries) |entry| {
        try json.object();
        try json.keyString("kind", @tagName(entry.kind));
        try json.keyString("name", entry.name);
        try json.keyString("reason", entry.reason);
        try json.endObject();
    }
    try json.endArray();
}

fn availabilityZig(out: *support.Text, allocator: std.mem.Allocator, availability: Availability) !void {
    switch (availability) {
        .available => try out.raw(allocator, ".{ .available = true }"),
        .unsupported => |reason| {
            try out.raw(allocator, ".{ .available = false, .reason = ");
            try out.quoted(allocator, reason);
            try out.raw(allocator, " }");
        },
    }
}

pub fn renderZig(allocator: std.mem.Allocator, doc: Document, sections: []const []const u8) ![]const u8 {
    var out: support.Text = .{};
    try out.raw(allocator, "const descriptor = @import(\"descriptor\");\n\npub const library: descriptor.Library = .{\n");
    try out.add(allocator, "    .id = {d},\n    .name = ", .{doc.meta.id});
    try out.quoted(allocator, doc.meta.name);
    try out.raw(allocator, ",\n    .provider = ");
    try out.quoted(allocator, doc.meta.provider);
    try out.raw(allocator, ",\n    .target = ");
    try out.quoted(allocator, doc.meta.target);
    try out.raw(allocator, ",\n    .source = ");
    try out.quoted(allocator, doc.meta.source);
    try out.raw(allocator, ",\n    .revision = ");
    try out.quoted(allocator, doc.meta.revision);
    try out.raw(allocator, ",\n    .functions = &.{\n");
    for (doc.functions) |function| {
        try out.add(allocator, "        .{{ .id = {d}, .name = ", .{function.id});
        try out.quoted(allocator, function.name);
        try out.raw(allocator, ", .return_type = ");
        try out.quoted(allocator, function.return_type);
        try out.raw(allocator, ", .parameters = &.{");
        for (function.parameters) |parameter| {
            try out.raw(allocator, " .{ .name = ");
            try out.quoted(allocator, parameter.name);
            try out.raw(allocator, ", .type_name = ");
            try out.quoted(allocator, parameter.type_name);
            try out.raw(allocator, " },");
        }
        try out.add(allocator, " }}, .variadic = {}, .availability = ", .{function.variadic});
        try availabilityZig(&out, allocator, function.availability);
        try out.raw(allocator, " },\n");
    }
    try out.raw(allocator, "    },\n    .layouts = &.{\n");
    for (doc.layouts) |layout| {
        try out.add(allocator, "        .{{ .id = {d}, .name = ", .{layout.id});
        try out.quoted(allocator, layout.name);
        try out.add(allocator, ",\n            .size = {d}, .alignment = {d}, .fields = &.{{\n", .{ layout.size, layout.alignment });
        for (layout.fields) |field| {
            try out.raw(allocator, "                .{ .name = ");
            try out.quoted(allocator, field.name);
            try out.raw(allocator, ", .type_name = ");
            try out.quoted(allocator, field.type_name);
            try out.add(allocator, " , .offset = {d}, .size = {d}, .bit_offset = {d}, .bit_width = {d} }},\n", .{ field.offset, field.size, field.bit_offset, field.bit_width });
        }
        try out.raw(allocator, "            },\n            .availability = ");
        try availabilityZig(&out, allocator, layout.availability);
        try out.raw(allocator, " },\n");
    }
    try out.raw(allocator, "    },\n    .enumerations = &.{\n");
    for (doc.enumerations) |enumeration| {
        try out.add(allocator, "        .{{ .id = {d}, .name = ", .{enumeration.id});
        try out.quoted(allocator, enumeration.name);
        try out.raw(allocator, ", .members = &.{\n");
        for (enumeration.members) |member| {
            try out.raw(allocator, "            .{ .name = ");
            try out.quoted(allocator, member.name);
            try out.add(allocator, " , .value = {d} }},\n", .{member.value});
        }
        try out.raw(allocator, "        } },\n");
    }
    try out.raw(allocator, "    },\n    .constants = &.{\n");
    for (doc.constants) |constant| {
        try out.add(allocator, "        .{{ .id = {d}, .name = ", .{constant.id});
        try out.quoted(allocator, constant.name);
        try out.add(allocator, " , .value = {d} }},\n", .{constant.value});
    }
    try out.raw(allocator, "    },\n    .unsupported = &.{\n");
    for (doc.unsupported) |entry| {
        try out.add(allocator, "        .{{ .kind = .{s}, .name = ", .{@tagName(entry.kind)});
        try out.quoted(allocator, entry.name);
        try out.raw(allocator, ", .reason = ");
        try out.quoted(allocator, entry.reason);
        try out.raw(allocator, " },\n");
    }
    try out.raw(allocator, "    },\n    .sections = .{\n        .summary = ");
    try out.quoted(allocator, sections[0]);
    try out.raw(allocator, ",\n        .functions = ");
    try out.quoted(allocator, sections[1]);
    try out.raw(allocator, ",\n        .layouts = ");
    try out.quoted(allocator, sections[2]);
    try out.raw(allocator, ",\n        .enumerations = ");
    try out.quoted(allocator, sections[3]);
    try out.raw(allocator, ",\n        .constants = ");
    try out.quoted(allocator, sections[4]);
    try out.raw(allocator, ",\n        .unsupported = ");
    try out.quoted(allocator, sections[5]);
    try out.raw(allocator, ",\n    },\n};\n");
    return out.done();
}

pub fn renderSections(allocator: std.mem.Allocator, doc: Document) ![6][]const u8 {
    var sections: [6][]const u8 = undefined;
    var text: support.Text = .{};
    var json: support.Json = .{ .out = &text, .allocator = allocator };
    try summary(&json, doc);
    sections[0] = text.done();
    text = .{};
    json = .{ .out = &text, .allocator = allocator };
    try functionsJson(&json, doc.functions);
    sections[1] = text.done();
    text = .{};
    json = .{ .out = &text, .allocator = allocator };
    try layoutsJson(&json, doc.layouts);
    sections[2] = text.done();
    text = .{};
    json = .{ .out = &text, .allocator = allocator };
    try enumsJson(&json, doc.enumerations);
    sections[3] = text.done();
    text = .{};
    json = .{ .out = &text, .allocator = allocator };
    try constantsJson(&json, doc.constants);
    sections[4] = text.done();
    text = .{};
    json = .{ .out = &text, .allocator = allocator };
    try unsupportedJson(&json, doc.unsupported);
    sections[5] = text.done();
    return sections;
}

pub fn renderAdapter(allocator: std.mem.Allocator, doc: Document, adapter: Adapter) ![]const u8 {
    switch (adapter) {
        .none => return "",
        .single => |single| {
            var out: support.Text = .{};
            try out.raw(allocator, "const adapter = @import(\"adapter\");\nconst c = @import(\"");
            try out.raw(allocator, single.translated_import);
            try out.raw(allocator, "\");\n\n");
            try adapterTable(&out, allocator, doc, adapter);
            return out.done();
        },
        .merged => |merged| {
            var out: support.Text = .{};
            var modules: std.ArrayList([]const u8) = .empty;
            for (merged.imports) |entry| {
                if (!support.containsString(modules.items, entry.module)) try modules.append(allocator, entry.module);
            }
            try out.raw(allocator, "const adapter = @import(\"adapter\");\n");
            for (modules.items, 0..) |module, index| {
                try out.add(allocator, "const m{d} = @import(\"", .{index});
                try out.raw(allocator, module);
                try out.raw(allocator, "\");\n");
            }
            try out.raw(allocator, "\n");
            try adapterTable(&out, allocator, doc, adapter);
            return out.done();
        },
    }
}

fn adapterTable(out: *support.Text, allocator: std.mem.Allocator, doc: Document, adapter: Adapter) !void {
    try out.add(allocator, "pub const table: adapter.Table = blk: {{\n    @setEvalBranchQuota(20000000);\n    break :blk .{{\n    .provider = ", .{});
    try out.quoted(allocator, doc.meta.provider);
    try out.add(allocator, ",\n    .library_id = {d},\n    .entries = &.{{\n", .{doc.meta.id});
    var entry_id: u32 = 0;
    for (doc.functions) |function| {
        entry_id += 1;
        switch (function.availability) {
            .unsupported => continue,
            .available => {},
        }
        var symbol: []const u8 = undefined;
        var module_ref: []const u8 = "c";
        switch (adapter) {
            .none => unreachable,
            .single => |single| {
                symbol = if (single.symbol_prefix.len != 0)
                    try allocator.print("{s}{s}", .{ single.symbol_prefix, function.name })
                else
                    function.name;
            },
            .merged => |merged| {
                const entry = headerImportOf(merged.imports, function.origin_header) orelse continue;
                symbol = if (entry.prefix.len != 0) try allocator.print("{s}{s}", .{ entry.prefix, function.name }) else function.name;
                var module_index: usize = 0;
                for (merged.imports, 0..) |candidate, index| {
                    if (std.mem.eql(u8, candidate.module, entry.module)) module_index = index;
                }
                module_ref = try allocator.print("m{d}", .{module_index});
            },
        }
        try out.add(allocator, "        .{{ .id = {d}, .invoke = adapter.make({s}, ", .{ entry_id, module_ref });
        try out.quoted(allocator, symbol);
        try out.raw(allocator, ") },\n");
    }
    try out.raw(allocator, "    },\n    };\n};\n");
}

pub fn headerImportOf(imports: []const HeaderImport, header: []const u8) ?HeaderImport {
    for (imports) |entry| {
        if (std.mem.eql(u8, entry.header, header)) return entry;
    }
    return null;
}

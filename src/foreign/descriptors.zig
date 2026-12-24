const std = @import("std");

const adapter = @import("adapter");
const descriptor = @import("descriptor");
const generated_adapters = @import("foreign_adapters");
const generated = @import("foreign_descriptors");

pub const Function = descriptor.Function;
pub const Layout = descriptor.Layout;
pub const Library = descriptor.Library;
pub const table = generated.table;

pub const descriptor_version: u32 = 1;

pub const query_libraries: u32 = 0;
pub const query_functions: u32 = 1;
pub const query_layouts: u32 = 2;
pub const query_enumerations: u32 = 3;
pub const query_constants: u32 = 4;
pub const query_unsupported: u32 = 5;
pub const query_kind_count: u32 = 6;

pub const known_library_ids = [_]u32{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };

pub fn isKnownLibrary(id: u32) bool {
    for (known_library_ids) |known| {
        if (known == id) return true;
    }
    return false;
}

pub fn findLibrary(id: u32) ?*const Library {
    for (table.libraries) |*library| {
        if (library.id == id) return library;
    }
    return null;
}

pub fn findFunction(library: *const Library, id: u32) ?*const Function {
    for (library.functions) |*function| {
        if (function.id == id) return function;
    }
    return null;
}

pub fn findLayout(library: *const Library, id: u32) ?*const Layout {
    for (library.layouts) |*layout| {
        if (layout.id == id) return layout;
    }
    return null;
}

pub fn findAdapter(provider: []const u8, library_id: u32, function_id: u32) ?*const adapter.Entry {
    for (generated_adapters.tables) |*entry_table| {
        if (!std.mem.eql(u8, entry_table.provider, provider)) continue;
        if (entry_table.library_id != library_id) continue;
        for (entry_table.entries) |*entry| {
            if (entry.id == function_id) return entry;
        }
        return null;
    }
    return null;
}

pub fn section(library: *const Library, kind: u32) ?[]const u8 {
    return switch (kind) {
        query_functions => library.sections.functions,
        query_layouts => library.sections.layouts,
        query_enumerations => library.sections.enumerations,
        query_constants => library.sections.constants,
        query_unsupported => library.sections.unsupported,
        else => null,
    };
}

pub const library_count: u32 = @intCast(table.libraries.len);

const vendor_bit: u32 = @as(u32, 1) << 2;
const system_bit: u32 = @as(u32, 1) << 3;

pub const provider_mask: u32 = blk: {
    var mask: u32 = 0;
    for (table.libraries) |library| {
        if (std.mem.eql(u8, library.provider, "vendor")) mask |= vendor_bit;
        if (std.mem.eql(u8, library.provider, "system")) mask |= system_bit;
    }
    break :blk mask;
};

comptime {
    for (table.libraries) |library| {
        if (!isKnownLibrary(library.id)) @compileError("a generated foreign library id is outside the frozen library ids.");
    }
}

pub fn libraryListLength() usize {
    var total: usize = 2;
    var first = true;
    for (table.libraries) |library| {
        if (!first) total += 1;
        first = false;
        total += library.sections.summary.len;
    }
    return total;
}

pub fn writeLibraryList(output: []u8) void {
    std.debug.assert(output.len == libraryListLength());
    var position: usize = 0;
    output[position] = '[';
    position += 1;
    var first = true;
    for (table.libraries) |library| {
        if (!first) {
            output[position] = ',';
            position += 1;
        }
        first = false;
        @memcpy(output[position..][0..library.sections.summary.len], library.sections.summary);
        position += library.sections.summary.len;
    }
    output[position] = ']';
}

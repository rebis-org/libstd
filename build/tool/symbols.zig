const std = @import("std");

const run = @import("run.zig");

pub const Format = enum { macho, elf, coff };

pub const Kind = enum { static, shared };

pub const abi_exports = [_][]const u8{
    "stdk_version",
    "stdk_catalog",
    "stdk_probe",
    "stdk_open",
    "stdk_advance",
    "stdk_control",
    "stdk_failure",
    "stdk_entry",
    "stdk_foreign",
};

pub const exports = abi_exports;

comptime {
    @setEvalBranchQuota(100_000);
    if (abi_exports.len != 9) @compileError("the ABI surface fixes nine exports.");
    for (abi_exports, 0..) |name, index_value| {
        for (abi_exports[index_value + 1 ..]) |other| {
            if (std.mem.eql(u8, name, other)) @compileError("the ABI export list has a duplicate name.");
        }
    }
}

pub fn formatFor(form_id: []const u8) Format {
    if (std.mem.startsWith(u8, form_id, "windows.")) return .coff;
    if (std.mem.startsWith(u8, form_id, "macos.") or std.mem.startsWith(u8, form_id, "darwin.")) return .macho;
    return .elf;
}

pub fn names(format: Format) []const []const u8 {
    _ = format;
    return &exports;
}

fn demangle(format: Format, name: []const u8) []const u8 {
    if (format == .macho and std.mem.startsWith(u8, name, "_")) return name[1..];
    if (format == .coff and std.mem.startsWith(u8, name, "_stdk")) return name[1..];
    return name;
}

fn isExport(name: []const u8) bool {
    for (exports) |expected| if (std.mem.eql(u8, expected, name)) return true;
    return false;
}

fn hasPrefix(name: []const u8, prefixes: []const []const u8) bool {
    for (prefixes) |prefix| if (std.mem.startsWith(u8, name, prefix)) return true;
    return false;
}

fn readLe(comptime T: type, bytes: []const u8, at: usize) ?T {
    if (at + @sizeOf(T) > bytes.len) return null;
    return std.mem.readInt(T, bytes[at..][0..@sizeOf(T)], .little);
}

fn readBe(comptime T: type, bytes: []const u8, at: usize) ?T {
    if (at + @sizeOf(T) > bytes.len) return null;
    return std.mem.readInt(T, bytes[at..][0..@sizeOf(T)], .big);
}

fn findString(table: []const u8, at: usize) ?[]const u8 {
    if (at >= table.len) return null;
    const end = std.mem.findScalarPos(u8, table, at, 0) orelse return null;
    return table[at..end];
}

pub const Symbol = struct {
    name: []const u8,
    kind: u8,
};

const Names = struct {
    list: std.ArrayList([]const u8) = .empty,

    fn add(self: *Names, allocator: std.mem.Allocator, name: []const u8) !void {
        for (self.list.items) |known| if (std.mem.eql(u8, known, name)) return;
        try self.list.append(allocator, try allocator.dupe(u8, name));
    }
};

const Symbols = struct {
    list: std.ArrayList(Symbol) = .empty,

    fn add(self: *Symbols, allocator: std.mem.Allocator, name: []const u8, kind: u8) !void {
        for (self.list.items) |known| if (std.mem.eql(u8, known.name, name)) return;
        try self.list.append(allocator, .{ .name = try allocator.dupe(u8, name), .kind = kind });
    }
};

pub fn assertSharedNames(format: Format, found: []const Symbol, subject: []const u8) !void {
    return assertSharedNamesAllowing(format, found, subject, &.{});
}

pub fn toolchainExports(format: Format) []const []const u8 {
    return switch (format) {
        .coff => &.{ "_DllMainCRTStartup", "__DllMainCRTStartup", "__xl_", "_tls_" },
        else => &.{},
    };
}

pub fn assertSharedNamesAllowing(format: Format, found: []const Symbol, subject: []const u8, extra_prefixes: []const []const u8) !void {
    var seen: [exports.len]bool = @splat(false);
    for (found) |symbol| {
        const name = demangle(format, symbol.name);
        if (std.mem.find(u8, name, "stdk_vendor_") != null) {
            std.debug.print("private vendor symbol leaked from {s}: {s}.\n", .{ subject, symbol.name });
            return error.PrivateSymbolLeak;
        }
        if (symbol.kind != 'T' and symbol.kind != 't') continue;
        var matched = false;
        for (exports, 0..) |expected, index| {
            if (std.mem.eql(u8, expected, name)) {
                seen[index] = true;
                matched = true;
                break;
            }
        }
        if (matched) continue;
        for (extra_prefixes) |prefix| {
            if (std.mem.startsWith(u8, name, prefix)) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            std.debug.print("unexpected export from {s}: {s}.\n", .{ subject, symbol.name });
            return error.UnexpectedExport;
        }
    }
    for (seen) |present| {
        if (!present) {
            std.debug.print("missing export from {s}: the frozen {d} exports are not all present.\n", .{ subject, exports.len });
            return error.MissingExport;
        }
    }
}

pub fn assertNoForeignNames(format: Format, found: []const Symbol, vendor: []const []const u8, subject: []const u8) !void {
    for (found) |symbol| {
        if (symbol.kind == 'T' or symbol.kind == 't') continue;
        const name = demangle(format, symbol.name);
        for (vendor) |expected| {
            if (!std.mem.eql(u8, expected, name)) continue;
            std.debug.print("vendor symbol leaked from {s}: {s}.\n", .{ subject, symbol.name });
            return error.ForeignSymbolLeak;
        }
    }
}

pub fn requirePrefixes(format: Format, names_list: []const []const u8, prefixes: []const []const u8, subject: []const u8) !void {
    for (prefixes) |prefix| {
        var found = false;
        for (names_list) |raw| {
            if (std.mem.startsWith(u8, demangle(format, raw), prefix)) {
                found = true;
                break;
            }
        }
        if (!found) {
            std.debug.print("static archive {s} lacks the {s} closure.\n", .{ subject, prefix });
            return error.MissingPrivateClosure;
        }
    }
}

fn isToolchainSymbol(name: []const u8) bool {
    const prefixes = [_][]const u8{ "__xmm@", "__ymm@", "__zmm@", "__real@", ".refptr.", "DW.ref.", "CPU_IsSupported_" };
    for (prefixes) |prefix| if (std.mem.startsWith(u8, name, prefix)) return true;
    return false;
}

fn emutlsSuffix(name: []const u8) ?[]const u8 {
    for ([_][]const u8{ "__emutls_v.", "__emutls_t." }) |prefix| {
        if (std.mem.startsWith(u8, name, prefix)) return name[prefix.len..];
    }
    return null;
}

fn containsName(manifest: []const []const u8, name: []const u8) bool {
    for (manifest) |candidate| {
        if (std.mem.eql(u8, candidate, name)) return true;
    }
    return false;
}

fn coffBareName(format: Format, name: []const u8) []const u8 {
    if (format != .coff) return name;
    if (name.len > 1 and name[0] == '_') return name[1..];
    return name;
}

fn containsCxxName(format: Format, manifest: []const []const u8, name: []const u8) bool {
    return containsName(manifest, name) or containsName(manifest, coffBareName(format, name));
}

fn isCxxName(format: Format, name: []const u8) bool {
    return std.mem.startsWith(u8, name, "_Z") or
        std.mem.startsWith(u8, coffBareName(format, name), "_Z");
}

pub fn assertStaticNames(format: Format, names_list: []const []const u8, prefixes: []const []const u8, subject: []const u8, cxx_manifest: []const []const u8) !void {
    var seen: [exports.len]bool = @splat(false);
    var closure_seen = false;
    for (names_list) |raw| {
        const name = demangle(format, raw);
        if (isToolchainSymbol(name) or isToolchainSymbol(coffBareName(format, name))) continue;
        if (emutlsSuffix(name)) |suffix| {
            if (isExport(suffix) or hasPrefix(suffix, prefixes)) {
                closure_seen = true;
                continue;
            }
        }
        if (isExport(name)) {
            for (exports, 0..) |expected, index| {
                if (std.mem.eql(u8, expected, name)) seen[index] = true;
            }
            continue;
        }
        if (hasPrefix(name, prefixes)) {
            closure_seen = true;
            continue;
        }
        if (containsCxxName(format, cxx_manifest, name)) {
            closure_seen = true;
            continue;
        }
        if (isCxxName(format, name)) {
            closure_seen = true;
            continue;
        }
        std.debug.print("unexpected defined symbol in static archive {s}: {s}.\n", .{ subject, raw });
        return error.UnexpectedDefinedSymbol;
    }
    for (seen) |present| {
        if (!present) {
            std.debug.print("static archive {s} lacks the frozen export set.\n", .{subject});
            return error.MissingExport;
        }
    }
    if (prefixes.len != 0 and !closure_seen) {
        std.debug.print("static archive {s} embeds no demanded private closure.\n", .{subject});
        return error.MissingPrivateClosure;
    }
}

pub fn sharedNames(init: std.process.Init, allocator: std.mem.Allocator, format: Format, path: []const u8) ![]const Symbol {
    if (format == .coff) {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, path, allocator, .limited(1 << 29));
        defer allocator.free(bytes);
        const exported = try peExports(allocator, bytes);
        var converted: Symbols = .{};
        for (exported) |name| try converted.add(allocator, name, 'T');
        return converted.list.toOwnedSlice(allocator);
    }
    const stdout = try run.output(init, &.{ "nm", "-g", "--defined-only", path });
    defer std.heap.page_allocator.free(stdout);
    var found: Symbols = .{};
    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |line| {
        var tokens: [8][]const u8 = undefined;
        var count: usize = 0;
        var iterator = std.mem.tokenizeAny(u8, line, " \t\r");
        while (iterator.next()) |token| {
            if (count == tokens.len) break;
            tokens[count] = token;
            count += 1;
        }
        if (count < 3) continue;
        const name = tokens[count - 1];
        if (!isIdentifier(name)) continue;
        try found.add(allocator, name, tokens[count - 2][0]);
    }
    return found.list.toOwnedSlice(allocator);
}

fn isIdentifier(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name, 0..) |character, index| {
        const valid = character == '_' or std.ascii.isAlphanumeric(character);
        if (!valid) return false;
        if (index == 0 and std.ascii.isDigit(character)) return false;
    }
    return true;
}

pub fn machoArchs(allocator: std.mem.Allocator, bytes: []const u8) ![]u32 {
    var list: std.ArrayList(u32) = .empty;
    if (bytes.len >= 8 and std.mem.eql(u8, bytes[0..4], "\xca\xfe\xba\xbe")) {
        const fat_count = readBe(u32, bytes, 4) orelse return error.InvalidMachO;
        var index: usize = 0;
        while (index < fat_count) : (index += 1) {
            const arch = readBe(u32, bytes, 8 + index * 20) orelse return error.InvalidMachO;
            try list.append(allocator, arch);
        }
        return list.toOwnedSlice(allocator);
    }
    if (bytes.len >= 8 and std.mem.eql(u8, bytes[0..4], "\xca\xfe\xba\xbf")) {
        const fat_count = readBe(u32, bytes, 4) orelse return error.InvalidMachO;
        var index: usize = 0;
        while (index < fat_count) : (index += 1) {
            const arch = readBe(u32, bytes, 8 + index * 32) orelse return error.InvalidMachO;
            try list.append(allocator, arch);
        }
        return list.toOwnedSlice(allocator);
    }
    const cputype = readLe(u32, bytes, 4) orelse return error.InvalidMachO;
    try list.append(allocator, cputype);
    return list.toOwnedSlice(allocator);
}

pub fn elfMachineOf(bytes: []const u8) ?u16 {
    if (bytes.len < 20 or !std.mem.eql(u8, bytes[0..4], "\x7fELF")) return null;
    return readOrdered(u16, bytes, 18, elfEndian(bytes));
}

fn elfEndian(bytes: []const u8) std.lang.Endian {
    return if (bytes.len > 5 and bytes[5] == 2) .big else .little;
}

fn readOrdered(comptime T: type, bytes: []const u8, at: usize, endian: std.lang.Endian) ?T {
    if (at + @sizeOf(T) > bytes.len) return null;
    return std.mem.readInt(T, bytes[at..][0..@sizeOf(T)], endian);
}

pub fn staticMachine(format: Format, bytes: []const u8) !u32 {
    if (!std.mem.startsWith(u8, bytes, "!<arch>\n")) return error.InvalidArchive;
    var offset: usize = 8;
    while (offset + 60 <= bytes.len) {
        const header = bytes[offset .. offset + 60];
        const size = std.fmt.parseInt(usize, std.mem.trim(u8, header[48..58], " "), 10) catch return error.InvalidArchive;
        const data_at = offset + 60;
        if (data_at + size > bytes.len) return error.InvalidArchive;
        var data = bytes[data_at .. data_at + size];
        var name = std.mem.trimEnd(u8, header[0..16], " ");
        if (std.mem.startsWith(u8, name, "#1/")) {
            const prefix = std.fmt.parseInt(usize, name[3..], 10) catch return error.InvalidArchive;
            if (prefix > data.len) return error.InvalidArchive;
            name = data[0..prefix];
            data = data[prefix..];
        }
        if (!std.mem.eql(u8, name, "/") and !std.mem.eql(u8, name, "//") and !std.mem.startsWith(u8, name, "__.SYMDEF")) {
            switch (format) {
                .elf => if (elfMachineOf(data)) |machine| return machine,
                .macho => if (readLe(u32, data, 0)) |magic| {
                    if (magic == 0xfeedfacf or magic == 0xfeedface) {
                        return readLe(u32, data, 4) orelse return error.InvalidMachO;
                    }
                },
                .coff => if (coffPointer(data) != null) return readLe(u16, data, 0) orelse error.InvalidCoff,
            }
        }
        offset = data_at + size + (size & 1);
    }
    return error.InvalidArchive;
}

fn coffPointer(data: []const u8) ?usize {
    if (data.len < 20) return null;
    const pointer = readLe(u32, data, 8) orelse return null;
    const count = readLe(u32, data, 12) orelse return null;
    if (pointer == 0 or count == 0) return null;
    if (pointer + count * 18 > data.len) return null;
    return pointer;
}

pub fn staticNames(init: std.process.Init, allocator: std.mem.Allocator, format: Format, path: []const u8) ![][]const u8 {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, path, allocator, .limited(1 << 29));
    defer allocator.free(bytes);
    if (!std.mem.startsWith(u8, bytes, "!<arch>\n")) return error.InvalidArchive;
    var names_list: Names = .{};
    var offset: usize = 8;
    while (offset + 60 <= bytes.len) {
        const header = bytes[offset .. offset + 60];
        const size = std.fmt.parseInt(usize, std.mem.trim(u8, header[48..58], " "), 10) catch return error.InvalidArchive;
        const data_at = offset + 60;
        if (data_at + size > bytes.len) return error.InvalidArchive;
        var data = bytes[data_at .. data_at + size];
        var name = std.mem.trimEnd(u8, header[0..16], " ");
        if (std.mem.startsWith(u8, name, "#1/")) {
            const prefix = std.fmt.parseInt(usize, name[3..], 10) catch return error.InvalidArchive;
            if (prefix > data.len) return error.InvalidArchive;
            name = data[0..prefix];
            data = data[prefix..];
        }
        if (!std.mem.eql(u8, name, "/") and !std.mem.eql(u8, name, "//") and !std.mem.startsWith(u8, name, "__.SYMDEF")) {
            switch (format) {
                .elf => try elfObjectSymbols(allocator, &names_list, data),
                .macho => try machoObjectSymbols(allocator, &names_list, data),
                .coff => try coffObjectSymbols(allocator, &names_list, data),
            }
        }
        offset = data_at + size + (size & 1);
    }
    return names_list.list.toOwnedSlice(allocator);
}

fn elfObjectSymbols(allocator: std.mem.Allocator, names_list: *Names, object: []const u8) !void {
    if (object.len < 52 or !std.mem.eql(u8, object[0..4], "\x7fELF")) return;
    switch (object[4]) {
        1 => try elfSymbols(allocator, names_list, object, 32),
        2 => try elfSymbols(allocator, names_list, object, 64),
        else => return,
    }
}

fn elfSymbols(allocator: std.mem.Allocator, names_list: *Names, object: []const u8, comptime bits: u8) !void {
    const Word = if (bits == 64) u64 else u32;
    const endian = elfEndian(object);
    const section_offset_at: usize = if (bits == 64) 40 else 32;
    const section_size_at: usize = if (bits == 64) 58 else 46;
    const section_count_at: usize = if (bits == 64) 60 else 48;
    const section_offset = readOrdered(Word, object, section_offset_at, endian) orelse return;
    const section_size = readOrdered(u16, object, section_size_at, endian) orelse return;
    const section_count = readOrdered(u16, object, section_count_at, endian) orelse return;
    var index: usize = 0;
    while (index < section_count) : (index += 1) {
        const at: usize = @intCast(section_offset + index * section_size);
        const kind = readOrdered(u32, object, at + 4, endian) orelse return;
        if (kind != 2) continue;
        const offset = readOrdered(Word, object, at + (if (bits == 64) @as(usize, 24) else 16), endian) orelse return;
        const size = readOrdered(Word, object, at + (if (bits == 64) @as(usize, 32) else 20), endian) orelse return;
        const link = readOrdered(u32, object, at + (if (bits == 64) @as(usize, 40) else 24), endian) orelse return;
        const entry_size = readOrdered(Word, object, at + (if (bits == 64) @as(usize, 56) else 36), endian) orelse return;
        const strings_at: usize = @intCast(section_offset + link * section_size);
        const strings_offset = readOrdered(Word, object, strings_at + (if (bits == 64) @as(usize, 24) else 16), endian) orelse return;
        const strings_size = readOrdered(Word, object, strings_at + (if (bits == 64) @as(usize, 32) else 20), endian) orelse return;
        if (strings_offset + strings_size > object.len) return;
        const strings = object[@intCast(strings_offset)..@intCast(strings_offset + strings_size)];
        const info_at: usize = if (bits == 64) 4 else 12;
        const section_at: usize = if (bits == 64) 6 else 14;
        var symbol_at: usize = @intCast(offset);
        const end: usize = @intCast(offset + size);
        while (symbol_at + entry_size <= end) : (symbol_at += @intCast(entry_size)) {
            const name_at = readOrdered(u32, object, symbol_at, endian) orelse return;
            const info = readOrdered(u8, object, symbol_at + info_at, endian) orelse return;
            const section = readOrdered(u16, object, symbol_at + section_at, endian) orelse return;
            const binding = info >> 4;
            if (section == 0) continue;
            if (binding != 1 and binding != 2 and binding != 10) continue;
            if (findString(strings, name_at)) |name| if (name.len != 0) try names_list.add(allocator, name);
        }
    }
}

fn machoObjectSymbols(allocator: std.mem.Allocator, names_list: *Names, object: []const u8) !void {
    const magic = readLe(u32, object, 0) orelse return;
    if (magic != 0xfeedfacf) return;
    const command_count = readLe(u32, object, 16) orelse return;
    var at: usize = 32;
    var index: usize = 0;
    while (index < command_count) : (index += 1) {
        const command = readLe(u32, object, at) orelse return;
        const size = readLe(u32, object, at + 4) orelse return;
        if (size < 8) return;
        if (command == 2) {
            const symbol_offset = readLe(u32, object, at + 8) orelse return;
            const symbol_count = readLe(u32, object, at + 12) orelse return;
            const strings_offset = readLe(u32, object, at + 16) orelse return;
            const strings_size = readLe(u32, object, at + 20) orelse return;
            if (strings_offset + strings_size > object.len) return;
            const strings = object[strings_offset..][0..strings_size];
            var symbol_index: usize = 0;
            while (symbol_index < symbol_count) : (symbol_index += 1) {
                const symbol_at = symbol_offset + symbol_index * 16;
                const name_at = readLe(u32, object, symbol_at) orelse return;
                const kind = readLe(u8, object, symbol_at + 4) orelse return;
                if (kind & 0x01 == 0) continue;
                if (kind & 0x0e == 0) continue;
                if (findString(strings, name_at)) |name| if (name.len != 0) try names_list.add(allocator, name);
            }
        }
        at += size;
    }
}

fn coffObjectSymbols(allocator: std.mem.Allocator, names_list: *Names, object: []const u8) !void {
    const pointer = coffPointer(object) orelse return;
    const count = readLe(u32, object, 12) orelse return;
    const string_table_at = pointer + count * 18;
    var index: usize = 0;
    while (index < count) : (index += 1) {
        const at = pointer + index * 18;
        const storage = readLe(u8, object, at + 16) orelse return;
        const sections = readLe(i16, object, at + 12) orelse return;
        const aux = readLe(u8, object, at + 17) orelse return;
        index += aux;
        if (storage != 2 or sections <= 0) continue;
        const short_name = object[at .. at + 8];
        const name: ?[]const u8 = if (readLe(u32, short_name, 0)) |zero| blk: {
            if (zero != 0) break :blk null;
            const offset = readLe(u32, short_name, 4) orelse break :blk null;
            if (string_table_at + offset >= object.len) break :blk null;
            break :blk findString(object, string_table_at + offset);
        } else null;
        if (name) |resolved| if (resolved.len != 0) try names_list.add(allocator, resolved);
    }
}

pub fn peExports(allocator: std.mem.Allocator, bytes: []const u8) ![][]const u8 {
    var names_list: Names = .{};
    if (bytes.len < 0x40 or !std.mem.eql(u8, bytes[0..2], "MZ")) return error.InvalidPe;
    const header_at = readLe(u32, bytes, 0x3c) orelse return error.InvalidPe;
    if (header_at + 24 > bytes.len or !std.mem.eql(u8, bytes[header_at..][0..4], "PE\x00\x00")) return error.InvalidPe;
    const section_count = readLe(u16, bytes, header_at + 6) orelse return error.InvalidPe;
    const optional_size = readLe(u16, bytes, header_at + 20) orelse return error.InvalidPe;
    const optional_at = header_at + 24;
    const magic = readLe(u16, bytes, optional_at) orelse return error.InvalidPe;
    const directories_at = optional_at + if (magic == 0x20b) @as(usize, 112) else 96;
    const export_rva = readLe(u32, bytes, directories_at) orelse return error.InvalidPe;
    if (export_rva == 0) return error.InvalidPe;
    const section_table = optional_at + optional_size;
    const export_at = rvaToOffset(bytes, section_table, section_count, export_rva) orelse return error.InvalidPe;
    const name_count = readLe(u32, bytes, export_at + 24) orelse return error.InvalidPe;
    const names_rva = readLe(u32, bytes, export_at + 32) orelse return error.InvalidPe;
    const names_at = rvaToOffset(bytes, section_table, section_count, names_rva) orelse return error.InvalidPe;
    var index: usize = 0;
    while (index < name_count) : (index += 1) {
        const name_rva = readLe(u32, bytes, names_at + index * 4) orelse return error.InvalidPe;
        const name_at = rvaToOffset(bytes, section_table, section_count, name_rva) orelse return error.InvalidPe;
        if (findString(bytes, name_at)) |name| try names_list.add(allocator, name);
    }
    return names_list.list.toOwnedSlice(allocator);
}

fn rvaToOffset(bytes: []const u8, section_table: usize, section_count: u16, rva: u32) ?usize {
    var index: usize = 0;
    while (index < section_count) : (index += 1) {
        const at = section_table + index * 40;
        const virtual_size = readLe(u32, bytes, at + 8) orelse return null;
        const virtual_address = readLe(u32, bytes, at + 12) orelse return null;
        const raw_size = readLe(u32, bytes, at + 16) orelse return null;
        const raw_at = readLe(u32, bytes, at + 20) orelse return null;
        const span = @max(virtual_size, raw_size);
        if (rva >= virtual_address and rva < virtual_address + span) return raw_at + (rva - virtual_address);
    }
    return null;
}

pub fn dependencies(init: std.process.Init, allocator: std.mem.Allocator, format: Format, path: []const u8) ![][]const u8 {
    switch (format) {
        .macho => return machoDependencies(init, allocator, path),
        .elf => {
            const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, path, allocator, .limited(1 << 29));
            defer allocator.free(bytes);
            return elfNeeded(allocator, bytes);
        },
        .coff => {
            const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, path, allocator, .limited(1 << 29));
            defer allocator.free(bytes);
            return peImports(allocator, bytes);
        },
    }
}

fn machoDependencies(init: std.process.Init, allocator: std.mem.Allocator, path: []const u8) ![][]const u8 {
    const stdout = try run.output(init, &.{ "otool", "-L", path });
    defer std.heap.page_allocator.free(stdout);
    var list: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |line| {
        if (line.len == 0 or (line[0] != '\t' and line[0] != ' ')) continue;
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0) continue;
        const end = std.mem.find(u8, trimmed, " (") orelse trimmed.len;
        try list.append(allocator, try allocator.dupe(u8, std.mem.trim(u8, trimmed[0..end], " \t")));
    }
    return list.toOwnedSlice(allocator);
}

fn elfNeeded(allocator: std.mem.Allocator, bytes: []const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    if (bytes.len < 52 or !std.mem.eql(u8, bytes[0..4], "\x7fELF")) return error.InvalidElf;
    const elf_class = bytes[4];
    if (elf_class != 1 and elf_class != 2) return error.InvalidElf;
    const wide = elf_class == 2;
    const endian = elfEndian(bytes);
    const section_offset: u64 = if (wide) readOrdered(u64, bytes, 40, endian) orelse return error.InvalidElf else readOrdered(u32, bytes, 32, endian) orelse return error.InvalidElf;
    const section_size = readOrdered(u16, bytes, if (wide) 58 else 46, endian) orelse return error.InvalidElf;
    const section_count = readOrdered(u16, bytes, if (wide) 60 else 48, endian) orelse return error.InvalidElf;
    const sh_offset_at: usize = if (wide) 24 else 16;
    const sh_size_at: usize = if (wide) 32 else 20;
    const sh_link_at: usize = if (wide) 40 else 24;
    var index: usize = 0;
    while (index < section_count) : (index += 1) {
        const at: usize = @intCast(section_offset + index * section_size);
        const kind = readOrdered(u32, bytes, at + 4, endian) orelse return error.InvalidElf;
        if (kind != 6) continue;
        const offset: u64 = if (wide) readOrdered(u64, bytes, at + sh_offset_at, endian) orelse return error.InvalidElf else readOrdered(u32, bytes, at + sh_offset_at, endian) orelse return error.InvalidElf;
        const size: u64 = if (wide) readOrdered(u64, bytes, at + sh_size_at, endian) orelse return error.InvalidElf else readOrdered(u32, bytes, at + sh_size_at, endian) orelse return error.InvalidElf;
        const link = readOrdered(u32, bytes, at + sh_link_at, endian) orelse return error.InvalidElf;
        const strings_at: usize = @intCast(section_offset + link * section_size);
        const strings_offset: u64 = if (wide) readOrdered(u64, bytes, strings_at + 24, endian) orelse return error.InvalidElf else readOrdered(u32, bytes, strings_at + 16, endian) orelse return error.InvalidElf;
        const strings_size: u64 = if (wide) readOrdered(u64, bytes, strings_at + 32, endian) orelse return error.InvalidElf else readOrdered(u32, bytes, strings_at + 20, endian) orelse return error.InvalidElf;
        if (strings_offset + strings_size > bytes.len) return error.InvalidElf;
        const strings = bytes[@intCast(strings_offset)..@intCast(strings_offset + strings_size)];
        const entry_size: usize = if (wide) 16 else 8;
        var entry_at: usize = @intCast(offset);
        const end: usize = @intCast(offset + size);
        while (entry_at + entry_size <= end and entry_at + entry_size <= bytes.len) : (entry_at += entry_size) {
            const tag: u64 = if (wide) readOrdered(u64, bytes, entry_at, endian) orelse return error.InvalidElf else readOrdered(u32, bytes, entry_at, endian) orelse return error.InvalidElf;
            if (tag == 0) break;
            if (tag != 1) continue;
            const name_at: u32 = if (wide) @truncate(readOrdered(u64, bytes, entry_at + 8, endian) orelse return error.InvalidElf) else readOrdered(u32, bytes, entry_at + 4, endian) orelse return error.InvalidElf;
            if (findString(strings, @intCast(name_at))) |name| try list.append(allocator, try allocator.dupe(u8, name));
        }
        return list.toOwnedSlice(allocator);
    }
    return list.toOwnedSlice(allocator);
}

fn peImports(allocator: std.mem.Allocator, bytes: []const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    if (bytes.len < 0x40 or !std.mem.eql(u8, bytes[0..2], "MZ")) return error.InvalidPe;
    const header_at = readLe(u32, bytes, 0x3c) orelse return error.InvalidPe;
    if (header_at + 24 > bytes.len) return error.InvalidPe;
    const section_count = readLe(u16, bytes, header_at + 6) orelse return error.InvalidPe;
    const optional_size = readLe(u16, bytes, header_at + 20) orelse return error.InvalidPe;
    const optional_at = header_at + 24;
    const magic = readLe(u16, bytes, optional_at) orelse return error.InvalidPe;
    const directories_at = optional_at + if (magic == 0x20b) @as(usize, 112) else 96;
    const import_rva = readLe(u32, bytes, directories_at + 8) orelse return error.InvalidPe;
    if (import_rva == 0) return list.toOwnedSlice(allocator);
    const section_table = optional_at + optional_size;
    var at = rvaToOffset(bytes, section_table, section_count, import_rva) orelse return error.InvalidPe;
    while (at + 20 <= bytes.len) {
        const name_rva = readLe(u32, bytes, at + 12) orelse break;
        if (name_rva == 0) break;
        if (rvaToOffset(bytes, section_table, section_count, name_rva)) |name_at| {
            if (findString(bytes, name_at)) |name| try list.append(allocator, try allocator.dupe(u8, name));
        }
        at += 20;
    }
    return list.toOwnedSlice(allocator);
}

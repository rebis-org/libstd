const std = @import("std");

const support = @import("support.zig");

const Mode = enum { check, deps, manifest };

const Specs = [_]support.Spec{
    .{ .flag = "integration", .field = "integration" },
    .{ .flag = "target", .field = "target" },
    .{ .flag = "header", .field = "headers", .arity = .many },
    .{ .flag = "library", .field = "library" },
    .{ .flag = "provision", .field = "provision" },
    .{ .flag = "bridge", .field = "bridge", .arity = .flag },
    .{ .flag = "binary", .field = "binary" },
    .{ .flag = "symbol", .field = "symbols", .arity = .many },
    .{ .flag = "include", .field = "includes", .arity = .many },
    .{ .flag = "library-dir", .field = "library_dirs", .arity = .many },
    .{ .flag = "required", .field = "required", .arity = .many },
    .{ .flag = "forbid", .field = "forbidden", .arity = .many },
    .{ .flag = "output", .field = "output" },
};

const Args = struct {
    integration: []const u8 = "",
    target: []const u8 = "",
    headers: std.ArrayList([]const u8) = .empty,
    library: []const u8 = "",
    provision: []const u8 = "",
    bridge: bool = false,
    binary: []const u8 = "",
    symbols: std.ArrayList([]const u8) = .empty,
    includes: std.ArrayList([]const u8) = .empty,
    library_dirs: std.ArrayList([]const u8) = .empty,
    required: std.ArrayList([]const u8) = .empty,
    forbidden: std.ArrayList([]const u8) = .empty,
    output: []const u8 = "",
};

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var iterator = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer iterator.deinit();
    for (0..skip) |_| _ = iterator.next();
    const mode_name = iterator.next() orelse return error.missing_mode;
    const mode = std.meta.stringToEnum(Mode, mode_name) orelse return error.unknown_mode;
    const parsed = try support.parse(Args, &Specs, allocator, &iterator);
    switch (mode) {
        .check => try check(init.io, allocator, parsed.args),
        .deps => try deps(init.io, allocator, parsed.args),
        .manifest => try manifest(init.io, allocator, parsed.args),
    }
}

fn check(io: std.Io, allocator: std.mem.Allocator, args: Args) !void {
    if (args.integration.len == 0 or args.headers.items.len == 0 or args.library.len == 0) return error.missing_input;
    if (!args.bridge) {
        for (args.headers.items) |header| {
            if (try findHeader(io, allocator, args, header)) continue;
            std.debug.print("system provider: the {s} header {s} is missing for {s}.\n", .{ args.integration, header, args.target });
            std.debug.print("system provider: {s}.\n", .{args.provision});
            return error.system_header_missing;
        }
    }
    const candidates = try rankedLibraries(io, allocator, args);
    if (candidates.len == 0) {
        std.debug.print("system provider: the {s} library {s} is missing for {s}.\n", .{ args.integration, args.library, args.target });
        std.debug.print("system provider: {s}.\n", .{args.provision});
        return error.system_library_missing;
    }
    var lacking: ?[]const u8 = null;
    var lacking_symbol: []const u8 = "";
    for (candidates) |path| {
        const data = support.readFile(io, allocator, path, 256 << 20) catch continue;
        var facet = Facet.init(allocator);
        try facet.parse(allocator, data);
        var complete = true;
        for (args.symbols.items) |symbol| {
            if (facet.has(symbol) or tokenSearch(data, symbol)) continue;
            if (lacking == null) {
                lacking = path;
                lacking_symbol = symbol;
            }
            complete = false;
            break;
        }
        if (!complete) continue;
        std.debug.print("system provider: {s} inputs verified for {s}.\n", .{ args.integration, args.target });
        return;
    }
    std.debug.print("system provider: the {s} library {s} lacks the symbol {s} for {s}.\n", .{ args.integration, args.library, lacking_symbol, args.target });
    std.debug.print("system provider: {s}.\n", .{args.provision});
    return error.system_symbol_missing;
}

fn findHeader(io: std.Io, allocator: std.mem.Allocator, args: Args, header: []const u8) !bool {
    for (args.includes.items) |dir| {
        if (support.exists(io, try support.join(allocator, &.{ dir, header }))) return true;
    }
    return false;
}

fn selectManifest(io: std.Io, allocator: std.mem.Allocator, args: Args) !?[]const u8 {
    const prefix = try allocator.print("lib{s}", .{args.library});
    const slice: ?TargetSlice = targetSlice(args.target);
    var best_tbd: ?[]const u8 = null;
    var best_tbd_length: usize = 0;
    var best_other: ?[]const u8 = null;
    var best_other_score: u32 = 0;
    for (args.library_dirs.items) |dir| {
        var opened = std.Io.Dir.cwd().openDir(io, dir, .{ .iterate = true }) catch continue;
        defer opened.close(io);
        var entries = opened.iterate();
        while (try entries.next(io)) |entry| {
            if (entry.kind != .file and entry.kind != .sym_link) continue;
            if (!std.mem.startsWith(u8, entry.name, prefix)) continue;
            if (entry.name.len > prefix.len) {
                const separator = entry.name[prefix.len];
                if (separator != '.' and separator != '-') continue;
            }
            if (!isLinkableName(entry.name)) continue;
            const path = try allocator.print("{s}/{s}", .{ dir, entry.name });
            if (std.mem.endsWith(u8, entry.name, ".tbd")) {
                const data = support.readFile(io, allocator, path, 4 << 20) catch continue;
                if (slice) |wanted| {
                    if (!tbdSliceMatches(allocator, data, wanted)) continue;
                }
                if (entry.name.len > best_tbd_length) {
                    best_tbd_length = entry.name.len;
                    best_tbd = path;
                }
            } else {
                const base: u32 = if (std.mem.endsWith(u8, entry.name, ".dylib")) 200 else 100;
                const score = base + @as(u32, @intCast(@min(entry.name.len, 90)));
                if (score > best_other_score) {
                    best_other_score = score;
                    best_other = path;
                }
            }
        }
    }
    return best_tbd orelse best_other;
}

fn isLinkableName(name: []const u8) bool {
    return std.mem.endsWith(u8, name, ".tbd") or
        std.mem.endsWith(u8, name, ".dylib") or
        std.mem.endsWith(u8, name, ".a") or
        std.mem.find(u8, name, ".so") != null;
}

fn sharedRank(name: []const u8) u32 {
    if (std.mem.endsWith(u8, name, ".tbd")) return 400;
    if (std.mem.endsWith(u8, name, ".dylib")) return 250;
    if (std.mem.find(u8, name, ".so") != null) return 300;
    return 0;
}

fn moreShared(_: void, lhs: []const u8, rhs: []const u8) bool {
    const left = std.Io.Dir.path.basename(lhs);
    const right = std.Io.Dir.path.basename(rhs);
    const left_rank = sharedRank(left);
    const right_rank = sharedRank(right);
    if (left_rank != right_rank) return left_rank > right_rank;
    return left.len > right.len;
}

fn rankedLibraries(io: std.Io, allocator: std.mem.Allocator, args: Args) ![]const []const u8 {
    const prefix = try allocator.print("lib{s}", .{args.library});
    var list: std.ArrayList([]const u8) = .empty;
    for (args.library_dirs.items) |dir| {
        var opened = std.Io.Dir.cwd().openDir(io, dir, .{ .iterate = true }) catch continue;
        defer opened.close(io);
        var entries = opened.iterate();
        while (try entries.next(io)) |entry| {
            if (entry.kind != .file and entry.kind != .sym_link) continue;
            if (!std.mem.startsWith(u8, entry.name, prefix)) continue;
            if (entry.name.len > prefix.len) {
                const separator = entry.name[prefix.len];
                if (separator != '.' and separator != '-') continue;
            }
            if (sharedRank(entry.name) == 0) continue;
            try list.append(allocator, try allocator.print("{s}/{s}", .{ dir, entry.name }));
        }
    }
    std.mem.sort([]const u8, list.items, {}, moreShared);
    return list.toOwnedSlice(allocator);
}

const TargetSlice = struct { arch: []const u8, os: []const u8, simulator: bool = false };

const Facet = struct {
    defined: std.ArrayList([]const u8) = .empty,
    all: std.ArrayList([]const u8) = .empty,
    deps: std.ArrayList([]const u8) = .empty,
    version: ?[]const u8 = null,
    format: Format = .unknown,

    const Format = enum { unknown, tbd, macho, elf };

    fn init(allocator: std.mem.Allocator) Facet {
        _ = allocator;
        return .{};
    }

    fn parse(self: *Facet, allocator: std.mem.Allocator, data: []const u8) !void {
        if (isTbd(data)) {
            self.format = .tbd;
            return;
        }
        if (isMachO(data)) {
            self.format = .macho;
            return self.parseMachO(allocator, data);
        }
        if (isElf(data)) {
            self.format = .elf;
            return self.parseElf(allocator, data);
        }
    }

    fn has(self: *const Facet, name: []const u8) bool {
        return support.containsString(self.all.items, name) or support.containsString(self.defined.items, name);
    }

    fn parseMachO(self: *Facet, allocator: std.mem.Allocator, data: []const u8) !void {
        if (data.len < 28) return;
        const magic = std.mem.readInt(u32, data[0..4], .little);
        const little = magic == 0xfeedfacf or magic == 0xfeedface;
        const order: std.lang.Endian = if (little) .little else .big;
        const wide = std.mem.readInt(u32, data[0..4], order) == 0xfeedfacf;
        var offset: usize = if (wide) 32 else 28;
        const ncmds = std.mem.readInt(u32, data[16..][0..4], order);
        var index: u32 = 0;
        while (index < ncmds) : (index += 1) {
            if (offset + 8 > data.len) return;
            const command = std.mem.readInt(u32, data[offset..][0..4], order);
            const size = std.mem.readInt(u32, data[offset + 4 ..][0..4], order);
            if (size == 0) return;
            if (command == 0x2 and offset + 24 <= data.len) {
                const symoff = std.mem.readInt(u32, data[offset + 8 ..][0..4], order);
                const nsyms = std.mem.readInt(u32, data[offset + 12 ..][0..4], order);
                const stroff = std.mem.readInt(u32, data[offset + 16 ..][0..4], order);
                const strsize = std.mem.readInt(u32, data[offset + 20 ..][0..4], order);
                try self.machoNames(allocator, data, order, wide, symoff, nsyms, stroff, strsize);
            }
            if (command == 0xc or command == 0xd or command == 0x80000018 or command == 0x8000001f) {
                const name_offset = std.mem.readInt(u32, data[offset + 8 ..][0..4], order);
                const at = offset + name_offset;
                if (at < data.len) {
                    const tail = data[at..];
                    const end = std.mem.findScalar(u8, tail, 0) orelse tail.len;
                    try self.deps.append(allocator, tail[0..end]);
                }
            }
            offset += size;
        }
    }

    fn machoNames(self: *Facet, allocator: std.mem.Allocator, data: []const u8, order: std.lang.Endian, wide: bool, symoff: u32, nsyms: u32, stroff: u32, strsize: u32) !void {
        const entry_size: usize = if (wide) 16 else 12;
        if (symoff == 0 or stroff == 0 or strsize == 0) return;
        if (symoff > data.len or stroff > data.len) return;
        const table = data[symoff..];
        const strings = data[stroff..][0..@min(@as(usize, strsize), data.len - stroff)];
        var index: u32 = 0;
        while (index < nsyms) : (index += 1) {
            const at: usize = @as(usize, index) * entry_size;
            if (at + entry_size > table.len) return;
            const strx = std.mem.readInt(u32, table[at..][0..4], order);
            const n_type = table[at + 4];
            if (strx >= strings.len) continue;
            const entry = strings[strx..];
            const end = std.mem.findScalar(u8, entry, 0) orelse continue;
            const candidate = entry[0..end];
            if (candidate.len == 0) continue;
            const name = if (candidate[0] == '_') candidate[1..] else candidate;
            if (name.len == 0) continue;
            try appendUnique(allocator, &self.all, name);
            if (n_type & 0xe0 != 0) continue;
            if (n_type & 0x01 == 0) continue;
            if (n_type & 0x10 != 0) continue;
            if (n_type & 0x0e != 0x0e) continue;
            try appendUnique(allocator, &self.defined, name);
        }
    }

    fn parseElf(self: *Facet, allocator: std.mem.Allocator, data: []const u8) !void {
        if (data.len < 64 or data[4] != 2) return;
        const order: std.lang.Endian = if (data[5] == 1) .little else .big;
        const shoff = std.mem.readInt(u64, data[40..][0..8], order);
        const shentsize = std.mem.readInt(u16, data[58..][0..2], order);
        const shnum = std.mem.readInt(u16, data[60..][0..2], order);
        if (shoff == 0 or shnum == 0) return;
        if (shoff + @as(u64, shnum) * shentsize > data.len) return;
        var section: u16 = 0;
        while (section < shnum) : (section += 1) {
            const base: usize = @intCast(shoff + @as(u64, section) * shentsize);
            const kind = std.mem.readInt(u32, data[base + 4 ..][0..4], order);
            if (kind != 2 and kind != 11) continue;
            const link = std.mem.readInt(u32, data[base + 40 ..][0..4], order);
            if (link >= shnum) continue;
            const str_base: usize = @intCast(shoff + @as(u64, link) * shentsize);
            const str_offset = std.mem.readInt(u64, data[str_base + 24 ..][0..8], order);
            const str_size = std.mem.readInt(u64, data[str_base + 32 ..][0..8], order);
            if (str_offset + str_size > data.len) continue;
            const strings = data[@intCast(str_offset)..][0..@intCast(str_size)];
            const offset = std.mem.readInt(u64, data[base + 24 ..][0..8], order);
            const size = std.mem.readInt(u64, data[base + 32 ..][0..8], order);
            const entsize = std.mem.readInt(u64, data[base + 56 ..][0..8], order);
            if (entsize < 24 or offset + size > data.len) continue;
            var at: u64 = 0;
            while (at + entsize <= size) : (at += entsize) {
                const entry: usize = @intCast(offset + at);
                if (entry + 24 > data.len) break;
                const name_offset = std.mem.readInt(u32, data[entry..][0..4], order);
                const info = data[entry + 4];
                const bind = info >> 4;
                const visibility = info & 0x3;
                const shndx = std.mem.readInt(u16, data[entry + 6 ..][0..2], order);
                if (name_offset >= strings.len) continue;
                const entry_name = strings[name_offset..];
                const end = std.mem.findScalar(u8, entry_name, 0) orelse continue;
                const candidate = entry_name[0..end];
                if (candidate.len == 0) continue;
                const name = if (candidate[0] == '_') candidate[1..] else candidate;
                if (name.len == 0) continue;
                try appendUnique(allocator, &self.all, name);
                if (bind != 1 and bind != 2) continue;
                if (visibility != 0) continue;
                if (shndx == 0) continue;
                try appendUnique(allocator, &self.defined, name);
            }
        }
        try self.parseElfDeps(allocator, data, order);
    }

    fn parseElfDeps(self: *Facet, allocator: std.mem.Allocator, data: []const u8, order: std.lang.Endian) !void {
        const phoff = std.mem.readInt(u64, data[32..][0..8], order);
        const phentsize = std.mem.readInt(u16, data[54..][0..2], order);
        const phnum = std.mem.readInt(u16, data[56..][0..2], order);
        var dynamic_offset: ?u64 = null;
        var dynamic_size: u64 = 0;
        var index: u16 = 0;
        while (index < phnum) : (index += 1) {
            const base: usize = @intCast(phoff + @as(u64, index) * phentsize);
            if (base + 56 > data.len) return;
            if (std.mem.readInt(u32, data[base..][0..4], order) != 2) continue;
            dynamic_offset = std.mem.readInt(u64, data[base + 8 ..][0..8], order);
            dynamic_size = std.mem.readInt(u64, data[base + 32 ..][0..8], order);
        }
        const offset = dynamic_offset orelse return;
        if (offset + dynamic_size > data.len) return;
        var strtab: u64 = 0;
        var strsz: u64 = 0;
        var needed: std.ArrayList(u64) = .empty;
        var at: u64 = 0;
        while (at + 16 <= dynamic_size) : (at += 16) {
            const tag = std.mem.readInt(u64, data[@intCast(offset + at)..][0..8], order);
            const value = std.mem.readInt(u64, data[@intCast(offset + at + 8)..][0..8], order);
            if (tag == 0) break;
            if (tag == 1) try needed.append(allocator, value);
            if (tag == 5) strtab = value;
            if (tag == 10) strsz = value;
        }
        if (strtab == 0 or strsz == 0 or strtab + strsz > data.len) return;
        const strings = data[@intCast(strtab)..][0..@intCast(strsz)];
        for (needed.items) |at_strings| {
            if (at_strings >= strings.len) continue;
            const entry = strings[@intCast(at_strings)..];
            const end = std.mem.findScalar(u8, entry, 0) orelse continue;
            try self.deps.append(allocator, entry[0..end]);
        }
    }
};

fn isTbd(data: []const u8) bool {
    const head = std.mem.trimStart(u8, data[0..@min(data.len, 64)], " \t\r\n");
    return std.mem.startsWith(u8, head, "---") or std.mem.startsWith(u8, head, "tbd-version:");
}

fn isMachO(data: []const u8) bool {
    if (data.len < 4) return false;
    const magic = std.mem.readInt(u32, data[0..4], .little);
    return magic == 0xfeedface or magic == 0xfeedfacf or magic == 0xcefaedfe or magic == 0xcffaedfe;
}

fn isElf(data: []const u8) bool {
    return data.len >= 4 and data[0] == 0x7f and data[1] == 'E' and data[2] == 'L' and data[3] == 'F';
}

fn tokenSearch(data: []const u8, name: []const u8) bool {
    var at: usize = 0;
    while (std.mem.findPos(u8, data, at, name)) |found| {
        at = found + 1;
        const before_ok = found == 0 or std.ascii.isWhitespace(data[found - 1]) or
            data[found - 1] == '_' or data[found - 1] == ',' or
            data[found - 1] == '[' or data[found - 1] == ':';
        const end = found + name.len;
        const after_ok = end == data.len or std.ascii.isWhitespace(data[end]) or
            data[end] == ',' or data[end] == ']' or data[end] == '}' or data[end] == 0x27;
        if (before_ok and after_ok) return true;
    }
    return false;
}

fn appendUnique(allocator: std.mem.Allocator, list: *std.ArrayList([]const u8), name: []const u8) !void {
    for (list.items) |known| if (std.mem.eql(u8, known, name)) return;
    try list.append(allocator, try allocator.dupe(u8, name));
}

fn archName(token: []const u8) ?[]const u8 {
    const dot = std.mem.findScalar(u8, token, '.') orelse token.len;
    const arch = token[0..dot];
    if (std.mem.eql(u8, arch, "aarch64") or std.mem.eql(u8, arch, "arm64") or std.mem.eql(u8, arch, "arm64e")) return "aarch64";
    if (std.mem.eql(u8, arch, "x86_64") or std.mem.eql(u8, arch, "x86-64")) return "x86_64";
    return null;
}

fn osName(token: []const u8) ?[]const u8 {
    const names = [_][]const u8{
        "macos",  "ios",       "tvos",    "watchos", "visionos", "maccatalyst",
        "linux",  "android",   "windows", "wasi",    "freebsd",  "openbsd",
        "netbsd", "dragonfly",
    };
    for (names) |candidate| if (std.mem.eql(u8, candidate, token)) return candidate;
    return null;
}

fn targetSlice(triple: []const u8) ?TargetSlice {
    const simulator = std.mem.endsWith(u8, triple, "-simulator");
    const body = if (simulator) triple[0 .. triple.len - "-simulator".len] else triple;
    const dash = std.mem.findScalar(u8, body, '-') orelse return null;
    const arch = archName(body[0..dash]) orelse return null;
    const rest = body[dash + 1 ..];
    const dot = std.mem.findScalar(u8, rest, '.') orelse rest.len;
    const os = osName(rest[0..dot]) orelse return null;
    return .{ .arch = arch, .os = os, .simulator = simulator };
}

fn stubTargetMatches(token: []const u8, slice: TargetSlice) bool {
    const simulator = std.mem.endsWith(u8, token, "-simulator");
    const body = if (simulator) token[0 .. token.len - "-simulator".len] else token;
    const dash = std.mem.findScalar(u8, body, '-') orelse return false;
    const arch = archName(body[0..dash]) orelse return false;
    const rest = body[dash + 1 ..];
    const dot = std.mem.findScalar(u8, rest, '.') orelse rest.len;
    const os = osName(rest[0..dot]) orelse return false;
    return std.mem.eql(u8, arch, slice.arch) and std.mem.eql(u8, os, slice.os) and simulator == slice.simulator;
}

fn parseBracketList(allocator: std.mem.Allocator, data: []const u8, open: usize) ![]const []const u8 {
    const close = std.mem.findScalarPos(u8, data, open, ']') orelse return &.{};
    const body = data[open + 1 .. close];
    var list: std.ArrayList([]const u8) = .empty;
    var tokens = std.mem.tokenizeAny(u8, body, ", \t\r\n");
    while (tokens.next()) |raw| {
        const token = std.mem.trim(u8, raw, " \t\r\n'\"");
        if (token.len == 0) continue;
        try list.append(allocator, try allocator.dupe(u8, token));
    }
    return list.toOwnedSlice(allocator);
}

fn targetsMatch(targets: ?[]const []const u8, slice: TargetSlice) bool {
    const list = targets orelse return true;
    if (list.len == 0) return true;
    for (list) |token| if (stubTargetMatches(token, slice)) return true;
    return false;
}

fn tbdSliceMatches(allocator: std.mem.Allocator, data: []const u8, slice: TargetSlice) bool {
    var index: usize = 0;
    while (index < data.len) {
        const line_end = std.mem.findScalarPos(u8, data, index, '\n') orelse data.len;
        const raw_line = data[index..line_end];
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (std.mem.startsWith(u8, line, "targets:")) {
            const at = std.mem.findScalar(u8, raw_line, '[') orelse return true;
            const list = parseBracketList(allocator, data, index + at) catch return true;
            return targetsMatch(list, slice);
        }
        index = line_end + 1;
    }
    return true;
}

fn scanTbd(allocator: std.mem.Allocator, data: []const u8, slice: TargetSlice, names: *std.ArrayList([]const u8), version: *?[]const u8) !void {
    var file_targets: ?[]const []const u8 = null;
    var current_targets: ?[]const []const u8 = null;
    var index: usize = 0;
    while (index < data.len) {
        const line_end = std.mem.findScalarPos(u8, data, index, '\n') orelse data.len;
        const raw_line = data[index..line_end];
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (std.mem.startsWith(u8, line, "current-version:")) {
            const rest = std.mem.trim(u8, line["current-version:".len..], " \t");
            if (rest.len != 0 and version.* == null) version.* = try allocator.dupe(u8, rest);
        } else if (std.mem.startsWith(u8, line, "- targets:")) {
            if (std.mem.findScalar(u8, raw_line, '[')) |at| current_targets = try parseBracketList(allocator, data, index + at);
        } else if (std.mem.startsWith(u8, line, "targets:")) {
            if (std.mem.findScalar(u8, raw_line, '[')) |at| {
                file_targets = try parseBracketList(allocator, data, index + at);
                current_targets = file_targets;
            }
        } else if (std.mem.startsWith(u8, line, "symbols:")) {
            if (std.mem.findScalar(u8, raw_line, '[')) |at| {
                if (targetsMatch(current_targets orelse file_targets, slice)) {
                    for (try parseBracketList(allocator, data, index + at)) |token| {
                        const name = if (token.len != 0 and token[0] == '_') token[1..] else token;
                        if (name.len != 0) try appendUnique(allocator, names, name);
                    }
                }
            }
            current_targets = file_targets;
        }
        index = line_end + 1;
    }
}

fn manifest(io: std.Io, allocator: std.mem.Allocator, args: Args) !void {
    if (args.output.len == 0) return error.missing_output;
    if (args.library.len == 0 or args.library_dirs.items.len == 0) return error.missing_input;
    const slice = targetSlice(args.target) orelse {
        std.debug.print("system provider: the target {s} has no parsable library slice.\n", .{args.target});
        return error.unknown_target;
    };
    const selected = try selectManifest(io, allocator, args) orelse {
        std.debug.print("system provider: the {s} library {s} is missing for {s}.\n", .{ args.integration, args.library, args.target });
        return error.system_library_missing;
    };
    const data = try support.readFile(io, allocator, selected, 256 << 20);
    var names: std.ArrayList([]const u8) = .empty;
    var version: ?[]const u8 = null;
    if (std.mem.endsWith(u8, selected, ".tbd")) {
        try scanTbd(allocator, data, slice, &names, &version);
    } else {
        var facet = Facet.init(allocator);
        try facet.parse(allocator, data);
        if (facet.format == .unknown) {
            std.debug.print("system provider: the {s} library {s} has no readable export table.\n", .{ args.integration, selected });
            return error.system_library_unreadable;
        }
        try names.appendSlice(allocator, facet.defined.items);
    }
    if (names.items.len == 0) {
        std.debug.print("system provider: the {s} library {s} exposes no symbols for {s}.\n", .{ args.integration, args.library, args.target });
        return error.system_library_empty;
    }
    std.mem.sort([]const u8, names.items, {}, lessName);
    var text: support.Text = .{};
    if (version) |value| {
        try text.add(allocator, "# lib{s} {s} {s}\n", .{ args.library, value, args.target });
    } else {
        try text.add(allocator, "# lib{s} {s}\n", .{ args.library, args.target });
    }
    for (names.items) |name| try text.add(allocator, "{s}\n", .{name});
    try support.writeFile(io, args.output, text.done());
}

fn lessName(_: void, lhs: []const u8, rhs: []const u8) bool {
    return std.mem.order(u8, lhs, rhs) == .lt;
}

fn deps(io: std.Io, allocator: std.mem.Allocator, args: Args) !void {
    if (args.binary.len == 0) return error.missing_binary;
    const data = try support.readFile(io, allocator, args.binary, 1 << 30);
    var facet = Facet.init(allocator);
    try facet.parse(allocator, data);
    for (args.required.items) |required| {
        var found = false;
        for (facet.deps.items) |name| {
            if (std.mem.find(u8, name, required) != null) {
                found = true;
                break;
            }
        }
        if (!found) {
            std.debug.print("system provider: the final link lacks the {s} system library.\n", .{required});
            return error.system_dependency_missing;
        }
    }
    for (args.forbidden.items) |forbidden| {
        for (facet.deps.items) |name| {
            if (std.mem.find(u8, name, forbidden) != null) {
                std.debug.print("system provider: the final link resolves a dependency through {s}.\n", .{forbidden});
                return error.system_dependency_forbidden;
            }
        }
    }
    std.debug.print("system provider: the final link records {d} system libraries.\n", .{facet.deps.items.len});
}

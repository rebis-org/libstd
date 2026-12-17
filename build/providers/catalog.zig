const std = @import("std");

const bzip2 = @import("closures/bzip2.zig");
const fast_lzma2 = @import("closures/fast-lzma2.zig");
const libarchive = @import("closures/libarchive.zig");
const liblzma = @import("closures/liblzma.zig");
const libzip = @import("closures/libzip.zig");
const lz4 = @import("closures/lz4.zig");
const lzo = @import("closures/lzo.zig");
const openssl = @import("closures/openssl.zig");
const sevenzip = @import("closures/sevenzip.zig");
const squashfs = @import("closures/squashfs/reader.zig");
const squashfs_writer = @import("closures/squashfs/writer.zig");
const zlib = @import("closures/zlib.zig");
const zstd = @import("closures/zstd.zig");
const model = @import("model.zig");

pub const Closure = model.Closure;
pub const Configure = model.Configure;
pub const Cxx = model.Cxx;
pub const ForeignException = model.ForeignException;
pub const Generated = model.Generated;
pub const Group = model.Group;
pub const GroupTarget = model.GroupTarget;
pub const Identity = model.Identity;
pub const Language = model.Language;
pub const Library = model.Library;
pub const Prebuilt = model.Prebuilt;
pub const Unsupported = model.Unsupported;
pub const byName = model.byName;
pub const identity = model.identity;

const records = [_]Closure{
    zlib.closure,
    lzo.closure,
    lz4.closure,
    liblzma.closure,
    zstd.closure,
    fast_lzma2.closure,
    bzip2.closure,
    openssl.closure,
    sevenzip.closure,
    libarchive.closure,
    libzip.closure,
    squashfs.closure,
    squashfs_writer.closure,
};

pub const libraries = std.enums.values(Library);

pub fn of(library: Library) Closure {
    return records[@backingInt(library)];
}

pub const ClosureSet = struct {
    items: [libraries.len]Library,
    len: usize,
};

const transitive: [libraries.len]ClosureSet = blk: {
    var table: [libraries.len]ClosureSet = undefined;
    for (libraries, 0..) |library, index| {
        var seen: [libraries.len]bool = @splat(false);
        var items: [libraries.len]Library = undefined;
        var len: usize = 0;
        visit(library, &seen, &items, &len);
        table[index] = .{ .items = items, .len = len };
    }
    break :blk table;
};

fn visit(library: Library, seen: *[libraries.len]bool, items: *[libraries.len]Library, len: *usize) void {
    const index = @backingInt(library);
    if (seen[index]) return;
    seen[index] = true;
    for (of(library).dependencies) |dependency| visit(dependency, seen, items, len);
    items[len.*] = library;
    len.* += 1;
}

pub fn dependencyClosure(library: Library) ClosureSet {
    return transitive[@backingInt(library)];
}

comptime {
    var ids: [libraries.len]u32 = @splat(0);
    for (records, 0..) |closure, index| {
        if (@backingInt(closure.library) != index) {
            @compileError("the closure registry places " ++ @tagName(closure.library) ++ " at the wrong slot");
        }
        for (closure.dependencies) |dependency| {
            if (@backingInt(dependency) >= index) {
                @compileError(@tagName(closure.library) ++ " depends on " ++ @tagName(dependency) ++ ", which the linearization places later");
            }
        }
        var has_cxx = false;
        for (closure.groups) |group| has_cxx = has_cxx or group.language == .cxx;
        if (has_cxx != (closure.cxx != null)) {
            @compileError(@tagName(closure.library) ++ " must declare the C++ lane's manifest and externals exactly when it has a C++ group");
        }
        const id = identity(closure.library).id;
        if (id == 0 or id > libraries.len) {
            @compileError(@tagName(closure.library) ++ " has an out-of-range descriptor id");
        }
        for (ids[0..index]) |previous| {
            if (previous == id) @compileError(@tagName(closure.library) ++ " reuses a descriptor id");
        }
        ids[index] = id;
    }
}

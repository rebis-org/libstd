const std = @import("std");

pub const Artifact = enum { libstd, xcframework, aar, cjpm };

pub const Entry = struct {
    group: []const u8,
    notice: []const u8,
};

pub const directory = "build/notices";

const entries = [_]Entry{
    .{ .group = "bzip2", .notice = "LICENSE.bzip2" },
    .{ .group = "fast-lzma2", .notice = "LICENSE.fast-lzma2" },
    .{ .group = "libarchive", .notice = "LICENSE.libarchive" },
    .{ .group = "liblzma", .notice = "LICENSE.liblzma" },
    .{ .group = "libzip", .notice = "LICENSE.libzip" },
    .{ .group = "lz4", .notice = "LICENSE.lz4" },
    .{ .group = "lzo", .notice = "LICENSE.lzo" },
    .{ .group = "openssl", .notice = "LICENSE.openssl" },
    .{ .group = "sevenzip", .notice = "LICENSE.sevenzip" },
    .{ .group = "squashfs-tools", .notice = "LICENSE.squashfs-tools" },
    .{ .group = "zlib", .notice = "LICENSE.zlib" },
    .{ .group = "zstd", .notice = "LICENSE.zstd" },
};

pub fn entryFor(group: []const u8) ?Entry {
    for (entries) |entry| {
        if (std.mem.eql(u8, entry.group, group)) return entry;
    }
    return null;
}

pub fn groupFor(closure: []const u8) ?Entry {
    if (std.mem.eql(u8, closure, "squashfs") or std.mem.eql(u8, closure, "squashfs_writer")) return entryFor("squashfs-tools");
    if (std.mem.eql(u8, closure, "fast_lzma2")) return entryFor("fast-lzma2");
    return entryFor(closure);
}

pub const Groups = struct {
    items: [entries.len]Entry = undefined,
    len: usize = 0,

    pub fn add(self: *Groups, closure: []const u8) bool {
        const entry = groupFor(closure) orelse return false;
        for (self.items[0..self.len]) |existing| {
            if (std.mem.eql(u8, existing.group, entry.group)) return true;
        }
        self.items[self.len] = entry;
        self.len += 1;
        return true;
    }

    pub fn slice(self: *const Groups) []const Entry {
        return self.items[0..self.len];
    }
};

pub fn artifactRoot(artifact: Artifact) []const u8 {
    return switch (artifact) {
        .libstd => "libstd/",
        .xcframework => "stdk.xcframework/",
        .aar => "",
        .cjpm => "stdk/",
    };
}

fn stagedPath(b: *std.Build, file: []const u8) std.Build.LazyPath {
    return b.path(b.fmt("{s}/{s}", .{ directory, file }));
}

pub fn stage(b: *std.Build, stage_dir: *std.Build.Step.WriteFile, closures: []const []const u8, artifact: Artifact) void {
    stageInto(b, stage_dir, closures, artifactRoot(artifact));
}

pub fn stageInto(b: *std.Build, stage_dir: *std.Build.Step.WriteFile, closures: []const []const u8, root: []const u8) void {
    if (closures.len == 0) return;
    _ = stage_dir.addCopyFile(b.path("NOTICE"), b.fmt("{s}NOTICE", .{root}));
    var groups: Groups = .{};
    for (closures) |closure| {
        if (groups.add(closure)) continue;
        @panic("the notice table has no reviewed group for an embedded closure.");
    }
    for (groups.slice()) |entry| {
        _ = stage_dir.addCopyFile(stagedPath(b, entry.notice), b.fmt("{s}NOTICE.{s}", .{ root, entry.group }));
    }
}

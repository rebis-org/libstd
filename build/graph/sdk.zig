const std = @import("std");

var configured: ?[]const u8 = null;

pub fn configure(path: ?[]const u8) void {
    configured = path;
}

pub fn root(b: *std.Build, target: std.Build.ResolvedTarget) ?[]const u8 {
    const base = configured orelse return null;
    const os = target.result.os.tag;
    if (!os.isDarwin()) return null;
    const platform = platformFor(target.result) orelse return base;
    if (std.mem.endsWith(u8, base, "/Developer")) {
        return b.fmt("{s}/Platforms/{s}.platform/Developer/SDKs/{s}.sdk", .{ base, platform.directory, platform.sdk });
    }
    const developer = developerRoot(base) orelse return base;
    if (os == .macos or os == .maccatalyst) return base;
    return b.fmt("{s}/Platforms/{s}.platform/Developer/SDKs/{s}.sdk", .{ developer, platform.directory, platform.sdk });
}

const Platform = struct { directory: []const u8, sdk: []const u8 };

fn platformFor(target: std.Target) ?Platform {
    const simulator = target.abi == .simulator;
    return switch (target.os.tag) {
        .macos, .maccatalyst => .{ .directory = "MacOSX", .sdk = "MacOSX" },
        .ios => if (simulator) .{ .directory = "iPhoneSimulator", .sdk = "iPhoneSimulator" } else .{ .directory = "iPhoneOS", .sdk = "iPhoneOS" },
        .tvos => if (simulator) .{ .directory = "AppleTVSimulator", .sdk = "AppleTVSimulator" } else .{ .directory = "AppleTVOS", .sdk = "AppleTVOS" },
        .visionos => if (simulator) .{ .directory = "XRSimulator", .sdk = "XRSimulator" } else .{ .directory = "XROS", .sdk = "XROS" },
        .watchos => if (simulator) .{ .directory = "WatchSimulator", .sdk = "WatchSimulator" } else .{ .directory = "WatchOS", .sdk = "WatchOS" },
        .driverkit => .{ .directory = "DriverKit", .sdk = "DriverKit" },
        else => null,
    };
}

fn developerRoot(path: []const u8) ?[]const u8 {
    if (std.mem.find(u8, path, "/Platforms/")) |index| return path[0..index];
    return null;
}

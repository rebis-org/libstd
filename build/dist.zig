const builtin = @import("builtin");
const std = @import("std");

const common = @import("platform/common.zig");
const darwin = @import("platform/darwin.zig");
const elf = @import("platform/elf.zig");
const linux = @import("platform/linux.zig");
const manifest = @import("platform/manifest.zig");
const windows = @import("platform/windows.zig");
const providers = @import("providers.zig");

pub const Kind = enum { elf, pe, xcframework, aar, cjpm };

pub const Unit = common.KindedUnit(Kind);

pub fn kindFor(id: []const u8) Kind {
    comptime {
        @setEvalBranchQuota(100_000);
    }
    if (std.mem.startsWith(u8, id, "windows")) return .pe;
    if (std.mem.startsWith(u8, id, "darwin")) return .xcframework;
    if (std.mem.eql(u8, id, "linux.android")) return .aar;
    if (std.mem.eql(u8, id, "linux.ohos")) return .cjpm;
    return .elf;
}

pub const units = blk: {
    var list: [manifest.providers.len * manifest.forms("onprem").len]Unit = undefined;
    for (manifest.providers, 0..) |provider, index| {
        for (manifest.forms(provider), 0..) |form, form_index| {
            list[index * manifest.forms("onprem").len + form_index] = .{ .name = form.archive, .kind = kindFor(form.id) };
        }
    }
    break :blk list;
};

fn hasHostSlice(comptime form: manifest.Distribution) bool {
    if (builtin.os.tag != .macos) return false;
    if (!std.mem.startsWith(u8, form.id, "macos.") and !std.mem.startsWith(u8, form.id, "darwin.")) return false;
    if (form.arch) |arch| return std.mem.eql(u8, arch, @tagName(builtin.cpu.arch));
    return true;
}

fn isExternal(comptime provider: []const u8) bool {
    return std.mem.eql(u8, provider, "vendor") or std.mem.eql(u8, provider, "system");
}

fn rowFor(rows: []const common.DistRow, provider: []const u8, form_id: []const u8) ?*const common.DistRow {
    for (rows) |*row| {
        if (std.mem.eql(u8, row.provider, provider) and std.mem.eql(u8, row.form.id, form_id)) return row;
    }
    return null;
}

pub fn expand(b: *std.Build, ctx: *common.Settings) void {
    const dist = b.step("dist", "Build distribution archives");
    var form_archives: std.ArrayList(std.Build.LazyPath) = .empty;
    var artifacts: std.ArrayList(common.DistArtifact) = .empty;
    var row_foreigns: std.ArrayList(?common.Foreign) = .empty;
    inline for (manifest.providers) |provider| {
        inline for (comptime manifest.forms(provider)) |form| {
            if (rowFor(ctx.dist_rows, provider, form.id)) |row| {
                var provider_ctx = ctx.*;
                provider_ctx.dist_row = true;
                provider_ctx.options = row.options;
                provider_ctx.demand = row.demand;
                var closures: std.ArrayList([]const u8) = .empty;
                var closure_iterator = row.demand.libs.iterator();
                while (closure_iterator.next()) |library| {
                    closures.append(b.allocator, @tagName(library)) catch @panic("the distribution closure list is out of memory.");
                }
                provider_ctx.dist_closures = closures.items;
                const host_slice = hasHostSlice(form);
                provider_ctx.foreign = if (host_slice) providers.foreign(b, row.system_target orelse ctx.target, ctx.optimize, row.demand) else null;
                if (comptime isExternal(provider)) {
                    provider_ctx.dist_provider = provider;
                    provider_ctx.dist_libs_private = row.libraries_private;
                }
                const file_name = b.fmt("{s}-{s}.{s}", .{ form.archive, ctx.dist_tag, if (comptime kindFor(form.id) == .aar) "aar" else "zip" });
                const archive = switch (comptime kindFor(form.id)) {
                    .elf => elf.addArchive(b, &provider_ctx, form, file_name, comptime osTag(form.id), comptime abiTag(form.id), comptime form.arch),
                    .pe => windows.addArchive(b, &provider_ctx, form, file_name, if (std.mem.startsWith(u8, form.id, "windows.msvc")) .msvc else .gnu, comptime form.arch),
                    .xcframework => darwin.addArchive(b, &provider_ctx, form, file_name, comptime form.arch),
                    .aar => linux.addAar(b, &provider_ctx, form, file_name),
                    .cjpm => linux.addArchive(b, &provider_ctx, form, file_name),
                };
                dist.dependOn(&b.addInstallFile(archive, file_name).step);
                if (row.system_target) |target| providers.system.addChecks(b, dist, target, row.demand.system_inputs);
                if (row.demand.system_per_target) addSystemSliceChecks(b, dist, form, row.demand);
                form_archives.append(b.allocator, archive) catch @panic("the distribution registry is out of memory.");
                artifacts.append(b.allocator, .{ .provider = provider, .form = form, .archive = archive }) catch @panic("the distribution registry is out of memory.");
                row_foreigns.append(b.allocator, provider_ctx.foreign) catch @panic("the foreign surface list is out of memory.");
            }
        }
    }
    ctx.dist_forms = form_archives.items;
    ctx.dist_artifacts = artifacts.items;
    ctx.dist_row_foreign = row_foreigns.items;
}

fn addSystemSliceChecks(b: *std.Build, step: *std.Build.Step, form: manifest.Distribution, demand: providers.Demand) void {
    const slices = form.apple orelse return;
    for (slices) |slice| {
        for (slice.arches) |arch| {
            const target = darwin.sliceTarget(b, arch);
            const inputs = providers.system.plan(b, target, demand.system, null, null) catch |err| {
                std.debug.print("invalid configuration: the system distribution row {s} has no provisioned slice plan for {s}: {s}.\n", .{
                    form.id,
                    target.result.zigTriple(b.allocator) catch "the unknown target",
                    @errorName(err),
                });
                std.process.exit(1);
            };
            providers.system.addChecks(b, step, target, inputs);
        }
    }
}

fn osTag(comptime id: []const u8) std.Target.Os.Tag {
    comptime {
        if (std.mem.startsWith(u8, id, "macos")) return .macos;
        if (std.mem.startsWith(u8, id, "freebsd")) return .freebsd;
        if (std.mem.startsWith(u8, id, "openbsd")) return .openbsd;
        if (std.mem.startsWith(u8, id, "netbsd")) return .netbsd;
        if (std.mem.startsWith(u8, id, "wasi")) return .wasi;
        return .linux;
    }
}

fn abiTag(comptime id: []const u8) ?std.Target.Abi {
    comptime {
        if (std.mem.startsWith(u8, id, "linux.musleabihf")) return .musleabihf;
        if (std.mem.startsWith(u8, id, "linux.musleabi")) return .musleabi;
        if (std.mem.startsWith(u8, id, "linux.gnueabihf")) return .gnueabihf;
        if (std.mem.startsWith(u8, id, "linux.gnueabi")) return .gnueabi;
        if (std.mem.startsWith(u8, id, "linux.gnuabi64")) return .gnuabi64;
        if (std.mem.startsWith(u8, id, "linux.musl")) return .musl;
        if (std.mem.startsWith(u8, id, "linux")) return .gnu;
        return null;
    }
}

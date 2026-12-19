const std = @import("std");

const catalog = @import("../plan/library.zig");
const model = @import("../plan/library.zig");
const options = @import("../plan/options.zig");
const system = @import("../providers/system.zig");

pub const Library = model.Library;

pub const Demand = struct {
    libs: std.EnumSet(Library) = .empty,
    system: std.EnumSet(system.Integration) = .empty,
    system_inputs: []const system.Inputs = &.{},
    system_triple: []const u8 = "",
    system_family: system.Family = .unknown,
    dist_system: bool = false,
    system_per_target: bool = false,

    pub const Selection = struct {
        primitives: options.Implementation = .onprem,
        leaf: options.Implementation = .onprem,
        grammar: options.Implementation = .onprem,
        capabilities: []const options.Implementation = &.{},
    };

    const leaf_libraries = [_]Library{ .bzip2, .fast_lzma2, .liblzma, .lz4, .sevenzip, .zlib, .zstd };
    const grammar_libraries = [_]Library{ .libarchive, .sevenzip, .libzip, .squashfs, .squashfs_writer };

    pub fn leafLibraries() []const Library {
        return &leaf_libraries;
    }

    pub fn grammarLibraries() []const Library {
        return &grammar_libraries;
    }

    pub fn capabilityLibrary(comptime name: []const u8) ?Library {
        return comptime blk: {
            if (std.mem.eql(u8, name, "adler32") or std.mem.eql(u8, name, "crc32")) break :blk .zlib;
            if (std.mem.eql(u8, name, "xxh32") or std.mem.eql(u8, name, "xxh64")) break :blk .zstd;
            if (std.mem.eql(u8, name, "crc64xz")) break :blk .sevenzip;
            if (std.mem.eql(u8, name, "bzip2crc32")) break :blk .bzip2;
            if (std.mem.eql(u8, name, "sha1") or
                std.mem.eql(u8, name, "sha256") or
                std.mem.eql(u8, name, "hmac") or
                std.mem.eql(u8, name, "pbkdf2") or
                std.mem.eql(u8, name, "aes"))
                break :blk .openssl;
            break :blk null;
        };
    }

    pub fn compute(selection: Selection) Demand {
        var demand = Demand{};
        if (selection.leaf == .vendor or selection.leaf == .mergeable) for (leaf_libraries) |library| demand.include(library);
        if (selection.grammar == .vendor or selection.grammar == .mergeable) for (grammar_libraries) |library| demand.include(library);
        {
            const capability_names = options.capabilities;
            inline for (capability_names, 0..) |name, index| {
                if (index < selection.capabilities.len and
                    (selection.capabilities[index] == .vendor or selection.capabilities[index] == .mergeable))
                {
                    if (capabilityLibrary(name)) |library| demand.include(library);
                }
            }
        }
        return demand;
    }

    fn include(self: *Demand, library: Library) void {
        const set = catalog.dependencyClosure(library);
        for (set.items[0..set.len]) |dependency| self.libs.insert(dependency);
    }

    pub fn systemVariantDemand(b: *std.Build, target: std.Build.ResolvedTarget) Demand {
        const family = system.familyOf(target);
        var required: std.EnumSet(system.Integration) = .empty;
        inline for (options.capabilities) |name| {
            if (system.profileForCapability(name)) |profile| {
                if (system.row(profile, family)) |row| required.insert(row.integration);
            }
        }
        for (system.leaf_profiles) |profile| {
            if (system.row(profile, family)) |row| required.insert(row.integration);
        }
        for (system.grammar_profiles) |profile| {
            if (system.row(profile, family)) |row| required.insert(row.integration);
        }
        const plan_inputs = system.plan(b, target, required, null, null) catch {
            std.debug.print("invalid configuration: the system foreign variant has no provisioned target plan.\n", .{});
            std.process.exit(1);
        };
        return .{
            .system = required,
            .system_inputs = plan_inputs,
            .system_triple = target.result.zigTriple(b.allocator) catch "",
            .system_family = family,
        };
    }

    pub fn isEmpty(self: Demand) bool {
        return self.libs.count() == 0;
    }

    pub fn systemInputsForTarget(self: Demand, b: *std.Build, target: std.Build.ResolvedTarget) []const system.Inputs {
        if (!self.system_per_target) return self.system_inputs;
        return system.plan(b, target, self.system, null, null) catch |err| {
            std.debug.print("invalid configuration: the system provider plan failed for {s}: {s}.\n", .{
                target.result.zigTriple(b.allocator) catch "the unknown target",
                @errorName(err),
            });
            std.process.exit(1);
        };
    }
};

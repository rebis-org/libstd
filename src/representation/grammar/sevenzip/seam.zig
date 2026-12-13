const std = @import("std");

const build_options = @import("options");
const seam = @import("seam");

const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const model = @import("model.zig");
const onprem = @import("onprem.zig");

pub const Provider = seam.Provider;
pub const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
pub const Coder = model.Coder;
pub const Entry = model.Entry;
pub const HeaderOptions = model.HeaderOptions;
pub const Info = model.Info;
pub const DecodeOptions = model.Options;
pub const LoadOptions = model.Options;
pub const Options = model.Options;
pub const PackedEntry = model.PackedEntry;
pub const VolumeLayout = model.VolumeLayout;

const Mode = @TypeOf(build_options.grammar_impl);
const impl: Mode = if (build_options.grammar_system) .system else build_options.grammar_impl;
const has_vendor = impl == .vendor or impl == .mergeable;
const vendor = if (has_vendor) @import("vendor.zig") else struct {};
const system_linked = build_options.system_libarchive and (impl == .system or impl == .mergeable);
const system = if (system_linked) @import("system.zig") else struct {};

const Tag = enum { internal, vendor, system };

fn tagFor(provider: Provider) ?Tag {
    return switch (impl) {
        .onprem, .offprem => if (provider == .onprem or provider == .offprem) .internal else null,
        .vendor => if (provider == .vendor) .vendor else null,
        .system => if (system_linked and provider == .system) .system else null,
        .mergeable => switch (provider) {
            .onprem, .offprem => .internal,
            .vendor => if (has_vendor) .vendor else null,
            .system => if (system_linked) .system else null,
        },
    };
}

fn internalPackedSize(entries: []const Entry, packed_entries: []const PackedEntry, workspace: *Workspace, limits: Limits, header: HeaderOptions) Exception!usize {
    return onprem.packedSize(entries, packed_entries, workspace, crypto.default_provider, limits, header);
}

fn internalWritePacked(entries: []const Entry, packed_entries: []const PackedEntry, output: []u8, workspace: *Workspace, limits: Limits, header: HeaderOptions) Exception!usize {
    return onprem.write(entries, packed_entries, output, workspace, crypto.default_provider, limits, header);
}

fn internalWriteVolumes(entries: []const Entry, packed_entries: []const PackedEntry, output: []u8, volume_size: u64, workspace: *Workspace, limits: Limits, header: HeaderOptions) Exception!VolumeLayout {
    return onprem.writeVolumes(entries, packed_entries, output, volume_size, workspace, crypto.default_provider, limits, header);
}

fn externalPackedSize(comptime Backend: type) fn ([]const Entry, []const PackedEntry, *Workspace, Limits, HeaderOptions) Exception!usize {
    return struct {
        fn call(entries: []const Entry, packed_entries: []const PackedEntry, workspace: *Workspace, limits: Limits, header: HeaderOptions) Exception!usize {
            _ = packed_entries;
            _ = workspace;
            _ = limits;
            return Backend.requiredSize(entries, header);
        }
    }.call;
}

fn externalWritePacked(comptime Backend: type) fn ([]const Entry, []const PackedEntry, []u8, *Workspace, Limits, HeaderOptions) Exception!usize {
    return struct {
        fn call(entries: []const Entry, packed_entries: []const PackedEntry, output: []u8, workspace: *Workspace, limits: Limits, header: HeaderOptions) Exception!usize {
            _ = packed_entries;
            _ = workspace;
            _ = limits;
            return Backend.encode(entries, header, output);
        }
    }.call;
}

const Api = struct {
    inspect_count: *const fn ([]const u8, *Workspace, Limits, *const Options) Exception!u64,
    inspect_ordinal: *const fn ([]const u8, *Workspace, Limits, u64, *const Options) Exception!Info,
    decode_ordinal: *const fn ([]const u8, *Workspace, Limits, u64, []u8, Options) Exception!usize,
    packed_size: *const fn ([]const Entry, []const PackedEntry, *Workspace, Limits, HeaderOptions) Exception!usize,
    write_packed: *const fn ([]const Entry, []const PackedEntry, []u8, *Workspace, Limits, HeaderOptions) Exception!usize,
    join_volumes: ?*const fn ([]const []const u8, *Workspace, Limits) Exception![]const u8 = null,
    decode_volumes: ?*const fn ([]const []const u8, *Workspace, Limits, u64, []u8, Options) Exception!usize = null,
    volume_extents: ?*const fn (usize, u64) Exception!VolumeLayout = null,
    write_volumes: ?*const fn ([]const Entry, []const PackedEntry, []u8, u64, *Workspace, Limits, HeaderOptions) Exception!VolumeLayout = null,
};

const internal_api = Api{
    .inspect_count = onprem.inspectCount,
    .inspect_ordinal = onprem.inspectOrdinal,
    .decode_ordinal = onprem.decodeOrdinal,
    .packed_size = internalPackedSize,
    .write_packed = internalWritePacked,
    .join_volumes = onprem.joinVolumes,
    .decode_volumes = onprem.decodeVolumes,
    .volume_extents = onprem.volumeExtents,
    .write_volumes = internalWriteVolumes,
};

const vendor_api: Api = if (has_vendor) .{
    .inspect_count = vendor.inspectCount,
    .inspect_ordinal = vendor.inspectOrdinal,
    .decode_ordinal = vendor.decodeOrdinal,
    .packed_size = externalPackedSize(vendor),
    .write_packed = externalWritePacked(vendor),
} else undefined;

const system_api: Api = if (system_linked) .{
    .inspect_count = system.inspectCount,
    .inspect_ordinal = system.inspectOrdinal,
    .decode_ordinal = system.decodeOrdinal,
    .packed_size = externalPackedSize(system),
    .write_packed = externalWritePacked(system),
} else undefined;

fn apiFor(provider: Provider) Exception!*const Api {
    return switch (tagFor(provider) orelse return error.UnsupportedException) {
        .internal => &internal_api,
        .vendor => &vendor_api,
        .system => &system_api,
    };
}

pub fn isExternal(provider: Provider) bool {
    return switch (tagFor(provider) orelse return false) {
        .internal => false,
        .vendor, .system => true,
    };
}

pub fn isVendor(provider: Provider) bool {
    return tagFor(provider) == .vendor;
}

pub fn inspectCount(provider: Provider, archive: []const u8, workspace: *Workspace, limits: Limits, options: *const Options) Exception!u64 {
    const api = try apiFor(provider);
    return api.inspect_count(archive, workspace, limits, options);
}

pub fn inspectOrdinal(provider: Provider, archive: []const u8, workspace: *Workspace, limits: Limits, ordinal: u64, options: *const Options) Exception!Info {
    const api = try apiFor(provider);
    return api.inspect_ordinal(archive, workspace, limits, ordinal, options);
}

pub fn decodeOrdinal(provider: Provider, archive: []const u8, workspace: *Workspace, limits: Limits, ordinal: u64, output: []u8, options: Options) Exception!usize {
    const api = try apiFor(provider);
    return api.decode_ordinal(archive, workspace, limits, ordinal, output, options);
}

pub fn packedSize(provider: Provider, entries: []const Entry, packed_entries: []const PackedEntry, workspace: *Workspace, limits: Limits, header: HeaderOptions) Exception!usize {
    const api = try apiFor(provider);
    return api.packed_size(entries, packed_entries, workspace, limits, header);
}

pub fn writePacked(provider: Provider, entries: []const Entry, packed_entries: []const PackedEntry, output: []u8, workspace: *Workspace, limits: Limits, header: HeaderOptions) Exception!usize {
    const api = try apiFor(provider);
    return api.write_packed(entries, packed_entries, output, workspace, limits, header);
}

pub fn joinVolumes(provider: Provider, parts: []const []const u8, workspace: *Workspace, limits: Limits) Exception![]const u8 {
    const api = try apiFor(provider);
    const operation = api.join_volumes orelse return error.UnsupportedException;
    return operation(parts, workspace, limits);
}

pub fn decodeVolumes(provider: Provider, volumes: []const []const u8, workspace: *Workspace, limits: Limits, ordinal: u64, output: []u8, options: Options) Exception!usize {
    const api = try apiFor(provider);
    const operation = api.decode_volumes orelse return error.UnsupportedException;
    return operation(volumes, workspace, limits, ordinal, output, options);
}

pub fn volumeExtents(provider: Provider, required: usize, volume_size: u64) Exception!VolumeLayout {
    const api = try apiFor(provider);
    const operation = api.volume_extents orelse return error.UnsupportedException;
    return operation(required, volume_size);
}

pub fn writeVolumes(provider: Provider, entries: []const Entry, packed_entries: []const PackedEntry, output: []u8, volume_size: u64, workspace: *Workspace, limits: Limits, header: HeaderOptions) Exception!VolumeLayout {
    const api = try apiFor(provider);
    const operation = api.write_volumes orelse return error.UnsupportedException;
    return operation(entries, packed_entries, output, volume_size, workspace, limits, header);
}

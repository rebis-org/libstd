const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const deflate_seam = @import("../../leaf/deflate/seam.zig");
const model = @import("model.zig");
const read = @import("read.zig");
const volume = @import("volume.zig");
const writer = @import("write.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
pub const Coder = model.Coder;
pub const Entry = model.Entry;
pub const HeaderOptions = model.HeaderOptions;
pub const Info = model.Info;
pub const Options = model.Options;
pub const PackedEntry = model.PackedEntry;
pub const VolumeLayout = model.VolumeLayout;

pub fn pack(entries: []const Entry, provider: crypto.Provider, workspace: *Workspace, limits: Limits, failure_cause: *crypto.FailureCause) Exception![]const PackedEntry {
    return writer.pack(entries, provider, workspace, limits, failure_cause);
}

pub fn packedSize(entries: []const Entry, packed_entries: []const PackedEntry, workspace: *Workspace, provider: crypto.Provider, limits: Limits, header_options: HeaderOptions) Exception!usize {
    return writer.packedSize(entries, packed_entries, workspace, provider, limits, header_options);
}

pub fn write(entries: []const Entry, packed_entries: []const PackedEntry, output: []u8, workspace: *Workspace, provider: crypto.Provider, limits: Limits, header_options: HeaderOptions) Exception!usize {
    return writer.write(entries, packed_entries, output, workspace, provider, limits, header_options);
}

pub fn inspectCount(data: []const u8, workspace: *Workspace, limits: Limits, options: *const Options) Exception!u64 {
    const archive = try read.load(data, workspace, limits, options);
    return archive.count();
}

pub fn inspectOrdinal(data: []const u8, workspace: *Workspace, limits: Limits, ordinal: u64, options: *const Options) Exception!Info {
    const archive = try read.load(data, workspace, limits, options);
    return archive.info(ordinal);
}

pub fn decodeOrdinal(data: []const u8, workspace: *Workspace, limits: Limits, ordinal: u64, output: []u8, options: Options) Exception!usize {
    var local = options;
    local.failure_cause.* = .none;
    const archive = try read.load(data, workspace, limits, &local);
    return archive.decode(ordinal, output, workspace, limits, &local);
}

pub fn joinVolumes(volumes: []const []const u8, workspace: *Workspace, limits: Limits) Exception![]const u8 {
    return volume.join(volumes, workspace, limits);
}

pub fn decodeVolumes(volumes: []const []const u8, workspace: *Workspace, limits: Limits, ordinal: u64, output: []u8, options: Options) Exception!usize {
    var local = options;
    local.failure_cause.* = .none;
    const joined = try volume.join(volumes, workspace, limits);
    const archive = try read.load(joined, workspace, limits, &local);
    return archive.decode(ordinal, output, workspace, limits, &local);
}

pub fn volumeExtents(required: usize, volume_size: u64) Exception!VolumeLayout {
    return volume.extents(required, volume_size);
}

pub fn writeVolumes(entries: []const Entry, packed_entries: []const PackedEntry, output: []u8, volume_size: u64, workspace: *Workspace, provider: crypto.Provider, limits: Limits, header_options: HeaderOptions) Exception!VolumeLayout {
    return writer.writeVolumes(entries, packed_entries, output, volume_size, workspace, provider, limits, header_options);
}

fn hexBytes(comptime len: usize, comptime hex: []const u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (&out, 0..) |*byte, i| {
        byte.* = std.fmt.parseInt(u8, hex[2 * i ..][0..2], 16) catch unreachable;
    }
    return out;
}

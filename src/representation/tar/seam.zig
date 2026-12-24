const std = @import("std");

const entry_mod = @import("../entry.zig");
const seam = @import("../seam.zig");
const transform = @import("../transform.zig");
const offprem = @import("offprem.zig");
const onprem = @import("onprem.zig");
const steps = @import("steps.zig");

pub const Provider = seam.Provider;
pub const Exception = offprem.Exception;
pub const EntryInfo = onprem.EntryInfo;
pub const VolumeSegment = onprem.VolumeSegment;

const record = seam.record("tar", .grammar);
const impl = record.implementation;
pub const passthrough: transform.Stepped = transform.StepperOf(steps.Encode).erased;

pub fn inspectCount(provider: Provider, archive: []const u8) Exception!u64 {
    return seam.dispatch(impl, provider, onprem.inspectCount, offprem.inspectCount, .{archive});
}

pub fn decodeOrdinal(provider: Provider, archive: []const u8, ordinal: u64, output: []u8) Exception!usize {
    return seam.dispatch(impl, provider, onprem.decodeOrdinal, offprem.decodeOrdinal, .{ archive, ordinal, output });
}

pub fn archiveSize(provider: Provider, entries: []const entry_mod.Manifest) Exception!u64 {
    return seam.dispatch(impl, provider, onprem.archiveSize, offprem.archiveSize, .{entries});
}

pub fn encode(provider: Provider, entries: []const entry_mod.Manifest, output: []u8) Exception!usize {
    return seam.dispatch(impl, provider, onprem.encode, offprem.encode, .{ entries, output });
}

pub fn mayPublishSpan(provider: Provider) bool {
    return provider == .onprem;
}

pub fn inspectOrdinal(provider: Provider, archive: []const u8, ordinal: u64) Exception!EntryInfo {
    try seam.requireInternal(impl);
    _ = provider;
    return onprem.inspectOrdinal(archive, ordinal);
}

pub fn volumeInspectCount(provider: Provider, volumes: []const []const u8) Exception!u64 {
    return seam.dispatchOnprem(impl, provider, onprem.volumeInspectCount, .{volumes});
}

pub fn volumeInspectOrdinal(provider: Provider, volumes: []const []const u8, ordinal: u64) Exception!EntryInfo {
    return seam.dispatchOnprem(impl, provider, onprem.volumeInspectOrdinal, .{ volumes, ordinal });
}

pub fn volumeDecodeOrdinal(provider: Provider, volumes: []const []const u8, ordinal: u64, output: []u8, segments: []onprem.VolumeSegment) Exception!usize {
    return seam.dispatchOnprem(impl, provider, onprem.volumeDecodeOrdinal, .{ volumes, ordinal, output, segments });
}

pub fn volumeSizeGnu(provider: Provider, entries: []const entry_mod.Manifest, volume_size: u64) Exception!onprem.VolumePlan {
    return seam.dispatchOnprem(impl, provider, onprem.volumeSizeGnu, .{ entries, volume_size });
}

pub fn volumeEncodeGnu(provider: Provider, entries: []const entry_mod.Manifest, output: []u8, lengths: []u64, volume_size: u64) Exception!onprem.VolumePlan {
    return seam.dispatchOnprem(impl, provider, onprem.volumeEncodeGnu, .{ entries, output, lengths, volume_size });
}

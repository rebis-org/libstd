const std = @import("std");

const build_options = @import("options");
const seam = @import("seam");

const offprem = @import("offprem.zig");
const onprem = @import("onprem.zig");

const impl = build_options.grammar_impl;
pub const Provider = seam.Provider;
pub const Exception = offprem.Exception;
pub const Entry = onprem.Entry;
pub const EntryInfo = onprem.EntryInfo;
pub const VolumeSegment = onprem.VolumeSegment;

pub fn inspectCount(provider: Provider, archive: []const u8) Exception!u64 {
    return seam.dispatch(impl, provider, onprem.inspectCount, offprem.inspectCount, .{archive});
}

pub fn decodeOrdinal(provider: Provider, archive: []const u8, ordinal: u64, output: []u8) Exception!usize {
    return seam.dispatch(impl, provider, onprem.decodeOrdinal, offprem.decodeOrdinal, .{ archive, ordinal, output });
}

pub fn archiveSize(provider: Provider, entries: []const Entry) Exception!u64 {
    return seam.dispatch(impl, provider, onprem.archiveSize, offprem.archiveSize, .{entries});
}

pub fn encode(provider: Provider, entries: []const Entry, output: []u8) Exception!usize {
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

pub fn volumeSizeGnu(provider: Provider, entries: []const Entry, volume_size: u64) Exception!onprem.VolumePlan {
    return seam.dispatchOnprem(impl, provider, onprem.volumeSizeGnu, .{ entries, volume_size });
}

pub fn volumeEncodeGnu(provider: Provider, entries: []const Entry, output: []u8, lengths: []u64, volume_size: u64) Exception!onprem.VolumePlan {
    return seam.dispatchOnprem(impl, provider, onprem.volumeEncodeGnu, .{ entries, output, lengths, volume_size });
}

const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const seam = @import("../seam.zig");
const onprem = @import("onprem.zig");

pub const Exception = exception_prim.Exception;
const EntryInfo = entry_mod.Info;
const Entry = entry_mod.Manifest;
pub const Provider = seam.Provider;
pub const scratch_size = onprem.scratch_size;

const record = seam.record("squashfs", .grammar);
const impl = record.implementation;

const vendor_available = record.vendor_linked;
const vendor = if (vendor_available) @import("vendor.zig") else struct {};
const mksquashfs = if (vendor_available) @import("mksquashfs.zig") else struct {};

pub const default_provider: Provider = record.defaultProvider();

const Ops = struct {
    count: *const fn ([]const u8, []u8) Exception!u64,
    ordinal: *const fn ([]const u8, u64, []u8) Exception!EntryInfo,
    decode: *const fn ([]const u8, u64, []u8, []u8) Exception!usize,
    size: *const fn ([]const Entry, []u8) Exception!u64,
    encode: *const fn ([]const Entry, []u8, []u8) Exception!usize,
    encode_sized: *const fn ([]const Entry, []u8, u64, []u8) Exception!usize,
};

fn unsupportedCount(archive: []const u8, scratch: []u8) Exception!u64 {
    _ = archive;
    _ = scratch;
    return error.UnsupportedException;
}

fn unsupportedOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!EntryInfo {
    _ = archive;
    _ = ordinal;
    _ = scratch;
    return error.UnsupportedException;
}

fn unsupportedDecode(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    _ = archive;
    _ = ordinal;
    _ = output;
    _ = scratch;
    return error.UnsupportedException;
}

fn unsupportedSize(entries: []const Entry, scratch: []u8) Exception!u64 {
    _ = entries;
    _ = scratch;
    return error.UnsupportedException;
}

fn unsupportedEncode(entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    _ = entries;
    _ = output;
    _ = scratch;
    return error.UnsupportedException;
}

fn unsupportedEncodeSized(entries: []const Entry, output: []u8, planned: u64, scratch: []u8) Exception!usize {
    _ = entries;
    _ = output;
    _ = planned;
    _ = scratch;
    return error.UnsupportedException;
}

const unsupported_ops = Ops{
    .count = unsupportedCount,
    .ordinal = unsupportedOrdinal,
    .decode = unsupportedDecode,
    .size = unsupportedSize,
    .encode = unsupportedEncode,
    .encode_sized = unsupportedEncodeSized,
};

fn onpremEncodeSized(entries: []const Entry, output: []u8, planned: u64, scratch: []u8) Exception!usize {
    _ = planned;
    return onprem.encode(entries, output, scratch);
}

const onprem_ops = Ops{
    .count = onprem.inspectCount,
    .ordinal = onprem.inspectOrdinal,
    .decode = onprem.decodeOrdinal,
    .size = onprem.archiveSize,
    .encode = onprem.encode,
    .encode_sized = onpremEncodeSized,
};

const vendor_ops: Ops = if (vendor_available) .{
    .count = vendor.inspectCount,
    .ordinal = vendor.inspectOrdinal,
    .decode = vendor.decodeOrdinal,
    .size = mksquashfs.archiveSize,
    .encode = mksquashfs.encode,
    .encode_sized = mksquashfs.encodeSized,
} else unsupported_ops;

fn ops(comptime mode: @TypeOf(impl), provider: Provider) Ops {
    return switch (mode) {
        .onprem => if (provider == .onprem) onprem_ops else unsupported_ops,
        .offprem => unsupported_ops,
        .vendor => if (provider == .vendor) vendor_ops else unsupported_ops,
        .system => unsupported_ops,
        .mergeable => switch (provider) {
            .onprem => onprem_ops,
            .vendor => vendor_ops,
            .offprem, .system => unsupported_ops,
        },
    };
}

pub fn inspectCount(provider: Provider, archive: []const u8, scratch: []u8) Exception!u64 {
    return ops(impl, provider).count(archive, scratch);
}

pub fn inspectOrdinal(provider: Provider, archive: []const u8, ordinal: u64, scratch: []u8) Exception!EntryInfo {
    return ops(impl, provider).ordinal(archive, ordinal, scratch);
}

pub fn decodeOrdinal(provider: Provider, archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    return ops(impl, provider).decode(archive, ordinal, output, scratch);
}

pub fn archiveSize(provider: Provider, entries: []const Entry, scratch: []u8) Exception!u64 {
    return ops(impl, provider).size(entries, scratch);
}

pub fn encode(provider: Provider, entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    return ops(impl, provider).encode(entries, output, scratch);
}

pub fn encodeSized(provider: Provider, entries: []const Entry, output: []u8, planned: u64, scratch: []u8) Exception!usize {
    return ops(impl, provider).encode_sized(entries, output, planned, scratch);
}

pub fn scratchSize(provider: Provider) usize {
    return switch (impl) {
        .vendor, .mergeable => if (provider == .vendor) vendorScratchSize() else onprem.scratch_size,
        else => onprem.scratch_size,
    };
}

fn vendorScratchSize() usize {
    return if (comptime vendor_available) vendor.scratchSize() else onprem.scratch_size;
}

pub fn writeScratchSize(provider: Provider, entries: []const Entry) usize {
    return switch (impl) {
        .vendor, .mergeable => if (provider == .vendor) vendorWriteScratchSize(entries) else onprem.scratch_size,
        else => onprem.scratch_size,
    };
}

fn vendorWriteScratchSize(entries: []const Entry) usize {
    return if (comptime vendor_available) mksquashfs.writeScratchSize(entries) else onprem.scratch_size;
}

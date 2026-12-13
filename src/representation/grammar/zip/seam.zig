const std = @import("std");

const build_options = @import("options");
const seam = @import("seam");

const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const onprem = @import("onprem.zig");

pub const Provider = seam.Provider;
pub const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
pub const Entry = onprem.Entry;
pub const Info = onprem.Info;
pub const SpannedResult = onprem.SpannedResult;
pub const VolumePlan = onprem.VolumePlan;
pub const ZipDecodeOptions = onprem.ZipDecodeOptions;

const Mode = @TypeOf(build_options.grammar_impl);
const impl: Mode = if (build_options.grammar_system) .system else build_options.grammar_impl;
const has_vendor = impl == .vendor or impl == .mergeable;
const vendor = if (has_vendor) @import("vendor.zig") else struct {};
const system_linked = build_options.system_libzip and (impl == .system or impl == .mergeable);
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

fn internalInspectOrdinal(archive: []const u8, ordinal: usize, workspace: *Workspace, limits: Limits) Exception!Info {
    _ = workspace;
    return onprem.inspectOrdinal(archive, ordinal, limits);
}

fn internalEncode(entries: []const Entry, comment: []const u8, output: []u8, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!usize {
    return onprem.encode(entries, comment, output, crypto.default_provider, history, scratch, failure_cause);
}

fn internalEncodeSpanned(entries: []const Entry, comment: []const u8, output: []u8, volume_size: u64, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!SpannedResult {
    return onprem.encodeSpanned(entries, comment, output, volume_size, crypto.default_provider, history, scratch, failure_cause);
}

fn externalRequiredSize(comptime Backend: type) *const fn ([]const Entry, []const u8, []u8, []u8, *crypto.FailureCause) Exception!usize {
    return struct {
        fn call(entries: []const Entry, comment: []const u8, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!usize {
            _ = history;
            _ = scratch;
            failure_cause.* = .none;
            return Backend.requiredSize(entries, comment);
        }
    }.call;
}

fn externalEncode(comptime Backend: type) *const fn ([]const Entry, []const u8, []u8, []u8, []u8, *crypto.FailureCause) Exception!usize {
    return struct {
        fn call(entries: []const Entry, comment: []const u8, output: []u8, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!usize {
            _ = history;
            _ = scratch;
            failure_cause.* = .none;
            return Backend.encode(entries, comment, output);
        }
    }.call;
}

const Api = struct {
    inspect_count: *const fn ([]const u8, Limits) Exception!usize,
    inspect_ordinal: *const fn ([]const u8, usize, *Workspace, Limits) Exception!Info,
    decode_ordinal: *const fn ([]const u8, usize, []u8, ZipDecodeOptions) Exception!usize,
    required_size: *const fn ([]const Entry, []const u8, []u8, []u8, *crypto.FailureCause) Exception!usize,
    encode: *const fn ([]const Entry, []const u8, []u8, []u8, []u8, *crypto.FailureCause) Exception!usize,
    spanned_inspect_count: ?*const fn ([]const []const u8, []u8, []usize, Limits) Exception!usize = null,
    spanned_inspect_ordinal: ?*const fn ([]const []const u8, usize, []u8, []usize, Limits) Exception!Info = null,
    spanned_decode_ordinal: ?*const fn ([]const []const u8, usize, []u8, []u8, []usize, ZipDecodeOptions) Exception!usize = null,
    spanned_required_size: ?*const fn ([]const Entry, []const u8, []u8, []u8, *crypto.FailureCause) Exception!usize = null,
    encode_spanned: ?*const fn ([]const Entry, []const u8, []u8, u64, []u8, []u8, *crypto.FailureCause) Exception!SpannedResult = null,
    volume_extents: ?*const fn (usize, u64) Exception!VolumePlan = null,
};

const internal_api = Api{
    .inspect_count = onprem.inspectCount,
    .inspect_ordinal = internalInspectOrdinal,
    .decode_ordinal = onprem.decodeOrdinal,
    .required_size = onprem.requiredSize,
    .encode = internalEncode,
    .spanned_inspect_count = onprem.spannedInspectCount,
    .spanned_inspect_ordinal = onprem.spannedInspectOrdinal,
    .spanned_decode_ordinal = onprem.spannedDecodeOrdinal,
    .spanned_required_size = onprem.spannedRequiredSize,
    .encode_spanned = internalEncodeSpanned,
    .volume_extents = onprem.spannedVolumeExtents,
};

const vendor_api: Api = if (has_vendor) .{
    .inspect_count = vendor.inspectCount,
    .inspect_ordinal = vendor.inspectOrdinal,
    .decode_ordinal = vendor.decodeOrdinal,
    .required_size = externalRequiredSize(vendor),
    .encode = externalEncode(vendor),
} else undefined;

const system_api: Api = if (system_linked) .{
    .inspect_count = system.inspectCount,
    .inspect_ordinal = system.inspectOrdinal,
    .decode_ordinal = system.decodeOrdinal,
    .required_size = externalRequiredSize(system),
    .encode = externalEncode(system),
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

pub fn inspectCount(provider: Provider, archive: []const u8, limits: Limits) Exception!usize {
    return (try apiFor(provider)).inspect_count(archive, limits);
}

pub fn inspectOrdinal(provider: Provider, archive: []const u8, ordinal: usize, workspace: *Workspace, limits: Limits) Exception!Info {
    return (try apiFor(provider)).inspect_ordinal(archive, ordinal, workspace, limits);
}

pub fn decodeOrdinal(provider: Provider, archive: []const u8, ordinal: usize, output: []u8, options: ZipDecodeOptions) Exception!usize {
    return (try apiFor(provider)).decode_ordinal(archive, ordinal, output, options);
}

pub fn spannedInspectCount(provider: Provider, parts: []const []const u8, joined: []u8, disk_starts: []usize, limits: Limits) Exception!usize {
    const api = try apiFor(provider);
    const operation = api.spanned_inspect_count orelse return error.UnsupportedException;
    return operation(parts, joined, disk_starts, limits);
}

pub fn spannedInspectOrdinal(provider: Provider, parts: []const []const u8, ordinal: usize, joined: []u8, disk_starts: []usize, limits: Limits) Exception!Info {
    const api = try apiFor(provider);
    const operation = api.spanned_inspect_ordinal orelse return error.UnsupportedException;
    return operation(parts, ordinal, joined, disk_starts, limits);
}

pub fn spannedDecodeOrdinal(provider: Provider, parts: []const []const u8, ordinal: usize, output: []u8, joined: []u8, disk_starts: []usize, options: ZipDecodeOptions) Exception!usize {
    const api = try apiFor(provider);
    const operation = api.spanned_decode_ordinal orelse return error.UnsupportedException;
    return operation(parts, ordinal, output, joined, disk_starts, options);
}

pub fn requiredSize(provider: Provider, entries: []const Entry, comment: []const u8, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!usize {
    return (try apiFor(provider)).required_size(entries, comment, history, scratch, failure_cause);
}

pub fn spannedRequiredSize(provider: Provider, entries: []const Entry, comment: []const u8, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!usize {
    const api = try apiFor(provider);
    const operation = api.spanned_required_size orelse return error.UnsupportedException;
    return operation(entries, comment, history, scratch, failure_cause);
}

pub fn encode(provider: Provider, entries: []const Entry, comment: []const u8, output: []u8, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!usize {
    return (try apiFor(provider)).encode(entries, comment, output, history, scratch, failure_cause);
}

pub fn encodeSpanned(provider: Provider, entries: []const Entry, comment: []const u8, output: []u8, volume_size: u64, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!SpannedResult {
    const api = try apiFor(provider);
    const operation = api.encode_spanned orelse return error.UnsupportedException;
    return operation(entries, comment, output, volume_size, history, scratch, failure_cause);
}

pub fn spannedVolumeExtents(provider: Provider, total: usize, volume_size: u64) Exception!VolumePlan {
    const api = try apiFor(provider);
    const operation = api.volume_extents orelse return error.UnsupportedException;
    return operation(total, volume_size);
}

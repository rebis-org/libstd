const std = @import("std");

const seam = @import("../seam.zig");
const offprem = @import("offprem.zig");
const onprem = @import("onprem.zig");

pub const Provider = seam.Provider;
pub const Exception = offprem.Exception;
pub const InPlaceResult = onprem.InPlaceResult;
pub const Options = onprem.Options;

fn decodePredicate(r: seam.Record, provider: Provider) bool {
    return switch (r.implementation) {
        .system => provider == .system and r.system_linked,
        .vendor => provider == .vendor,
        .mergeable => provider != .system or r.system_linked,
        .offprem => provider == .offprem,
        .onprem => provider == .onprem,
    };
}

fn encodePredicate(r: seam.Record, provider: Provider) bool {
    return switch (r.implementation) {
        .system => provider == .system and r.system_linked,
        .vendor => provider == .vendor,
        .mergeable => provider != .system or r.system_linked,
        .offprem => provider == .offprem or provider == .onprem,
        .onprem => provider == .onprem or provider == .offprem,
    };
}

pub const record = seam.recordDirections("lzma2", .leaf, decodePredicate, encodePredicate);
const vendor = if (record.vendor_linked) @import("vendor.zig") else onprem;
const system = if (record.system_linked) @import("system.zig") else onprem;
pub const vendor_codec = if (record.vendor_linked) @import("vendor.zig") else struct {};
pub const system_codec = if (record.system_linked) @import("system.zig") else struct {};

pub const default_provider: Provider = record.defaultProvider();
pub const in_place_result = true;

pub fn decodeServed() bool {
    return record.served(default_provider);
}

pub fn decode(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return record.serveFixed(provider, onprem, offprem, vendor, system, "decode", .{ input, output, scratch, options });
}

pub fn decodeInPlace(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!InPlaceResult {
    return record.serveFixed(provider, onprem, offprem, vendor, system, "decodeInPlace", .{ input, output, scratch, options });
}

pub fn decodeStream(provider: Provider, reader: *std.Io.Reader, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    return record.serveFixed(provider, onprem, offprem, vendor, system, "decodeStream", .{ reader, writer, scratch, options });
}

pub fn decodedSize(provider: Provider, input: []const u8, scratch: []u8, options: Options) Exception!usize {
    return record.serveFixed(provider, onprem, offprem, vendor, system, "decodedSize", .{ input, scratch, options });
}

pub fn decodeWorkspaceSize(provider: Provider, decoded_size: ?usize, options: Options) usize {
    if (!record.served(provider)) return 0;
    return switch (provider) {
        .onprem => onprem.decodeWorkspaceSize(options.dictionary_size),
        .offprem => offprem.decodeWorkspaceSize(decoded_size, options),
        .vendor => vendor.decodeWorkspaceSize(options.dictionary_size),
        .system => system.decodeWorkspaceSize(options.dictionary_size),
    };
}

pub fn decodeInPlaceWorkspaceSize(provider: Provider, decoded_size: ?usize, options: Options) usize {
    if (!record.served(provider)) return 0;
    return switch (provider) {
        .onprem => onprem.decodeInPlaceWorkspaceSize(options.dictionary_size),
        .offprem => offprem.decodeInPlaceWorkspaceSize(decoded_size, options),
        .vendor => vendor.decodeInPlaceWorkspaceSize(options.dictionary_size),
        .system => system.decodeInPlaceWorkspaceSize(options.dictionary_size),
    };
}

pub fn decodeStreamWorkspaceSize(provider: Provider, decoded_size: ?usize, options: Options) usize {
    if (!record.served(provider)) return 0;
    return switch (provider) {
        .onprem => onprem.decodeWorkspaceSize(options.dictionary_size),
        .offprem => offprem.decodeStreamWorkspaceSize(decoded_size, options),
        .vendor => vendor.decodeWorkspaceSize(options.dictionary_size),
        .system => system.decodeWorkspaceSize(options.dictionary_size),
    };
}

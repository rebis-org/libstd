const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;

const seam = @import("../seam.zig");
const onprem = @import("onprem.zig");
const spec = @import("spec.zig");
pub const Options = @import("options.zig").Options;

const Exception = exception_prim.Exception;
pub const Provider = seam.Provider;

const record = seam.record("lz4", .leaf);
const impl = record.implementation;
const vendor = if (record.vendor_linked) @import("vendor.zig") else onprem;
const system = if (record.system_linked) @import("system.zig") else onprem;

pub const default_provider: Provider = record.defaultProvider();
pub const provider_bound = true;

pub fn decodeServed(provider: Provider) bool {
    return record.served(provider);
}

pub fn decode(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return record.serveFixed(provider, onprem, onprem, vendor, system, "decode", .{ input, output, scratch, options });
}

pub fn decodeInPlace(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return record.serveFixed(provider, onprem, onprem, vendor, system, "decodeInPlace", .{ input, output, scratch, options });
}

pub fn decodeToWriter(provider: Provider, input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    return record.serveFixed(provider, onprem, onprem, vendor, system, "decodeToWriter", .{ input, writer, scratch, options });
}

pub fn decodedSize(provider: Provider, input: []const u8, scratch: []u8, options: Options) Exception!usize {
    return record.serveFixed(provider, onprem, onprem, vendor, system, "decodedSize", .{ input, scratch, options });
}

pub fn requiredSize(provider: Provider, input: []const u8, scratch: []u8, options: Options) Exception!usize {
    return record.serveFixed(provider, onprem, onprem, vendor, system, "requiredSize", .{ input, scratch, options });
}

pub fn encode(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return record.serveFixed(provider, onprem, onprem, vendor, system, "encode", .{ input, output, scratch, options });
}

pub fn frameContentSize(provider: Provider, input: []const u8) Exception!?u64 {
    if (!record.served(provider)) return error.UnsupportedException;
    return spec.frameContentSize(input);
}

pub fn decompressBlock(provider: Provider, input: []const u8, output: []u8, prefix: []const u8) Exception!usize {
    if (!decodeServed(provider)) return error.UnsupportedException;
    return onprem.decompressBlock(input, output, prefix) catch |err| switch (err) {
        error.DataException => error.DataException,
        error.OutputTooSmall => error.CapacityException,
    };
}

pub fn decodeWorkspaceSize(provider: Provider) usize {
    _ = provider;
    return if (impl == .onprem or impl == .offprem or impl == .mergeable) onprem.decodeWorkspaceSize() else 0;
}

pub fn encodeWorkspaceSize(provider: Provider) usize {
    _ = provider;
    return if (impl == .onprem or impl == .offprem or impl == .mergeable) onprem.encodeWorkspaceSize() else 0;
}

pub fn encodedSizeBound(input_len: usize) usize {
    return spec.encodedSizeBound(input_len);
}

const std = @import("std");

const build_options = @import("options");
const seam = @import("seam");

const exception_prim = @import("../../../common/primitive/exception.zig");
const onprem = @import("onprem.zig");
const spec = @import("spec.zig");

pub const Provider = seam.Provider;
const Exception = exception_prim.Exception;
pub const Options = spec.Options;

const Mode = @TypeOf(build_options.leaf_impl);
const impl: Mode = if (build_options.leaf_system) .system else build_options.leaf_impl;
const vendor_linked = impl == .vendor or impl == .mergeable;
const system_linked = build_options.system_lz4 and (impl == .system or impl == .mergeable);
const vendor = if (vendor_linked) @import("vendor.zig") else onprem;
const system = if (system_linked) @import("system.zig") else onprem;

pub const default_provider: Provider = seam.defaultProvider(impl);
pub const provider_bound = true;

const Dispatch = struct {
    fn decode(comptime I: type, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
        return I.decode(input, output, scratch, options);
    }

    fn decodeInPlace(comptime I: type, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
        return I.decodeInPlace(input, output, scratch, options);
    }

    fn decodeToWriter(comptime I: type, input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
        return I.decodeToWriter(input, writer, scratch, options);
    }

    fn decodedSize(comptime I: type, input: []const u8, scratch: []u8, options: Options) Exception!usize {
        return I.decodedSize(input, scratch, options);
    }

    fn requiredSize(comptime I: type, input: []const u8, scratch: []u8, options: Options) Exception!usize {
        return I.requiredSize(input, scratch, options);
    }

    fn encode(comptime I: type, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
        return I.encode(input, output, scratch, options);
    }
};

pub fn decodeServed(provider: Provider) bool {
    return seam.fixedServed(impl, provider, system_linked);
}

pub fn decode(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, onprem, vendor, system, Dispatch.decode, .{ input, output, scratch, options });
}

pub fn decodeInPlace(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, onprem, vendor, system, Dispatch.decodeInPlace, .{ input, output, scratch, options });
}

pub fn decodeToWriter(provider: Provider, input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    return seam.serveFixed(impl, provider, system_linked, onprem, onprem, vendor, system, Dispatch.decodeToWriter, .{ input, writer, scratch, options });
}

pub fn decodedSize(provider: Provider, input: []const u8, scratch: []u8, options: Options) Exception!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, onprem, vendor, system, Dispatch.decodedSize, .{ input, scratch, options });
}

pub fn requiredSize(provider: Provider, input: []const u8, scratch: []u8, options: Options) Exception!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, onprem, vendor, system, Dispatch.requiredSize, .{ input, scratch, options });
}

pub fn encode(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, onprem, vendor, system, Dispatch.encode, .{ input, output, scratch, options });
}

pub fn frameContentSize(provider: Provider, input: []const u8) Exception!?u64 {
    if (!seam.fixedServed(impl, provider, system_linked)) return error.UnsupportedException;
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

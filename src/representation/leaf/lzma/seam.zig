const std = @import("std");

const build_options = @import("options");
const seam = @import("seam");

const offprem = @import("offprem.zig");
const onprem = @import("onprem.zig");

pub const Provider = seam.Provider;
pub const Exception = offprem.Exception;
pub const Options = onprem.Options;

const Mode = @TypeOf(build_options.leaf_impl);
const impl: Mode = if (build_options.leaf_system) .system else build_options.leaf_impl;
const vendor_linked = impl == .vendor or impl == .mergeable;
const system_linked = build_options.system_liblzma and (impl == .system or impl == .mergeable);
const vendor = if (vendor_linked) @import("vendor.zig") else onprem;
const system = if (system_linked) @import("system.zig") else onprem;

pub const default_provider: Provider = seam.defaultProvider(impl);

pub fn decodeServed() bool {
    return seam.fixedServed(impl, default_provider, system_linked);
}

const Dispatch = struct {
    fn decode(comptime I: type, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
        return I.decode(input, output, scratch, options);
    }

    fn decodeInPlace(comptime I: type, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
        return I.decodeInPlace(input, output, scratch, options);
    }

    fn decodedSize(comptime I: type, input: []const u8, scratch: []u8, options: Options) Exception!usize {
        return I.decodedSize(input, scratch, options);
    }

    fn decodeToWriter(comptime I: type, input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
        return I.decodeToWriter(input, writer, scratch, options);
    }
};

pub fn decode(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.decode, .{ input, output, scratch, options });
}

pub fn decodeInPlace(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.decodeInPlace, .{ input, output, scratch, options });
}

pub fn decodedSize(provider: Provider, input: []const u8, scratch: []u8, options: Options) Exception!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.decodedSize, .{ input, scratch, options });
}

pub fn decodeToWriter(provider: Provider, input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.decodeToWriter, .{ input, writer, scratch, options });
}

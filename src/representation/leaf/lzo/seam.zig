const seam = @import("seam");

const exception_prim = @import("../../../common/primitive/exception.zig");
const onprem = @import("onprem.zig");

pub const Provider = seam.Provider;
pub const Exception = exception_prim.Exception;
pub const Options = onprem.Options;

pub const default_provider: Provider = .onprem;

fn served(provider: Provider) bool {
    return provider == .onprem;
}

pub fn decodeWorkspaceSize() usize {
    return onprem.decodeWorkspaceSize();
}

pub fn encodeWorkspaceSize() usize {
    return onprem.encodeWorkspaceSize();
}

pub fn encodedSizeBound(input_len: usize) usize {
    return onprem.encodedSizeBound(input_len);
}

pub fn decodedSize(provider: Provider, input: []const u8, scratch: []u8, options: Options) Exception!usize {
    if (!served(provider)) return error.UnsupportedException;
    return onprem.decodedSize(input, scratch, options);
}

pub fn decodeInPlace(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    if (!served(provider)) return error.UnsupportedException;
    return onprem.decodeInPlace(input, output, scratch, options);
}

pub fn decodeToWriter(provider: Provider, input: []const u8, writer: *@import("std").Io.Writer, scratch: []u8, options: Options) Exception!void {
    if (!served(provider)) return error.UnsupportedException;
    return onprem.decodeToWriter(input, writer, scratch, options);
}

pub fn encode(provider: Provider, input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    if (!served(provider)) return error.UnsupportedException;
    return onprem.encode(input, output, scratch, options);
}

pub fn requiredSize(provider: Provider, input: []const u8, scratch: []u8, options: Options) Exception!usize {
    if (!served(provider)) return error.UnsupportedException;
    return onprem.requiredSize(input, scratch, options);
}

const exception_prim = @import("substrate").primitive.exception;
const io = @import("substrate").primitive.io;
const limits_prim = @import("substrate").primitive.limits;

const model = @import("model.zig");

const Exception = exception_prim.Exception;
const Limits = limits_prim.Limits;
const Workspace = io.Workspace;
pub const Entry = model.Entry;
pub const Info = model.Info;
pub const ZipDecodeOptions = model.Options;

const impl = @import("libzip.zig").Body(@import("vendor_c_libzip"), "stdk_vendor_libzip_");

pub const readMethodSupported = impl.readMethodSupported;
pub const writeMethodSupported = impl.writeMethodSupported;
pub const writeUnsupported = impl.writeUnsupported;

pub fn inspectCount(archive: []const u8, limits: Limits) Exception!usize {
    return impl.inspectCount(archive, limits);
}

pub fn inspectOrdinal(archive: []const u8, ordinal: usize, workspace: *Workspace, limits: Limits) Exception!Info {
    return impl.inspectOrdinal(archive, ordinal, workspace, limits);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: usize, output: []u8, options: ZipDecodeOptions) Exception!usize {
    return impl.decodeOrdinal(archive, ordinal, output, options);
}

pub fn requiredSize(entries: []const Entry, comment: []const u8) Exception!usize {
    return impl.requiredSize(entries, comment);
}

pub fn encode(entries: []const Entry, comment: []const u8, output: []u8) Exception!usize {
    return impl.encode(entries, comment, output);
}

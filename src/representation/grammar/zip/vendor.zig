const std = @import("std");

const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const vendor_invocation = @import("../../../common/primitive/invocation.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const model = @import("model.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
pub const Entry = model.Entry;
pub const Info = model.Info;
pub const ZipDecodeOptions = model.Options;

const impl = @import("libzip.zig").Body(@import("vendor_c_libzip"), "stdk_vendor_libzip_");

pub const readMethodSupported = impl.readMethodSupported;
pub const writeMethodSupported = impl.writeMethodSupported;
pub const writeUnsupported = impl.writeUnsupported;

pub fn inspectCount(archive: []const u8, limits: Limits) Exception!usize {
    vendor_invocation.note(.zip_inspect_count);
    return impl.inspectCount(archive, limits);
}

pub fn inspectOrdinal(archive: []const u8, ordinal: usize, workspace: *Workspace, limits: Limits) Exception!Info {
    vendor_invocation.note(.zip_inspect_ordinal);
    return impl.inspectOrdinal(archive, ordinal, workspace, limits);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: usize, output: []u8, options: ZipDecodeOptions) Exception!usize {
    vendor_invocation.note(.zip_decode_ordinal);
    return impl.decodeOrdinal(archive, ordinal, output, options);
}

pub fn requiredSize(entries: []const Entry, comment: []const u8) Exception!usize {
    vendor_invocation.note(.zip_required_size);
    return impl.requiredSize(entries, comment);
}

pub fn encode(entries: []const Entry, comment: []const u8, output: []u8) Exception!usize {
    vendor_invocation.note(.zip_encode);
    return impl.encode(entries, comment, output);
}

const method_store: u16 = 0;

fn decodeOptions(cause: *crypto.FailureCause) ZipDecodeOptions {
    return .{ .failure_cause = cause };
}

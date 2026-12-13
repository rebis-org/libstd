const std = @import("std");

const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const model = @import("model.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
pub const Entry = model.Entry;
pub const Info = model.Info;
pub const ZipDecodeOptions = model.Options;

const impl = @import("libzip.zig").Body(@import("system_libzip"), "");

pub const readMethodSupported = impl.readMethodSupported;
pub const writeMethodSupported = impl.writeMethodSupported;
pub const writeUnsupported = impl.writeUnsupported;
pub const inspectCount = impl.inspectCount;
pub const inspectOrdinal = impl.inspectOrdinal;
pub const decodeOrdinal = impl.decodeOrdinal;
pub const requiredSize = impl.requiredSize;
pub const encode = impl.encode;

fn decodeOptions(cause: *crypto.FailureCause) ZipDecodeOptions {
    return .{ .failure_cause = cause };
}

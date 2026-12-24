const io = @import("substrate").primitive.io;
const limits_prim = @import("substrate").primitive.limits;

const model = @import("model.zig");

const Limits = limits_prim.Limits;
const Workspace = io.Workspace;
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

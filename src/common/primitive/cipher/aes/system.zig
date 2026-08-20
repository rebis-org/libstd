const impl = @import("openssl.zig").Suite(@import("system_openssl"));

pub const Suite = impl;
pub const Enc128 = impl.Enc128;
pub const Dec128 = impl.Dec128;
pub const Enc192 = impl.Enc192;
pub const Dec192 = impl.Dec192;
pub const Enc256 = impl.Enc256;
pub const Dec256 = impl.Dec256;

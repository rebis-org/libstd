const std = @import("std");

const impl = @import("openssl.zig").Suite(@import("system_openssl"));

pub const Suite = impl;
pub const Enc128 = impl.Enc128;
pub const Dec128 = impl.Dec128;
pub const Enc256 = impl.Enc256;
pub const Dec256 = impl.Dec256;
pub const Aes192 = impl.Aes192;

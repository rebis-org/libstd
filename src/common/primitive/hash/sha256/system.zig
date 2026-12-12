const std = @import("std");

pub const Sha256 = @import("../openssl.zig").Sha256(@import("system_openssl"));

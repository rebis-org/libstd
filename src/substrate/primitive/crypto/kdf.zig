const std = @import("std");

const options = @import("options");
const seam = @import("seam");

const catalog = @import("../hash/digests.zig");
const pbkdf2_seam = @import("../hash/pbkdf2.zig");
const Exception = @import("../exception.zig").Exception;

pub fn pbkdf2HmacSha1(provider: seam.Provider, out: []u8, password: []const u8, salt: []const u8, rounds: u32) Exception!void {
    return pbkdf2Hmac(catalog.HmacSha1Onprem, catalog.HmacSha1Offprem, catalog.HmacSha1Vendor, catalog.HmacSha1System, provider, out, password, salt, rounds);
}

pub fn pbkdf2HmacSha256(provider: seam.Provider, out: []u8, password: []const u8, salt: []const u8, rounds: u32) Exception!void {
    return pbkdf2Hmac(catalog.HmacSha256Onprem, catalog.HmacSha256Offprem, catalog.HmacSha256Vendor, catalog.HmacSha256System, provider, out, password, salt, rounds);
}

fn pbkdf2Hmac(comptime PrfOnprem: type, comptime PrfOffprem: type, comptime PrfVendor: type, comptime PrfSystem: ?type, provider: seam.Provider, out: []u8, password: []const u8, salt: []const u8, rounds: u32) Exception!void {
    pbkdf2_seam.pbkdf2(PrfOnprem, PrfOffprem, PrfVendor, PrfSystem, provider, out, password, salt, rounds) catch |err| switch (err) {
        error.WeakParameters => return error.CallException,
        error.OutputTooLong => return error.ResourceException,
        error.UnsupportedException => return error.UnsupportedException,
    };
}

const std = @import("std");

const options = @import("options");
const seam = @import("seam");

const catalog = @import("../hash/digests.zig");
const pbkdf2_seam = @import("../hash/pbkdf2.zig");
const Exception = @import("../exception.zig").Exception;

pub const winzip_verify_length = 2;
pub const winzip_pbkdf2_rounds = 1000;
pub const winzip_hmac_length = 10;
pub const seven_zip_key_length = 32;
pub const seven_zip_cycles_max = 24;
pub const seven_zip_default_cycles = 19;

pub fn winzipKeyLength(strength: u8) Exception!usize {
    return switch (strength) {
        1 => 16,
        2 => 24,
        3 => 32,
        else => error.UnsupportedException,
    };
}

pub fn winzipSaltLength(strength: u8) Exception!usize {
    return (try winzipKeyLength(strength)) / 2;
}

pub fn winzipDeriveKey(provider: seam.Provider, password: []const u8, salt: []const u8, key_length: usize, out: []u8) Exception!void {
    if (key_length != 16 and key_length != 24 and key_length != 32) return error.CallException;
    const derived_length = std.math.add(usize, 2 * key_length, winzip_verify_length) catch return error.ResourceException;
    if (out.len < derived_length) return error.CallException;
    try pbkdf2HmacSha1(provider, out[0..derived_length], password, salt, @intCast(winzip_pbkdf2_rounds));
    return;
}

fn sevenZipKdfWith(comptime Sha: type, password_utf16: []const u8, salt: []const u8, num_cycles_power: u8, out_key: *[seven_zip_key_length]u8) Exception!void {
    if (num_cycles_power > seven_zip_cycles_max) return error.CallException;
    var sha = Sha.init(.{});
    const rounds: u64 = @as(u64, 1) << @intCast(num_cycles_power);
    var counter: [8]u8 = @splat(0);
    var index: u64 = 0;
    while (index < rounds) : (index += 1) {
        sha.update(salt);
        sha.update(password_utf16);
        std.mem.writeInt(u32, counter[0..4], @as(u32, @truncate(index)), .little);
        sha.update(&counter);
    }
    out_key.* = sha.finalResult();
}

pub fn sevenZipKdf(provider: seam.Provider, password_utf16: []const u8, salt: []const u8, num_cycles_power: u8, out_key: *[seven_zip_key_length]u8) Exception!void {
    return seam.serve(options.sha256_impl, provider, catalog.Sha256Onprem, catalog.Sha256Offprem, catalog.Sha256Vendor, catalog.Sha256System, sevenZipKdfWith, .{ password_utf16, salt, num_cycles_power, out_key });
}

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

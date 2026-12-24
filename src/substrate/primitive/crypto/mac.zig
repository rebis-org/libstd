const seam = @import("seam");

const catalog = @import("../hash/digests.zig");

pub const hmac_sha1_length = catalog.HmacSha1.mac_length;
pub const hmac_sha256_length = catalog.HmacSha256.mac_length;

pub fn hmacWith(comptime H: type, provider: seam.Provider, out: *[H.mac_length]u8, message: []const u8, key: []const u8) void {
    var hmac = H.bind(provider, key);
    hmac.update(message);
    hmac.final(out);
}

pub fn sha1(provider: seam.Provider, out: *[hmac_sha1_length]u8, message: []const u8, key: []const u8) void {
    hmacWith(catalog.HmacSha1, provider, out, message, key);
}

pub fn sha256(provider: seam.Provider, out: *[hmac_sha256_length]u8, message: []const u8, key: []const u8) void {
    hmacWith(catalog.HmacSha256, provider, out, message, key);
}

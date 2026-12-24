const std = @import("std");

const options = @import("options");
const seam = @import("seam");
const crypto = @import("substrate").primitive.crypto;
const exception_prim = @import("substrate").primitive.exception;

const Exception = exception_prim.Exception;

pub const seven_zip_key_length = 32;
pub const seven_zip_cycles_max = 24;
pub const seven_zip_default_cycles = 19;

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
    return seam.serve(options.sha256_impl, provider, crypto.Sha256Onprem, crypto.Sha256Offprem, crypto.Sha256Vendor, crypto.Sha256System, sevenZipKdfWith, .{ password_utf16, salt, num_cycles_power, out_key });
}

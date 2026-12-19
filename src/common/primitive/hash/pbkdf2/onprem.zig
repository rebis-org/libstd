const std = @import("std");

pub const WeakParametersError = error{WeakParameters};
pub const OutputTooLongError = error{OutputTooLong};

pub fn pbkdf2(dk: []u8, password: []const u8, salt: []const u8, rounds: u32, comptime Prf: type) (WeakParametersError || OutputTooLongError)!void {
    if (Prf.mac_length == 0) @compileError("pbkdf2 requires a non-zero MAC length");
    if (rounds < 1) return error.WeakParameters;
    const blocks = dk.len / Prf.mac_length + @intFromBool(dk.len % Prf.mac_length != 0);
    if (blocks > std.math.maxInt(u32)) return error.OutputTooLong;

    var block_counter: u32 = 1;
    var offset: usize = 0;
    while (offset < dk.len) : (block_counter +%= 1) {
        const base = Prf.init(password);
        var first = base;
        first.update(salt);
        var counter_be: [4]u8 = undefined;
        std.mem.writeInt(u32, &counter_be, block_counter, .big);
        first.update(&counter_be);
        var block_mac: [Prf.mac_length]u8 = first.finalResult();
        var xor_acc = block_mac;
        var round: u32 = 1;
        while (round < rounds) : (round += 1) {
            var iter = base;
            iter.update(&block_mac);
            block_mac = iter.finalResult();
            for (&xor_acc, block_mac) |*byte, other| byte.* ^= other;
        }
        const copy_len = @min(Prf.mac_length, dk.len - offset);
        @memcpy(dk[offset..][0..copy_len], xor_acc[0..copy_len]);
        offset += copy_len;
    }
}

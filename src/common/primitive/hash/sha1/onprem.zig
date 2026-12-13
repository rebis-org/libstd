const builtin = @import("builtin");
const std = @import("std");

const options = @import("options");
const seam = @import("seam");

const merkle = @import("../merkle.zig");

const initial_state: [5]u32 = .{ 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };

const has_arm8sha1 = !options.sha1_portable and builtin.target.cpu.arch == .aarch64 and
    builtin.zig_backend != .stage2_c and builtin.target.cpu.has(.aarch64, .sha2);

pub const Sha1 = merkle.Digest(5, 20, initial_state, compressSha1);

fn compressSha1(state: *align(16) [5]u32, block: *const [64]u8) void {
    if (comptime has_arm8sha1) {
        compressAarch64(state, block);
        return;
    }
    compressScalar(state, block);
}

fn compressAarch64(state: *align(16) [5]u32, block: *const [64]u8) void {
    const V4u32 = @Vector(4, u32);
    const k4 = [4]V4u32{
        @splat(0x5A827999),
        @splat(0x6ED9EBA1),
        @splat(0x8F1BBCDC),
        @splat(0xCA62C1D6),
    };

    const words: [16]u32 = std.mem.bytesToValue([16]u32, block);
    var schedule: [4]V4u32 = undefined;
    inline for (0..4) |group| {
        schedule[group] = @byteSwap(@as(V4u32, words[4 * group ..][0..4].*));
    }

    var abcd: V4u32 = state[0..4].*;
    const e1: V4u32 = .{ state[4], 0, 0, 0 };
    var e2: V4u32 = undefined;
    var e3: V4u32 = undefined;

    inline for (0..20) |group| {
        if (group >= 4) {
            schedule[group % 4] = asm ("sha1su0.4s %[d], %[n], %[m]"
                : [d] "=w" (-> V4u32),
                : [_] "0" (schedule[group % 4]),
                  [n] "w" (schedule[(group + 1) % 4]),
                  [m] "w" (schedule[(group + 2) % 4]),
            );
            schedule[group % 4] = asm ("sha1su1.4s %[d], %[fourth]"
                : [d] "=w" (-> V4u32),
                : [_] "0" (schedule[group % 4]),
                  [fourth] "w" (schedule[(group + 3) % 4]),
            );
        }
        const wk: V4u32 = schedule[group % 4] +% k4[group / 5];
        const round = switch (group / 5) {
            0 => "c",
            1 => "p",
            2 => "m",
            else => "p",
        };
        if (group % 2 == 1) {
            e3 = asm ("sha1h s3, s0"
                : [eout] "={v3}" (-> V4u32),
                : [abcd_ro] "{v0}" (abcd),
            );
        } else {
            e2 = asm ("sha1h s2, s0"
                : [eout] "={v2}" (-> V4u32),
                : [abcd_ro] "{v0}" (abcd),
            );
        }
        if (group == 0) {
            abcd = asm ("sha1" ++ round ++ ".4s q0, s1, %[wk]"
                : [abcd] "={v0}" (-> V4u32),
                : [_] "0" (abcd),
                  [wk] "w" (wk),
                  [ein] "{v1}" (e1),
            );
        } else if (group % 2 == 1) {
            abcd = asm ("sha1" ++ round ++ ".4s q0, s2, %[wk]"
                : [abcd] "={v0}" (-> V4u32),
                : [_] "0" (abcd),
                  [wk] "w" (wk),
                  [ein] "{v2}" (e2),
            );
        } else {
            abcd = asm ("sha1" ++ round ++ ".4s q0, s3, %[wk]"
                : [abcd] "={v0}" (-> V4u32),
                : [_] "0" (abcd),
                  [wk] "w" (wk),
                  [ein] "{v3}" (e3),
            );
        }
    }

    state[0..4].* = abcd +% @as(V4u32, state[0..4].*);
    state[4] = e1[0] +% e3[0];
}

fn compressScalar(state: *align(16) [5]u32, block: *const [64]u8) void {
    var w: [16]u32 = undefined;
    for (0..16) |index| {
        w[index] = std.mem.readInt(u32, block[4 * index ..][0..4], .big);
    }
    var a = state[0];
    var b = state[1];
    var c = state[2];
    var d = state[3];
    var e = state[4];
    inline for ([4]u32{ 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6 }, 0..) |k, group| {
        inline for (0..20) |round| {
            const index: usize = group * 20 + round;
            if (index >= 16) {
                const value = w[(index - 3) & 15] ^ w[(index - 8) & 15] ^ w[(index - 14) & 15] ^ w[index & 15];
                w[index & 15] = std.math.rotl(u32, value, @as(u32, 1));
            }
            const f: u32 = switch (group) {
                0 => (b & c) | (~b & d),
                1 => b ^ c ^ d,
                2 => (b & c) | (b & d) | (c & d),
                else => b ^ c ^ d,
            };
            const t = std.math.rotl(u32, a, @as(u32, 5)) +% f +% e +% k +% w[index & 15];
            e = d;
            d = c;
            c = std.math.rotl(u32, b, @as(u32, 30));
            b = a;
            a = t;
        }
    }
    state[0] +%= a;
    state[1] +%= b;
    state[2] +%= c;
    state[3] +%= d;
    state[4] +%= e;
}

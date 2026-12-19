const std = @import("std");

const seam = @import("seam");

const checksum = @import("../../../common/primitive/checksum.zig");
const exception = @import("../../../common/primitive/exception.zig");

const Exception = exception.Exception;

pub const gf_exp_len: usize = 262141;
pub const gf_log_len: usize = 65536;

pub const Layout = struct {
    p: usize,
    nd: usize,
    ch: usize,
    u: usize,
    nsub: usize,
    poff: usize,
    unit_size: usize,
    last_chunk: usize,

    pub fn dataLen(self: Layout) Exception!usize {
        return std.math.mul(usize, self.u, self.unit_size) catch error.InternalException;
    }
};

pub fn layoutFor(p: usize, percent: usize) Exception!Layout {
    if (p == 0) return error.InternalException;
    const nd: usize = @min(@as(usize, 200), p / 1024 + @intFromBool(p % 1024 != 0));
    const u_prod = std.math.mul(usize, percent, 2 * nd) catch return error.InternalException;
    const u: usize = @max(@as(usize, 1), u_prod / 200);
    const ch0 = std.math.divCeil(usize, p, nd) catch return error.InternalException;
    const ch = ch0 + (ch0 & 1);
    const head = std.math.mul(usize, ch, nd - 1) catch return error.InternalException;
    if (head >= p) return error.InternalException;
    const last_chunk = p - head;
    const nsub = std.math.divCeil(usize, ch, 65536) catch return error.InternalException;
    const poff = 72 + nd * 8;
    const nsub_poff = std.math.mul(usize, nsub, poff) catch return error.InternalException;
    const unit_size = std.math.add(usize, nsub_poff, ch) catch return error.InternalException;
    return .{ .p = p, .nd = nd, .ch = ch, .u = u, .nsub = nsub, .poff = poff, .unit_size = unit_size, .last_chunk = last_chunk };
}

pub fn initTables(exp: []u16, log: []u32) Exception!void {
    if (exp.len < gf_exp_len) return error.InternalException;
    if (log.len < gf_log_len) return error.InternalException;
    @memset(exp, 0);
    @memset(log, 0);
    var e: u32 = 1;
    var l: u32 = 0;
    while (l < 65535) : ({
        l += 1;
        e <<= 1;
        if (e > 65535) e ^= 0x1100B;
    }) {
        log[e] = l;
        exp[l] = @intCast(e);
        exp[l + 65535] = @intCast(e);
    }
    log[0] = 131070;
}

fn gfMul(a: u16, b: u16, exp: []const u16, log: []const u32) u16 {
    return exp[@as(usize, log[a]) + log[b]];
}

fn gfInv(a: u16, exp: []const u16, log: []const u32) u16 {
    if (a == 0) return 0;
    return exp[65535 - @as(usize, log[a])];
}

const crc64_raw_table = seam.byteTable(u64, 0xC96C5795D7870F42, true);

pub fn crc64Raw(input: []const u8) u64 {
    var crc: u64 = 0;
    for (input) |b| {
        crc = crc64_raw_table[@as(u8, @truncate(crc)) ^ b] ^ (crc >> 8);
    }
    return crc;
}

fn chunkWord(protected: []const u8, layout: Layout, k: usize, col: usize) u16 {
    const clen = if (k == layout.nd - 1) layout.last_chunk else layout.ch;
    const off = col * 2;
    if (off >= clen) return 0;
    const lo: u16 = protected[k * layout.ch + off];
    const hi: u16 = if (off + 1 >= clen) 0 else protected[k * layout.ch + off + 1];
    return lo | (hi << 8);
}

fn writeSubBlock(
    protected: []const u8,
    layout: Layout,
    mx: []const u16,
    slot: u64,
    exp: []const u16,
    log: []const u32,
    unit_index: usize,
    sub_index: usize,
    sb: []u8,
) Exception!void {
    const j = sub_index;
    const slice_len: usize = @min(@as(usize, 65536), layout.ch - j * 65536);
    const sub_size = layout.poff + slice_len;
    std.mem.writeInt(u32, sb[0..4], 0x7d42527b, .little);
    std.mem.writeInt(u32, sb[12..16], std.math.cast(u32, sub_size) orelse return error.CallException, .little);
    std.mem.writeInt(u32, sb[16..20], std.math.cast(u32, layout.poff) orelse return error.CallException, .little);
    sb[20] = 1;
    sb[21] = 1;
    std.mem.writeInt(u64, sb[22..30], @as(u64, j) * 65536, .little);
    std.mem.writeInt(u32, sb[30..34], std.math.cast(u32, layout.last_chunk -| j * 65536) orelse return error.CallException, .little);
    std.mem.writeInt(u64, sb[34..42], layout.p, .little);
    std.mem.writeInt(u64, sb[42..50], layout.ch, .little);
    std.mem.writeInt(u64, sb[50..58], layout.unit_size, .little);
    std.mem.writeInt(u16, sb[58..60], std.math.cast(u16, layout.nd) orelse return error.CallException, .little);
    std.mem.writeInt(u16, sb[60..62], std.math.cast(u16, layout.u) orelse return error.CallException, .little);
    std.mem.writeInt(u16, sb[62..64], std.math.cast(u16, unit_index) orelse return error.CallException, .little);
    var k: usize = 0;
    while (k < layout.nd) : (k += 1) {
        const clen = if (k == layout.nd - 1) layout.last_chunk else layout.ch;
        const lo = j * 65536;
        const entry: u64 = if (lo < clen)
            crc64Raw(protected[k * layout.ch + lo .. k * layout.ch + @min(lo + 65536, clen)])
        else
            0;
        std.mem.writeInt(u64, sb[64 + k * 8 ..][0..8], entry, .little);
    }
    std.mem.writeInt(u64, sb[64 + layout.nd * 8 ..][0..8], slot, .little);
    var w: usize = 0;
    while (w < slice_len / 2) : (w += 1) {
        const col = j * 32768 + w;
        var acc: u16 = 0;
        var k2: usize = 0;
        while (k2 < layout.nd) : (k2 += 1) {
            acc ^= gfMul(mx[k2], chunkWord(protected, layout, k2, col), exp, log);
        }
        std.mem.writeInt(u16, sb[layout.poff + w * 2 ..][0..2], acc, .little);
    }
    var crc = checksum.XzCrc64.init({});
    crc.update(sb[12..sub_size]);
    std.mem.writeInt(u64, sb[4..12], crc.final({}), .little);
}

pub fn encodeUnits(
    protected: []const u8,
    layout: Layout,
    slot: u64,
    out: []u8,
    exp: []u16,
    log: []u32,
) Exception!void {
    if (protected.len != layout.p) return error.InternalException;
    if ((std.math.add(usize, layout.u, layout.nd) catch return error.InternalException) > 65535)
        return error.InternalException;
    const data_len = try layout.dataLen();
    if (out.len < data_len) return error.CapacityException;
    if (exp.len < gf_exp_len or log.len < gf_log_len) return error.InternalException;
    if (exp[0] != 1 or exp[1] != 2 or exp[2] != 4) return error.InternalException;
    if (layout.nd < 1 or layout.nd > 200) return error.InternalException;
    if (layout.u < 1) return error.InternalException;
    if (layout.nsub < 1) return error.InternalException;
    if (layout.ch < 2 or layout.ch % 2 != 0) return error.InternalException;
    if (layout.last_chunk < 1 or layout.last_chunk > layout.ch) return error.InternalException;
    const head = std.math.mul(usize, layout.ch, layout.nd - 1) catch return error.InternalException;
    if (head >= layout.p) return error.InternalException;
    const tail = std.math.add(usize, head, layout.last_chunk) catch return error.InternalException;
    if (tail != layout.p) return error.InternalException;
    if (layout.poff != 72 + layout.nd * 8) return error.InternalException;
    if (layout.poff > std.math.maxInt(u32) - 65536) return error.InternalException;
    const nsub_poff = std.math.mul(usize, layout.nsub, layout.poff) catch return error.InternalException;
    const unit_expect = std.math.add(usize, nsub_poff, layout.ch) catch return error.InternalException;
    if (layout.unit_size != unit_expect) return error.InternalException;
    const sub_span = std.math.mul(usize, layout.nsub, 65536) catch return error.InternalException;
    if (layout.ch > sub_span or layout.ch <= sub_span - 65536) return error.InternalException;
    var mx: [200]u16 = undefined;
    var m: usize = 0;
    while (m < layout.u) : (m += 1) {
        var k: usize = 0;
        while (k < layout.nd) : (k += 1) {
            mx[k] = gfInv(@intCast((m + layout.nd) ^ k), exp, log);
        }
        var j: usize = 0;
        while (j < layout.nsub) : (j += 1) {
            const slice_len: usize = @min(@as(usize, 65536), layout.ch - j * 65536);
            const sub_size = layout.poff + slice_len;
            const base = m * layout.unit_size + j * (65536 + layout.poff);
            const end = base + sub_size;
            if (end > out.len) return error.InternalException;
            try writeSubBlock(protected, layout, mx[0..layout.nd], slot, exp, log, m, j, out[base..end]);
        }
    }
}

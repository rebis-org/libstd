const builtin = @import("builtin");
const std = @import("std");

pub const Distance = struct {
    code: u8,

    pub fn fromSpan(value: u64) ?Distance {
        if (value == 0 or value > 256) return null;
        return .{ .code = @intCast(value - 1) };
    }

    pub fn fromWire(code: u8) Distance {
        return .{ .code = code };
    }

    pub const one: Distance = .{ .code = 0 };

    pub fn span(self: Distance) usize {
        return @as(usize, self.code) + 1;
    }

    pub fn wire(self: Distance) u8 {
        return self.code;
    }
};

const Direction = enum { encode, decode };

const width = if (builtin.zig_backend == .stage2_c)
    1
else
    std.simd.suggestVectorLength(u8) orelse 1;

const Vec = @Vector(width, u8);

pub fn encode(code: []u8, distance: Distance) void {
    apply(code, distance, .encode);
}

pub fn decode(code: []u8, distance: Distance) void {
    apply(code, distance, .decode);
}

fn apply(code: []u8, distance: Distance, comptime direction: Direction) void {
    const span = distance.span();
    if (comptime width == 1) return scalar(code, span, direction);
    if (code.len < width) return scalar(code, span, direction);
    switch (direction) {
        .encode => encodeBlocks(code, span),
        .decode => decodeBlocks(code, span),
    }
}

fn encodeBlocks(code: []u8, span: usize) void {
    const n = code.len;
    if (n <= span) return;
    const tail_start = span + ((n - span) / width) * width;
    encodeTail(code, tail_start, span);
    var p = tail_start;
    while (p > span) {
        p -= width;
        const input: Vec = @bitCast(code[p..][0..width].*);
        const pred: Vec = @bitCast(code[p - span ..][0..width].*);
        code[p..][0..width].* = @bitCast(input -% pred);
    }
}

fn decodeBlocks(code: []u8, span: usize) void {
    if (span <= width) {
        inline for (1..width + 1) |d| {
            if (span == d) return decodeFold(code, d);
        }
        unreachable;
    }
    decodeLoad(code, span);
}

fn decodeLoad(code: []u8, span: usize) void {
    const n = code.len;
    var p = span;
    while (p + width <= n) : (p += width) {
        const input: Vec = @bitCast(code[p..][0..width].*);
        const pred: Vec = @bitCast(code[p - span ..][0..width].*);
        code[p..][0..width].* = @bitCast(input +% pred);
    }
    decodeTail(code, p, span);
}

fn decodeFold(code: []u8, comptime span: usize) void {
    const boundary: @Vector(width, i32) = comptime boundaryMask(span);
    var carry: Vec = @splat(0);
    var p: usize = 0;
    while (p + width <= code.len) : (p += width) {
        const input: Vec = @bitCast(code[p..][0..width].*);
        var scanned = input;
        comptime var s = span;
        inline while (s < width) : (s *= 2) {
            scanned +%= shift(scanned, s);
        }
        scanned +%= @shuffle(u8, carry, undefined, boundary);
        code[p..][0..width].* = @bitCast(scanned);
        carry = scanned;
    }
    decodeTail(code, p, span);
}

fn shift(v: Vec, comptime s: usize) Vec {
    const zeros: Vec = @splat(0);
    const mask: @Vector(width, i32) = comptime @bitCast(shiftMask(s));
    return @shuffle(u8, v, zeros, mask);
}

fn shiftMask(comptime s: usize) [width]i32 {
    var mask: [width]i32 = undefined;
    for (0..width) |k| mask[k] = @as(i32, @intCast(k)) - @as(i32, @intCast(s));
    return mask;
}

fn boundaryMask(comptime span: usize) @Vector(width, i32) {
    var mask: [width]i32 = undefined;
    for (0..width) |k| mask[k] = @intCast(width + (k % span) - span);
    return @bitCast(mask);
}

fn encodeTail(code: []u8, first: usize, span: usize) void {
    var i = code.len;
    while (i > first) {
        i -= 1;
        if (i >= span) code[i] -%= code[i - span];
    }
}

fn decodeTail(code: []u8, first: usize, span: usize) void {
    var i = first;
    while (i < code.len) : (i += 1) {
        if (i >= span) code[i] +%= code[i - span];
    }
}

fn scalar(code: []u8, span: usize, comptime direction: Direction) void {
    switch (direction) {
        .encode => encodeTail(code, 0, span),
        .decode => decodeTail(code, 0, span),
    }
}

fn referenceEncode(input: []const u8, output: []u8, span: usize) void {
    for (output, 0..) |*byte, i| {
        byte.* = input[i] -% if (i >= span) input[i - span] else 0;
    }
}

fn referenceDecode(input: []const u8, output: []u8, span: usize) void {
    for (output, 0..) |*byte, i| {
        byte.* = input[i] +% if (i >= span) output[i - span] else 0;
    }
}

const test_sizes = [_]usize{ 0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023, 4096, 65536 };

const std = @import("std");

pub inline fn rotl(x: anytype, comptime n: std.math.Log2Int(@TypeOf(x))) @TypeOf(x) {
    comptime std.debug.assert(n != 0);
    const T = @TypeOf(x);
    const m: std.math.Log2Int(T) = @intCast(@as(u32, @bitSizeOf(T)) - n);
    return (x << n) | (x >> m);
}

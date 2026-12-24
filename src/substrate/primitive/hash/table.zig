pub fn byteTable(comptime T: type, comptime poly: T, comptime reflected: bool) [256]T {
    @setEvalBranchQuota(10000);
    const bits = @bitSizeOf(T);
    var table: [256]T = undefined;
    for (0..256) |i| {
        var crc: T = if (reflected) @intCast(i) else @as(T, @intCast(i)) << @intCast(bits - 8);
        var j: u32 = 0;
        while (j < 8) : (j += 1) {
            if (reflected) {
                crc = if (crc & 1 != 0) (crc >> 1) ^ poly else crc >> 1;
            } else {
                const high: T = @as(T, 1) << @intCast(bits - 1);
                crc = if (crc & high != 0) (crc << 1) ^ poly else crc << 1;
            }
        }
        table[i] = crc;
    }
    return table;
}

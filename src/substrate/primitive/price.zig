pub fn Scale(comptime shift: u5) type {
    return struct {
        pub const unit: u32 = @as(u32, 1) << shift;

        pub fn fromBits(bits: u32) u32 {
            return bits << shift;
        }

        pub fn roundedFromBits(bits: f64) u32 {
            return @intFromFloat(@round(bits * @as(f64, @floatFromInt(unit))));
        }

        pub fn ceilingBits(count: u32, total: u32, max_bits: u32) u32 {
            if (count == 0 or total == 0) return max_bits << shift;
            var bits: u32 = 0;
            while ((@as(u64, count) << @intCast(bits)) < total and bits < max_bits) bits += 1;
            return bits << shift;
        }

        pub fn headerOverhead(header_bits: u64, tokens: u64) u32 {
            return @intCast((header_bits << shift) / @max(@as(u64, 1), tokens));
        }
    };
}

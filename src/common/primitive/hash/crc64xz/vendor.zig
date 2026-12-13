const builtin = @import("builtin");
const std = @import("std");

const seam = @import("seam");
const c = @import("vendor_c_sevenzip");

const num_tables = 12;
const poly: u64 = 0xC96C5795D7870F42;
const init_value: u64 = 0xFFFF_FFFF_FFFF_FFFF;

const tables: [256 * num_tables]u64 = blk: {
    @setEvalBranchQuota(1_000_000);
    var values: [256 * num_tables]u64 = undefined;
    for (0..256) |index| {
        var register: u64 = index;
        var round: usize = 0;
        while (round < 8) : (round += 1) {
            register = (register >> 1) ^ (poly & (@as(u64, 0) -% (register & 1)));
        }
        values[index] = register;
    }
    for (0..256 * (num_tables - 1)) |index| {
        const previous = values[index];
        values[256 + index] = values[@as(u8, @truncate(previous))] ^ (previous >> 8);
    }
    if (builtin.cpu.arch.endian() == .big) {
        for (&values) |*value| value.* = @byteSwap(value.*);
    }
    break :blk values;
};

fn updateForeign(state: u64, input: []const u8) u64 {
    if (comptime builtin.cpu.arch.endian() == .big) {
        return c.stdk_vendor_sevenzip_XzCrc64UpdateBeT12(state, input.ptr, input.len, &tables);
    }
    return c.stdk_vendor_sevenzip_XzCrc64UpdateT12(state, input.ptr, input.len, &tables);
}

pub const XzCrc64 = struct {
    state: u64 = init_value,

    pub const digest_length = 8;
    pub const mac_length = 0;

    pub fn init() @This() {
        return .{};
    }

    pub fn update(self: *@This(), input: []const u8) void {
        if (input.len == 0) return;
        self.state = updateForeign(self.state, input);
    }

    pub fn final(self: *const @This()) u64 {
        return self.state ^ init_value;
    }
};

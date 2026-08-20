const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const unit_size = 12;
pub const num_indexes = 38;
pub const int_bits = 7;
pub const period_bits = 7;
pub const bin_scale = @as(u32, 1) << (int_bits + period_bits);
pub const bin_shift = int_bits + period_bits;
pub const top_value = @as(u32, 1) << 24;
pub const max_freq = 124;
pub const init_bin_esc = [_]u16{ 0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051 };
pub const exp_escape = [_]u8{ 25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2 };

pub const Occurrence = extern struct {
    symbol: u8,
    freq: u8,
    successor_low: u16,
    successor_high: u16,
};

pub const See = extern struct {
    summ: u16,
    shift: u8,
    count: u8,
};

pub const Escape = struct {
    see: *See,
    esc_freq: u32,
};

pub inline fn successor(s: *const Occurrence) u32 {
    return @as(u32, s.successor_low) | (@as(u32, s.successor_high) << 16);
}

pub inline fn setSuccessor(s: *Occurrence, successor_off: u32) void {
    s.successor_low = @truncate(successor_off);
    s.successor_high = @truncate(successor_off >> 16);
}

pub inline fn updateProb1(prob: anytype) @TypeOf(prob) {
    const mean = (prob + (1 << (period_bits - 2))) >> period_bits;
    return prob - mean;
}

pub fn fillUnitClasses(units2_indx: *[128]u8, indx2_units: *[num_indexes]u8) void {
    var i: usize = 0;
    var k: usize = 0;
    while (i < num_indexes) : (i += 1) {
        var step: usize = if (i >= 12) 4 else (i >> 2) + 1;
        while (step > 0) : (step -= 1) {
            units2_indx[k] = @intCast(i);
            k += 1;
        }
        indx2_units[i] = @intCast(k);
    }
}

pub fn fillNs2Bs(ns2_bs_indx: *[256]u8) void {
    ns2_bs_indx[0] = 0;
    ns2_bs_indx[1] = 2;
    @memset(ns2_bs_indx[2..11], 4);
    @memset(ns2_bs_indx[11..], 6);
}

pub fn fillNs2Index(ns2_indx: []u8, first: usize) void {
    var i: usize = 0;
    while (i < first) : (i += 1) ns2_indx[i] = @intCast(i);
    var m = first;
    var k: usize = 1;
    while (i < ns2_indx.len) : (i += 1) {
        ns2_indx[i] = @intCast(m);
        k -= 1;
        if (k == 0) {
            m += 1;
            k = m - (first - 1);
        }
    }
}

pub fn Frame(comptime Model: type) type {
    return struct {
        const header_size = std.mem.alignForward(usize, @sizeOf(Model) + 4, 8);

        pub fn size(mem_size: u32) usize {
            var total = header_size;
            total = std.math.add(usize, total, @as(usize, mem_size)) catch return std.math.maxInt(usize);
            return std.math.add(usize, total, unit_size + 8) catch std.math.maxInt(usize);
        }

        pub const Placement = struct {
            model: *Model,
            arena: [*]u8,
        };

        pub fn place(scratch: []u8, mem_size: u32) Exception!Placement {
            if (scratch.len < size(mem_size)) return error.CapacityException;
            const model_addr = std.mem.alignForward(usize, @intFromPtr(scratch.ptr), @alignOf(Model));
            const arena_addr = std.mem.alignForward(usize, model_addr + @sizeOf(Model), 4);
            const span = std.math.add(usize, @as(usize, mem_size), unit_size) catch return error.CapacityException;
            const arena_end = std.math.add(usize, arena_addr, span) catch return error.CapacityException;
            const scratch_end = std.math.add(usize, @intFromPtr(scratch.ptr), scratch.len) catch return error.CapacityException;
            if (arena_end > scratch_end) return error.CapacityException;
            return .{ .model = @ptrFromInt(model_addr), .arena = @ptrFromInt(arena_addr) };
        }
    };
}

pub fn Allocator(comptime Model: type) type {
    return struct {
        pub inline fn i2u(self: *const Model, indx: usize) u32 {
            return self.tables.indx2_units[indx];
        }

        pub inline fn u2i(self: *const Model, nu: u32) usize {
            return self.tables.units2_indx[nu - 1];
        }

        pub fn splitBlock(self: *Model, ptr_off: u32, old_indx: usize, new_indx: usize) void {
            const nu = i2u(self, old_indx) - i2u(self, new_indx);
            const start = ptr_off + i2u(self, new_indx) * unit_size;
            var i = u2i(self, nu);
            if (i2u(self, i) != nu) {
                i -= 1;
                const k = i2u(self, i);
                self.insertNode(start + k * unit_size, nu - k - 1);
            }
            self.insertNode(start, i);
        }

        pub fn allocUnitsRare(self: *Model, indx: usize) ?u32 {
            if (self.glue_count == 0) {
                self.glueFreeBlocks();
                if (self.tables.free_list[indx] != 0) return self.removeNode(indx);
            }
            var i = indx;
            while (true) {
                i += 1;
                if (i == num_indexes) {
                    const num_bytes = i2u(self, indx) * unit_size;
                    self.glue_count -= 1;
                    if (self.units_start - self.text > num_bytes) {
                        self.units_start -= num_bytes;
                        return self.units_start;
                    }
                    return null;
                }
                if (self.tables.free_list[i] != 0) break;
            }
            const ret = self.removeNode(i);
            splitBlock(self, ret, i, indx);
            return ret;
        }

        pub fn allocUnits(self: *Model, indx: usize) ?u32 {
            if (self.tables.free_list[indx] != 0) return self.removeNode(indx);
            const num_bytes = i2u(self, indx) * unit_size;
            if (self.hi_unit - self.lo_unit >= num_bytes) {
                const ret = self.lo_unit;
                self.lo_unit += num_bytes;
                return ret;
            }
            return allocUnitsRare(self, indx);
        }
    };
}

const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const exception = @import("../../../common/primitive/exception.zig");
const bit = @import("bit.zig");

const Exception = exception.Exception;
const BitReader = bit.BitReader;

pub const rar5_max_block: usize = 0x400000;
pub const vm_max_block: usize = 0x20000;
pub const scratch_max: usize = @max(rar5_max_block, vm_max_block);

pub const Rar5Kind = enum(u3) {
    delta = 0,
    e8 = 1,
    e8e9 = 2,
    arm = 3,
};

pub const Rar5 = struct {
    kind: Rar5Kind,
    channels: u8,
};

pub const VmKind = enum {
    none,
    e8,
    e8e9,
    itanium,
    rgb,
    audio,
    delta,
};

pub const Vm = struct {
    kind: VmKind,
    init_r: [7]u32,
};

pub const Spec = union(enum) {
    rar5: Rar5,
    vm: Vm,
};

pub const Pending = struct {
    start: u64,
    length: usize,
    spec: Spec,
};

pub fn apply(pending: *Pending, region: []u8, scratch: []u8) Exception!void {
    switch (pending.spec) {
        .rar5 => |f| try applyRar5(region, f, pending.start, scratch),
        .vm => |f| {
            var init_r = f.init_r;
            init_r[6] = @truncate(pending.start);
            if (!applyVm(f.kind, region, scratch, init_r)) return error.UnsupportedException;
        },
    }
}

pub fn filterTypeFromRaw(filter_code: u3) ?Rar5Kind {
    return switch (filter_code) {
        0 => .delta,
        1 => .e8,
        2 => .e8e9,
        3 => .arm,
        else => null,
    };
}

fn applyRar5(data: []u8, filter: Rar5, file_offset: u64, scratch: []u8) Exception!void {
    switch (filter.kind) {
        .delta => try applyDelta(data, filter.channels, scratch),
        .e8 => applyE8E9(data, file_offset, false),
        .e8e9 => applyE8E9(data, file_offset, true),
        .arm => applyArm(data, file_offset),
    }
}

fn applyDelta(data: []u8, channels: u8, scratch: []u8) Exception!void {
    if (channels == 0 or data.len == 0) return;
    if (scratch.len < data.len) return error.CapacityException;
    const channel_count: usize = channels;
    @memcpy(scratch[0..data.len], data);

    var src_pos: usize = 0;
    var cur_channel: usize = 0;
    while (cur_channel < channel_count) : (cur_channel += 1) {
        var prev: u8 = 0;
        var dest_pos: usize = cur_channel;
        while (dest_pos < data.len) : (dest_pos += channel_count) {
            prev -%= scratch[src_pos];
            data[dest_pos] = prev;
            src_pos += 1;
        }
    }
}

const e8_wrap: u32 = 0x1000000;

fn applyE8E9(data: []u8, file_offset: u64, e9: bool) void {
    if (data.len < 5) return;
    var i: usize = 0;
    while (i + 4 < data.len) {
        if (data[i] == 0xE8 or (e9 and data[i] == 0xE9)) {
            const offset: u32 = @truncate((@as(u64, i) + 1 +% file_offset) % e8_wrap);
            const addr = std.mem.readInt(u32, data[i + 1 ..][0..4], .little);

            if (addr & 0x80000000 != 0) {
                if ((addr +% offset) & 0x80000000 == 0) {
                    std.mem.writeInt(u32, data[i + 1 ..][0..4], addr +% e8_wrap, .little);
                }
            } else if (addr < e8_wrap) {
                std.mem.writeInt(u32, data[i + 1 ..][0..4], addr -% offset, .little);
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn applyArm(data: []u8, file_offset: u64) void {
    if (data.len < 4) return;
    var i: usize = 0;
    while (i + 3 < data.len) : (i += 4) {
        if (data[i + 3] == 0xEB) {
            const low_byte: u32 = data[i];
            const mid_byte: u32 = data[i + 1];
            const high_byte: u32 = data[i + 2];
            var offset: u32 = (high_byte << 16) | (mid_byte << 8) | low_byte;

            const file_offset32: u32 = @truncate(file_offset);
            offset -%= (file_offset32 +% @as(u32, @truncate(i))) / 4;

            data[i] = @truncate(offset);
            data[i + 1] = @truncate(offset >> 8);
            data[i + 2] = @truncate(offset >> 16);
        }
    }
}

pub fn readFilterSize(br: *BitReader) Exception!usize {
    const byte_count: u3 = @intCast((try br.readBits(2)) + 1);
    var size: usize = 0;
    var i: u3 = 0;
    while (i < byte_count) : (i += 1) {
        const byte: usize = try br.readBits(8);
        size += byte << @intCast(@as(u6, i) * 8);
    }
    return size;
}

const StdVmEntry = struct { length: u32, crc: u32, kind: VmKind };
const std_vm_filters = [_]StdVmEntry{
    .{ .length = 53, .crc = 0xad576887, .kind = .e8 },
    .{ .length = 57, .crc = 0x3cd7e57e, .kind = .e8e9 },
    .{ .length = 120, .crc = 0x3769893f, .kind = .itanium },
    .{ .length = 29, .crc = 0x0e06077d, .kind = .delta },
    .{ .length = 149, .crc = 0x1c2c5dc8, .kind = .rgb },
    .{ .length = 216, .crc = 0xbc85e701, .kind = .audio },
};

pub fn identifyVm(provider: checksum.Provider, code: []const u8) VmKind {
    if (code.len == 0) return .none;

    var xor_sum: u8 = 0;
    for (code[1..]) |code_byte| xor_sum ^= code_byte;
    if (xor_sum != code[0]) return .none;

    const code_crc = checksum.crc32With(provider, code);
    for (std_vm_filters) |entry| {
        if (entry.crc == code_crc and entry.length == code.len) return entry.kind;
    }
    return .none;
}

pub fn readVmData(br: *BitReader) Exception!u32 {
    const head_bits = try br.peekBits(16);
    switch (head_bits & 0xc000) {
        0 => {
            br.skipBits(6);
            return (head_bits >> 10) & 0x0f;
        },
        0x4000 => {
            if ((head_bits & 0x3c00) == 0) {
                br.skipBits(14);
                return 0xffffff00 | ((head_bits >> 2) & 0xff);
            }
            br.skipBits(10);
            return (head_bits >> 6) & 0xff;
        },
        0x8000 => {
            br.skipBits(2);
            const value = try br.peekBits(16);
            br.skipBits(16);
            return value;
        },
        else => {
            br.skipBits(2);
            const high = try br.peekBits(16);
            br.skipBits(16);
            const low = try br.peekBits(16);
            br.skipBits(16);
            return (high << 16) | low;
        },
    }
}

fn applyVm(kind: VmKind, data: []u8, scratch: []u8, init_r: [7]u32) bool {
    if (data.len == 0) return true;
    if (scratch.len < data.len) return false;
    const data_size: usize = data.len;
    const channels: usize = init_r[0];

    switch (kind) {
        .delta => {
            if (channels == 0 or channels > max_channels) return false;
            applyDelta(data, @intCast(channels), scratch) catch return false;
            return true;
        },
        .audio => {
            if (channels == 0 or channels > 128) return false;
            @memcpy(scratch[0..data_size], data);
            var src_pos: usize = 0;
            var cur_channel: usize = 0;
            while (cur_channel < channels) : (cur_channel += 1) {
                var prev_byte: u32 = 0;
                var prev_delta: i32 = 0;
                var dif: [7]u32 = @splat(0);
                var d1: i32 = 0;
                var d2: i32 = 0;
                var d3: i32 = 0;
                var k1: i32 = 0;
                var k2: i32 = 0;
                var k3: i32 = 0;

                var i: usize = cur_channel;
                var byte_count: usize = 0;
                while (i < data_size) : ({
                    i += channels;
                    byte_count += 1;
                }) {
                    d3 = d2;
                    d2 = prev_delta -% d1;
                    d1 = prev_delta;

                    const predicted_wide: i64 = 8 * @as(i64, prev_byte) +
                        @as(i64, k1) * @as(i64, d1) +
                        @as(i64, k2) * @as(i64, d2) +
                        @as(i64, k3) * @as(i64, d3);
                    var predicted: u32 = @truncate(@as(u64, @bitCast(predicted_wide)) >> 3);
                    predicted &= 0xff;

                    const cur_byte: u8 = scratch[src_pos];
                    src_pos += 1;

                    predicted = (predicted -% cur_byte) & 0xff;
                    data[i] = @intCast(predicted);
                    prev_delta = @as(i8, @bitCast(@as(u8, @intCast((predicted -% prev_byte) & 0xff))));
                    prev_byte = predicted;

                    const d_signed: i32 = @as(i8, @bitCast(cur_byte));
                    const d: i32 = d_signed << 3;
                    dif[0] +%= @abs(d);
                    dif[1] +%= @abs(d - d1);
                    dif[2] +%= @abs(d + d1);
                    dif[3] +%= @abs(d - d2);
                    dif[4] +%= @abs(d + d2);
                    dif[5] +%= @abs(d - d3);
                    dif[6] +%= @abs(d + d3);

                    if ((byte_count & 0x1f) == 0) {
                        var min_dif = dif[0];
                        var num_min_dif: usize = 0;
                        dif[0] = 0;
                        for (1..dif.len) |j| {
                            if (dif[j] < min_dif) {
                                min_dif = dif[j];
                                num_min_dif = j;
                            }
                            dif[j] = 0;
                        }
                        switch (num_min_dif) {
                            1 => if (k1 >= -16) {
                                k1 -= 1;
                            },
                            2 => if (k1 < 16) {
                                k1 += 1;
                            },
                            3 => if (k2 >= -16) {
                                k2 -= 1;
                            },
                            4 => if (k2 < 16) {
                                k2 += 1;
                            },
                            5 => if (k3 >= -16) {
                                k3 -= 1;
                            },
                            6 => if (k3 < 16) {
                                k3 += 1;
                            },
                            else => {},
                        }
                    }
                }
            }
            return true;
        },
        .e8, .e8e9 => {
            if (data_size < 4) return false;
            const file_offset: u32 = init_r[6];
            const second_opcode: u8 = if (kind == .e8e9) 0xe9 else 0xe8;

            var cur_pos: usize = 0;
            while (cur_pos < data_size - 4) {
                const cur_byte = data[cur_pos];
                cur_pos += 1;
                if (cur_byte == 0xe8 or cur_byte == second_opcode) {
                    const offset: u32 = @truncate(@as(u64, cur_pos) +% file_offset);
                    const addr = std.mem.readInt(u32, data[cur_pos..][0..4], .little);
                    if (addr & 0x8000_0000 != 0) {
                        if ((addr +% offset) & 0x8000_0000 == 0) {
                            std.mem.writeInt(u32, data[cur_pos..][0..4], addr +% e8_wrap, .little);
                        }
                    } else if ((addr -% e8_wrap) & 0x8000_0000 != 0) {
                        std.mem.writeInt(u32, data[cur_pos..][0..4], addr -% offset, .little);
                    }
                    cur_pos += 4;
                }
            }
            return true;
        },
        .rgb => {
            const width_reg = init_r[0];
            if (width_reg < 3) return false;
            const width: usize = width_reg - 3;
            const pos_r: usize = init_r[1];
            if (data_size < 3 or width > data_size or pos_r > 2) return false;

            @memcpy(scratch[0..data_size], data);
            var src_pos: usize = 0;
            const rgb_channels: usize = 3;
            var cur_channel: usize = 0;
            while (cur_channel < rgb_channels) : (cur_channel += 1) {
                var prev_byte: u32 = 0;
                var i: usize = cur_channel;
                while (i < data_size) : (i += rgb_channels) {
                    var predicted: u32 = undefined;
                    if (i >= width + 3) {
                        const upper_byte: u32 = data[i - width];
                        const upper_left_byte: u32 = data[i - width - 3];
                        predicted = prev_byte +% upper_byte -% upper_left_byte;
                        const diff_prev = absDiff(predicted, prev_byte);
                        const diff_upper = absDiff(predicted, upper_byte);
                        const diff_upper_left = absDiff(predicted, upper_left_byte);
                        if (diff_prev <= diff_upper and diff_prev <= diff_upper_left) {
                            predicted = prev_byte;
                        } else if (diff_upper <= diff_upper_left) {
                            predicted = upper_byte;
                        } else {
                            predicted = upper_left_byte;
                        }
                    } else {
                        predicted = prev_byte;
                    }
                    const decoded_byte: u8 = @truncate((predicted -% scratch[src_pos]) & 0xff);
                    src_pos += 1;
                    data[i] = decoded_byte;
                    prev_byte = decoded_byte;
                }
            }
            if (data_size >= 2) {
                var i: usize = pos_r;
                const border = data_size - 2;
                while (i < border) : (i += 3) {
                    const green = data[i + 1];
                    data[i] = data[i] +% green;
                    data[i + 2] = data[i + 2] +% green;
                }
            }
            return true;
        },
        .itanium => {
            if (data_size < 21) return false;
            var file_offset: u32 = init_r[6] >> 4;

            const slot_masks = [16]u8{ 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0 };
            var cur_pos: usize = 0;
            while (cur_pos < data_size - 21) : ({
                cur_pos += 16;
                file_offset +%= 1;
            }) {
                const bundle = data[cur_pos..];
                const template: i32 = @as(i32, bundle[0] & 0x1f) - 0x10;
                if (template < 0) continue;
                const cmd_mask = slot_masks[@as(usize, @intCast(template))];
                if (cmd_mask == 0) continue;
                for (0..3) |i| {
                    if (cmd_mask & (@as(u8, 1) << @intCast(i)) == 0) continue;
                    const slot_bit_pos: usize = i * 41 + 5;
                    const op_type = itaniumGetBits(bundle, slot_bit_pos + 37, 4);
                    if (op_type != 5) continue;
                    const offset = itaniumGetBits(bundle, slot_bit_pos + 13, 20);
                    itaniumSetBits(bundle, (offset -% file_offset) & 0xfffff, slot_bit_pos + 13, 20);
                }
            }
            return true;
        },
        .none => return false,
    }
}

const max_channels: usize = 1024;

fn absDiff(predicted: u32, neighbor: u32) u32 {
    const diff: i32 = @bitCast(predicted -% neighbor);
    return @abs(diff);
}

fn itaniumGetBits(bundle: []const u8, bit_pos: usize, bit_count: u5) u32 {
    const byte_index = bit_pos / 8;
    const bit_offset: u5 = @intCast(bit_pos & 7);
    var bit_field: u32 = bundle[byte_index];
    bit_field |= @as(u32, bundle[byte_index + 1]) << 8;
    bit_field |= @as(u32, bundle[byte_index + 2]) << 16;
    bit_field |= @as(u32, bundle[byte_index + 3]) << 24;
    bit_field >>= bit_offset;
    if (bit_count >= 32) return bit_field;
    return bit_field & ((@as(u32, 1) << bit_count) - 1);
}

fn itaniumSetBits(bundle: []u8, value: u32, bit_pos: usize, bit_count: u5) void {
    const byte_index = bit_pos / 8;
    const bit_offset: u5 = @intCast(bit_pos & 7);
    var and_mask: u32 = if (bit_count >= 32) 0xffffffff else (@as(u32, 1) << bit_count) - 1;
    and_mask = ~(and_mask << bit_offset);
    var bit_field: u32 = value << bit_offset;

    for (0..4) |i| {
        bundle[byte_index + i] &= @truncate(and_mask);
        bundle[byte_index + i] |= @truncate(bit_field);
        and_mask = (and_mask >> 8) | 0xff000000;
        bit_field >>= 8;
    }
}

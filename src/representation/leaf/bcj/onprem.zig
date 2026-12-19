const builtin = @import("builtin");
const std = @import("std");

pub const Kind = enum(u8) {
    x86 = 0x04,
    ppc = 0x05,
    ia64 = 0x06,
    arm = 0x07,
    armt = 0x08,
    sparc = 0x09,
    arm64 = 0x0A,
    riscv = 0x0B,
};

pub fn fromId(id: u8) ?Kind {
    return std.enums.fromInt(Kind, id);
}

pub fn alignment(kind: Kind) u32 {
    return switch (kind) {
        inline else => |k| @field(filters, @tagName(k)).alignment,
    };
}

pub fn encode(kind: Kind, start_offset: u32, code_bytes: []u8) void {
    dispatch(kind, start_offset, code_bytes, false);
}

pub fn decode(kind: Kind, start_offset: u32, code_bytes: []u8) void {
    dispatch(kind, start_offset, code_bytes, true);
}

fn dispatch(kind: Kind, start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
    switch (kind) {
        inline else => |k| @field(filters, @tagName(k)).run(start_offset, code_bytes, negative),
    }
}

fn pcDelta(now: u32, comptime bias: u32, comptime shift: u5, comptime negative: bool) u32 {
    const value = (now +% bias) >> shift;
    return if (negative) 0 -% value else value;
}

inline fn readU32Le(bytes: *const [4]u8) u32 {
    return std.mem.readInt(u32, bytes, .little);
}

inline fn readU32Be(bytes: *const [4]u8) u32 {
    return std.mem.readInt(u32, bytes, .big);
}

inline fn writeU32Le(bytes: *[4]u8, value: u32) void {
    std.mem.writeInt(u32, bytes, value, .little);
}

inline fn writeU32Be(bytes: *[4]u8, value: u32) void {
    std.mem.writeInt(u32, bytes, value, .big);
}

const filters = struct {
    const x86 = struct {
        const alignment: u32 = 1;
        const mask_to_bit_number = [_]u8{ 0, 1, 2, 2, 3 };

        fn isMsByte(byte: u8) bool {
            return byte == 0 or byte == 0xFF;
        }

        fn run(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            if (code_bytes.len < 5) return;
            var prev_mask: u32 = 0;
            var prev_pos: u32 = start_offset -% 5;
            var pos: usize = 0;
            const limit = code_bytes.len - 5;
            while (pos <= limit) {
                const opcode = code_bytes[pos];
                if (opcode != 0xE8 and opcode != 0xE9) {
                    pos += 1;
                    continue;
                }
                const now = start_offset +% @as(u32, @truncate(pos));
                const distance = now -% prev_pos;
                prev_pos = now;
                if (distance > 5) {
                    prev_mask = 0;
                } else {
                    for (0..distance) |_| {
                        prev_mask &= 0x77;
                        prev_mask <<= 1;
                    }
                }
                var ms_byte = code_bytes[pos + 4];
                if (!(isMsByte(ms_byte) and (prev_mask >> 1) <= 4 and (prev_mask >> 1) != 3)) {
                    pos += 1;
                    prev_mask |= 1;
                    if (isMsByte(ms_byte)) prev_mask |= 0x10;
                    continue;
                }

                var src = readU32Le(code_bytes[pos + 1 ..][0..4]);
                var dest: u32 = undefined;
                while (true) {
                    dest = src +% pcDelta(now, 5, 0, negative);
                    if (prev_mask == 0) break;
                    const bit = mask_to_bit_number[prev_mask >> 1];
                    ms_byte = @truncate(dest >> @as(u5, @intCast(24 - bit * 8)));
                    if (!isMsByte(ms_byte)) break;
                    const restore: u32 = if (bit == 0)
                        0
                    else
                        (@as(u32, 1) << @as(u5, @intCast(32 - bit * 8))) -% 1;
                    src = dest ^ restore;
                }
                code_bytes[pos + 4] = @truncate(~((dest >> 24 & 1) -% 1));
                code_bytes[pos + 3] = @truncate(dest >> 16);
                code_bytes[pos + 2] = @truncate(dest >> 8);
                code_bytes[pos + 1] = @truncate(dest);
                pos += 5;
                prev_mask = 0;
            }
        }
    };

    const ppc = struct {
        const alignment: u32 = 4;

        fn run(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            const size = code_bytes.len & ~@as(usize, 3);
            var index: usize = 0;
            while (index < size) : (index += 4) {
                const word = readU32Be(code_bytes[index..][0..4]);
                if ((word >> 26) != 0x12 or (word & 3) != 1) continue;
                const src = word & 0x03FFFFFC;
                const now = start_offset +% @as(u32, @truncate(index));
                const dest = src +% pcDelta(now, 0, 0, negative);
                code_bytes[index] = 0x48 | (@as(u8, @truncate(dest >> 24)) & 3);
                code_bytes[index + 1] = @truncate(dest >> 16);
                code_bytes[index + 2] = @truncate(dest >> 8);
                code_bytes[index + 3] = (@as(u8, @truncate(word)) & 3) | @as(u8, @truncate(dest));
            }
        }
    };

    const ia64 = struct {
        const alignment: u32 = 16;
        const branch_table = [_]u32{
            0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0,
            4, 4, 6, 6, 0, 0, 7, 7,
            4, 4, 0, 0, 4, 4, 0, 0,
        };

        fn run(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            const size = code_bytes.len & ~@as(usize, 15);
            var index: usize = 0;
            while (index < size) : (index += 16) {
                const instr_template = code_bytes[index] & 0x1F;
                const mask = branch_table[instr_template];
                var bit_pos: u32 = 5;
                for (0..3) |slot| {
                    defer bit_pos += 41;
                    if (((mask >> @as(u5, @intCast(slot))) & 1) == 0) continue;
                    const byte_pos: usize = bit_pos >> 3;
                    const bit_res = bit_pos & 7;
                    var instruction: u48 = std.mem.readInt(
                        u48,
                        code_bytes[index + byte_pos ..][0..6],
                        .little,
                    );
                    var inst_norm = instruction >> @as(u6, @intCast(bit_res));
                    if (((inst_norm >> 37) & 0xF) == 0x5 and ((inst_norm >> 9) & 0x7) == 0) {
                        const src: u32 = (@as(u32, @truncate(inst_norm >> 13)) & 0xFFFFF) |
                            ((@as(u32, @truncate(inst_norm >> 36)) & 1) << 20);
                        const now = start_offset +% @as(u32, @truncate(index));
                        var dest = (src << 4) +% pcDelta(now, 0, 0, negative);
                        dest >>= 4;
                        inst_norm &= ~(@as(u48, 0x8FFFFF) << 13);
                        inst_norm |= @as(u48, dest & 0xFFFFF) << 13;
                        inst_norm |= @as(u48, dest & 0x100000) << (36 - 20);
                        const shift: u6 = @intCast(bit_res);
                        instruction = (instruction & ((@as(u48, 1) << shift) - 1)) |
                            (inst_norm << shift);
                        std.mem.writeInt(
                            u48,
                            code_bytes[index + byte_pos ..][0..6],
                            instruction,
                            .little,
                        );
                    }
                }
            }
        }
    };

    const arm = struct {
        const alignment: u32 = 4;

        fn run(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            const size = code_bytes.len & ~@as(usize, 3);
            var index: usize = 0;
            while (index < size) : (index += 4) {
                if (code_bytes[index + 3] != 0xEB) continue;
                const word = readU32Le(code_bytes[index..][0..4]);
                const src = (word & 0x00FFFFFF) << 2;
                const now = start_offset +% @as(u32, @truncate(index));
                const dest = (src +% pcDelta(now, 8, 0, negative)) >> 2;
                code_bytes[index + 2] = @truncate(dest >> 16);
                code_bytes[index + 1] = @truncate(dest >> 8);
                code_bytes[index] = @truncate(dest);
            }
        }
    };

    const armt = struct {
        const alignment: u32 = 2;

        fn run(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            if (code_bytes.len < 4) return;
            const size = code_bytes.len - 4;
            var index: usize = 0;
            while (index <= size) : (index += 2) {
                if ((code_bytes[index + 1] & 0xF8) != 0xF0 or
                    (code_bytes[index + 3] & 0xF8) != 0xF8) continue;
                const src = ((@as(u32, code_bytes[index + 1]) & 7) << 19) |
                    (@as(u32, code_bytes[index]) << 11) |
                    ((@as(u32, code_bytes[index + 3]) & 7) << 8) |
                    @as(u32, code_bytes[index + 2]);
                const now = start_offset +% @as(u32, @truncate(index));
                const dest = ((src << 1) +% pcDelta(now, 4, 0, negative)) >> 1;
                code_bytes[index + 1] = 0xF0 | (@as(u8, @truncate(dest >> 19)) & 7);
                code_bytes[index] = @truncate(dest >> 11);
                code_bytes[index + 3] = 0xF8 | (@as(u8, @truncate(dest >> 8)) & 7);
                code_bytes[index + 2] = @truncate(dest);
                index += 2;
            }
        }
    };

    const sparc = struct {
        const alignment: u32 = 4;

        fn run(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            const size = code_bytes.len & ~@as(usize, 3);
            var index: usize = 0;
            while (index < size) : (index += 4) {
                const first = code_bytes[index];
                if (first != 0x40 and first != 0x7F) continue;
                const second = code_bytes[index + 1] & 0xC0;
                if ((first == 0x40 and second != 0x00) or
                    (first == 0x7F and second != 0xC0)) continue;
                const word = readU32Be(code_bytes[index..][0..4]);
                const src = word << 2;
                const now = start_offset +% @as(u32, @truncate(index));
                var dest = (src +% pcDelta(now, 0, 0, negative)) >> 2;
                dest = ((0 -% ((dest >> 22) & 1)) << 22 & 0x3FFFFFFF) |
                    (dest & 0x3FFFFF) |
                    0x40000000;
                writeU32Be(code_bytes[index..][0..4], dest);
            }
        }
    };

    const arm64 = struct {
        const alignment: u32 = 4;
        const has_vector = (builtin.target.cpu.arch == .aarch64 or
            builtin.target.cpu.arch == .x86_64) and builtin.zig_backend != .stage2_c;

        inline fn shift(instr: anytype, comptime amount: u5) @TypeOf(instr) {
            return if (@typeInfo(@TypeOf(instr)) == .vector)
                instr >> @as(@TypeOf(instr), @splat(amount))
            else
                instr >> amount;
        }

        inline fn splat(instr: anytype, comptime value: u32) @TypeOf(instr) {
            return if (@typeInfo(@TypeOf(instr)) == .vector) @as(@TypeOf(instr), @splat(value)) else value;
        }

        inline fn BoolOf(comptime T: type) type {
            return if (@typeInfo(T) == .vector) @Vector(@typeInfo(T).vector.len, bool) else bool;
        }

        inline fn isBl(instr: anytype) BoolOf(@TypeOf(instr)) {
            return shift(instr, 26) == splat(instr, 0x25);
        }

        inline fn adrpSource(instr: anytype) @TypeOf(instr) {
            return (shift(instr, 29) & splat(instr, 3)) | (shift(instr, 3) & splat(instr, 0x001FFFFC));
        }

        inline fn adrpActive(instr: anytype) BoolOf(@TypeOf(instr)) {
            const src = adrpSource(instr);
            return ((instr & splat(instr, 0x9F000000)) == splat(instr, 0x90000000)) &
                (((src +% splat(instr, 0x00020000)) & splat(instr, 0x001C0000)) == splat(instr, 0));
        }

        fn run(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            if (comptime has_vector) {
                runVector(start_offset, code_bytes, negative);
            } else {
                runScalar(start_offset, code_bytes, negative);
            }
        }

        fn runScalar(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            const size = code_bytes.len & ~@as(usize, 3);
            var index: usize = 0;
            while (index < size) : (index += 4) {
                const now = start_offset +% @as(u32, @truncate(index));
                var instr = readU32Le(code_bytes[index..][0..4]);
                if (isBl(instr)) {
                    instr = 0x94000000 | ((instr +% pcDelta(now, 0, 2, negative)) & 0x03FFFFFF);
                    writeU32Le(code_bytes[index..][0..4], instr);
                } else if (adrpActive(instr)) {
                    const src = adrpSource(instr);
                    instr &= 0x9000001F;
                    const dest = src +% pcDelta(now, 0, 12, negative);
                    instr |= (dest & 3) << 29;
                    instr |= (dest & 0x0003FFFC) << 3;
                    instr |= (0 -% (dest & 0x00020000)) & 0x00E00000;
                    writeU32Le(code_bytes[index..][0..4], instr);
                }
            }
        }

        fn runVector(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            const V = @Vector(4, u32);
            const size = code_bytes.len & ~@as(usize, 3);
            var index: usize = 0;
            while (index + 16 <= size) : (index += 16) {
                const instr: V = @bitCast(code_bytes[index..][0..16].*);
                const pc = @as(V, @splat(@as(u32, @truncate(index)))) +% @as(V, @bitCast([4]u32{
                    start_offset, start_offset +% 4, start_offset +% 8, start_offset +% 12,
                }));

                const is_bl = isBl(instr);
                const bl_pc = if (comptime negative)
                    @as(V, @splat(0)) -% (pc >> @splat(2))
                else
                    pc >> @splat(2);
                const bl_out = ((instr +% bl_pc) & @as(V, @splat(0x03FFFFFF))) |
                    @as(V, @splat(0x94000000));

                const src = adrpSource(instr);
                const adrp_active = adrpActive(instr);
                const page_pc = if (comptime negative)
                    @as(V, @splat(0)) -% (pc >> @splat(12))
                else
                    pc >> @splat(12);
                const dest = src +% page_pc;
                const adrp_out = (instr & @as(V, @splat(0x9000001F))) |
                    ((dest & @as(V, @splat(3))) << @splat(29)) |
                    ((dest & @as(V, @splat(0x0003FFFC))) << @splat(3)) |
                    ((@as(V, @splat(0)) -% (dest & @as(V, @splat(0x00020000)))) &
                        @as(V, @splat(0x00E00000)));

                const adrp_result = @select(u32, adrp_active, adrp_out, instr);
                const result = @select(u32, is_bl, bl_out, adrp_result);
                code_bytes[index..][0..16].* = @bitCast(result);
            }
            if (index < size) {
                runScalar(
                    start_offset +% @as(u32, @truncate(index)),
                    code_bytes[index..size],
                    negative,
                );
            }
        }
    };

    const riscv = struct {
        const alignment: u32 = 2;

        fn isAuipcPair(auipc: u32, inst2: u32) bool {
            return (((auipc << 8) ^ (inst2 -% 3)) & 0xF8003) == 0;
        }

        fn isSpecialAuipc(auipc: u32, inst2_rs1: u32) bool {
            return ((auipc -% 0x3117) << 18) < (inst2_rs1 & 0x1D);
        }

        fn run(start_offset: u32, code_bytes: []u8, comptime negative: bool) void {
            if (code_bytes.len < 8) return;
            const limit = code_bytes.len - 8;
            var index: usize = 0;
            while (index <= limit) {
                var advance: usize = 2;
                var inst: u32 = code_bytes[index];
                if (inst == 0xEF) {
                    const b1 = code_bytes[index + 1];
                    if ((b1 & 0x0D) == 0) {
                        const b2 = code_bytes[index + 2];
                        const b3 = code_bytes[index + 3];
                        const now = start_offset +% @as(u32, @truncate(index));
                        if (comptime negative) {
                            var addr = ((@as(u32, b1) & 0xF0) << 13) |
                                (@as(u32, b2) << 9) |
                                (@as(u32, b3) << 1);
                            addr -%= now;
                            code_bytes[index + 1] = (b1 & 0x0F) |
                                @as(u8, @truncate((addr >> 8) & 0xF0));
                            code_bytes[index + 2] = @truncate(((addr >> 16) & 0x0F) |
                                ((addr >> 7) & 0x10) |
                                ((addr << 4) & 0xE0));
                            code_bytes[index + 3] = @truncate(((addr >> 4) & 0x7F) |
                                ((addr >> 13) & 0x80));
                        } else {
                            var addr = ((@as(u32, b1) & 0xF0) << 8) |
                                ((@as(u32, b2) & 0x0F) << 16) |
                                ((@as(u32, b2) & 0x10) << 7) |
                                ((@as(u32, b2) & 0xE0) >> 4) |
                                ((@as(u32, b3) & 0x7F) << 4) |
                                ((@as(u32, b3) & 0x80) << 13);
                            addr +%= now;
                            code_bytes[index + 1] = (b1 & 0x0F) |
                                @as(u8, @truncate((addr >> 13) & 0xF0));
                            code_bytes[index + 2] = @truncate(addr >> 9);
                            code_bytes[index + 3] = @truncate(addr >> 1);
                        }
                        advance = 4;
                    }
                } else if ((inst & 0x7F) == 0x17) {
                    inst |= @as(u32, code_bytes[index + 1]) << 8;
                    inst |= @as(u32, code_bytes[index + 2]) << 16;
                    inst |= @as(u32, code_bytes[index + 3]) << 24;
                    const now = start_offset +% @as(u32, @truncate(index));

                    if ((inst & 0xE80) != 0) {
                        var inst2 = readU32Le(code_bytes[index + 4 ..][0..4]);
                        if (!isAuipcPair(inst, inst2)) {
                            advance = 6;
                        } else {
                            if (comptime negative) {
                                var addr = inst & 0xFFFFF000;
                                addr +%= inst2 >> 20;
                                inst = 0x17 | (2 << 7) | (inst2 << 12);
                                inst2 = addr;
                                writeU32Le(code_bytes[index..][0..4], inst);
                                writeU32Le(code_bytes[index + 4 ..][0..4], inst2);
                            } else {
                                var addr = inst & 0xFFFFF000;
                                addr +%= (inst2 >> 20) -% ((inst2 >> 19) & 0x1000);
                                addr +%= now;
                                inst = 0x17 | (2 << 7) | (inst2 << 12);
                                writeU32Le(code_bytes[index..][0..4], inst);
                                writeU32Be(code_bytes[index + 4 ..][0..4], addr);
                            }
                            advance = 8;
                        }
                    } else {
                        const inst2_rs1 = inst >> 27;
                        if (!isSpecialAuipc(inst, inst2_rs1)) {
                            advance = 4;
                        } else {
                            if (comptime negative) {
                                var addr = readU32Be(code_bytes[index + 4 ..][0..4]);
                                addr -%= now;
                                const inst2 = (inst >> 12) | (addr << 20);
                                inst = 0x17 | (inst2_rs1 << 7) | ((addr +% 0x800) & 0xFFFFF000);
                                writeU32Le(code_bytes[index..][0..4], inst);
                                writeU32Le(code_bytes[index + 4 ..][0..4], inst2);
                            } else {
                                const fake_addr = readU32Le(code_bytes[index + 4 ..][0..4]);
                                const fake_inst2 = (inst >> 12) | (fake_addr << 20);
                                inst = 0x17 | (inst2_rs1 << 7) | (fake_addr & 0xFFFFF000);
                                writeU32Le(code_bytes[index..][0..4], inst);
                                writeU32Le(code_bytes[index + 4 ..][0..4], fake_inst2);
                            }
                            advance = 8;
                        }
                    }
                }
                index += advance;
            }
        }
    };
};

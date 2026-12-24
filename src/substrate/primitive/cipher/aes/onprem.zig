const builtin = @import("builtin");
const std = @import("std");

const options = @import("options");

pub const block_length = 16;

const Repr = @Vector(2, u64);

const has_arm8 = !options.aes_portable and builtin.target.cpu.arch == .aarch64 and
    builtin.zig_backend != .stage2_c and
    builtin.target.cpu.has(.aarch64, .aes);

const has_aesni = !options.aes_portable and builtin.target.cpu.arch == .x86_64 and
    builtin.zig_backend != .stage2_c and
    builtin.target.cpu.has(.x86, .aes);

pub const Block = if (has_arm8) BlockArm8 else if (has_aesni) BlockAesNi else BlockSoft;

const BlockArm8 = struct {
    repr: Repr,

    const zero: Repr = .{ 0, 0 };

    pub fn fromBytes(bytes: *const [16]u8) BlockArm8 {
        return .{ .repr = std.mem.bytesToValue(Repr, bytes) };
    }

    pub fn toBytes(block: BlockArm8) [16]u8 {
        return std.mem.toBytes(block.repr);
    }

    fn xorBlocks(first: BlockArm8, second: BlockArm8) BlockArm8 {
        return .{ .repr = first.repr ^ second.repr };
    }

    pub fn encrypt(block: BlockArm8, round_key: BlockArm8) BlockArm8 {
        return .{ .repr = asm (
            \\ mov   %[out].16b, %[in].16b
            \\ aese  %[out].16b, %[zero].16b
            \\ aesmc %[out].16b, %[out].16b
            : [out] "=&x" (-> Repr),
            : [in] "x" (block.repr),
              [zero] "x" (zero),
        ) ^ round_key.repr };
    }

    pub fn encryptLast(block: BlockArm8, round_key: BlockArm8) BlockArm8 {
        return .{ .repr = asm (
            \\ mov   %[out].16b, %[in].16b
            \\ aese  %[out].16b, %[zero].16b
            : [out] "=&x" (-> Repr),
            : [in] "x" (block.repr),
              [zero] "x" (zero),
        ) ^ round_key.repr };
    }

    pub fn decrypt(block: BlockArm8, inv_round_key: BlockArm8) BlockArm8 {
        return .{ .repr = asm (
            \\ mov   %[out].16b, %[in].16b
            \\ aesd  %[out].16b, %[zero].16b
            \\ aesimc %[out].16b, %[out].16b
            : [out] "=&x" (-> Repr),
            : [in] "x" (block.repr),
              [zero] "x" (zero),
        ) ^ inv_round_key.repr };
    }

    pub fn decryptLast(block: BlockArm8, inv_round_key: BlockArm8) BlockArm8 {
        return .{ .repr = asm (
            \\ mov   %[out].16b, %[in].16b
            \\ aesd  %[out].16b, %[zero].16b
            : [out] "=&x" (-> Repr),
            : [in] "x" (block.repr),
              [zero] "x" (zero),
        ) ^ inv_round_key.repr };
    }

    pub fn invMixColumns(block: BlockArm8) BlockArm8 {
        return .{ .repr = asm (
            \\ aesimc %[out].16b, %[in].16b
            : [out] "=x" (-> Repr),
            : [in] "x" (block.repr),
        ) };
    }
};

const BlockSoft = struct {
    repr: Repr,

    pub fn fromBytes(bytes: *const [16]u8) BlockSoft {
        return .{ .repr = std.mem.bytesToValue(Repr, bytes) };
    }

    pub fn toBytes(block: BlockSoft) [16]u8 {
        return std.mem.toBytes(block.repr);
    }

    fn xorBlocks(first: BlockSoft, second: BlockSoft) BlockSoft {
        return .{ .repr = first.repr ^ second.repr };
    }

    pub fn encrypt(block: BlockSoft, round_key: BlockSoft) BlockSoft {
        var bytes = block.toBytes();
        subBytes(&bytes);
        shiftRows(&bytes);
        mixColumns(&bytes);
        const key_bytes = round_key.toBytes();
        addRoundKey(&bytes, &key_bytes);
        return fromBytes(&bytes);
    }

    pub fn encryptLast(block: BlockSoft, round_key: BlockSoft) BlockSoft {
        var bytes = block.toBytes();
        subBytes(&bytes);
        shiftRows(&bytes);
        const key_bytes = round_key.toBytes();
        addRoundKey(&bytes, &key_bytes);
        return fromBytes(&bytes);
    }

    pub fn decrypt(block: BlockSoft, inv_round_key: BlockSoft) BlockSoft {
        var bytes = block.toBytes();
        invSubBytes(&bytes);
        invShiftRows(&bytes);
        invMixColumnsBytes(&bytes);
        const key_bytes = inv_round_key.toBytes();
        addRoundKey(&bytes, &key_bytes);
        return fromBytes(&bytes);
    }

    pub fn decryptLast(block: BlockSoft, inv_round_key: BlockSoft) BlockSoft {
        var bytes = block.toBytes();
        invShiftRows(&bytes);
        invSubBytes(&bytes);
        const key_bytes = inv_round_key.toBytes();
        addRoundKey(&bytes, &key_bytes);
        return fromBytes(&bytes);
    }

    pub fn invMixColumns(block: BlockSoft) BlockSoft {
        var bytes = block.toBytes();
        invMixColumnsBytes(&bytes);
        return fromBytes(&bytes);
    }
};

const BlockAesNi = struct {
    repr: Repr,

    pub fn fromBytes(bytes: *const [16]u8) BlockAesNi {
        return .{ .repr = std.mem.bytesToValue(Repr, bytes) };
    }

    pub fn toBytes(block: BlockAesNi) [16]u8 {
        return std.mem.toBytes(block.repr);
    }

    fn xorBlocks(first: BlockAesNi, second: BlockAesNi) BlockAesNi {
        return .{ .repr = first.repr ^ second.repr };
    }

    pub fn encrypt(block: BlockAesNi, round_key: BlockAesNi) BlockAesNi {
        return .{ .repr = asm (
            \\ movdqa %[in], %[out]
            \\ aesenc %[rk], %[out]
            : [out] "=&x" (-> Repr),
            : [in] "x" (block.repr),
              [rk] "x" (round_key.repr),
        ) };
    }

    pub fn encryptLast(block: BlockAesNi, round_key: BlockAesNi) BlockAesNi {
        return .{ .repr = asm (
            \\ movdqa %[in], %[out]
            \\ aesenclast %[rk], %[out]
            : [out] "=&x" (-> Repr),
            : [in] "x" (block.repr),
              [rk] "x" (round_key.repr),
        ) };
    }

    pub fn decrypt(block: BlockAesNi, inv_round_key: BlockAesNi) BlockAesNi {
        return .{ .repr = asm (
            \\ movdqa %[in], %[out]
            \\ aesdec %[rk], %[out]
            : [out] "=&x" (-> Repr),
            : [in] "x" (block.repr),
              [rk] "x" (inv_round_key.repr),
        ) };
    }

    pub fn decryptLast(block: BlockAesNi, inv_round_key: BlockAesNi) BlockAesNi {
        return .{ .repr = asm (
            \\ movdqa %[in], %[out]
            \\ aesdeclast %[rk], %[out]
            : [out] "=&x" (-> Repr),
            : [in] "x" (block.repr),
              [rk] "x" (inv_round_key.repr),
        ) };
    }

    pub fn invMixColumns(block: BlockAesNi) BlockAesNi {
        return .{ .repr = asm (
            \\ aesimc %[in], %[out]
            : [out] "=x" (-> Repr),
            : [in] "x" (block.repr),
        ) };
    }
};

fn KeySchedule(comptime Aes: type) type {
    const rounds = Aes.rounds;

    return struct {
        const Self = @This();

        const mask1: Repr = @bitCast([16]u8{ 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12 });
        const mask2: Repr = @bitCast([16]u8{ 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15 });

        round_keys: [rounds + 1]Block,

        fn expand128(first: *Block) Self {
            if (comptime !has_arm8 and !has_aesni) return expandScalar(first, null);
            var round_keys: [11]Block = undefined;
            inline for (rcon, 0..) |rc, round| {
                round_keys[round] = first.*;
                first.repr = nextKey128(rc, first.repr);
            }
            round_keys[rcon.len] = first.*;
            return .{ .round_keys = round_keys };
        }

        fn expand256(first: *Block, second: *Block) Self {
            if (comptime !has_arm8 and !has_aesni) return expandScalar(first, second);
            var round_keys: [15]Block = undefined;
            round_keys[0] = first.*;
            inline for (rcon[0..6], 0..) |rc, round| {
                round_keys[round * 2 + 1] = second.*;
                first.repr = nextKey256(false, rc, second.repr, first.repr);
                round_keys[round * 2 + 2] = first.*;
                second.repr = nextKey256(true, rc, first.repr, second.repr);
            }
            round_keys[rcon[0..6].len * 2 + 1] = second.*;
            first.repr = nextKey256(false, 64, second.repr, first.repr);
            round_keys[rcon[0..6].len * 2 + 2] = first.*;
            return .{ .round_keys = round_keys };
        }

        fn expandScalar(first: *Block, second: ?*Block) Self {
            var words: [60]u32 = undefined;
            readWords(first, words[0..4]);
            var nk: usize = 4;
            if (second) |part| {
                readWords(part, words[4..8]);
                nk = 8;
            }
            expandWordLoop(words[0 .. 4 * (rounds + 1)], nk);
            var round_keys: [rounds + 1]Block = undefined;
            packRoundKeys(words[0 .. 4 * (rounds + 1)], round_keys[0..]);
            return .{ .round_keys = round_keys };
        }

        fn readWords(block: *const Block, words: []u32) void {
            const bytes = block.toBytes();
            for (words, 0..) |*word, index| {
                word.* = std.mem.readInt(u32, bytes[4 * index ..][0..4], .big);
            }
        }

        pub fn invert(self: Self) Self {
            var round_keys: [rounds + 1]Block = undefined;
            invertSchedule(self.round_keys[0..], round_keys[0..]);
            return .{ .round_keys = round_keys };
        }

        fn schedule128(comptime rc: u8, t: Repr) Repr {
            var v1: Repr = undefined;
            var v2: Repr = undefined;
            var v3: Repr = undefined;
            var v4: Repr = undefined;

            return asm (
                \\ movi %[v2].4s, %[rc]
                \\ tbl  %[v4].16b, {%[t].16b}, %[mask].16b
                \\ ext  %[r].16b, %[zero].16b, %[t].16b, #12
                \\ aese %[v4].16b, %[zero].16b
                \\ eor  %[v2].16b, %[r].16b, %[v2].16b
                \\ ext  %[r].16b, %[zero].16b, %[r].16b, #12
                \\ eor  %[v1].16b, %[v2].16b, %[t].16b
                \\ ext  %[v3].16b, %[zero].16b, %[r].16b, #12
                \\ eor  %[v1].16b, %[v1].16b, %[r].16b
                \\ eor  %[r].16b, %[v1].16b, %[v3].16b
                \\ eor  %[r].16b, %[r].16b, %[v4].16b
                : [r] "=&x" (-> Repr),
                  [v1] "=&x" (v1),
                  [v2] "=&x" (v2),
                  [v3] "=&x" (v3),
                  [v4] "=&x" (v4),
                : [rc] "N" (rc),
                  [t] "x" (t),
                  [zero] "x" (@as(Repr, .{ 0, 0 })),
                  [mask] "x" (mask1),
            );
        }

        fn schedule256(comptime second: bool, comptime rc: u8, t: Repr, tx: Repr) Repr {
            var v1: Repr = undefined;
            var v2: Repr = undefined;
            var v3: Repr = undefined;
            var v4: Repr = undefined;

            return asm (
                \\ movi %[v2].4s, %[rc]
                \\ tbl  %[v4].16b, {%[t].16b}, %[mask].16b
                \\ ext  %[r].16b, %[zero].16b, %[tx].16b, #12
                \\ aese %[v4].16b, %[zero].16b
                \\ eor  %[v1].16b, %[tx].16b, %[r].16b
                \\ ext  %[r].16b, %[zero].16b, %[r].16b, #12
                \\ eor  %[v1].16b, %[v1].16b, %[r].16b
                \\ ext  %[v3].16b, %[zero].16b, %[r].16b, #12
                \\ eor  %[v1].16b, %[v1].16b, %[v2].16b
                \\ eor  %[v1].16b, %[v1].16b, %[v3].16b
                \\ eor  %[r].16b, %[v1].16b, %[v4].16b
                : [r] "=&x" (-> Repr),
                  [v1] "=&x" (v1),
                  [v2] "=&x" (v2),
                  [v3] "=&x" (v3),
                  [v4] "=&x" (v4),
                : [rc] "N" (if (second) @as(u8, 0) else rc),
                  [t] "x" (t),
                  [tx] "x" (tx),
                  [zero] "x" (@as(Repr, .{ 0, 0 })),
                  [mask] "x" (if (second) mask2 else mask1),
            );
        }

        fn nextKey128(comptime rc: u8, t: Repr) Repr {
            if (comptime has_arm8) return schedule128(rc, t);
            return nkFirst(rc, t, t);
        }

        fn nextKey256(comptime second: bool, comptime rc: u8, t: Repr, tx: Repr) Repr {
            if (comptime has_arm8) return schedule256(second, rc, t, tx);
            if (comptime second) return nkSecond(t, tx);
            return nkFirst(rc, t, tx);
        }

        fn nkFirst(comptime rc: u8, t: Repr, tx: Repr) Repr {
            var s: Repr = undefined;
            var s2: Repr = undefined;
            var ts: Repr = undefined;

            return asm (
                \\ aeskeygenassist %[rc], %[t], %[s]
                \\ pshufd $0xff, %[s], %[s2]
                \\ movdqa %[tx], %[r]
                \\ movdqa %[r], %[ts]
                \\ pslldq $4, %[ts]
                \\ pxor %[ts], %[r]
                \\ pslldq $4, %[ts]
                \\ pxor %[ts], %[r]
                \\ pslldq $4, %[ts]
                \\ pxor %[ts], %[r]
                \\ pxor %[s2], %[r]
                : [r] "=&x" (-> Repr),
                  [s] "=&x" (s),
                  [s2] "=&x" (s2),
                  [ts] "=&x" (ts),
                : [rc] "n" (rc),
                  [t] "x" (t),
                  [tx] "x" (tx),
            );
        }

        fn nkSecond(t: Repr, tx: Repr) Repr {
            var s: Repr = undefined;
            var s2: Repr = undefined;
            var ts: Repr = undefined;

            return asm (
                \\ aeskeygenassist $0, %[t], %[s]
                \\ pshufd $0xaa, %[s], %[s2]
                \\ movdqa %[tx], %[r]
                \\ movdqa %[r], %[ts]
                \\ pslldq $4, %[ts]
                \\ pxor %[ts], %[r]
                \\ pslldq $4, %[ts]
                \\ pxor %[ts], %[r]
                \\ pslldq $4, %[ts]
                \\ pxor %[ts], %[r]
                \\ pxor %[s2], %[r]
                : [r] "=&x" (-> Repr),
                  [s] "=&x" (s),
                  [s2] "=&x" (s2),
                  [ts] "=&x" (ts),
                : [t] "x" (t),
                  [tx] "x" (tx),
            );
        }
    };
}

const Direction = enum { encrypt, decrypt };

fn runBlock(comptime direction: Direction, round_keys: anytype, dst: *[16]u8, src: *const [16]u8) void {
    var t = Block.fromBytes(src).xorBlocks(round_keys[0]);
    inline for (1..round_keys.len - 1) |index| {
        t = switch (direction) {
            .encrypt => t.encrypt(round_keys[index]),
            .decrypt => t.decrypt(round_keys[index]),
        };
    }
    t = switch (direction) {
        .encrypt => t.encryptLast(round_keys[round_keys.len - 1]),
        .decrypt => t.decryptLast(round_keys[round_keys.len - 1]),
    };
    dst.* = t.toBytes();
}

fn wide4(
    round_keys: anytype,
    dst: *[64]u8,
    src: *const [64]u8,
    comptime rounds: usize,
    comptime op: fn (Block, Block) Block,
    comptime op_last: fn (Block, Block) Block,
) void {
    var blocks: [4]Block = undefined;
    inline for (&blocks, 0..) |*block, index| {
        block.* = Block.fromBytes(src[index * 16 ..][0..16]).xorBlocks(round_keys[0]);
    }
    inline for (1..rounds) |round| {
        inline for (&blocks) |*block| {
            block.* = op(block.*, round_keys[round]);
        }
    }
    inline for (&blocks, 0..) |*block, index| {
        block.* = op_last(block.*, round_keys[rounds]);
        dst[index * 16 ..][0..16].* = block.toBytes();
    }
}

pub fn AesEncryptCtx(comptime Aes: type) type {
    const rounds = Aes.rounds;

    return struct {
        const Self = @This();

        key_schedule: KeySchedule(Aes),

        pub fn init(key: [Aes.key_bits / 8]u8) Self {
            var first = Block.fromBytes(key[0..16]);
            const key_schedule = if (Aes.key_bits == 128) blk: {
                break :blk KeySchedule(Aes).expand128(&first);
            } else blk: {
                var second = Block.fromBytes(key[16..32]);
                break :blk KeySchedule(Aes).expand256(&first, &second);
            };
            return .{ .key_schedule = key_schedule };
        }

        pub fn encrypt(ctx: Self, dst: *[16]u8, src: *const [16]u8) void {
            runBlock(.encrypt, &ctx.key_schedule.round_keys, dst, src);
        }

        pub fn encryptWide4(ctx: Self, dst: *[64]u8, src: *const [64]u8) void {
            wide4(&ctx.key_schedule.round_keys, dst, src, rounds, Block.encrypt, Block.encryptLast);
        }
    };
}

pub fn AesDecryptCtx(comptime Aes: type) type {
    const rounds = Aes.rounds;

    return struct {
        const Self = @This();

        key_schedule: KeySchedule(Aes),

        pub fn init(key: [Aes.key_bits / 8]u8) Self {
            return .{ .key_schedule = AesEncryptCtx(Aes).init(key).key_schedule.invert() };
        }

        pub fn decrypt(ctx: Self, dst: *[16]u8, src: *const [16]u8) void {
            runBlock(.decrypt, &ctx.key_schedule.round_keys, dst, src);
        }

        pub fn decryptWide4(ctx: Self, dst: *[64]u8, src: *const [64]u8) void {
            wide4(&ctx.key_schedule.round_keys, dst, src, rounds, Block.decrypt, Block.decryptLast);
        }
    };
}

fn AesParams(comptime bits: u16) type {
    return struct {
        pub const key_bits = bits;
        pub const rounds = (bits - 64) / 32 + 8;

        pub fn initEnc(key: [bits / 8]u8) AesEncryptCtx(@This()) {
            return AesEncryptCtx(@This()).init(key);
        }

        pub fn initDec(key: [bits / 8]u8) AesDecryptCtx(@This()) {
            return AesDecryptCtx(@This()).init(key);
        }
    };
}

pub const Aes128 = AesParams(128);
pub const Aes256 = AesParams(256);

fn Aes192Ctx(comptime direction: Direction) type {
    const rounds = 12;
    return struct {
        const Self = @This();

        round_keys: [rounds + 1]Block,

        pub fn init(key: [24]u8) Self {
            var words: [52]u32 = undefined;
            for (0..6) |index| {
                words[index] = std.mem.readInt(u32, key[4 * index ..][0..4], .big);
            }
            expandWordLoop(words[0..], 6);
            var round_keys: [rounds + 1]Block = undefined;
            packRoundKeys(&words, round_keys[0..]);
            if (direction == .decrypt) {
                var inverted: [rounds + 1]Block = undefined;
                invertSchedule(round_keys[0..], inverted[0..]);
                round_keys = inverted;
            }
            return .{ .round_keys = round_keys };
        }

        pub fn encrypt(self: Self, dst: *[block_length]u8, src: *const [block_length]u8) void {
            if (direction != .encrypt) @compileError("a decrypt context cannot encrypt.");
            runBlock(.encrypt, &self.round_keys, dst, src);
        }

        pub fn encryptWide4(self: Self, dst: *[64]u8, src: *const [64]u8) void {
            if (direction != .encrypt) @compileError("a decrypt context cannot encrypt.");
            wide4(&self.round_keys, dst, src, rounds, Block.encrypt, Block.encryptLast);
        }

        pub fn decrypt(self: Self, dst: *[block_length]u8, src: *const [block_length]u8) void {
            if (direction != .decrypt) @compileError("an encrypt context cannot decrypt.");
            runBlock(.decrypt, &self.round_keys, dst, src);
        }

        pub fn decryptWide4(self: Self, dst: *[64]u8, src: *const [64]u8) void {
            if (direction != .decrypt) @compileError("an encrypt context cannot decrypt.");
            wide4(&self.round_keys, dst, src, rounds, Block.decrypt, Block.decryptLast);
        }
    };
}

pub const Aes192Enc = Aes192Ctx(.encrypt);
pub const Aes192Dec = Aes192Ctx(.decrypt);

fn expandWordLoop(words: []u32, nk: usize) void {
    var index: usize = nk;
    while (index < words.len) : (index += 1) {
        var temp = words[index - 1];
        if (index % nk == 0) {
            temp = subWord(std.math.rotl(u32, temp, 8)) ^ (@as(u32, rcon[index / nk - 1]) << 24);
        } else if (nk == 8 and index % nk == 4) {
            temp = subWord(temp);
        }
        words[index] = words[index - nk] ^ temp;
    }
}

fn packRoundKeys(words: []const u32, round_keys: []Block) void {
    for (round_keys, 0..) |*key, round| {
        var bytes: [16]u8 = undefined;
        for (0..4) |word| {
            std.mem.writeInt(u32, bytes[4 * word ..][0..4], words[4 * round + word], .big);
        }
        key.* = Block.fromBytes(&bytes);
    }
}

fn invertSchedule(round_keys: []const Block, inverted: []Block) void {
    const rounds = inverted.len - 1;
    inverted[0] = round_keys[rounds];
    for (1..rounds) |index| {
        inverted[index] = round_keys[rounds - index].invMixColumns();
    }
    inverted[rounds] = round_keys[0];
}

const rcon = [_]u8{ 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };

fn subWord(word: u32) u32 {
    var result: u32 = 0;
    for (0..4) |index| {
        result |= @as(u32, sbox[@as(u8, @truncate(word >> @intCast(8 * index)))]) << @intCast(8 * index);
    }
    return result;
}

fn addRoundKey(state: *[16]u8, key_bytes: *const [16]u8) void {
    for (state, key_bytes) |*byte, key| byte.* ^= key;
}

fn subBytesWith(state: *[16]u8, table: *const [256]u8) void {
    for (state) |*byte| byte.* = table[byte.*];
}

fn subBytes(state: *[16]u8) void {
    subBytesWith(state, &sbox);
}

fn invSubBytes(state: *[16]u8) void {
    subBytesWith(state, &inv_sbox);
}

const ShiftDirection = enum { forward, inverse };

fn shiftRowsTo(state: *[16]u8, comptime direction: ShiftDirection) void {
    var temp: [16]u8 = undefined;
    for (0..4) |row| {
        for (0..4) |column| temp[row + 4 * column] = state[
            row + 4 * switch (direction) {
                .forward => (column + row) % 4,
                .inverse => (column + 4 - row) % 4,
            }
        ];
    }
    state.* = temp;
}

fn shiftRows(state: *[16]u8) void {
    shiftRowsTo(state, .forward);
}

fn invShiftRows(state: *[16]u8) void {
    shiftRowsTo(state, .inverse);
}

fn xtime(byte: u8) u8 {
    return (byte << 1) ^ (@as(u8, byte >> 7) *% 0x1b);
}

fn mixColumns(state: *[16]u8) void {
    var temp: [16]u8 = undefined;
    for (0..4) |column| {
        const a0 = state[4 * column];
        const a1 = state[4 * column + 1];
        const a2 = state[4 * column + 2];
        const a3 = state[4 * column + 3];
        temp[4 * column] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        temp[4 * column + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        temp[4 * column + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        temp[4 * column + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
    state.* = temp;
}

fn invMixColumnsBytes(state: *[16]u8) void {
    var temp: [16]u8 = undefined;
    for (0..4) |column| {
        const a0 = state[4 * column];
        const a1 = state[4 * column + 1];
        const a2 = state[4 * column + 2];
        const a3 = state[4 * column + 3];
        temp[4 * column] = mul14(a0) ^ mul11(a1) ^ mul13(a2) ^ mul9(a3);
        temp[4 * column + 1] = mul9(a0) ^ mul14(a1) ^ mul11(a2) ^ mul13(a3);
        temp[4 * column + 2] = mul13(a0) ^ mul9(a1) ^ mul14(a2) ^ mul11(a3);
        temp[4 * column + 3] = mul11(a0) ^ mul13(a1) ^ mul9(a2) ^ mul14(a3);
    }
    state.* = temp;
}

fn mul9(byte: u8) u8 {
    return xtime(xtime(xtime(byte))) ^ byte;
}

fn mul11(byte: u8) u8 {
    return xtime(xtime(xtime(byte))) ^ xtime(byte) ^ byte;
}

fn mul13(byte: u8) u8 {
    return xtime(xtime(xtime(byte))) ^ xtime(xtime(byte)) ^ byte;
}

fn mul14(byte: u8) u8 {
    return xtime(xtime(xtime(byte))) ^ xtime(xtime(byte)) ^ xtime(byte);
}

fn gfMulReference(multiplicand_in: u8, multiplier_in: u8) u8 {
    var a = multiplicand_in;
    var b = multiplier_in;
    var result: u8 = 0;
    for (0..8) |_| {
        if (b & 1 != 0) result ^= a;
        const carry = a & 0x80 != 0;
        a <<= 1;
        if (carry) a ^= 0x1b;
        b >>= 1;
    }
    return result;
}

const sbox = blk: {
    @setEvalBranchQuota(10_000);
    var table: [256]u8 = undefined;
    table[0] = 0x63;
    var p: u8 = 1;
    var q: u8 = 1;
    while (true) {
        p = p ^ (p << 1) ^ (if (p & 0x80 != 0) 0x1b else 0);
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        q ^= if (q & 0x80 != 0) 0x09 else 0;
        table[p] = q ^ std.math.rotl(u8, q, 1) ^ std.math.rotl(u8, q, 2) ^ std.math.rotl(u8, q, 3) ^ std.math.rotl(u8, q, 4) ^ 0x63;
        if (p == 1) break;
    }
    break :blk table;
};

const inv_sbox = blk: {
    var table: [256]u8 = undefined;
    for (sbox, 0..) |value, index| table[value] = @intCast(index);
    break :blk table;
};

comptime {
    @setEvalBranchQuota(10_000_000);
    for (0..256) |index| {
        const x: u8 = @intCast(index);
        std.debug.assert(mul9(x) == gfMulReference(9, x));
        std.debug.assert(mul11(x) == gfMulReference(11, x));
        std.debug.assert(mul13(x) == gfMulReference(13, x));
        std.debug.assert(mul14(x) == gfMulReference(14, x));
        std.debug.assert(inv_sbox[sbox[index]] == index);
    }
    std.debug.assert(sbox[0] == 0x63);
    for (0..4) |column| {
        for (0..4) |row| {
            for (0..256) |value| {
                var state: [16]u8 = @splat(0);
                state[4 * column + row] = @intCast(value);
                mixColumns(&state);
                invMixColumnsBytes(&state);
                std.debug.assert(state[4 * column + row] == @as(u8, @intCast(value)));
            }
        }
    }
}

const std = @import("std");

const bits = @import("bits.zig");
const errors = @import("errors.zig");
const spec = @import("spec.zig");
const table = @import("table.zig");

const Status = errors.Status;

pub const Category = struct {
    num_types: u32 = 1,
    type_tree: ?*table.Table = null,
    count_tree: ?*table.Table = null,
    cur_type: u32 = 0,
    prev_type: u32 = 1,
    count: u32 = 0,
};

fn applyType(category: *Category, symbol: u16) Status!void {
    if (symbol == 0) {
        const swap = category.cur_type;
        category.cur_type = category.prev_type;
        category.prev_type = swap;
    } else if (symbol == 1) {
        category.prev_type = category.cur_type;
        category.cur_type +%= 1;
        if (category.cur_type == category.num_types) category.cur_type = 0;
    } else {
        category.prev_type = category.cur_type;
        category.cur_type = @as(u32, symbol) - 2;
        if (category.cur_type >= category.num_types) return error.DataException;
    }
}

const Walk = struct {
    active: bool = false,
    code: u32 = 0,
    first: u32 = 0,
    index: u32 = 0,
    len: u32 = 1,
};

const TreePhase = enum { idle, clcode, simple, complex, done };

const Tree = struct {
    phase: TreePhase = .idle,
    init_step: u8 = 0,
    alphabet: usize = 0,
    limit: usize = 0,
    hskip: u32 = 0,
    result: ?*table.Table = null,
    cl_i: usize = 0,
    cl_space: u32 = 32,
    cl_num: u32 = 0,
    cl_lengths: [18]u8 = @splat(0),
    nsym: u32 = 0,
    simple_i: u32 = 0,
    syms: [4]u16 = undefined,
    sym_count: usize = 0,
    prev_len: u8 = 8,
    repeat: u32 = 0,
    repeat_len: u8 = 0,
    space: u32 = 32768,
    sym_pending: ?u16 = null,
    cl_table: ?*table.Table = null,
    lengths_table: ?*table.Table = null,
};

const CmapPhase = enum { idle, rle_selector, rle_bits, tree, body, imtf, done };

const Cmap = struct {
    phase: CmapPhase = .idle,
    rlemax: u32 = 0,
    size: usize = 0,
    i: usize = 0,
    tree: ?*table.Table = null,
    sym_pending: ?u16 = null,
    mtf: [256]u8 = undefined,
};

pub const Start = union(enum) {
    stream: struct { window_bits: u32 },
    empty,
    metadata: usize,
    uncompressed: usize,
    compressed: usize,
};

const Phase = enum { wbits, metablock, block_counts, block_header, context_maps, trees };

pub const Parser = struct {
    phase: Phase = .wbits,
    large_window: bool = false,
    is_last: bool = false,

    wb_step: u8 = 0,

    mb_step: u8 = 0,
    mb_nibbles: u6 = 0,
    mb_mskipbytes: u32 = 0,
    mb_mskipv: u32 = 0,
    mlen: usize = 0,

    cats: [3]Category = .{ .{}, .{}, .{} },
    cats_new: [3]bool = .{ true, true, true },
    cat_i: usize = 0,
    bc_step: u8 = 0,
    bc_n: u6 = 0,
    bh_step: u8 = 0,
    rc_sym: u16 = 0xFFFF,

    npostfix: u5 = 0,
    ndirect: u32 = 0,
    postfix_mask: u32 = 0,
    dist_alphabet_max: usize = 0,
    dist_alphabet_limit: usize = 0,

    context_modes: [256]u8 = @splat(0),
    ctx_i: usize = 0,
    ntreesl: u32 = 0,
    ntreesd: u32 = 0,
    cm_stage: u8 = 0,
    tree_i: usize = 0,
    lit_trees: [256]*table.Table = undefined,
    ins_trees: [256]*table.Table = undefined,
    dist_trees: [256]*table.Table = undefined,

    tree: Tree = .{},
    cmap: Cmap = .{},
    walk_state: Walk = .{},

    pub fn init(large_window: bool) Parser {
        return .{ .large_window = large_window };
    }

    pub fn run(self: *Parser, reader: anytype, sc: *table.Scratch) Status!Start {
        while (true) {
            switch (self.phase) {
                .wbits => return self.runWbits(reader),
                .metablock => if (try self.runMetablock(reader, sc)) |start| return start,
                .block_counts => try self.runBlockCounts(reader, sc),
                .block_header => try self.runBlockHeader(reader),
                .context_maps => try self.runContextMaps(reader, sc),
                .trees => return try self.runTrees(reader, sc),
            }
        }
    }

    pub fn beginStream(self: *Parser) void {
        self.phase = .wbits;
        self.wb_step = 0;
        self.mb_step = 0;
    }

    pub fn readType(self: *Parser, reader: anytype, category: *Category) Status!void {
        const tree = category.type_tree orelse return error.DataException;
        const symbol = try self.walk(reader, tree);
        try applyType(category, symbol);
    }

    pub fn readCount(self: *Parser, reader: anytype, category: *Category) Status!void {
        if (self.rc_sym == 0xFFFF) {
            self.rc_sym = try self.walk(reader, category.count_tree orelse return error.DataException);
            if (self.rc_sym >= 26) return error.DataException;
        }
        const symbol = self.rc_sym;
        const extra: u32 = @intCast(try reader.readBits(spec.block_count_extra[symbol]));
        self.rc_sym = 0xFFFF;
        category.count = spec.block_count_base[symbol] + extra;
    }

    pub fn readSymbol(self: *Parser, reader: anytype, tree: *const table.Table) Status!u16 {
        return self.walk(reader, tree);
    }

    fn walk(self: *Parser, reader: anytype, tree: *const table.Table) Status!u16 {
        if (!self.walk_state.active and tree.single == std.math.maxInt(u16)) {
            if (try tree.peekDecode(reader)) |symbol| return symbol;
        }
        if (!self.walk_state.active) {
            if (tree.single != std.math.maxInt(u16)) return tree.single;
            self.walk_state = .{ .active = true };
        }
        const state = &self.walk_state;
        while (state.len <= 15) : (state.len += 1) {
            state.code |= try reader.readBit();
            const count = tree.count[state.len];
            if (state.code -% state.first < count) {
                const slot = state.index + (state.code - state.first);
                if (slot >= tree.symbols.len) return error.DataException;
                state.active = false;
                return tree.symbols[slot];
            }
            state.index += count;
            state.first = (state.first + count) << 1;
            state.code <<= 1;
        }
        state.active = false;
        return error.DataException;
    }

    fn runWbits(self: *Parser, reader: anytype) Status!Start {
        if (self.wb_step == 0) {
            if (try reader.readBit() == 0) return self.finishWbits(16);
            self.wb_step = 1;
        }
        if (self.wb_step == 1) {
            const n: u32 = @intCast(try reader.readBits(3));
            if (n != 0) return self.finishWbits(17 + n);
            self.wb_step = 2;
        }
        if (self.wb_step == 2) {
            const m: u32 = @intCast(try reader.readBits(3));
            if (m == 0) return self.finishWbits(17);
            if (m != 1) return self.finishWbits(8 + m);
            if (!self.large_window) return error.DataException;
            self.wb_step = 3;
        }
        if (self.wb_step == 3) {
            if (try reader.readBit() != 0) return error.DataException;
            self.wb_step = 4;
        }
        const wbits: u32 = @intCast(try reader.readBits(6));
        if (wbits < 10 or wbits > 30) return error.DataException;
        return self.finishWbits(wbits);
    }

    fn finishWbits(self: *Parser, wbits: u32) Start {
        self.phase = .metablock;
        self.wb_step = 0;
        self.mb_step = 0;
        return .{ .stream = .{ .window_bits = wbits } };
    }

    fn runMetablock(self: *Parser, reader: anytype, sc: *table.Scratch) Status!?Start {
        switch (self.mb_step) {
            0 => {
                sc.trees_used = 0;
                self.is_last = (try reader.readBit()) != 0;
                self.mb_step = if (self.is_last) 1 else 2;
            },
            1 => {
                if (try reader.readBit() != 0) {
                    self.phase = .wbits;
                    self.mb_step = 0;
                    return .empty;
                }
                self.mb_step = 2;
            },
            2 => {
                const mnib: u32 = @intCast(try reader.readBits(2));
                if (mnib == 3) {
                    self.mb_step = 3;
                } else {
                    self.mb_nibbles = @intCast(mnib + 4);
                    self.mb_step = 6;
                }
            },
            3 => {
                if (try reader.readBit() != 0) return error.DataException;
                self.mb_step = 4;
            },
            4 => {
                self.mb_mskipbytes = @intCast(try reader.readBits(2));
                self.mb_step = 5;
            },
            5 => {
                if (self.mb_mskipbytes > 0) {
                    self.mb_mskipv = @intCast(try reader.readBits(@intCast(self.mb_mskipbytes * 8)));
                }
                var skiplen: usize = 0;
                if (self.mb_mskipbytes > 0) {
                    if (self.mb_mskipbytes > 1 and (self.mb_mskipv >> @intCast((self.mb_mskipbytes - 1) * 8)) == 0) {
                        return error.DataException;
                    }
                    skiplen = self.mb_mskipv + 1;
                }
                self.phase = .metablock;
                self.mb_step = 0;
                return .{ .metadata = skiplen };
            },
            6 => {
                self.mlen = @as(usize, @intCast(try reader.readBits(self.mb_nibbles * 4))) + 1;
                if (self.mb_nibbles > 4 and ((self.mlen - 1) >> @intCast((self.mb_nibbles - 1) * 4)) == 0) {
                    return error.DataException;
                }
                self.mb_step = 7;
            },
            7 => {
                if (!self.is_last and (try reader.readBit()) != 0) {
                    self.phase = .metablock;
                    self.mb_step = 0;
                    return .{ .uncompressed = self.mlen };
                }
                self.resetMetaBlock();
            },
            else => return error.InternalException,
        }
        return null;
    }

    fn resetMetaBlock(self: *Parser) void {
        self.cats = .{ .{}, .{}, .{} };
        self.cats_new = .{ true, true, true };
        self.cat_i = 0;
        self.mb_step = 0;
        self.phase = .block_counts;
    }

    fn readBlockCount(self: *Parser, reader: anytype) Status!u32 {
        if (self.bc_step == 0) {
            if (try reader.readBit() == 0) return 1;
            self.bc_step = 1;
        }
        if (self.bc_step == 1) {
            self.bc_n = @intCast(try reader.readBits(3));
            self.bc_step = 2;
        }
        const extra: u32 = @intCast(try reader.readBits(self.bc_n));
        self.bc_step = 0;
        return (@as(u32, 1) << @intCast(self.bc_n)) + 1 + extra;
    }

    fn runBlockCounts(self: *Parser, reader: anytype, sc: *table.Scratch) Status!void {
        while (self.cat_i < 3) {
            const category = &self.cats[self.cat_i];
            if (self.cats_new[self.cat_i]) {
                category.num_types = try self.readBlockCount(reader);
                self.cats_new[self.cat_i] = false;
                if (category.num_types == 1) {
                    self.cat_i += 1;
                    continue;
                }
            }
            if (category.type_tree == null) {
                category.type_tree = try self.readTree(reader, sc, @intCast(category.num_types + 2), @intCast(category.num_types + 2));
            }
            if (category.count_tree == null) {
                category.count_tree = try self.readTree(reader, sc, 26, 26);
            }
            try self.readCount(reader, category);
            self.cat_i += 1;
        }
        self.cat_i = 0;
        self.phase = .block_header;
    }

    fn runBlockHeader(self: *Parser, reader: anytype) Status!void {
        if (self.bh_step == 0) {
            self.npostfix = @intCast(try reader.readBits(2));
            self.bh_step = 1;
        }
        if (self.bh_step == 1) {
            self.ndirect = @as(u32, @intCast(try reader.readBits(4))) << self.npostfix;
            self.bh_step = 0;
        }
        self.postfix_mask = (@as(u32, 1) << self.npostfix) - 1;
        self.dist_alphabet_max = 16 + self.ndirect + (@as(usize, 48) << self.npostfix);
        self.dist_alphabet_limit = self.dist_alphabet_max;
        if (self.large_window) {
            self.dist_alphabet_max = 16 + self.ndirect + (@as(usize, 124) << self.npostfix);
            self.dist_alphabet_limit = spec.distanceCodeLimit(0x7FFFFFFC, self.npostfix, self.ndirect).max_alphabet_size;
        }
        self.ctx_i = 0;
        self.cm_stage = 0;
        self.phase = .context_maps;
    }

    fn runContextMaps(self: *Parser, reader: anytype, sc: *table.Scratch) Status!void {
        if (self.cm_stage == 0) {
            while (self.ctx_i < self.cats[0].num_types) {
                self.context_modes[self.ctx_i] = @intCast(try reader.readBits(2));
                self.ctx_i += 1;
            }
            self.cm_stage = 1;
        }
        if (self.cm_stage == 1) {
            self.ntreesl = try self.readBlockCount(reader);
            self.cm_stage = 2;
        }
        if (self.cm_stage == 2) {
            const size = 64 * @as(usize, self.cats[0].num_types);
            if (self.ntreesl >= 2) {
                try self.readCmap(reader, sc, sc.cmapl[0..size], self.ntreesl);
            } else {
                @memset(sc.cmapl[0..size], 0);
            }
            self.cmap.phase = .idle;
            self.cm_stage = 3;
        }
        if (self.cm_stage == 3) {
            self.ntreesd = try self.readBlockCount(reader);
            self.cm_stage = 4;
        }
        const size = 4 * @as(usize, self.cats[2].num_types);
        if (self.ntreesd >= 2) {
            try self.readCmap(reader, sc, sc.cmapd[0..size], self.ntreesd);
        } else {
            @memset(sc.cmapd[0..size], 0);
        }
        self.cmap.phase = .idle;
        self.cm_stage = 0;
        self.tree_i = 0;
        self.phase = .trees;
    }

    fn readCmap(self: *Parser, reader: anytype, sc: *table.Scratch, map: []u8, num_trees: u32) Status!void {
        if (self.cmap.phase == .idle) {
            self.cmap.phase = .rle_selector;
            self.cmap.size = map.len;
            self.cmap.i = 0;
            self.cmap.rlemax = 0;
        }
        if (self.cmap.phase == .rle_selector) {
            self.cmap.phase = if (try reader.readBit() != 0) .rle_bits else .tree;
        }
        if (self.cmap.phase == .rle_bits) {
            self.cmap.rlemax = @as(u32, @intCast(try reader.readBits(4))) + 1;
            self.cmap.phase = .tree;
        }
        if (self.cmap.phase == .tree) {
            self.cmap.tree = try self.readTree(reader, sc, @intCast(num_trees + self.cmap.rlemax), @intCast(num_trees + self.cmap.rlemax));
            self.cmap.phase = .body;
        }
        const tree = self.cmap.tree.?;
        while (self.cmap.i < self.cmap.size) {
            if (self.cmap.sym_pending == null) self.cmap.sym_pending = try self.walk(reader, tree);
            const symbol = self.cmap.sym_pending.?;
            if (symbol == 0) {
                self.cmap.sym_pending = null;
                map[self.cmap.i] = 0;
                self.cmap.i += 1;
            } else if (symbol <= self.cmap.rlemax) {
                const rep = (@as(u32, 1) << @intCast(symbol)) + @as(u32, @intCast(try reader.readBits(@intCast(symbol))));
                self.cmap.sym_pending = null;
                if (self.cmap.i + rep > self.cmap.size) return error.DataException;
                @memset(map[self.cmap.i .. self.cmap.i + rep], 0);
                self.cmap.i += rep;
            } else {
                self.cmap.sym_pending = null;
                const value = symbol - self.cmap.rlemax;
                if (value >= num_trees) return error.DataException;
                map[self.cmap.i] = @intCast(value);
                self.cmap.i += 1;
            }
        }
        if (try reader.readBit() != 0) {
            for (&self.cmap.mtf, 0..) |*byte, j| byte.* = @intCast(j);
            self.cmap.phase = .imtf;
            self.cmap.i = 0;
            while (self.cmap.i < self.cmap.size) {
                const slot: usize = map[self.cmap.i];
                const value = self.cmap.mtf[slot];
                map[self.cmap.i] = value;
                var j = slot;
                while (j > 0) : (j -= 1) self.cmap.mtf[j] = self.cmap.mtf[j - 1];
                self.cmap.mtf[0] = value;
                self.cmap.i += 1;
            }
        }
        self.cmap.phase = .done;
    }

    fn runTrees(self: *Parser, reader: anytype, sc: *table.Scratch) Status!Start {
        const total = @as(usize, self.ntreesl) + @as(usize, self.cats[1].num_types) + @as(usize, self.ntreesd);
        while (self.tree_i < total) {
            const index = self.tree_i;
            if (index < self.ntreesl) {
                self.lit_trees[index] = try self.readTree(reader, sc, 256, 256);
            } else if (index < self.ntreesl + self.cats[1].num_types) {
                self.ins_trees[index - self.ntreesl] = try self.readTree(reader, sc, spec.max_alphabet, spec.max_alphabet);
            } else {
                self.dist_trees[index - self.ntreesl - self.cats[1].num_types] = try self.readTree(reader, sc, self.dist_alphabet_max, self.dist_alphabet_limit);
            }
            self.tree_i += 1;
        }
        self.phase = .metablock;
        return .{ .compressed = self.mlen };
    }

    fn readTree(self: *Parser, reader: anytype, sc: *table.Scratch, alphabet: usize, limit: usize) Status!*table.Table {
        var tree = &self.tree;
        if (tree.phase == .done) tree.* = .{};
        if (tree.init_step == 0 and tree.phase == .idle) {
            const allocated = try sc.alloc(limit);
            tree.* = .{
                .alphabet = alphabet,
                .limit = limit,
                .result = allocated.table,
                .init_step = 1,
            };
            allocated.table.symbols = allocated.symbols;
        }
        if (tree.init_step == 1) {
            tree.hskip = @intCast(try reader.readBits(2));
            tree.init_step = 2;
        }
        if (tree.init_step == 2) {
            if (tree.hskip == 1) {
                tree.nsym = @intCast(try reader.readBits(2) + 1);
                tree.simple_i = 0;
                tree.phase = .simple;
            } else {
                sc.cl_table = .{ .symbols = &sc.cl_symbols };
                tree.cl_table = &sc.cl_table;
                tree.cl_i = @intCast(tree.hskip);
                tree.cl_space = 32;
                tree.cl_num = 0;
                tree.cl_lengths = @splat(0);
                tree.phase = .clcode;
            }
            tree.init_step = 0;
        }
        switch (tree.phase) {
            .idle => unreachable,
            .clcode => try self.treeClCode(reader),
            .simple => try self.treeSimple(reader),
            .complex => try self.treeComplex(reader),
            .done => return tree.result.?,
        }
        if (tree.phase == .done) return tree.result.?;
        return error.NeedInput;
    }

    fn treeClCode(self: *Parser, reader: anytype) Status!void {
        const order = [18]u8{ 1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
        const tree = &self.tree;
        if (tree.hskip == 1) return error.DataException;
        var i = tree.cl_i;
        while (i < 18 and tree.cl_space > 0) : (i += 1) {
            tree.cl_i = i;
            const window = reader.peekUpTo(4);
            var len: u8 = undefined;
            var used: u6 = undefined;
            if (window.bits & 1 == 0) {
                if (window.n < 2) return error.NeedInput;
                len = if ((window.bits >> 1) & 1 != 0) 3 else 0;
                used = 2;
            } else if ((window.bits >> 1) & 1 == 0) {
                if (window.n < 2) return error.NeedInput;
                len = 4;
                used = 2;
            } else if ((window.bits >> 2) & 1 == 0) {
                if (window.n < 3) return error.NeedInput;
                len = 2;
                used = 3;
            } else {
                if (window.n < 4) return error.NeedInput;
                len = if ((window.bits >> 3) & 1 != 0) 5 else 1;
                used = 4;
            }
            reader.drop(used);
            const symbol = order[i];
            tree.cl_lengths[symbol] = len;
            if (len != 0) {
                const weight = @as(u32, 32) >> @intCast(len);
                if (tree.cl_space < weight) return error.DataException;
                tree.cl_space -= weight;
                tree.cl_num += 1;
            }
        }
        tree.cl_i = i;
        if (tree.cl_space != 0 and tree.cl_num != 1) return error.DataException;
        const code = tree.cl_table.?;
        if (tree.cl_num == 1) {
            for (tree.cl_lengths, 0..) |length, symbol| {
                if (length != 0) {
                    code.single = @intCast(symbol);
                    break;
                }
            }
        } else {
            for (tree.cl_lengths) |length| code.count[length] += 1;
            code.count[0] = 0;
            var offset = table.canonicalOffsets(code.count);
            for (tree.cl_lengths, 0..) |length, symbol| {
                if (length != 0) {
                    code.symbols[offset[length]] = @intCast(symbol);
                    offset[length] += 1;
                }
            }
            code.buildRoot();
        }
        tree.lengths_table = tree.result.?;
        tree.sym_count = 0;
        tree.prev_len = 8;
        tree.repeat = 0;
        tree.repeat_len = 0;
        tree.space = 32768;
        tree.phase = .complex;
        try self.treeComplex(reader);
    }

    fn treeSimple(self: *Parser, reader: anytype) Status!void {
        const tree = &self.tree;
        const target = tree.result.?;
        const abits: u6 = @intCast(std.math.log2_int(usize, std.math.ceilPowerOfTwoAssert(usize, tree.alphabet)));
        while (tree.simple_i < tree.nsym) : (tree.simple_i += 1) {
            const symbol: u32 = @intCast(try reader.readBits(abits));
            if (symbol >= tree.limit) return error.DataException;
            const index = tree.simple_i;
            for (tree.syms[0..index]) |prior| if (prior == symbol) return error.DataException;
            tree.syms[index] = @intCast(symbol);
            target.symbols[index] = @intCast(symbol);
        }
        var lens: [4]u8 = @splat(0);
        switch (tree.nsym) {
            1 => {
                target.single = target.symbols[0];
                tree.phase = .done;
                return;
            },
            2 => lens[0..2].* = .{ 1, 1 },
            3 => lens[0..3].* = .{ 1, 2, 2 },
            4 => {
                const selector = try reader.readBit();
                if (selector == 0) {
                    lens[0..4].* = .{ 2, 2, 2, 2 };
                } else {
                    lens[0..4].* = .{ 1, 2, 3, 3 };
                }
            },
            else => return error.DataException,
        }
        for (0..tree.nsym) |index| target.count[lens[index]] += 1;
        var saved: [4]u16 = undefined;
        @memcpy(saved[0..tree.nsym], target.symbols[0..tree.nsym]);
        var order: [4]usize = .{ 0, 1, 2, 3 };
        var a: usize = 1;
        while (a < tree.nsym) : (a += 1) {
            var b = a;
            while (b > 0 and (lens[order[b]] < lens[order[b - 1]] or
                (lens[order[b]] == lens[order[b - 1]] and saved[order[b]] < saved[order[b - 1]])))
            {
                const swap = order[b];
                order[b] = order[b - 1];
                order[b - 1] = swap;
                b -= 1;
            }
        }
        for (0..tree.nsym) |index| target.symbols[index] = saved[order[index]];
        target.buildRoot();
        tree.phase = .done;
    }

    fn treeComplex(self: *Parser, reader: anytype) Status!void {
        const tree = &self.tree;
        const code = tree.cl_table.?;
        const target = tree.lengths_table.?;
        while (tree.sym_count < tree.limit and tree.space > 0) {
            if (tree.sym_pending == null) tree.sym_pending = try self.walk(reader, code);
            const symbol = tree.sym_pending.?;
            if (symbol < 16) {
                tree.sym_pending = null;
                target.symbols[tree.sym_count] = symbol;
                tree.sym_count += 1;
                tree.repeat = 0;
                tree.repeat_len = 0;
                if (symbol != 0) {
                    tree.prev_len = @intCast(symbol);
                    const weight = @as(u32, 32768) >> @intCast(symbol);
                    if (weight > tree.space) return error.DataException;
                    tree.space -= weight;
                }
            } else if (symbol == 16 or symbol == 17) {
                const new_len: u32 = if (symbol == 16) tree.prev_len else 0;
                const extra_bits: u6 = if (symbol == 16) 2 else 3;
                const extra: u32 = @intCast(try reader.readBits(extra_bits));
                tree.sym_pending = null;
                if (tree.repeat_len != new_len) {
                    tree.repeat = 0;
                    tree.repeat_len = @intCast(new_len);
                }
                const old_repeat = tree.repeat;
                if (tree.repeat > 0) tree.repeat = (tree.repeat - 2) << @intCast(extra_bits);
                tree.repeat += 3 + extra;
                const delta = tree.repeat - old_repeat;
                if (tree.sym_count + delta > tree.limit) return error.DataException;
                if (new_len != 0) {
                    const per = @as(u32, 32768) >> @intCast(new_len);
                    if (per * delta > tree.space) return error.DataException;
                    for (0..delta) |_| {
                        target.symbols[tree.sym_count] = @intCast(new_len);
                        tree.sym_count += 1;
                    }
                    tree.space -= per * delta;
                } else {
                    @memset(target.symbols[tree.sym_count..][0..delta], 0);
                    tree.sym_count += delta;
                }
            } else return error.DataException;
        }
        if (tree.space != 0 or tree.sym_count > tree.limit) return error.DataException;
        var counts: [16]u32 = @splat(0);
        for (target.symbols[0..tree.sym_count]) |length| counts[length] += 1;
        const nonzero = counts[1] + counts[2] + counts[3] + counts[4] + counts[5] + counts[6] + counts[7] + counts[8] + counts[9] + counts[10] + counts[11] + counts[12] + counts[13] + counts[14] + counts[15];
        if (nonzero == 0) return error.DataException;
        if (nonzero == 1) {
            for (target.symbols[0..tree.sym_count], 0..) |length, index| {
                if (length != 0) {
                    target.single = @intCast(index);
                    break;
                }
            }
            tree.phase = .done;
            return;
        }
        var offset = table.canonicalOffsets(counts);
        var lengths: [spec.max_alphabet]u16 = undefined;
        @memcpy(lengths[0..tree.sym_count], target.symbols[0..tree.sym_count]);
        for (lengths[0..tree.sym_count], 0..) |length, index| {
            if (length != 0) {
                target.symbols[offset[length]] = @intCast(index);
                offset[length] += 1;
            }
        }
        target.count = counts;
        target.buildRoot();
        tree.phase = .done;
    }
};

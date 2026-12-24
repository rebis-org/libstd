const std = @import("std");

const bits = @import("bits.zig");
const errors = @import("errors.zig");
const header = @import("header.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");
const table = @import("table.zig");
const transform = @import("transform.zig");

const DecodeError = errors.DecodeError;
const Status = errors.Status;

pub const IncRunResult = struct {
    consumed: usize = 0,
    produced: usize = 0,
    status: enum { open, done } = .open,
};

const CmdPhase = enum { ins_switch, icode, ins_extra, copy_extra, lits, dist_switch, dist_tree, dist_extra, copy, word };

const Cmd = struct {
    phase: CmdPhase = .ins_switch,
    ins_code: usize = 0,
    copy_code: usize = 0,
    implicit: bool = false,
    ins_len: usize = 0,
    copy_len: usize = 0,
    distance: u32 = 0,
    push: bool = false,
    dcode_pending: ?u16 = null,
    lits_done: usize = 0,
    lit_pending: ?u8 = null,
    lit_switch_done: bool = false,
    ins_sw_pending: bool = false,
    lit_sw_pending: bool = false,
    dist_sw_pending: bool = false,
    word: [transform.max_transformed_len]u8 = undefined,
    word_len: usize = 0,
    word_off: usize = 0,
    copy_prefix: usize = 0,
    copy_dict_off: usize = 0,
    copy_remaining: usize = 0,
    copy_src_pos: usize = 0,
};

const State = enum { header, metadata_skip, uncompressed, command, stream_end, done };

pub const Incremental = struct {
    reader: bits.Refill = .{},
    sc: table.Scratch = undefined,
    ring: []u8 = &.{},
    ring_mask: usize = 0,
    ring_pos: usize = 0,
    produced: usize = 0,
    stream_base: usize = 0,
    stream_produced: usize = 0,
    p1: u8 = 0,
    p2: u8 = 0,
    ring4: [4]u32 = spec.distance_ring_init,
    dict: []const u8 = &.{},
    window_size: u32 = 0,
    max_decoded: u64 = std.math.maxInt(u64),
    out: []u8 = &.{},
    out_len: usize = 0,
    end_of_input: bool = false,
    state: State = .header,
    parser: header.Parser = .{},
    cmd: Cmd = .{},
    mlen: usize = 0,
    mb_pos: usize = 0,
    skip_remaining: usize = 0,
    unc_remaining: usize = 0,

    fn ringByte(self: *const Incremental, pos: usize) u8 {
        return self.ring[pos & self.ring_mask];
    }

    fn emitByte(self: *Incremental, byte: u8) Status!void {
        if (self.out_len >= self.out.len) return error.NeedDrain;
        self.out[self.out_len] = byte;
        self.out_len += 1;
        self.ring[self.ring_pos & self.ring_mask] = byte;
        self.ring_pos += 1;
        self.stream_produced += 1;
        self.produced += 1;
    }

    fn trackCtx(self: *Incremental, n: usize) void {
        if (n == 0) return;
        const last = self.ringByte(self.ring_pos - 1);
        const before = if (n >= 2) self.ringByte(self.ring_pos - 2) else 0;
        spec.contextAfter(&self.p1, &self.p2, before, last, n);
    }

    pub fn run(self: *Incremental, input: []const u8, output: []u8, end_of_input: bool) DecodeError!IncRunResult {
        self.out = output;
        self.out_len = 0;
        self.end_of_input = end_of_input;
        self.reader.data = input;
        self.reader.pos = 0;

        self.step() catch |status| switch (status) {
            error.NeedInput => {
                if (end_of_input and self.state != .done and self.state != .stream_end) {
                    return error.DataException;
                }
            },
            error.NeedDrain => {},
            else => |err| return err,
        };
        return .{
            .consumed = self.reader.pos,
            .produced = self.out_len,
            .status = if (self.state == .done) .done else .open,
        };
    }

    fn step(self: *Incremental) Status!void {
        while (true) {
            switch (self.state) {
                .header => try self.stHeader(),
                .metadata_skip => try self.stMetadataSkip(),
                .uncompressed => try self.stUncompressed(),
                .command => try self.stCommand(),
                .stream_end => try self.stStreamEnd(),
                .done => return,
            }
        }
    }

    fn stHeader(self: *Incremental) Status!void {
        const start = try self.parser.run(&self.reader, &self.sc);
        switch (start) {
            .stream => |stream| {
                self.window_size = spec.windowSize(stream.window_bits);
                self.ring4 = spec.distance_ring_init;
                self.p1 = 0;
                self.p2 = 0;
                self.stream_base = self.produced;
                self.stream_produced = 0;
            },
            .empty => {
                self.state = .stream_end;
            },
            .metadata => |skip| {
                try self.reader.alignToByte();
                self.skip_remaining = skip;
                self.state = .metadata_skip;
            },
            .uncompressed => |mlen| {
                if (!options_mod.fits(self.produced, mlen, self.max_decoded)) return error.ResourceException;
                try self.reader.alignToByte();
                self.unc_remaining = mlen;
                self.mlen = mlen;
                self.state = .uncompressed;
            },
            .compressed => |mlen| {
                if (!options_mod.fits(self.produced, mlen, self.max_decoded)) return error.ResourceException;
                self.mlen = mlen;
                self.mb_pos = 0;
                self.cmd = .{};
                self.state = .command;
            },
        }
    }

    fn stMetadataSkip(self: *Incremental) Status!void {
        while (self.skip_remaining > 0) {
            _ = try self.reader.readByte();
            self.skip_remaining -= 1;
        }
        self.state = if (self.parser.is_last) .stream_end else .header;
    }

    fn stUncompressed(self: *Incremental) Status!void {
        while (self.unc_remaining > 0) {
            try self.emitByte(try self.reader.readByte());
            self.unc_remaining -= 1;
        }
        self.trackCtx(self.mlen);
        self.state = if (self.parser.is_last) .stream_end else .header;
    }

    fn switchInsert(self: *Incremental) Status!void {
        const insert = &self.parser.cats[1];
        if (insert.num_types < 2) return;
        if (!self.cmd.ins_sw_pending and insert.count == 0) {
            try self.parser.readType(&self.reader, insert);
            self.cmd.ins_sw_pending = true;
        }
        if (self.cmd.ins_sw_pending) {
            try self.parser.readCount(&self.reader, insert);
            self.cmd.ins_sw_pending = false;
        }
        insert.count -= 1;
    }

    fn switchLiteral(self: *Incremental) Status!void {
        const literal = &self.parser.cats[0];
        if (literal.num_types < 2) return;
        if (!self.cmd.lit_sw_pending and literal.count == 0) {
            try self.parser.readType(&self.reader, literal);
            self.cmd.lit_sw_pending = true;
        }
        if (self.cmd.lit_sw_pending) {
            try self.parser.readCount(&self.reader, literal);
            self.cmd.lit_sw_pending = false;
        }
        literal.count -= 1;
    }

    fn switchDistance(self: *Incremental) Status!void {
        const distance = &self.parser.cats[2];
        if (distance.num_types < 2) return;
        if (!self.cmd.dist_sw_pending and distance.count == 0) {
            try self.parser.readType(&self.reader, distance);
            self.cmd.dist_sw_pending = true;
        }
        if (self.cmd.dist_sw_pending) {
            try self.parser.readCount(&self.reader, distance);
            self.cmd.dist_sw_pending = false;
        }
        distance.count -= 1;
    }

    fn stCommand(self: *Incremental) Status!void {
        while (self.mb_pos < self.mlen) {
            switch (self.cmd.phase) {
                .ins_switch => {
                    try self.switchInsert();
                    self.cmd.phase = .icode;
                },
                .icode => {
                    const insert = &self.parser.cats[1];
                    const icode = try self.parser.readSymbol(&self.reader, self.parser.ins_trees[insert.cur_type]);
                    const cell = spec.icodeCell(icode) orelse return error.DataException;
                    self.cmd.implicit = cell.implicit;
                    self.cmd.ins_code = cell.ins_code;
                    self.cmd.copy_code = cell.copy_code;
                    self.cmd.phase = .ins_extra;
                },
                .ins_extra => {
                    const extra: u32 = @intCast(try self.reader.readBits(spec.insert_extra[self.cmd.ins_code]));
                    self.cmd.ins_len = spec.insert_base[self.cmd.ins_code] + extra;
                    self.cmd.phase = .copy_extra;
                },
                .copy_extra => {
                    const extra: u32 = @intCast(try self.reader.readBits(spec.copy_extra[self.cmd.copy_code]));
                    self.cmd.copy_len = spec.copy_base[self.cmd.copy_code] + extra;
                    if (self.mb_pos + self.cmd.ins_len > self.mlen) return error.DataException;
                    self.cmd.lits_done = 0;
                    self.cmd.phase = .lits;
                },
                .lits => {
                    while (self.cmd.lits_done < self.cmd.ins_len) {
                        if (self.cmd.lit_pending == null) {
                            if (!self.cmd.lit_switch_done) {
                                try self.switchLiteral();
                                self.cmd.lit_switch_done = true;
                            }
                            const literal = &self.parser.cats[0];
                            const context = spec.literalContext(self.parser.context_modes[literal.cur_type], self.p1, self.p2);
                            const tree = self.sc.cmapl[64 * @as(usize, literal.cur_type) + context];
                            self.cmd.lit_pending = @intCast(try self.parser.readSymbol(&self.reader, self.parser.lit_trees[tree]));
                        }
                        try self.emitByte(self.cmd.lit_pending.?);
                        const byte = self.cmd.lit_pending.?;
                        self.cmd.lit_pending = null;
                        self.cmd.lit_switch_done = false;
                        self.p2 = self.p1;
                        self.p1 = byte;
                        self.mb_pos += 1;
                        self.cmd.lits_done += 1;
                    }
                    if (self.mb_pos == self.mlen) {
                        self.endMetaBlock();
                        return;
                    }
                    self.cmd.phase = .dist_switch;
                },
                .dist_switch => {
                    if (!self.cmd.implicit) try self.switchDistance();
                    self.cmd.phase = .dist_tree;
                },
                .dist_tree => {
                    var distance: u32 = 0;
                    var push = false;
                    if (self.cmd.implicit) {
                        distance = self.ring4[0];
                    } else {
                        const category = &self.parser.cats[2];
                        const context: usize = if (self.cmd.copy_len > 4) 3 else self.cmd.copy_len - 2;
                        const tree = self.sc.cmapd[4 * @as(usize, category.cur_type) + context];
                        if (self.cmd.dcode_pending == null) {
                            self.cmd.dcode_pending = try self.parser.readSymbol(&self.reader, self.parser.dist_trees[tree]);
                        }
                        const dcode = self.cmd.dcode_pending.?;
                        if (dcode < 16) {
                            self.cmd.dcode_pending = null;
                            distance = spec.specialDistance(dcode, &self.ring4) orelse return error.DataException;
                            push = dcode != 0;
                        } else if (dcode < 16 + self.parser.ndirect) {
                            self.cmd.dcode_pending = null;
                            distance = dcode - 16 + 1;
                            push = true;
                        } else {
                            const extra_bits = spec.distanceExtraBits(dcode, self.parser.ndirect, self.parser.npostfix) orelse return error.DataException;
                            const extra: u32 = @intCast(try self.reader.readBits(extra_bits));
                            self.cmd.dcode_pending = null;
                            distance = spec.normalDistanceValue(dcode, extra, self.parser.ndirect, self.parser.npostfix, self.parser.postfix_mask);
                            push = true;
                        }
                    }
                    self.cmd.distance = distance;
                    self.cmd.push = push;
                    self.cmd.phase = .dist_extra;
                },
                .dist_extra => {
                    const in_stream = self.stream_produced;
                    switch (spec.band(self.cmd.distance, self.cmd.copy_len, self.window_size, in_stream, self.dict.len)) {
                        .static_word => |word_id| {
                            const transformed = try transform.renderWord(&self.cmd.word, self.cmd.copy_len, word_id);
                            self.cmd.word_len = transformed.len;
                            if (self.mb_pos + transformed.len > self.mlen) return error.DataException;
                            self.cmd.word_off = 0;
                            self.cmd.phase = .word;
                        },
                        .compound => |compound| {
                            if (self.mb_pos + self.cmd.copy_len > self.mlen) return error.DataException;
                            if (self.cmd.push) spec.pushRing(&self.ring4, self.cmd.distance);
                            self.cmd.copy_prefix = compound.prefix_len;
                            self.cmd.copy_dict_off = compound.dict_off;
                            self.cmd.copy_remaining = compound.rest;
                            self.cmd.copy_src_pos = if (compound.rest > 0)
                                self.ring_pos + compound.prefix_len - self.cmd.distance
                            else
                                0;
                            self.cmd.phase = .copy;
                        },
                        .match => {
                            if (self.mb_pos + self.cmd.copy_len > self.mlen) return error.DataException;
                            if (self.cmd.push) spec.pushRing(&self.ring4, self.cmd.distance);
                            self.cmd.copy_prefix = 0;
                            self.cmd.copy_remaining = self.cmd.copy_len;
                            self.cmd.copy_src_pos = self.ring_pos - self.cmd.distance;
                            self.cmd.phase = .copy;
                        },
                    }
                },
                .word => {
                    while (self.cmd.word_off < self.cmd.word_len) {
                        try self.emitByte(self.cmd.word[self.cmd.word_off]);
                        self.cmd.word_off += 1;
                    }
                    self.mb_pos += self.cmd.word_len;
                    self.trackCtx(self.cmd.word_len);
                    self.cmd = .{};
                },
                .copy => {
                    while (self.cmd.copy_prefix > 0) {
                        try self.emitByte(self.dict[self.cmd.copy_dict_off]);
                        self.cmd.copy_dict_off += 1;
                        self.cmd.copy_prefix -= 1;
                    }
                    while (self.cmd.copy_remaining > 0) {
                        try self.emitByte(self.ringByte(self.cmd.copy_src_pos));
                        self.cmd.copy_src_pos += 1;
                        self.cmd.copy_remaining -= 1;
                    }
                    self.mb_pos += self.cmd.copy_len;
                    self.trackCtx(self.cmd.copy_len);
                    self.cmd = .{};
                },
            }
        }
        self.endMetaBlock();
    }

    fn endMetaBlock(self: *Incremental) void {
        self.state = if (self.parser.is_last) .stream_end else .header;
    }

    fn stStreamEnd(self: *Incremental) Status!void {
        try self.reader.alignToByte();
        self.reader.refill();
        const leftover: usize = self.reader.nbits + (self.reader.data.len - self.reader.pos) * 8;
        if (leftover == 0) {
            if (self.end_of_input) {
                self.state = .done;
                return;
            }
            return error.NeedInput;
        }
        self.parser.beginStream();
        self.state = .header;
    }
};

fn ringSize(options: options_mod.Options) usize {
    return if (options.large_window) 1 << 30 else 1 << 24;
}

pub fn workspaceSize(options: options_mod.Options) usize {
    return table.Scratch.storage_reserve + ringSize(options);
}

pub fn init(storage: []u8, options: options_mod.Options) error{ResourceException}!Incremental {
    if (storage.len < workspaceSize(options)) return error.ResourceException;
    const carved = table.Scratch.carve(storage) catch return error.ResourceException;
    const ring_length = ringSize(options);
    if (storage.len < carved.used + ring_length) return error.ResourceException;
    var incremental = Incremental{ .parser = header.Parser.init(options.large_window) };
    incremental.sc = carved.scratch;
    incremental.ring = storage[carved.used..][0..ring_length];
    incremental.ring_mask = ring_length - 1;
    incremental.dict = options.custom_dictionary orelse &.{};
    incremental.max_decoded = options.max_decoded_bytes;
    return incremental;
}

const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const deflate = @import("../../leaf/deflate/onprem.zig");
const deflate_seam = @import("../../leaf/deflate/seam.zig");
const lzma = @import("../../leaf/lzma/onprem.zig");
const lzma2 = @import("../../leaf/lzma2/onprem.zig");
const lzma2_wire = @import("../../leaf/lzma2/wire.zig");
const gzip = @import("../gzip/onprem.zig");
const xz_check = @import("../xz/check.zig");
const xz_wire = @import("../xz/wire.zig");

const Exception = exception_prim.Exception;
const window_size: usize = lzma2.chunk_max_unpacked;

const dictionary_seed: u32 = 8 << 20;
const xz_workspace_size: usize = blk: {
    @setEvalBranchQuota(1_000_000);
    break :blk lzma.decodeWorkspaceSize(lzma2.defaultProperties(dictionary_seed));
};

const Slots = struct {
    state: []Engine,
    inflater: []deflate_seam.Decode,
    decoder: []lzma.DecoderOf(true),
    digest: []xz_check.Digest,
    crc32: []checksum.Crc32,
    window: []u8,
    workspace: []u8,
};

const slot_specs = .{
    .{ .id = "state", .type = Engine, .count = 1 },
    .{ .id = "inflater", .type = deflate_seam.Decode, .count = 1 },
    .{ .id = "decoder", .type = lzma.DecoderOf(true), .count = 1 },
    .{ .id = "digest", .type = xz_check.Digest, .count = 1 },
    .{ .id = "crc32", .type = checksum.Crc32, .count = 1 },
    .{ .id = "window", .type = u8, .count = window_size },
    .{ .id = "workspace", .type = u8, .count = xz_workspace_size },
};

fn carve(workspace: *io.Workspace) Exception!Slots {
    var slots: Slots = undefined;
    inline for (slot_specs) |spec| {
        @field(slots, spec.id) = try workspace.take(spec.type, spec.count);
    }
    return slots;
}

fn planSlots(plan: *io.WorkspacePlan) Exception!void {
    inline for (slot_specs) |spec| try plan.take(spec.type, spec.count);
}

fn alignmentSlack() usize {
    var slack: usize = 0;
    inline for (slot_specs) |spec| slack += @alignOf(spec.type) - 1;
    return slack;
}

fn segmentSize() usize {
    var plan = io.WorkspacePlan.init(null);
    planSlots(&plan) catch return 0;
    const total = std.math.add(usize, plan.required(), alignmentSlack()) catch return 0;
    return std.mem.alignForward(usize, total, @alignOf(u64));
}

fn parseGzipHeader(input: []const u8, at: usize) Exception!usize {
    return at + (try gzip.inspect(input[at..])).byte_length;
}

const Gzip = struct {
    input: []const u8,
    data_start: usize,
    member_done: bool = false,
    eof: bool = false,
    member_size: u64 = 0,
    history: []u8,
    stage: []u8,
    stage_pos: usize = 0,
    stage_len: usize = 0,
    inflater: []deflate_seam.Decode,
    crc32: []checksum.Crc32,
    members: u64 = 0,
    bound: bool = false,

    fn init(input: []const u8, inflater: []deflate_seam.Decode, crc32s: []checksum.Crc32, window: []u8) Exception!Gzip {
        const data_start = try parseGzipHeader(input, 0);
        var self: Gzip = .{
            .input = input,
            .data_start = data_start,
            .history = window[0..deflate.history_size],
            .stage = window[deflate.history_size..],
            .inflater = inflater,
            .crc32 = crc32s,
        };
        try self.newMember();
        return self;
    }

    fn newMember(self: *Gzip) Exception!void {
        if (self.bound) self.inflater[0].deinit();
        errdefer if (self.bound) self.inflater[0].deinit();
        try self.inflater[0].initSliceBoundInPlace(deflate_seam.default_provider, self.input[self.data_start..], self.history);
        self.bound = true;
        self.crc32[0] = checksum.Crc32.bind(checksum.default_provider, {});
    }

    fn destroy(self: *Gzip) void {
        self.inflater[0].deinit();
    }

    fn isBound(self: *Gzip) bool {
        return self.inflater[0].isBound();
    }

    fn fill(self: *Gzip) Exception!void {
        errdefer self.inflater[0].deinit();
        var sink = std.Io.Writer.fixed(self.stage);
        const produced = self.inflater[0].streamTo(&sink, std.Io.Limit.limited64(self.stage.len)) catch |err| switch (err) {
            error.EndOfStream => {
                self.member_done = true;
                self.stage_pos = 0;
                self.stage_len = 0;
                return;
            },
            else => return error.DataException,
        };
        if (produced == 0) return error.DataException;
        self.crc32[0].update(self.stage[0..produced]);
        self.member_size = try bounds.addU64(self.member_size, produced);
        self.stage_pos = 0;
        self.stage_len = produced;
    }

    fn finishMember(self: *Gzip) Exception!void {
        const consumed = (self.inflater[0].inputBitsConsumed() + 7) / 8;
        const trailer_at = try bounds.addUsize(self.data_start, consumed);
        if (trailer_at > self.input.len) return error.DataException;
        const trailer = try gzip.Trailer.parse(self.input[trailer_at..]);
        if (!trailer.matches(self.crc32[0].final({}), self.member_size)) return error.IntegrityException;
        self.members = try bounds.addU64(self.members, 1);
        self.member_done = false;
        self.member_size = 0;
        self.stage_pos = 0;
        self.stage_len = 0;
        const at = try bounds.addUsize(trailer_at, gzip.trailer_size);
        if (at == self.input.len) {
            self.eof = true;
            return;
        }
        self.data_start = try parseGzipHeader(self.input, at);
        try self.newMember();
    }

    fn available(self: *Gzip) []const u8 {
        return self.stage[self.stage_pos..self.stage_len];
    }

    fn consume(self: *Gzip, count: usize) void {
        self.stage_pos += count;
    }

    fn advance(self: *Gzip) Exception!bool {
        if (self.member_done) {
            try self.finishMember();
            return !self.eof;
        }
        if (self.eof) return false;
        try self.fill();
        return true;
    }
};

const Xz = struct {
    blocks: xz_wire.Blocks,
    block: ?xz_wire.Block = null,
    parser: lzma2_wire.Parser = .{},
    reader: std.Io.Reader = undefined,
    decoder: []lzma.DecoderOf(true),
    digest: []xz_check.Digest,
    workspace: []u8,
    serve: []u8,
    serve_pos: usize = 0,
    serve_len: usize = 0,
    dictionary_size: u32 = 0,
    block_output: u64 = 0,
    block_count: u64 = 0,

    fn init(input: []const u8, decoder: []lzma.DecoderOf(true), digest: []xz_check.Digest, serve: []u8, workspace: []u8) Xz {
        return .{
            .blocks = xz_wire.Blocks.init(input),
            .decoder = decoder,
            .digest = digest,
            .workspace = workspace,
            .serve = serve,
        };
    }

    fn startBlock(self: *Xz, block: xz_wire.Block) Exception!void {
        const filters = block.header.filters;
        if (filters.len != 1) return error.UnsupportedException;
        const properties = switch (filters.items[0]) {
            .lzma2 => |value| value,
            else => return error.UnsupportedException,
        };
        const dictionary_size = lzma2.dictionarySizeFromProperties(properties);
        if (dictionary_size < lzma.dictionary_min or dictionary_size > lzma.dictionary_max) {
            return error.UnsupportedException;
        }
        const needed = lzma.decodeWorkspaceSize(lzma2.defaultProperties(dictionary_size));
        if (self.workspace.len < needed) return error.CapacityException;
        self.decoder[0] = try lzma.DecoderOf(true).initProperties(lzma2.defaultProperties(dictionary_size), self.workspace);
        self.digest[0] = block.check.digest();
        self.dictionary_size = dictionary_size;
        self.block = block;
        self.parser = .{};
        self.reader = std.Io.Reader.fixed(block.data);
        self.serve_pos = 0;
        self.serve_len = 0;
        self.block_output = 0;
    }

    fn decodeChunk(self: *Xz) Exception!bool {
        const chunk = try self.parser.next(&self.reader) orelse return false;
        const unpacked: usize = chunk.unpacked;
        if (chunk.isCopy()) {
            if (chunk.kind == .copy_reset) self.decoder[0].resetDictionary();
            const payload = self.reader.take(chunk.payloadSize()) catch return error.DataException;
            @memcpy(self.serve[0..unpacked], payload);
            for (payload) |byte| try self.decoder[0].feedByte(byte);
        } else {
            if (chunk.properties) |shape| {
                self.decoder[0].setProperties(.{
                    .lc = shape.lc,
                    .lp = shape.lp,
                    .pb = shape.pb,
                    .dictionary_size = self.dictionary_size,
                });
            }
            if (chunk.kind != .lzma) {
                self.decoder[0].resetState();
                self.decoder[0].resetProbabilities();
            }
            if (chunk.kind == .lzma_dictionary) self.decoder[0].resetDictionary();
            const payload = self.reader.take(chunk.packed_size) catch return error.DataException;
            try self.decoder[0].resetReaderSlice(payload);
            try self.decoder[0].decodeToOutput(self.serve[0..unpacked], @intCast(unpacked), false, false);
            if (self.decoder[0].range_coder.input.position != payload.len) return error.DataException;
        }
        self.digest[0].update(self.serve[0..unpacked]);
        self.serve_pos = 0;
        self.serve_len = unpacked;
        self.block_output = try bounds.addU64(self.block_output, unpacked);
        return true;
    }

    fn finishBlock(self: *Xz) Exception!void {
        const block = self.block orelse return error.DataException;
        if (self.reader.seek != block.data.len) return error.DataException;
        try self.digest[0].verify(block.check_bytes);
        if (self.block_output != block.record.uncompressed_size) return error.IntegrityException;
        self.block_count = try bounds.addU64(self.block_count, 1);
        self.block = null;
        self.serve_pos = 0;
        self.serve_len = 0;
    }

    fn available(self: *Xz) []const u8 {
        return self.serve[self.serve_pos..self.serve_len];
    }

    fn consume(self: *Xz, count: usize) void {
        self.serve_pos += count;
    }

    fn advance(self: *Xz) Exception!bool {
        if (self.block != null) {
            if (try self.decodeChunk()) return true;
            try self.finishBlock();
            return true;
        }
        const next = try self.blocks.next() orelse return false;
        try self.startBlock(next);
        return true;
    }
};

const Stored = struct {
    input: []const u8,
    pos: usize = 0,

    fn available(self: *Stored) []const u8 {
        return self.input[self.pos..];
    }

    fn consume(self: *Stored, count: usize) void {
        self.pos += count;
    }

    fn advance(_: *Stored) Exception!bool {
        return false;
    }
};

const Engine = struct {
    leg: union(enum) {
        gzip: Gzip,
        xz: Xz,
        stored: Stored,
    },
    decoded_bytes: u64 = 0,

    fn init(input: []const u8, slots: Slots) Exception!Engine {
        if (input.len >= xz_wire.header_magic.len and std.mem.eql(u8, input[0..xz_wire.header_magic.len], &xz_wire.header_magic)) {
            return .{ .leg = .{ .xz = Xz.init(input, slots.decoder, slots.digest, slots.window, slots.workspace) } };
        }
        if (input.len >= 2 and input[0] == 0x1f and input[1] == 0x8b) {
            return .{ .leg = .{ .gzip = try Gzip.init(input, slots.inflater, slots.crc32, slots.window) } };
        }
        return .{ .leg = .{ .stored = .{ .input = input } } };
    }

    fn available(self: *Engine) []const u8 {
        return switch (self.leg) {
            inline else => |*leg| leg.available(),
        };
    }

    fn consume(self: *Engine, count: usize) void {
        switch (self.leg) {
            inline else => |*leg| leg.consume(count),
        }
    }

    fn advance(self: *Engine) Exception!bool {
        return switch (self.leg) {
            inline else => |*leg| leg.advance(),
        };
    }

    fn read(self: *Engine, destination: []u8) Exception!usize {
        var written: usize = 0;
        while (written < destination.len) {
            const chunk = self.available();
            if (chunk.len != 0) {
                const step = @min(chunk.len, destination.len - written);
                @memcpy(destination[written..][0..step], chunk[0..step]);
                self.consume(step);
                written += step;
                continue;
            }
            if (!try self.advance()) return error.DataException;
        }
        self.decoded_bytes = try bounds.addU64(self.decoded_bytes, written);
        return written;
    }

    fn drop(self: *Engine, count: u64) Exception!void {
        var remaining = std.math.cast(usize, count) orelse return error.ResourceException;
        while (remaining > 0) {
            const chunk = self.available();
            if (chunk.len != 0) {
                const step = @min(chunk.len, remaining);
                self.consume(step);
                remaining -= step;
                continue;
            }
            if (!try self.advance()) return error.DataException;
        }
        self.decoded_bytes = try bounds.addU64(self.decoded_bytes, count);
    }

    fn destroy(self: *Engine) void {
        switch (self.leg) {
            .gzip => |*gzip_leg| gzip_leg.destroy(),
            .xz, .stored => {},
        }
    }

    fn isBound(self: *Engine) bool {
        return switch (self.leg) {
            .gzip => |*gzip_leg| gzip_leg.isBound(),
            .xz, .stored => false,
        };
    }

    fn decodedChunks(self: *Engine) u64 {
        return switch (self.leg) {
            .gzip => |gzip_leg| gzip_leg.members,
            .xz => |xz_leg| xz_leg.block_count,
            .stored => 0,
        };
    }

    fn decodedBytes(self: *Engine) u64 {
        return self.decoded_bytes;
    }
};

pub fn Decoder(comptime Located: type) type {
    return struct {
        const Self = @This();

        address: [@sizeOf(usize)]u8,

        pub const scratch_size: usize = @sizeOf(Self) + segmentSize();

        fn engine(self: *Self) *Engine {
            return @ptrFromInt(@as(usize, @bitCast(self.address)));
        }

        pub fn wrap(located: Located, scratch: []u8) Exception!*Self {
            if (scratch.len < scratch_size) return error.CapacityException;
            const self: *Self = @ptrCast(scratch.ptr);
            const segment = scratch[@sizeOf(Self)..];
            var workspace = try io.Workspace.init(segment.ptr, segment.len);
            const slots = try carve(&workspace);
            slots.state[0] = try Engine.init(located, slots);
            self.address = @bitCast(@intFromPtr(slots.state.ptr));
            return self;
        }

        pub fn reader(self: *Self) *Self {
            return self;
        }

        pub fn destroy(self: *Self) void {
            self.engine().destroy();
        }

        pub fn isBound(self: *Self) bool {
            return self.engine().isBound();
        }

        pub fn take(self: *Self, destination: []u8) Exception!usize {
            return self.engine().read(destination);
        }

        pub fn discard(self: *Self, count: u64) Exception!void {
            return self.engine().drop(count);
        }

        pub fn decodedChunks(self: *Self) u64 {
            return self.engine().decodedChunks();
        }

        pub fn decodedBytes(self: *Self) u64 {
            return self.engine().decodedBytes();
        }
    };
}

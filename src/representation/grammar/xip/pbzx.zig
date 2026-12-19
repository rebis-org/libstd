const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const lzma2 = @import("../../leaf/lzma2/onprem.zig");
const xz = @import("../xz/onprem.zig");
const xz_wire = @import("../xz/wire.zig");

const Exception = exception_prim.Exception;

pub const block_size_max: usize = 16 << 20;
pub const block_size_write: u64 = 1 << 20;
const dictionary_seed: u32 = 8 << 20;
pub const dictionary_cap: u32 = dictionary_seed;
pub const header_size: u64 = 12;
pub const chunk_header_size: u64 = 16;
const header_bytes: usize = @intCast(header_size);
const chunk_header_bytes: usize = @intCast(chunk_header_size);
const magic = "pbzx";

const Slice = struct {
    bytes: []const u8,

    fn total(self: Slice) u64 {
        return self.bytes.len;
    }

    fn window(self: Slice, at: u64, length: u64) Exception![]const u8 {
        return bounds.slice(self.bytes, at, length);
    }
};

pub fn Member(comptime Forward: type) type {
    return struct {
        forward: *Forward,
        start: u64,
        length: u64,

        fn total(self: @This()) u64 {
            return self.length;
        }

        fn window(self: @This(), at: u64, length: u64) Exception![]const u8 {
            if (at > self.length or length > self.length - at) return error.DataException;
            const absolute = try bounds.addU64(self.start, at);
            const position = self.forward.position();
            if (absolute < position) return error.CallException;
            try self.forward.skip(absolute - position);
            return self.forward.hold(length);
        }
    };
}

fn Source(comptime Located: type) type {
    return if (Located == []const u8) Slice else Located;
}

fn sourceOf(located: anytype) Source(@TypeOf(located)) {
    if (comptime @TypeOf(located) == []const u8) return .{ .bytes = located };
    return located;
}

fn State(comptime S: type) type {
    return struct {
        source: S,
        total: u64,
        block_size: u64,
        buffer: []u8,
        workspace: []u8,
        cursor: u64 = header_size,
        chunk_start: u64 = 0,
        chunk_end: u64 = 0,
        payload_start: u64 = 0,
        payload_len: u64 = 0,
        decoded: bool = false,
        byte_pos: u64 = 0,
        decoded_chunks: u64 = 0,
        decoded_bytes: u64 = 0,

        const Self = @This();

        fn init(source: S, buffer: []u8, workspace: []u8) Exception!Self {
            const total = source.total();
            if (total < header_size) return error.DataException;
            const head = try source.window(0, header_size);
            if (!std.mem.eql(u8, head[0..magic.len], magic)) return error.UnsupportedException;
            const block_size = std.mem.readInt(u64, head[4..12], .big);
            if (block_size == 0) return error.DataException;
            if (block_size > @as(u64, @intCast(block_size_max))) return error.ResourceException;
            return .{
                .source = source,
                .total = total,
                .block_size = block_size,
                .buffer = buffer,
                .workspace = workspace,
            };
        }

        fn nextChunk(self: *align(1) Self) Exception!bool {
            if (self.cursor == self.total) return false;
            if (self.cursor > self.total) return error.DataException;
            const header = try self.source.window(self.cursor, chunk_header_size);
            const decoded_size = std.mem.readInt(u64, header[0..8], .big);
            const stored_size = std.mem.readInt(u64, header[8..16], .big);
            if (decoded_size == 0 or decoded_size > self.block_size) return error.DataException;
            if (decoded_size > self.buffer.len) return error.ResourceException;
            const payload_start = try bounds.addU64(self.cursor, chunk_header_size);
            const payload_end = try bounds.addU64(payload_start, stored_size);
            if (payload_end > self.total) return error.DataException;
            self.chunk_start = self.chunk_end;
            self.chunk_end = try bounds.addU64(self.chunk_start, decoded_size);
            self.payload_start = payload_start;
            self.payload_len = stored_size;
            self.decoded = false;
            self.cursor = payload_end;
            return true;
        }

        fn decodeChunk(self: *align(1) Self) Exception!void {
            const length: usize = @intCast(self.chunk_end - self.chunk_start);
            const output = self.buffer[0..length];
            const payload = try self.source.window(self.payload_start, self.payload_len);
            if (payload.len == output.len) {
                @memcpy(output, payload);
            } else {
                if (payload.len < xz.header_magic.len or
                    !std.mem.eql(u8, payload[0..xz.header_magic.len], &xz.header_magic))
                    return error.UnsupportedException;
                const written = xz.decodeInPlace(payload, output, self.workspace, xz.default_provider) catch |err| {
                    if (err == error.CapacityException) {
                        const exceeds = exceedsDictionaryCap(payload) catch return err;
                        if (exceeds) return error.UnsupportedException;
                    }
                    return err;
                };
                if (written != output.len) return error.IntegrityException;
            }
            self.decoded_chunks = try bounds.addU64(self.decoded_chunks, 1);
            self.decoded_bytes = try bounds.addU64(self.decoded_bytes, self.chunk_end - self.chunk_start);
            self.decoded = true;
        }

        fn load(self: *align(1) Self) Exception!void {
            while (!(self.decoded and self.byte_pos < self.chunk_end)) {
                if (!try self.nextChunk()) return error.DataException;
                try self.decodeChunk();
            }
        }

        fn read(self: *align(1) Self, destination: []u8) Exception!usize {
            var written: usize = 0;
            while (written < destination.len) {
                try self.load();
                const offset: usize = @intCast(self.byte_pos - self.chunk_start);
                const available: usize = @intCast(self.chunk_end - self.byte_pos);
                const step = @min(available, destination.len - written);
                @memcpy(destination[written..][0..step], self.buffer[offset..][0..step]);
                self.byte_pos += step;
                written += step;
            }
            return written;
        }

        fn drop(self: *align(1) Self, count: u64) Exception!void {
            var remaining = count;
            while (remaining > 0) {
                if (self.decoded and self.byte_pos < self.chunk_end) {
                    const available = self.chunk_end - self.byte_pos;
                    const step = @min(available, remaining);
                    self.byte_pos += step;
                    remaining -= step;
                    continue;
                }
                if (!try self.nextChunk()) return error.DataException;
                const length = self.chunk_end - self.chunk_start;
                if (remaining >= length) {
                    self.byte_pos = self.chunk_end;
                    remaining -= length;
                    continue;
                }
                try self.decodeChunk();
            }
        }
    };
}

fn exceedsDictionaryCap(payload: []const u8) Exception!bool {
    var blocks = xz_wire.Blocks.init(payload);
    while (try blocks.next()) |block| {
        const dictionary = lzma2.dictionarySizeFromProperties(block.header.filters.lzma2Props());
        if (dictionary > dictionary_cap) return true;
    }
    return false;
}

pub fn Pbzx(comptime Located: type) type {
    const S = Source(Located);
    const St = State(S);
    return struct {
        const Self = @This();

        const ChunkState = St;
        pub const scratch_size: usize = block_size_max + xz.decodeInPlaceWorkspaceSize(dictionary_seed);

        const state_size: usize = @sizeOf(ChunkState);
        comptime {
            if (state_size > xz.workspace_headroom) @compileError("pbzx: the chunk state outgrew the workspace slack");
        }

        raw: [state_size]u8,

        fn state(self: *Self) *align(1) ChunkState {
            return @ptrCast(&self.raw);
        }

        pub fn wrap(located: Located, scratch: []u8) Exception!*Self {
            if (scratch.len < scratch_size) return error.CapacityException;
            const self: *Self = @ptrCast(scratch.ptr);
            self.state().* = try ChunkState.init(
                sourceOf(located),
                scratch[state_size..][0..block_size_max],
                scratch[state_size + block_size_max ..],
            );
            return self;
        }

        pub fn reader(self: *Self) *Self {
            return self;
        }

        pub fn take(self: *Self, destination: []u8) Exception!usize {
            return self.state().read(destination);
        }

        pub fn discard(self: *Self, count: u64) Exception!void {
            return self.state().drop(count);
        }

        pub fn decodedChunks(self: *Self) u64 {
            return self.state().decoded_chunks;
        }

        pub fn decodedBytes(self: *Self) u64 {
            return self.state().decoded_bytes;
        }
    };
}

pub const Writer = struct {
    output: []u8,
    cursor: usize,
    block_size: usize,
    pos: u64 = 0,
    open: bool = false,
    filled: usize = 0,

    pub fn init(output: []u8, cursor: usize, block_size: u64) Exception!Writer {
        if (block_size == 0 or block_size > @as(u64, block_size_max)) return error.CapacityException;
        const block = std.math.cast(usize, block_size) orelse return error.ResourceException;
        var writer = Writer{ .output = output, .cursor = cursor, .block_size = block };
        const at = try writer.reserve(header_bytes);
        @memcpy(writer.output[at..][0..4], magic);
        std.mem.writeInt(u64, writer.output[at..][4..12], @intCast(writer.block_size), .big);
        writer.cursor = at + header_bytes;
        return writer;
    }

    fn reserve(self: *Writer, count: usize) Exception!usize {
        const end = try bounds.addUsize(self.cursor, count);
        if (end > self.output.len) return error.CapacityException;
        return self.cursor;
    }

    fn openChunk(self: *Writer) Exception!void {
        const at = try self.reserve(chunk_header_bytes);
        const header = self.output[at..][0..chunk_header_bytes];
        std.mem.writeInt(u64, header[0..8], @intCast(self.block_size), .big);
        std.mem.writeInt(u64, header[8..16], @intCast(self.block_size), .big);
        self.cursor = at + chunk_header_bytes;
        self.open = true;
        self.filled = 0;
    }

    pub fn write(self: *Writer, bytes: []const u8) Exception!void {
        var remaining = bytes;
        while (remaining.len > 0) {
            if (!self.open or self.filled == self.block_size) try self.openChunk();
            const room = self.block_size - self.filled;
            const step = @min(room, remaining.len);
            const at = try self.reserve(step);
            @memcpy(self.output[at..][0..step], remaining[0..step]);
            self.cursor = at + step;
            self.filled += step;
            self.pos = try bounds.addU64(self.pos, step);
            remaining = remaining[step..];
        }
    }

    pub fn finish(self: *Writer) Exception!void {
        const zeros: [4096]u8 = @splat(0);
        while (self.open and self.filled < self.block_size) {
            const count = @min(zeros.len, self.block_size - self.filled);
            try self.write(zeros[0..count]);
        }
    }
};

pub fn writtenSize(content_len: u64, block_size: u64) Exception!u64 {
    if (block_size == 0 or block_size > @as(u64, block_size_max)) return error.CapacityException;
    const whole = content_len / block_size;
    const chunks = if (content_len % block_size == 0)
        whole
    else
        std.math.add(u64, whole, 1) catch return error.ResourceException;
    const payload = std.math.mul(u64, chunks, block_size) catch return error.ResourceException;
    const headers = std.math.mul(u64, chunks, chunk_header_size) catch return error.ResourceException;
    return bounds.addU64(header_size, try bounds.addU64(headers, payload));
}

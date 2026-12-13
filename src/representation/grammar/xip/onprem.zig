const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const session = @import("../../../common/member.zig");
const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const walker_module = @import("../cpio/chain.zig");
const cpio = @import("../cpio/onprem.zig");
const xar_envelope = @import("../xar/envelope.zig");
const xar = @import("../xar/onprem.zig");
const xar_toc = @import("../xar/toc.zig");
const xz = @import("../xz/onprem.zig");
const pbzx = @import("pbzx.zig");

pub const Entry = entry_prim.Entry;
const Exception = exception_prim.Exception;
pub const EntryInfo = walker_module.EntryInfo;
pub const ManifestSink = walker_module.Sink;

const member_name = "Content";

pub const window_capacity: usize = pbzx.block_size_max + (1 << 20);
const heap_head_slack: u64 = 1 << 16;
pub const writer_scratch_size: usize = 4096;

fn ViewOuter(comptime Forward: type) type {
    return struct {
        const Self = @This();

        pub const scratch_size: usize = xar.scratch_size;

        forward: *Forward,
        scratch: []u8,

        pub fn init(forward: *Forward, scratch: []u8) Exception!Self {
            return .{ .forward = forward, .scratch = scratch };
        }

        pub fn member(self: *Self, name: []const u8) Exception!pbzx.Member(Forward) {
            const header = try self.forward.hold(xar_envelope.header_size);
            const header_len: u64 = std.mem.readInt(u16, header[4..6], .big);
            const toc_compressed = std.mem.readInt(u64, header[8..16], .big);
            const head = try bounds.addU64(try bounds.addU64(header_len, toc_compressed), heap_head_slack);
            const staging = try self.forward.holdUpTo(head);
            const range = try xar.declaredRange(staging, name, self.scratch);
            if (self.forward.declaredTotal()) |total| {
                if (try bounds.addU64(range.offset, range.length) > total) return error.DataException;
            }
            const position = self.forward.position();
            if (range.offset < position) return error.CallException;
            try self.forward.skip(range.offset - position);
            return .{ .forward = self.forward, .start = range.offset, .length = range.length };
        }
    };
}

fn viewForward(comptime Base: type) type {
    return switch (@typeInfo(Base)) {
        .pointer => |pointer| pointer.child,
        else => @compileError("xip: a forward base is a pointer"),
    };
}

const slice_chain = session.Nested(xar.Outer, pbzx.Pbzx, cpio.Inner);
const slice_scratch_size = slice_chain.scratch_size;

fn chainFor(comptime Base: type) type {
    if (Base == []const u8) return slice_chain;
    return session.Nested(ViewOuter(viewForward(Base)), pbzx.Pbzx, cpio.Inner);
}

pub fn Reader(comptime Base: type) type {
    const Chain = chainFor(Base);
    const Walker = walker_module.Walker(Chain, member_name);
    comptime {
        if (Chain.scratch_size != slice_scratch_size) @compileError("xip: the read bases no longer share one scratch budget");
    }
    return struct {
        pub const Cursor = Walker.Cursor;
        pub const Link = Walker.Link;

        pub fn inspectCount(base: Base, scratch: []u8) Exception!u64 {
            return Walker.inspectCount(base, scratch);
        }

        pub fn inspectOrdinal(base: Base, ordinal: u64, scratch: []u8) Exception!EntryInfo {
            return Walker.inspectOrdinal(base, ordinal, scratch);
        }

        pub fn decodeOrdinal(base: Base, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
            return Walker.decodeOrdinal(base, ordinal, output, scratch);
        }

        pub fn inspectAll(base: Base, scratch: []u8, sink: ManifestSink) Exception!u64 {
            return Walker.inspectAll(base, scratch, sink);
        }
    };
}

pub const Slice = Reader([]const u8);

pub fn View(comptime Forward: type) type {
    return Reader(*Forward);
}

pub const scratch_size: usize = slice_scratch_size;

const Plan = struct {
    xml: []const u8,
    total: u64,
};

fn writeToc(sink: *binary.WriteCursor, pbzx_len: u64) Exception!void {
    try sink.write(xar_toc.prolog);
    try sink.write("  <file id=\"1\">\n   <name>Content</name>\n   <type>file</type>\n   <mode>0755</mode>\n   <data>\n    <length>");
    try xar_toc.writeNumber(sink, "{d}", pbzx_len);
    try sink.write("</length>\n    <offset>");
    try xar_toc.writeNumber(sink, "{d}", xar_envelope.digest_length);
    try sink.write("</offset>\n    <size>");
    try xar_toc.writeNumber(sink, "{d}", pbzx_len);
    try sink.write("</size>\n    <encoding style=\"application/octet-stream\"/>\n   </data>\n  </file>\n");
    try sink.write(xar_toc.epilog);
}

fn planFor(entries: []const Entry, xml_area: []u8, block_size: u64) Exception!Plan {
    const content_len = try cpio.archiveSize(entries);
    const pbzx_total = try pbzx.writtenSize(content_len, block_size);
    var toc_sink = binary.WriteCursor{ .buffer = xml_area };
    try writeToc(&toc_sink, pbzx_total);
    const xml = xml_area[0..toc_sink.pos];
    const toc_len = try xar_envelope.storedTocLen(toc_sink.pos);
    var total = try bounds.addU64(xar_envelope.header_size, toc_len);
    total = try bounds.addU64(total, xar_envelope.digest_length);
    total = try bounds.addU64(total, pbzx_total);
    return .{ .xml = xml, .total = total };
}

fn tocArea(scratch: []u8) Exception![]u8 {
    if (scratch.len < writer_scratch_size) return error.CapacityException;
    return scratch[0..writer_scratch_size];
}

pub fn archiveSize(entries: []const Entry, scratch: []u8) Exception!u64 {
    return archiveSizeFor(entries, scratch, pbzx.block_size_write);
}

fn archiveSizeFor(entries: []const Entry, scratch: []u8, block_size: u64) Exception!u64 {
    return (try planFor(entries, try tocArea(scratch), block_size)).total;
}

pub fn encode(entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    return encodeFor(entries, output, scratch, pbzx.block_size_write);
}

fn encodeFor(entries: []const Entry, output: []u8, scratch: []u8, block_size: u64) Exception!usize {
    const plan = try planFor(entries, try tocArea(scratch), block_size);
    if (plan.total > std.math.cast(u64, output.len) orelse return error.ResourceException) return error.CapacityException;
    var sink = binary.WriteCursor{ .buffer = output };
    try xar_envelope.writeToc(&sink, plan.xml);
    var chunks = try pbzx.Writer.init(output, sink.pos, block_size);
    for (entries, 0..) |entry, index| {
        try cpio.writeNewcRecord(&chunks, entry, try cpio.entryIno(entry, index));
    }
    try cpio.writeNewcTrailer(&chunks);
    try chunks.finish();
    if (@as(u64, @intCast(chunks.cursor)) != plan.total) return error.InternalException;
    return chunks.cursor;
}

fn skipWithoutLeaf() error{SkipZigTest}!void {
    const options = @import("options");
    if (comptime (options.leaf_impl == .system or options.leaf_system)) return error.SkipZigTest;
}

const SliceForward = struct {
    bytes: []const u8,
    front: usize = 0,

    pub fn position(self: *@This()) u64 {
        return self.front;
    }

    pub fn declaredTotal(self: *@This()) ?u64 {
        return self.bytes.len;
    }

    pub fn hold(self: *@This(), length: u64) Exception![]const u8 {
        const want = std.math.cast(usize, length) orelse return error.ResourceException;
        if (want > self.bytes.len - self.front) return error.DataException;
        return self.bytes[self.front..][0..want];
    }

    pub fn holdUpTo(self: *@This(), length: u64) Exception![]const u8 {
        const want = std.math.cast(usize, length) orelse return error.ResourceException;
        const take = @min(want, self.bytes.len - self.front);
        return self.bytes[self.front..][0..take];
    }

    pub fn skip(self: *@This(), count: u64) Exception!void {
        const step = std.math.cast(usize, count) orelse return error.DataException;
        if (step > self.bytes.len - self.front) return error.DataException;
        self.front += step;
    }
};

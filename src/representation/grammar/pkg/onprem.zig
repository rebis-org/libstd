const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const session = @import("../../../common/member.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const cpio = @import("../cpio/onprem.zig");
const gzip = @import("../gzip/onprem.zig");
const xar = @import("../xar/onprem.zig");
const xz = @import("../xz/onprem.zig");
const payload = @import("payload.zig");
pub const EntryInfo = @import("../cpio/chain.zig").EntryInfo;
pub const ManifestSink = @import("../cpio/chain.zig").Sink;

pub const Entry = entry_prim.Entry;
const Exception = exception_prim.Exception;

const member_name = "Payload";

const Chain = session.Nested(xar.Outer, payload.Decoder, cpio.Inner);

pub const scratch_size: usize = Chain.scratch_size;

pub const Compression = enum { gzip, xz, stored };

const write_dictionary: u32 = 1 << 20;
const xz_write_workspace: usize = blk: {
    @setEvalBranchQuota(1_000_000);
    break :blk xz.encodeWorkspaceSizeBt(write_dictionary);
};

const gzip_write_options: gzip.Options = .{
    .deflate = .{ .good = 8, .nice = 128, .lazy = 16, .chain = 8 },
};

const xz_write_options: xz.Options = .{
    .dictionary_size = write_dictionary,
    .check = .crc64,
};

const records_walker = @import("../cpio/chain.zig").Walker(Chain, member_name);

pub const Link = records_walker.Link;
pub const Cursor = records_walker.Cursor;
pub const inspectCount = records_walker.inspectCount;
pub const inspectAll = records_walker.inspectAll;
pub const inspectOrdinal = records_walker.inspectOrdinal;
pub const decodeOrdinal = records_walker.decodeOrdinal;

fn contentLength(entries: []const Entry) Exception!usize {
    return std.math.cast(usize, try cpio.archiveSize(entries)) orelse error.ResourceException;
}

const Codec = struct {
    machinery: usize,
    bound: *const fn (usize) usize,
    encode: *const fn ([]const u8, []u8, []u8) Exception![]const u8,
};

fn storedBound(_: usize) usize {
    return 0;
}

fn gzipBound(content_len: usize) usize {
    return gzip.encodedSizeBound(content_len, gzip_write_options);
}

fn xzBound(content_len: usize) usize {
    return xz.encodedSizeBound(content_len, 0);
}

fn encodeStored(content: []const u8, output: []u8, machinery: []u8) Exception![]const u8 {
    _ = output;
    _ = machinery;
    return content;
}

fn encodeGzip(content: []const u8, output: []u8, machinery: []u8) Exception![]const u8 {
    var source = std.Io.Reader.fixed(content);
    var sink = std.Io.Writer.fixed(output);
    try gzip.encodeStream(&source, &sink, machinery, gzip_write_options);
    return output[0..sink.end];
}

fn encodeXz(content: []const u8, output: []u8, machinery: []u8) Exception![]const u8 {
    const written = try xz.encode(content, output, machinery, xz_write_options);
    return output[0..written];
}

fn codecOf(compression: Compression) Codec {
    return switch (compression) {
        .stored => .{ .machinery = 0, .bound = storedBound, .encode = encodeStored },
        .gzip => .{ .machinery = gzip.deflate_history_size, .bound = gzipBound, .encode = encodeGzip },
        .xz => .{ .machinery = xz_write_workspace, .bound = xzBound, .encode = encodeXz },
    };
}

const Layout = struct {
    content: usize,
    machinery: usize,
    bound: usize,
    xar: usize,

    fn init(content: usize, compression: Compression) Layout {
        const codec = codecOf(compression);
        return .{
            .content = content,
            .machinery = codec.machinery,
            .bound = codec.bound(content),
            .xar = xar.scratch_size,
        };
    }

    fn size(self: Layout) usize {
        return self.content +| self.machinery +| self.bound +| self.xar;
    }

    fn carve(self: Layout, scratch: []u8) Areas {
        const machinery_end = self.content + self.machinery;
        const payload_end = machinery_end + self.bound;
        const xar_end = payload_end + self.xar;
        return .{
            .content = scratch[0..self.content],
            .machinery = scratch[self.content..machinery_end],
            .payload = scratch[machinery_end..payload_end],
            .xar_area = scratch[payload_end..xar_end],
        };
    }
};

const Areas = struct {
    content: []u8,
    machinery: []u8,
    payload: []u8,
    xar_area: []u8,
};

const WritePlan = struct {
    payload: []const u8,
    xar_area: []u8,
};

fn shellEntries(plan: WritePlan) [1]xar.Entry {
    return .{.{ .name = member_name, .data = plan.payload }};
}

fn runPipeline(
    entries: []const Entry,
    scratch: []u8,
    compression: Compression,
    content_len: usize,
    layout: Layout,
) Exception!WritePlan {
    if (scratch.len < layout.size()) return error.ResourceException;
    const areas = layout.carve(scratch);
    const encoded_len = try cpio.encode(entries, areas.content);
    if (encoded_len != content_len) return error.InternalException;
    const payload_bytes = try codecOf(compression).encode(areas.content, areas.payload, areas.machinery);
    return .{ .payload = payload_bytes, .xar_area = areas.xar_area };
}

pub const Writer = struct {
    entries: []const Entry,
    scratch: []u8,
    compression: Compression,
    content_len: usize,
    layout: Layout,
    measured: ?Measured = null,

    const Measured = struct {
        plan: WritePlan,
        total: u64,
    };

    pub fn init(entries: []const Entry, scratch: []u8, compression: Compression) Exception!Writer {
        const content_len = try contentLength(entries);
        const layout = Layout.init(content_len, compression);
        if (scratch.len < layout.size()) return error.ResourceException;
        return .{
            .entries = entries,
            .scratch = scratch,
            .compression = compression,
            .content_len = content_len,
            .layout = layout,
        };
    }

    pub fn size(self: *Writer) Exception!u64 {
        return (try self.measure()).total;
    }

    pub fn encode(self: *Writer, output: []u8) Exception!usize {
        const measured = try self.measure();
        const shell = shellEntries(measured.plan);
        const written = try xar.encode(&shell, output, measured.plan.xar_area);
        if (written != measured.total) return error.InternalException;
        return written;
    }

    fn measure(self: *Writer) Exception!*Measured {
        if (self.measured) |*measured| return measured;
        const plan = try runPipeline(self.entries, self.scratch, self.compression, self.content_len, self.layout);
        const shell = shellEntries(plan);
        const total = try xar.archiveSize(&shell, plan.xar_area);
        self.measured = .{ .plan = plan, .total = total };
        return &self.measured.?;
    }
};

pub fn writeScratchSize(entries: []const Entry, compression: Compression) Exception!usize {
    const content_len = try contentLength(entries);
    return Layout.init(content_len, compression).size();
}

pub fn archiveSize(entries: []const Entry, scratch: []u8, compression: Compression) Exception!u64 {
    var writer = try Writer.init(entries, scratch, compression);
    return writer.size();
}

pub fn encode(entries: []const Entry, output: []u8, scratch: []u8, compression: Compression) Exception!usize {
    var writer = try Writer.init(entries, scratch, compression);
    return writer.encode(output);
}

fn skipWithoutLeaf() error{SkipZigTest}!void {
    const options = @import("options");
    if (comptime (options.leaf_impl == .system or options.leaf_system)) return error.SkipZigTest;
}

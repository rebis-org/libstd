const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const lzma = @import("../../leaf/lzma/onprem.zig");
const lzma_seam = @import("../../leaf/lzma/seam.zig");

const Exception = exception_prim.Exception;

pub const default_dictionary: u32 = 1 << 20;

const unknown_size = std.math.maxInt(u64);

pub const Header = struct {
    properties: lzma.Properties,
    unpack_size: ?u64,

    const dictionary_at = 1;
    const unpack_size_at = dictionary_at + @sizeOf(u32);
    pub const wire_size = unpack_size_at + @sizeOf(u64);

    pub fn parse(input: []const u8) Exception!Header {
        const bytes = try bounds.slice(input, 0, wire_size);
        const dictionary_size: u32 = @max(
            std.mem.readInt(u32, bytes[dictionary_at..][0..@sizeOf(u32)], .little),
            lzma.dictionary_min,
        );
        return .{
            .properties = try lzma.Properties.decode(bytes[0], dictionary_size),
            .unpack_size = switch (std.mem.readInt(u64, bytes[unpack_size_at..][0..@sizeOf(u64)], .little)) {
                unknown_size => null,
                else => |size| size,
            },
        };
    }

    pub fn render(self: Header, output: *[wire_size]u8) Exception!void {
        try self.properties.validate();
        output[0] = self.properties.encode();
        std.mem.writeInt(u32, output[dictionary_at..][0..@sizeOf(u32)], self.properties.dictionary_size, .little);
        if (self.unpack_size) |size| {
            std.mem.writeInt(u64, output[unpack_size_at..][0..@sizeOf(u64)], size, .little);
        } else {
            @memset(output[unpack_size_at..], 0xff);
        }
    }

    pub fn decodeOptions(self: Header) lzma.Options {
        return .{
            .properties = self.properties,
            .unpack_size = self.unpack_size,
            .marker_required = self.unpack_size == null,
            .allow_eopm = self.unpack_size != null,
            .reject_trailing = true,
        };
    }
};

const Payload = struct {
    stream: []const u8,
    options: lzma.Options,

    fn of(input: []const u8) Exception!Payload {
        const header = try Header.parse(input);
        return .{ .stream = input[Header.wire_size..], .options = header.decodeOptions() };
    }
};

pub fn decodeOptions(input: []const u8) Exception!lzma.Options {
    return (try Header.parse(input)).decodeOptions();
}

pub fn encodeOptions(dictionary: u32, unpack_size: ?u64) Exception!lzma.Options {
    if (dictionary < lzma.dictionary_min or dictionary > lzma.dictionary_max) return error.CallException;
    return .{
        .properties = .{ .lc = 3, .lp = 0, .pb = 2, .dictionary_size = dictionary },
        .unpack_size = unpack_size,
        .marker_required = unpack_size == null,
    };
}

pub fn inspect(input: []const u8) Exception!Header {
    return Header.parse(input);
}

pub fn inspectProperties(input: []const u8) Exception!u8 {
    return (try inspect(input)).properties.encode();
}

pub fn encodedSizeBound(input_len: usize) usize {
    return lzma.encodedSizeBound(input_len) +| Header.wire_size;
}

pub fn decodedSize(input: []const u8, scratch: []u8, provider: lzma_seam.Provider) Exception!usize {
    const payload = try Payload.of(input);
    return lzma_seam.decodedSize(provider, payload.stream, scratch, payload.options);
}

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, provider: lzma_seam.Provider) Exception!usize {
    const payload = try Payload.of(input);
    return lzma_seam.decodeInPlace(provider, payload.stream, output, scratch, payload.options);
}

pub const decode = decodeInPlace;

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, provider: lzma_seam.Provider) Exception!void {
    const payload = try Payload.of(input);
    return lzma_seam.decodeToWriter(provider, payload.stream, writer, scratch, payload.options);
}

pub fn encodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: lzma.Options) Exception!void {
    var effective = options;
    if (effective.unpack_size == null) effective.marker_required = true;
    var header: [Header.wire_size]u8 = undefined;
    try (Header{ .properties = effective.properties, .unpack_size = effective.unpack_size }).render(&header);
    try io.writeBytes(writer, &header);
    try lzma.encodeToWriter(input, writer, scratch, effective);
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: lzma.Options) Exception!usize {
    var writer = std.Io.Writer.fixed(output);
    try encodeToWriter(input, &writer, scratch, options);
    return writer.end;
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: lzma.Options) Exception!usize {
    var counter = measurement.Counter.init(null);
    try encodeToWriter(input, &counter.writer, scratch, options);
    return measurement.measuredLength(&counter);
}

const Encoded = struct { bytes: []u8, len: usize };

fn encodeAllocated(allocator: std.mem.Allocator, input: []const u8, scratch: []u8, options: lzma.Options) !Encoded {
    const bytes = try allocator.alloc(u8, encodedSizeBound(input.len));
    errdefer allocator.free(bytes);
    const len = try encode(input, bytes, scratch, options);
    return .{ .bytes = bytes, .len = len };
}

fn allocateScratch(allocator: std.mem.Allocator, properties: lzma.Properties) ![]u8 {
    return allocator.alloc(u8, @max(
        @max(lzma.encodeWorkspaceSize(properties), lzma.encodeWorkspaceSizeBt(properties)),
        @max(lzma.decodeWorkspaceSize(properties), lzma.decodeInPlaceWorkspaceSize(properties)),
    ));
}

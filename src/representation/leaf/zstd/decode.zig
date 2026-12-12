const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const blocks = @import("blocks.zig");
const budget = @import("budget.zig");
const bytes = @import("bytes.zig");
const dictionary = @import("dictionary.zig");
const errors = @import("errors.zig");
const frame = @import("frame.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");
const window_mod = @import("window.zig");

const DecodeError = errors.DecodeError;
const Options = options_mod.Options;

const Decoder = struct {
    input: *std.Io.Reader,
    window: window_mod.Window,
    window_size: u32,
    block_buffer: [spec.block_size_max]u8,
    state: blocks.State = .{},
    max_decoded: u64,
    content_size: ?u64 = null,
    checksummer: checksum.XxHash64,
    provider: checksum.Provider,
    total_output: u64 = 0,
    dictionary: ?[]const u8,

    fn decodeFrame(self: *Decoder) DecodeError!void {
        const header = try frame.parseHeader(self.input, self.window_size);
        if (header.has_content_size) {
            const limit = std.math.add(u64, self.total_output, header.content_size) catch return error.ResourceException;
            if (limit > self.max_decoded) return error.ResourceException;
        }
        self.content_size = if (header.has_content_size) header.content_size else null;
        self.checksummer = checksum.XxHash64.bind(self.provider, 0);
        self.window.beginFrame();
        if (self.dictionary) |dict| {
            const parsed = try dictionary.parse(dict);
            if (parsed.formatted) {
                if (header.dictionary_id != 0 and parsed.id != header.dictionary_id) return error.DataException;
                try self.window.seed(parsed.content);
                self.state.adoptEntropy(parsed.tables, parsed.tree, parsed.repcodes);
            } else {
                if (header.dictionary_id != 0) return error.DataException;
                try self.window.seed(dict);
                self.state.reset();
            }
        } else {
            if (header.dictionary_id != 0) return error.UnsupportedException;
            self.state.reset();
        }
        var frame_output: u64 = 0;
        while (true) {
            try self.window.ensureBlock();
            const block = try blocks.readHeader(self.input);
            if (block.size > spec.block_size_max) return error.UnsupportedException;
            const produced: usize = switch (block.type) {
                .raw => blk: {
                    const dest = try self.window.reserve(0, block.size);
                    try bytes.readExact(self.input, dest);
                    break :blk block.size;
                },
                .rle => blk: {
                    const byte = try bytes.readByte(self.input);
                    const dest = try self.window.reserve(0, block.size);
                    @memset(dest, byte);
                    break :blk block.size;
                },
                .compressed => blk: {
                    try bytes.readExact(self.input, self.block_buffer[0..block.size]);
                    break :blk try blocks.decodeCompressed(self.block_buffer[0..block.size], &self.state, &self.window);
                },
                .reserved => return error.DataException,
            };
            self.checksummer.update(self.window.pending(produced));
            self.window.commit(produced);
            frame_output = std.math.add(u64, frame_output, produced) catch return error.ResourceException;
            const produced_total = std.math.add(u64, self.total_output, frame_output) catch return error.ResourceException;
            if (produced_total > self.max_decoded) return error.ResourceException;
            if (block.last) break;
        }
        if (self.content_size) |declared| {
            if (frame_output != declared) return error.DataException;
        }
        if (header.has_checksum) {
            const stored = try bytes.readU32(self.input);
            const actual: u32 = @truncate(self.checksummer.final({}));
            if (stored != actual) return error.IntegrityException;
        }
        self.total_output = std.math.add(u64, self.total_output, frame_output) catch return error.ResourceException;
        try self.window.flushFrame();
    }
};

fn decodeWithOutput(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options, in_place: bool) DecodeError!usize {
    if (options.window_size < spec.window_size_min or options.window_size > spec.window_size_max) return error.UnsupportedException;
    const needed = @as(usize, options.window_size) + spec.block_size_max;
    if (history.len < needed) return error.UnsupportedException;
    var limited = budget.Reader.init(input, options.max_encoded_bytes);
    const bounded_input = limited.start();
    var decoder = Decoder{
        .input = bounded_input,
        .window = window_mod.Window.init(history, output, options.window_size, in_place),
        .window_size = options.window_size,
        .block_buffer = undefined,
        .max_decoded = options.max_decoded_bytes,
        .checksummer = checksum.XxHash64.bind(options.provider, 0),
        .provider = options.provider,
        .dictionary = options.dictionary,
    };
    while (true) {
        const magic = try bytes.readU32OrEnd(bounded_input);
        if (magic == null) break;
        if (magic.? == spec.frame_magic) {
            decoder.decodeFrame() catch |err| {
                if (limited.limit_reached) return error.ResourceException;
                return err;
            };
        } else if (magic.? >= spec.skippable_min and magic.? <= spec.skippable_max) {
            try bytes.skip(bounded_input, try bytes.readU32(bounded_input));
        } else {
            return error.DataException;
        }
    }
    return std.math.cast(usize, decoder.total_output) orelse error.ResourceException;
}

pub fn stream(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) DecodeError!usize {
    return decodeWithOutput(input, output, history, options, false);
}

pub fn inPlace(input: *std.Io.Reader, output: []u8, options: Options) DecodeError!usize {
    if (options.window_size < spec.window_size_min or options.window_size > spec.window_size_max) return error.UnsupportedException;
    if (options.dictionary != null) return error.UnsupportedException;
    if (output.len < @as(usize, options.window_size) + spec.block_size_max) return error.UnsupportedException;
    var discard_buffer: [0]u8 = .{};
    var discarding: std.Io.Writer.Discarding = .init(&discard_buffer);
    return decodeWithOutput(input, &discarding.writer, output, options, true);
}

pub fn size(input: []const u8, history: []u8, options: Options) DecodeError!usize {
    var source = std.Io.Reader.fixed(input);
    var counter = measurement.Counter.init(null);
    return decodeWithOutput(&source, &counter.writer, history, options, false);
}

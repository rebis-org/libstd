const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;
const io = @import("substrate").primitive.io;
const kernels = @import("substrate").kernels;

const model = @import("model.zig");
const range = @import("range.zig");
const Options = @import("options.zig").Options;

const Exception = exception_prim.Exception;
const Prob = model.Prob;
const Properties = model.Properties;

const DecoderCarve = struct {
    dictionary: []u8,
    probabilities: model.Probabilities,
};

fn carveDecoder(comptime in_place: bool, arena: anytype, properties: Properties, output: []u8) Exception!model.Carved(@TypeOf(arena), DecoderCarve) {
    const dictionary = if (in_place) output else try arena.take(u8, properties.dictionary_size);
    const probabilities = try model.Probabilities.carve(arena);
    if (comptime @TypeOf(arena) == *io.Workspace) {
        return .{ .dictionary = dictionary, .probabilities = probabilities };
    } else {
        model.markUsed(.{ dictionary, probabilities });
        return;
    }
}

pub fn workspaceSize(properties: Properties) usize {
    var plan = io.WorkspacePlan.init(null);
    carveDecoder(false, &plan, properties, &.{}) catch return 0;
    return plan.required();
}

pub fn inPlaceWorkspaceSize(properties: Properties) usize {
    var plan = io.WorkspacePlan.init(null);
    carveDecoder(true, &plan, properties, &.{}) catch return 0;
    return plan.required();
}

pub fn DecoderOf(comptime slice_input: bool) type {
    return DecoderOfMode(slice_input, null);
}

pub fn DecoderOfMode(comptime slice_input: bool, comptime fixed_in_place: ?bool) type {
    const Coder = range.Decoder(slice_input);
    return struct {
        const Self = @This();

        properties: Properties,
        dictionary: []u8,
        dictionary_pos: usize = 0,
        dictionary_full: bool = false,
        dictionary_floor: usize = 0,
        total_pos: usize = 0,
        decoded: u64 = 0,
        range_coder: Coder,
        probabilities: model.Probabilities,
        reps: [4]u32 = .{ 0, 0, 0, 0 },
        state: u32 = 0,
        output_buffer: ?[]u8 = null,
        output_writer: ?*std.Io.Writer = null,
        output_pos: usize = 0,
        staging_buffer: [4096]u8 = undefined,
        staging_length: usize = 0,
        clear_dictionary: bool,

        fn clearsDictionary(self: *const Self) bool {
            if (comptime fixed_in_place) |value| return !value;
            return self.clear_dictionary;
        }

        fn create(comptime in_place: bool, properties: Properties, output: []u8, scratch: []u8) Exception!Self {
            var workspace = try io.Workspace.init(scratch.ptr, scratch.len);
            const carved = try carveDecoder(in_place, &workspace, properties, output);
            var self = Self{
                .properties = properties,
                .dictionary = carved.dictionary,
                .range_coder = undefined,
                .probabilities = carved.probabilities,
                .staging_buffer = undefined,
                .clear_dictionary = !in_place,
            };
            self.resetDictionary();
            self.resetState();
            self.resetProbabilities();
            return self;
        }

        pub fn initProperties(properties: Properties, scratch: []u8) Exception!Self {
            return create(false, properties, &.{}, scratch);
        }

        pub fn initPropertiesInPlace(properties: Properties, output: []u8, scratch: []u8) Exception!Self {
            return create(true, properties, output, scratch);
        }

        pub fn init(properties: Properties, reader: *std.Io.Reader, scratch: []u8) Exception!Self {
            var self = try initProperties(properties, scratch);
            try self.resetReader(reader);
            return self;
        }

        pub fn setWriter(self: *Self, writer: *std.Io.Writer) void {
            self.output_writer = writer;
        }

        pub fn setProperties(self: *Self, properties: Properties) void {
            self.properties = properties;
        }

        pub fn resetReader(self: *Self, reader: *std.Io.Reader) Exception!void {
            if (comptime slice_input) @compileError("a slice decoder starts with resetReaderSlice");
            self.range_coder = try Coder.init(reader);
        }

        pub fn resetReaderSlice(self: *Self, data: []const u8) Exception!void {
            if (comptime !slice_input) @compileError("a reader decoder starts with resetReader");
            self.range_coder = try Coder.initSlice(data);
        }

        pub fn resetState(self: *Self) void {
            self.state = 0;
            self.reps = .{ 0, 0, 0, 0 };
        }

        pub fn resetDictionary(self: *Self) void {
            self.total_pos = 0;
            if (self.clearsDictionary()) {
                self.dictionary_pos = 0;
                self.dictionary_full = false;
            } else {
                self.dictionary_floor = self.dictionary_pos;
            }
        }

        pub fn resetProbabilities(self: *Self) void {
            self.probabilities.reset();
        }

        pub fn feedByte(self: *Self, byte: u8) Exception!void {
            try self.appendByte(byte);
        }

        pub fn feedBytes(self: *Self, bytes: []const u8) Exception!void {
            if (!self.clearsDictionary()) {
                const room = self.dictionary.len - self.dictionary_pos;
                const take = @min(room, bytes.len);
                @memcpy(self.dictionary[self.dictionary_pos..][0..take], bytes[0..take]);
                self.dictionary_pos += take;
                self.total_pos += take;
                self.decoded += take;
                if (take < bytes.len) return error.CapacityException;
                return;
            }
            var pos: usize = self.dictionary_pos;
            var offset: usize = 0;
            while (offset < bytes.len) {
                const take = @min(bytes.len - offset, self.dictionary.len - pos);
                @memcpy(self.dictionary[pos..][0..take], bytes[offset..][0..take]);
                pos += take;
                offset += take;
                if (pos == self.dictionary.len) {
                    pos = 0;
                    self.dictionary_full = true;
                }
            }
            self.dictionary_pos = pos;
            self.total_pos += bytes.len;
            self.decoded += bytes.len;
        }

        pub fn decodeToOutput(self: *Self, output: ?[]u8, unpack_size: ?u64, marker_required: bool, allow_eopm: bool) Exception!void {
            self.output_buffer = output;
            self.output_pos = 0;
            var range_coder = self.range_coder;
            defer self.range_coder = range_coder;
            var remaining: ?u64 = unpack_size;
            var prev_byte: u32 = if (self.atDictionaryStart()) 0 else self.getByte(1);
            while (true) {
                try range_coder.stop();
                if (remaining) |*remaining_count| {
                    if (remaining_count.* == 0) {
                        if (!marker_required) {
                            if (range_coder.isFinishedOk()) {
                                try self.finishOutput();
                                return;
                            }
                            if (!allow_eopm) return error.DataException;
                        }
                    }
                }
                const position_state = @as(u32, @truncate(self.total_pos)) & ((@as(u32, 1) << @intCast(self.properties.pb)) - 1);
                const state2 = (self.state << model.num_pos_bits_max) + position_state;
                if (range_coder.decodeBit(&self.probabilities.table("is_match")[state2]) == 0) {
                    if (remaining) |*remaining_count| {
                        if (remaining_count.* == 0) return error.DataException;
                    }
                    prev_byte = try self.decodeLiteral(&range_coder, prev_byte);
                    self.state = model.updateStateLiteral(self.state);
                    if (remaining) |*remaining_count| remaining_count.* -= 1;
                    continue;
                }
                var length: u32 = undefined;
                if (range_coder.decodeBit(&self.probabilities.table("is_rep")[self.state]) == 0) {
                    self.state = model.updateStateMatch(self.state);
                    length = self.decodeLength(&range_coder, position_state, false);
                    const distance = self.decodeDistance(&range_coder, length);
                    if (distance == 0xFFFFFFFF) {
                        try range_coder.stop();
                        if (!range_coder.isFinishedOk()) return error.DataException;
                        if (remaining) |remaining_count| {
                            if (remaining_count != 0) return error.DataException;
                        }
                        try self.finishOutput();
                        return;
                    }
                    model.pushRep(&self.reps, distance);
                    if (distance >= self.properties.dictionary_size or !self.isDistanceValid(distance)) return error.DataException;
                } else {
                    if (self.atDictionaryStart()) return error.DataException;
                    var rep_index: u2 = 0;
                    if (range_coder.decodeBit(&self.probabilities.table("is_rep_g0")[self.state]) != 0) {
                        rep_index = if (range_coder.decodeBit(&self.probabilities.table("is_rep_g1")[self.state]) == 0)
                            1
                        else if (range_coder.decodeBit(&self.probabilities.table("is_rep_g2")[self.state]) == 0)
                            2
                        else
                            3;
                    } else if (range_coder.decodeBit(&self.probabilities.table("is_rep0_long")[state2]) == 0) {
                        self.state = model.updateStateShortRep(self.state);
                        try range_coder.stop();
                        if (!self.isDistanceValid(self.reps[0])) return error.DataException;
                        if (remaining) |*remaining_count| {
                            if (remaining_count.* == 0) return error.DataException;
                            remaining_count.* -= 1;
                        }
                        const byte = self.getByte(self.reps[0] + 1);
                        try self.putByte(byte);
                        prev_byte = byte;
                        continue;
                    }
                    model.rotateReps(&self.reps, rep_index);
                    length = self.decodeLength(&range_coder, position_state, true);
                    self.state = model.updateStateRep(self.state);
                }
                length += model.match_min_len;
                var is_error = false;
                if (remaining) |*remaining_count| {
                    if (remaining_count.* < length) {
                        length = @intCast(remaining_count.*);
                        is_error = true;
                    }
                    remaining_count.* -= length;
                }
                try range_coder.stop();
                if (!self.isDistanceValid(self.reps[0])) return error.DataException;
                try self.copyMatch(self.reps[0] + 1, length);
                if (is_error) return error.DataException;
                prev_byte = self.getByte(1);
            }
        }

        fn decodeLiteral(self: *Self, coder: *Coder, prev_byte: u32) Exception!u8 {
            const literal_state = ((@as(u32, @truncate(self.total_pos)) & ((@as(u32, 1) << @intCast(self.properties.lp)) - 1)) << @intCast(self.properties.lc)) +
                (prev_byte >> @intCast(8 - self.properties.lc));
            const probs = self.probabilities.table("literal")[literal_state * model.literal_probs_count ..][0..model.literal_probs_count];
            var symbol: u32 = 1;
            if (self.state >= 7) {
                if (!self.isDistanceValid(self.reps[0])) return error.DataException;
                var match_byte = self.getByte(self.reps[0] + 1);
                var use_match = true;
                inline for (0..8) |_| {
                    if (use_match) {
                        const match_bit: u32 = (match_byte >> 7) & 1;
                        match_byte <<= 1;
                        const bit = coder.decodeBit(&probs[((1 + match_bit) << 8) + symbol]);
                        symbol = (symbol << 1) | bit;
                        if (match_bit != bit) use_match = false;
                    } else {
                        symbol = (symbol << 1) | coder.decodeBit(&probs[symbol]);
                    }
                }
            } else {
                inline for (0..8) |_| symbol = (symbol << 1) | coder.decodeBit(&probs[symbol]);
            }
            try coder.stop();
            const byte: u8 = @intCast(symbol - 0x100);
            try self.putByte(byte);
            return byte;
        }

        fn decodeLength(self: *Self, coder: *Coder, position_state: u32, comptime repeat: bool) u32 {
            return self.probabilities.length(repeat).decode(coder, position_state);
        }

        fn decodeDistance(self: *Self, coder: *Coder, length: u32) u32 {
            var length_state = length;
            if (length_state > model.num_len_to_pos_states - 1) length_state = model.num_len_to_pos_states - 1;
            const pos_slot = model.bitTreeDecode(coder, self.probabilities.table("pos_slot_decoders")[length_state * (1 << 6) ..][0..(1 << 6)], 6);
            if (pos_slot < 4) return pos_slot;
            const num_direct_bits = (pos_slot >> 1) - 1;
            var distance: u32 = (@as(u32, 2) | (pos_slot & 1)) << @intCast(num_direct_bits);
            if (pos_slot < model.end_pos_model_index) {
                distance += model.bitTreeReverseDecode(coder, self.probabilities.table("pos_decoders")[distance - pos_slot ..], @intCast(num_direct_bits));
            } else {
                distance += coder.decodeDirectBits(@intCast(num_direct_bits - model.num_align_bits)) << model.num_align_bits;
                distance += model.bitTreeReverseDecode(coder, self.probabilities.table("align_decoder"), model.num_align_bits);
            }
            return distance;
        }

        inline fn appendByte(self: *Self, byte: u8) Exception!void {
            if (!self.clearsDictionary() and self.dictionary_pos >= self.dictionary.len) return error.CapacityException;
            self.dictionary[self.dictionary_pos] = byte;
            self.dictionary_pos += 1;
            self.total_pos += 1;
            self.decoded += 1;
            if (self.dictionary_pos == self.dictionary.len and self.clearsDictionary()) {
                self.dictionary_pos = 0;
                self.dictionary_full = true;
            }
        }

        fn putByte(self: *Self, byte: u8) Exception!void {
            try self.appendByte(byte);
            if (comptime fixed_in_place != true) try self.emit(&.{byte});
        }

        fn emit(self: *Self, bytes: []const u8) Exception!void {
            if (comptime fixed_in_place == true) return;
            if (self.output_buffer) |output| {
                if (self.output_pos + bytes.len > output.len) return error.CapacityException;
                if (output.ptr != bytes.ptr) @memmove(output[self.output_pos..][0..bytes.len], bytes);
                self.output_pos += bytes.len;
            } else if (self.output_writer) |writer| {
                var offset: usize = 0;
                while (offset < bytes.len) {
                    const take = @min(bytes.len - offset, self.staging_buffer.len - self.staging_length);
                    @memcpy(self.staging_buffer[self.staging_length..][0..take], bytes[offset..][0..take]);
                    self.staging_length += take;
                    offset += take;
                    if (self.staging_length == self.staging_buffer.len) try self.flushOutput(writer);
                }
                self.output_pos += bytes.len;
            } else {
                self.output_pos += bytes.len;
            }
        }

        fn flushOutput(self: *Self, writer: *std.Io.Writer) Exception!void {
            try io.writeBytes(writer, self.staging_buffer[0..self.staging_length]);
            self.staging_length = 0;
        }

        fn finishOutput(self: *Self) Exception!void {
            if (self.output_writer) |writer| {
                if (self.staging_length > 0) try self.flushOutput(writer);
            }
        }

        fn getByte(self: *const Self, distance: u32) u8 {
            const width: usize = distance;
            const position = if (width <= self.dictionary_pos)
                self.dictionary_pos - width
            else
                self.dictionary.len - width + self.dictionary_pos;
            return self.dictionary[position];
        }

        fn atDictionaryStart(self: *const Self) bool {
            if (self.clearsDictionary()) return self.dictionary_pos == 0 and !self.dictionary_full;
            return self.dictionary_pos == self.dictionary_floor;
        }

        fn isDistanceValid(self: *const Self, distance: u32) bool {
            const width: usize = distance;
            if (!self.clearsDictionary()) {
                return self.dictionary_pos > self.dictionary_floor and width < self.dictionary_pos - self.dictionary_floor;
            }
            return width < self.dictionary_pos or self.dictionary_full;
        }

        fn copyMatch(self: *Self, distance: u32, length: u32) Exception!void {
            if (!self.clearsDictionary()) {
                const len: usize = length;
                if (len > self.dictionary.len - self.dictionary_pos) return error.CapacityException;
                const start = self.dictionary_pos;
                kernels.copyMatch(self.dictionary, start, distance, length);
                self.dictionary_pos += len;
                self.total_pos += len;
                self.decoded += len;
                if (comptime fixed_in_place != true) {
                    if (self.output_buffer != null or self.output_writer != null) try self.emit(self.dictionary[start..][0..len]);
                }
                return;
            }
            var remaining = length;
            while (remaining > 0) {
                if (self.dictionary_pos >= self.dictionary.len) return error.CapacityException;
                const source = if (distance <= self.dictionary_pos)
                    self.dictionary_pos - distance
                else
                    self.dictionary.len - distance + self.dictionary_pos;
                var batch = @min(@as(usize, remaining), self.dictionary.len - self.dictionary_pos);
                if (source > self.dictionary_pos) batch = @min(batch, self.dictionary.len - source);
                if (self.output_buffer) |output| {
                    if (self.output_pos >= output.len) return error.CapacityException;
                    batch = @min(batch, output.len - self.output_pos);
                }
                if (batch == 0) return error.CapacityException;
                if (source < self.dictionary_pos) {
                    var covered: usize = distance;
                    var done: usize = 0;
                    while (done < batch) {
                        const take = @min(covered, batch - done);
                        @memcpy(self.dictionary[self.dictionary_pos + done ..][0..take], self.dictionary[self.dictionary_pos + done - covered ..][0..take]);
                        done += take;
                        covered += take;
                    }
                } else {
                    @memmove(self.dictionary[self.dictionary_pos..][0..batch], self.dictionary[source..][0..batch]);
                }
                try self.emit(self.dictionary[self.dictionary_pos..][0..batch]);
                self.dictionary_pos += batch;
                if (self.dictionary_pos == self.dictionary.len) {
                    self.dictionary_pos = 0;
                    self.dictionary_full = true;
                }
                self.total_pos += batch;
                self.decoded += batch;
                remaining -= @intCast(batch);
            }
        }
    };
}

pub const Decoder = DecoderOf(false);

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    try options.properties.validate();
    if (scratch.len < inPlaceWorkspaceSize(options.properties)) return error.CapacityException;
    if (input.len + output.len > options.max_work) return error.ResourceException;
    var decoder = try DecoderOfMode(true, true).initPropertiesInPlace(options.properties, output, scratch);
    try decoder.resetReaderSlice(input);
    try decoder.decodeToOutput(null, options.unpack_size, options.marker_required, options.allow_eopm);
    if (options.reject_trailing and decoder.range_coder.input.position != input.len) return error.DataException;
    return std.math.cast(usize, decoder.decoded) orelse return error.ResourceException;
}

pub const decode = decodeInPlace;

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    try options.properties.validate();
    if (scratch.len < workspaceSize(options.properties)) return error.CapacityException;
    if (input.len > options.max_work) return error.ResourceException;
    var decoder = try DecoderOfMode(true, false).initProperties(options.properties, scratch);
    try decoder.resetReaderSlice(input);
    try decoder.decodeToOutput(null, options.unpack_size, options.marker_required, options.allow_eopm);
    if (options.reject_trailing and decoder.range_coder.input.position != input.len) return error.DataException;
    return decoder.output_pos;
}

pub fn decodeStream(reader: *std.Io.Reader, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    try options.properties.validate();
    if (scratch.len < workspaceSize(options.properties)) return error.CapacityException;
    var decoder = try Decoder.init(options.properties, reader, scratch);
    decoder.setWriter(writer);
    try decoder.decodeToOutput(null, options.unpack_size, options.marker_required, options.allow_eopm);
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    try options.properties.validate();
    if (input.len > options.max_work) return error.ResourceException;
    var source = std.Io.Reader.fixed(input);
    try decodeStream(&source, writer, scratch, options);
    if (options.reject_trailing and source.seek != input.len) return error.DataException;
}

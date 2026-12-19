const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const decode = @import("decode.zig");
const dictionary = @import("dictionary.zig");
const encode = @import("encode.zig");
const errors = @import("errors.zig");
const frame = @import("frame.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");
const train = @import("train.zig");
const workspace = @import("workspace.zig");

pub const EncodePlan = encode.EncodePlan;
pub const DecodeError = errors.DecodeError;
pub const EncodeError = errors.EncodeError;
pub const TrainError = errors.TrainError;
pub const Options = options_mod.Options;
pub const SearchOptions = options_mod.SearchOptions;
pub const useDfast = options_mod.isDfast;
pub const useRowMatch = options_mod.isRowMatch;
pub const validateDecode = options_mod.validateDecode;
pub const validateEncode = options_mod.validateEncode;
pub const block_size_max = spec.block_size_max;
pub const dictionary_header_size = spec.dictionary_header_size;
pub const dictionary_id_max = spec.dictionary_id_max;
pub const dictionary_id_min = spec.dictionary_id_min;
pub const encoder_frame_size_max = spec.encoder_frame_size_max;
pub const windowFloor = spec.windowFloor;
pub const window_size_max = spec.window_size_max;
pub const window_size_min = spec.window_size_min;
pub const encoder_workspace_size = workspace.encoder_workspace_size;

pub fn decodeStream(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) DecodeError!usize {
    return decode.stream(input, output, history, options);
}

pub fn decodeInPlace(input: *std.Io.Reader, output: []u8, options: Options) DecodeError!usize {
    return decode.inPlace(input, output, options);
}

pub fn decodedSize(input: []const u8, history: []u8, options: Options) DecodeError!usize {
    return decode.size(input, history, options);
}

pub fn scanContentSize(input: *std.Io.Reader, max_window: u32) DecodeError!usize {
    return frame.contentSize(input, max_window);
}

pub fn frameContentSize(input: []const u8, max_window: u32) DecodeError!usize {
    var source = std.Io.Reader.fixed(input);
    return frame.contentSize(&source, max_window);
}

pub fn frameWindowSize(input: []const u8, window_limit: u32) DecodeError!u32 {
    var source = std.Io.Reader.fixed(input);
    return frame.windowSize(&source, window_limit);
}

pub fn encodeStream(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, scratch: []u32, options: Options) EncodeError!usize {
    return encode.stream(input, output, history, scratch, options);
}

pub fn encodeFrame(output: *std.Io.Writer, content: []const u8, scratch: []u32, options: Options, content_start: usize) EncodeError!usize {
    return encode.writeFrame(output, content, scratch, options, content_start);
}

pub fn encodedSizeBound(input_len: usize, options: Options) usize {
    return encode.bound(input_len, options);
}

pub fn encodePlan(dictionary_bytes: []const u8, input_len: usize, options: Options) EncodeError!EncodePlan {
    return encode.encodePlan(dictionary_bytes, input_len, options);
}

pub fn encodePlanForDictionaryLen(dictionary_len: usize, input_len: usize, options: Options) EncodePlan {
    return encode.encodePlanForDictionaryLen(dictionary_len, input_len, options);
}

pub fn encoderWorkspaceU32Count(dictionary_len: usize, frame_budget: usize, options: Options) usize {
    return workspace.needed(dictionary_len, frame_budget, options);
}

pub fn dictionaryContent(dictionary_bytes: []const u8) DecodeError![]const u8 {
    return dictionary.content(dictionary_bytes);
}

pub fn trainWorkspaceSize() usize {
    return train.workspaceSize();
}

pub fn trainDictionary(samples: []const []const u8, max_size: usize, output: []u8, scratch: []u8, provider: checksum.Provider) TrainError!usize {
    return train.dictionary(samples, max_size, output, scratch, provider);
}

pub fn trainSearchWorkspaceSize(max_dict: usize, max_sample: usize, options: SearchOptions) usize {
    return train.searchWorkspaceSize(max_dict, max_sample, options);
}

pub fn trainDictionarySearch(samples: []const []const u8, max_size: usize, output: []u8, scratch: []u8, provider: checksum.Provider, options: SearchOptions) TrainError!usize {
    return train.searchDictionary(samples, max_size, output, scratch, provider, options);
}

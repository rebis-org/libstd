const std = @import("std");

const seam = @import("seam");

const lzma = @import("../lzma/onprem.zig");
const transform = @import("../transform.zig");
const decode_impl = @import("decode.zig");
const onprem = @import("onprem.zig");

pub const Options = struct {
    codec: onprem.Options,
    provider: seam.Provider,
};

fn streamDictionary(input: []const u8, options: Options) u32 {
    const declared = onprem.streamMaxDictionary(input) catch return options.codec.dictionary_size;
    return @max(options.codec.dictionary_size, declared);
}

fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    if (streamDictionary(input, options) > lzma.dictionary_max) return error.UnsupportedException;
    return onprem.decodeInPlace(input, output, scratch, options.provider);
}

fn decodeWorkspaceSize(options: Options) usize {
    return decode_impl.workspaceSizeForProvider(options.provider, options.codec.dictionary_size, true);
}

fn decodeWorkspaceSizeFor(input: []const u8, options: Options) usize {
    return decode_impl.workspaceSizeForInput(input, options.provider, streamDictionary(input, options), true);
}

fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    return onprem.encode(input, output, scratch, options.codec);
}

fn requiredSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    return onprem.requiredSize(input, scratch, options.codec);
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    return onprem.encodedSizeBound(input_len, options.codec.block_size);
}

fn encodeWorkspaceSize(options: Options) usize {
    _ = options;
    return 0;
}

fn encodeWorkspaceSizeFor(input_len: usize, options: Options) usize {
    return onprem.encodeScratchSize(input_len, options.codec);
}

fn decodedSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = .{ scratch, options };
    return onprem.decodedSize(input);
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "xz",
    .encode = encode,
    .required_size = requiredSize,
    .encoded_size_bound = encodedSizeBound,
    .decode = decode,
    .decode_in_place = decode,
    .decoded_size = decodedSize,
    .decode_workspace_size = decodeWorkspaceSize,
    .encode_workspace_size = encodeWorkspaceSize,
    .decode_workspace_size_for = decodeWorkspaceSizeFor,
    .encode_workspace_size_for = encodeWorkspaceSizeFor,
};

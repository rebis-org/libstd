const transform = @import("../transform.zig");
const codec = @import("codec.zig");

const variant_h = codec.variant_h;
pub const Options = variant_h.Options;

fn decodeWorkspaceSize(options: Options) usize {
    return variant_h.decodeWorkspaceSize(options.mem_size);
}

fn encodeWorkspaceSize(options: Options) usize {
    return variant_h.encodeWorkspaceSize(options.mem_size);
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    _ = options;
    return variant_h.encodedSizeBound(input_len);
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "ppmd",
    .encode_stream = variant_h.encodeToWriter,
    .encoded_size_bound = encodedSizeBound,
    .decode_stream = variant_h.decodeToWriter,
    .decode_workspace_size = decodeWorkspaceSize,
    .encode_workspace_size = encodeWorkspaceSize,
};

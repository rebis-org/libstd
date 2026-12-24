const transform = @import("../transform.zig");
const onprem = @import("onprem.zig");
const steps = @import("steps.zig");

pub const Options = onprem.Options;

fn encodedSizeBound(input_len: usize, options: Options) usize {
    _ = options;
    return onprem.encodedSizeBound(input_len);
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "brotli",
    .encode = onprem.encode,
    .required_size = onprem.requiredSize,
    .encoded_size_bound = encodedSizeBound,
    .decode = onprem.decode,
    .decoded_size = onprem.decodedSize,
    .decode_stream = onprem.decodeToWriter,
    .decode_workspace_size = onprem.decodeWorkspaceSize,
    .encode_workspace_size = onprem.encodeWorkspaceSize,
    .DecodeStepped = steps.Decode,
};

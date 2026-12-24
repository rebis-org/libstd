const transform = @import("../transform.zig");
const onprem = @import("onprem.zig");

pub const Options = onprem.Options;

fn decodeWorkspaceSize(options: Options) usize {
    _ = options;
    return onprem.decodeWorkspaceSize();
}

fn encodeWorkspaceSize(options: Options) usize {
    _ = options;
    return onprem.encodeWorkspaceSize();
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    _ = options;
    return onprem.encodedSizeBound(input_len);
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "lzo",
    .encode = onprem.encode,
    .required_size = onprem.requiredSize,
    .encoded_size_bound = encodedSizeBound,
    .decode = onprem.decodeInPlace,
    .decode_stream = onprem.decodeToWriter,
    .decode_workspace_size = decodeWorkspaceSize,
    .encode_workspace_size = encodeWorkspaceSize,
};

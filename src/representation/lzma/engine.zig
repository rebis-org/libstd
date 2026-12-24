const transform = @import("../transform.zig");

pub fn specification(comptime Codec: type) transform.CodecSpec(Codec.Options) {
    const Options = Codec.Options;
    const Bindings = struct {
        fn decode(options: Options) usize {
            return Codec.decodeWorkspaceSize(options.properties);
        }

        fn encode(options: Options) usize {
            if (options.match_finder == .bt4) return Codec.encodeWorkspaceSizeBt(options.properties);
            return Codec.encodeWorkspaceSize(options.properties);
        }

        fn encodedSizeBound(input_len: usize, options: Options) usize {
            _ = options;
            return Codec.encodedSizeBound(input_len);
        }
    };
    return .{
        .Options = Options,
        .name = "lzma",
        .encode = Codec.encode,
        .required_size = Codec.requiredSize,
        .encoded_size_bound = Bindings.encodedSizeBound,
        .decode = Codec.decode,
        .decoded_size = Codec.decodedSize,
        .decode_stream = Codec.decodeToWriter,
        .decode_workspace_size = Bindings.decode,
        .encode_workspace_size = Bindings.encode,
    };
}

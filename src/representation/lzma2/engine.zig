const transform = @import("../transform.zig");

pub fn specification(comptime Codec: type) transform.CodecSpec(Codec.Options) {
    const Options = Codec.Options;
    const Bindings = struct {
        fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
            return (try Codec.decodeInPlace(input, output, scratch, options)).produced;
        }

        fn decodeWorkspaceSize(options: Options) usize {
            return Codec.decodeWorkspaceSize(options.dictionary_size);
        }

        fn encodeWorkspaceSize(options: Options) usize {
            if (options.match_finder == .bt4) return Codec.encodeWorkspaceSizeBt(options.dictionary_size);
            return Codec.encodeWorkspaceSize(options.dictionary_size);
        }

        fn encodedSizeBound(input_len: usize, options: Options) usize {
            _ = options;
            return Codec.encodedSizeBound(input_len);
        }
    };
    return .{
        .Options = Options,
        .name = "lzma2",
        .encode = Codec.encode,
        .required_size = Codec.requiredSize,
        .encoded_size_bound = Bindings.encodedSizeBound,
        .decode = Codec.decode,
        .decode_in_place = Bindings.decodeInPlace,
        .decoded_size = Codec.decodedSize,
        .decode_stream = Codec.decodeToWriter,
        .decode_workspace_size = Bindings.decodeWorkspaceSize,
        .encode_workspace_size = Bindings.encodeWorkspaceSize,
    };
}

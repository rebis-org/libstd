const std = @import("std");

const contract = @import("substrate").contract;

const archive_base = [_]contract.Parameter{
    .{ .name = "ordinal", .family = 2, .ordinal = 1, .representation = .scalar_words },
    .{ .name = "entry_count", .family = 2, .ordinal = 2, .representation = .scalar_words },
    .{ .name = "entry_name", .family = 2, .ordinal = 3, .representation = .bytes },
    .{ .name = "entry_size", .family = 2, .ordinal = 4, .representation = .scalar_words },
    .{ .name = "entry", .family = 2, .ordinal = 5, .representation = .node_chain },
    .{ .name = "entry_data", .family = 2, .ordinal = 6, .representation = .bytes },
    .{ .name = "entry_method", .family = 2, .ordinal = 7, .representation = .scalar_words },
    .{ .name = "entry_filter", .family = 2, .ordinal = 13, .representation = .scalar_words },
};

const archive_meta = archive_base ++ [_]contract.Parameter{
    .{ .name = "entry_uid", .family = 2, .ordinal = 11, .representation = .scalar_words },
    .{ .name = "entry_mtime", .family = 2, .ordinal = 12, .representation = .scalar_words },
};

const crypto_credentials = [_]contract.Parameter{
    .{ .name = "password", .family = 1, .ordinal = 1, .representation = .bytes },
    .{ .name = "algorithm", .family = 1, .ordinal = 2, .representation = .scalar_words },
    .{ .name = "kdf_rounds_limit", .family = 1, .ordinal = 3, .representation = .scalar_words },
    .{ .name = "password_lifetime", .family = 1, .ordinal = 4, .representation = .scalar_words },
};

const archive_triple = [_]contract.Parameter{
    .{ .name = "ordinal", .family = 2, .ordinal = 1, .representation = .scalar_words },
    .{ .name = "entry_count", .family = 2, .ordinal = 2, .representation = .scalar_words },
    .{ .name = "entry_size", .family = 2, .ordinal = 4, .representation = .scalar_words },
    .{ .name = "entry_method", .family = 2, .ordinal = 7, .representation = .scalar_words },
    .{ .name = "entry_filter", .family = 2, .ordinal = 13, .representation = .scalar_words },
};

const volume_params = [_]contract.Parameter{
    .{ .name = "archive_volumes", .family = 2, .ordinal = 14, .representation = .bytes },
    .{ .name = "archive_volume_size", .family = 2, .ordinal = 15, .representation = .scalar_words },
};

const tar_params = archive_base ++ [_]contract.Parameter{
    .{ .name = "comment", .family = 2, .ordinal = 8, .representation = .bytes },
    .{ .name = "entry_typeflag", .family = 2, .ordinal = 9, .representation = .scalar_words },
    .{ .name = "entry_link_name", .family = 2, .ordinal = 10, .representation = .bytes },
    .{ .name = "entry_uid", .family = 2, .ordinal = 11, .representation = .scalar_words },
    .{ .name = "entry_mtime", .family = 2, .ordinal = 12, .representation = .scalar_words },
} ++ volume_params ++ [_]contract.Parameter{
    .{ .name = "entry_mode", .family = 2, .ordinal = 16, .representation = .scalar_words },
    .{ .name = "entry_encrypted", .family = 2, .ordinal = 17, .representation = .scalar_words },
};

const zip_params = crypto_credentials ++ [_]contract.Parameter{
    .{ .name = "data_descriptor", .family = 1, .ordinal = 5, .representation = .scalar_words },
    .{ .name = "comment", .family = 2, .ordinal = 8, .representation = .bytes },
    .{ .name = "ordinal", .family = 2, .ordinal = 1, .representation = .scalar_words },
    .{ .name = "entry_count", .family = 2, .ordinal = 2, .representation = .scalar_words },
    .{ .name = "entry_size", .family = 2, .ordinal = 4, .representation = .scalar_words },
    .{ .name = "entry_mtime", .family = 2, .ordinal = 12, .representation = .scalar_words },
    .{ .name = "entry_mode", .family = 2, .ordinal = 16, .representation = .scalar_words },
    .{ .name = "entry_method", .family = 2, .ordinal = 7, .representation = .scalar_words },
    .{ .name = "entry_filter", .family = 2, .ordinal = 13, .representation = .scalar_words },
};

const age_params = crypto_credentials ++ [_]contract.Parameter{
    .{ .name = "identity", .family = 1, .ordinal = 5, .representation = .bytes },
    .{ .name = "recipient", .family = 1, .ordinal = 6, .representation = .bytes },
    .{ .name = "work_factor", .family = 1, .ordinal = 7, .representation = .scalar_words },
    .{ .name = "armor", .family = 1, .ordinal = 8, .representation = .scalar_words },
    .{ .name = "ordinal", .family = 2, .ordinal = 1, .representation = .scalar_words },
    .{ .name = "entry_count", .family = 2, .ordinal = 2, .representation = .scalar_words },
    .{ .name = "entry_size", .family = 2, .ordinal = 4, .representation = .scalar_words },
    .{ .name = "entry", .family = 2, .ordinal = 5, .representation = .node_chain },
    .{ .name = "entry_data", .family = 2, .ordinal = 6, .representation = .bytes },
};

const key_param = [_]contract.Parameter{
    .{ .name = "key", .family = 1, .ordinal = 1, .representation = .bytes },
};

const seed_param = [_]contract.Parameter{
    .{ .name = "seed", .family = 1, .ordinal = 1, .representation = .scalar_words },
};

pub const AbiFormat = struct { name: []const u8, value: u32 };

pub const abi_formats = [_]AbiFormat{
    .{ .name = "deflate", .value = 0 },
    .{ .name = "gzip", .value = 1 },
    .{ .name = "zlib", .value = 2 },
    .{ .name = "zstd", .value = 3 },
    .{ .name = "zstd-seekable", .value = 4 },
    .{ .name = "brotli", .value = 5 },
    .{ .name = "bzip2", .value = 6 },
    .{ .name = "lzma", .value = 7 },
    .{ .name = "lzma2", .value = 8 },
    .{ .name = "lzma-file", .value = 9 },
    .{ .name = "xz", .value = 10 },
    .{ .name = "lz4", .value = 11 },
    .{ .name = "lz4-legacy", .value = 12 },
    .{ .name = "ppmd", .value = 13 },
    .{ .name = "zdict", .value = 14 },
    .{ .name = "bcj", .value = 15 },
    .{ .name = "bcj2", .value = 16 },
    .{ .name = "delta", .value = 17 },
    .{ .name = "lzo", .value = 18 },
    .{ .name = "tar", .value = 19 },
    .{ .name = "zip", .value = 20 },
    .{ .name = "sevenzip", .value = 21 },
    .{ .name = "rar", .value = 22 },
    .{ .name = "cpio", .value = 23 },
    .{ .name = "xar", .value = 24 },
    .{ .name = "xip", .value = 25 },
    .{ .name = "pkg", .value = 26 },
    .{ .name = "wim", .value = 27 },
    .{ .name = "age", .value = 28 },
    .{ .name = "apfs", .value = 29 },
    .{ .name = "dwarfs", .value = 30 },
    .{ .name = "iso", .value = 31 },
    .{ .name = "squashfs", .value = 32 },
};

pub const descriptors = [_]contract.Descriptor{
    .{ .id = .{ .low = 0x6e6b82f08d91041a, .high = 0xa7a351053d6d401a }, .name = "adler32", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &.{}, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910421, .high = 0xa7a351053d6d4021 }, .name = "aes", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &key_param, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08de17d10, .high = 0xa7a351053e709810 }, .name = "age", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &age_params, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6636364e3f700e86, .high = 0x5a9fd7a6347b51d3 }, .name = "apfs", .class = .volume, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &archive_base, .capabilities = 7, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910413, .high = 0xa7a351053d6d4013 }, .name = "bcj", .class = .filter, .verbs = &.{ .encode, .decode }, .parameters = &.{ .{ .name = "kind", .family = 10, .ordinal = 2, .representation = .scalar_words }, .{ .name = "start_offset", .family = 10, .ordinal = 3, .representation = .scalar_words } }, .capabilities = 0, .command_mask = 6, .volumes = 0, .sizing = .unavailable, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910418, .high = 0xa7a351053d6d4018 }, .name = "bcj2", .class = .filter, .verbs = &.{.decode}, .parameters = &.{ .{ .name = "call_stream", .family = 10, .ordinal = 4, .representation = .bytes }, .{ .name = "jump_stream", .family = 10, .ordinal = 5, .representation = .bytes }, .{ .name = "rc_stream", .family = 10, .ordinal = 6, .representation = .bytes }, .{ .name = "unpacked_size", .family = 10, .ordinal = 7, .representation = .scalar_words } }, .capabilities = 0, .command_mask = 2, .volumes = 0, .sizing = .unavailable, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6d7ce8468de17c2a, .high = 0x922e2115545e6023 }, .name = "brotli", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{.{ .name = "quality", .family = 4, .ordinal = 1, .representation = .scalar_words }}, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 16777216, .block = 0, .history = 0 }, .benchmark = .{ .row = "brotli", .params = "quality 5" } },
    .{ .id = .{ .low = 0x6e6b82f08d910409, .high = 0xa7a351053d6d4009 }, .name = "bzip2", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{.{ .name = "block_size", .family = 5, .ordinal = 1, .representation = .scalar_words }}, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 0, .block = 900000, .history = 0 }, .benchmark = .{ .row = "bzip2", .params = "bzip2 default (block 900k)" } },
    .{ .id = .{ .low = 0x6e6b82f08de17c2b, .high = 0xa7a351053e6e5006 }, .name = "cpio", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &archive_meta, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910419, .high = 0xa7a351053d6d4019 }, .name = "crc32", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &.{}, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910410, .high = 0xa7a351053d6d4010 }, .name = "crypto", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &.{}, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910403, .high = 0xa7a351053d6d4003 }, .name = "deflate", .class = .streaming, .verbs = &.{ .encode_stream, .decode_stream, .decoded_size, .encoded_size_bound }, .parameters = &.{ .{ .name = "good", .family = 8, .ordinal = 1, .representation = .scalar_words }, .{ .name = "nice", .family = 8, .ordinal = 2, .representation = .scalar_words }, .{ .name = "lazy", .family = 8, .ordinal = 3, .representation = .scalar_words }, .{ .name = "chain", .family = 8, .ordinal = 4, .representation = .scalar_words }, .{ .name = "optimal", .family = 8, .ordinal = 5, .representation = .scalar_words }, .{ .name = "strategy", .family = 8, .ordinal = 6, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 32768, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910412, .high = 0xa7a351053d6d4012 }, .name = "delta", .class = .filter, .verbs = &.{ .encode, .decode }, .parameters = &.{.{ .name = "distance", .family = 10, .ordinal = 1, .representation = .scalar_words }}, .capabilities = 0, .command_mask = 6, .volumes = 0, .sizing = .unavailable, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f0921a0801, .high = 0xa7a351053e70a801 }, .name = "dwarfs", .class = .volume, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &archive_base, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "dwarfs", .params = "store" } },
    .{ .id = .{ .low = 0x6e6b82f08d910404, .high = 0xa7a351053d6d4004 }, .name = "gzip", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal, .encode_stream, .decoded_size }, .parameters = &.{ .{ .name = "modification_time", .family = 3, .ordinal = 1, .representation = .scalar_words }, .{ .name = "extra_flags", .family = 3, .ordinal = 2, .representation = .scalar_words }, .{ .name = "operating_system", .family = 3, .ordinal = 3, .representation = .scalar_words }, .{ .name = "text", .family = 3, .ordinal = 4, .representation = .scalar_words }, .{ .name = "header_crc", .family = 3, .ordinal = 5, .representation = .scalar_words }, .{ .name = "extra", .family = 3, .ordinal = 6, .representation = .bytes }, .{ .name = "name", .family = 3, .ordinal = 7, .representation = .bytes }, .{ .name = "comment", .family = 3, .ordinal = 8, .representation = .bytes }, .{ .name = "good", .family = 8, .ordinal = 1, .representation = .scalar_words }, .{ .name = "nice", .family = 8, .ordinal = 2, .representation = .scalar_words }, .{ .name = "lazy", .family = 8, .ordinal = 3, .representation = .scalar_words }, .{ .name = "chain", .family = 8, .ordinal = 4, .representation = .scalar_words }, .{ .name = "optimal", .family = 8, .ordinal = 5, .representation = .scalar_words }, .{ .name = "strategy", .family = 8, .ordinal = 6, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 32768, .block = 0, .history = 0 }, .benchmark = .{ .row = "gzip", .params = "gzip -6" } },
    .{ .id = .{ .low = 0x6e6b82f08d91041f, .high = 0xa7a351053d6d401f }, .name = "hmac_sha1", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &key_param, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910420, .high = 0xa7a351053d6d4020 }, .name = "hmac_sha256", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &key_param, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f092190701, .high = 0xa7a351053e709701 }, .name = "iso", .class = .volume, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &archive_base, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "iso", .params = "store" } },
    .{ .id = .{ .low = 0x6e6b82f08d910415, .high = 0xa7a351053d6d4015 }, .name = "lz4", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{ .{ .name = "block_size", .family = 12, .ordinal = 1, .representation = .scalar_words }, .{ .name = "block_checksum", .family = 12, .ordinal = 2, .representation = .scalar_words }, .{ .name = "content_checksum", .family = 12, .ordinal = 3, .representation = .scalar_words }, .{ .name = "acceleration", .family = 12, .ordinal = 4, .representation = .scalar_words }, .{ .name = "search_depth", .family = 12, .ordinal = 5, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 65535, .block = 4194304, .history = 0 }, .benchmark = .{ .row = "lz4", .params = "lz4 -1" } },
    .{ .id = .{ .low = 0x6e6b82f08d91040a, .high = 0xa7a351053d6d400a }, .name = "lzma", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{ .{ .name = "dictionary", .family = 6, .ordinal = 1, .representation = .scalar_words }, .{ .name = "match_finder_depth", .family = 6, .ordinal = 2, .representation = .scalar_words }, .{ .name = "lazy", .family = 6, .ordinal = 3, .representation = .scalar_words }, .{ .name = "nice_len", .family = 6, .ordinal = 4, .representation = .scalar_words }, .{ .name = "match_finder", .family = 6, .ordinal = 5, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 8388608, .block = 0, .history = 0 }, .benchmark = .{ .row = "lzma", .params = "" } },
    .{ .id = .{ .low = 0x6e6b82f08d91040b, .high = 0xa7a351053d6d400b }, .name = "lzma-file", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .decoded_size, .encode_ordinal, .required_size, .encoded_size_bound }, .parameters = &.{ .{ .name = "dictionary", .family = 6, .ordinal = 1, .representation = .scalar_words }, .{ .name = "properties", .family = 6, .ordinal = 6, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "lzma_file", .params = "decode-only" } },
    .{ .id = .{ .low = 0x6e6b82f08d91040c, .high = 0xa7a351053d6d400c }, .name = "lzma2", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{ .{ .name = "dictionary", .family = 6, .ordinal = 1, .representation = .scalar_words }, .{ .name = "match_finder_depth", .family = 6, .ordinal = 2, .representation = .scalar_words }, .{ .name = "lazy", .family = 6, .ordinal = 3, .representation = .scalar_words }, .{ .name = "nice_len", .family = 6, .ordinal = 4, .representation = .scalar_words }, .{ .name = "match_finder", .family = 6, .ordinal = 5, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 8388608, .block = 0, .history = 0 }, .benchmark = .{ .row = "lzma2", .params = "" } },
    .{ .id = .{ .low = 0x6e6b82f0921b0901, .high = 0xa7a351053e70b901 }, .name = "lzo", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{}, .capabilities = 11, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 49151, .block = 0, .history = 0 }, .benchmark = .{ .row = "lzo", .params = "lzo" } },
    .{ .id = .{ .low = 0x6e6b82f08d910422, .high = 0xa7a351053d6d4022 }, .name = "pbkdf2", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &.{ .{ .name = "salt", .family = 1, .ordinal = 1, .representation = .bytes }, .{ .name = "rounds", .family = 1, .ordinal = 2, .representation = .scalar_words }, .{ .name = "dk_len", .family = 1, .ordinal = 3, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 4096, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08de17c2f, .high = 0xa7a351053e6e500a }, .name = "pkg", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &archive_meta, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910411, .high = 0xa7a351053d6d4011 }, .name = "ppmd", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{ .{ .name = "order", .family = 11, .ordinal = 1, .representation = .scalar_words }, .{ .name = "memory", .family = 11, .ordinal = 2, .representation = .scalar_words }, .{ .name = "unpack_size", .family = 11, .ordinal = 3, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d91040f, .high = 0xa7a351053d6d400f }, .name = "rar", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &(crypto_credentials ++ [_]contract.Parameter{ .{ .name = "header_encode", .family = 15, .ordinal = 1, .representation = .scalar_words }, .{ .name = "recovery_percent", .family = 15, .ordinal = 2, .representation = .scalar_words } } ++ archive_triple ++ volume_params), .capabilities = 15, .command_mask = 7, .volumes = 6, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "rar", .params = "decode-only" } },
    .{ .id = .{ .low = 0x6e6b82f08d910408, .high = 0xa7a351053d6d4008 }, .name = "sevenzip", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &(crypto_credentials ++ [_]contract.Parameter{.{ .name = "header_encode", .family = 14, .ordinal = 1, .representation = .scalar_words }} ++ archive_triple ++ volume_params), .capabilities = 15, .command_mask = 7, .volumes = 6, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "7z", .params = "store" } },
    .{ .id = .{ .low = 0x6e6b82f08d91041d, .high = 0xa7a351053d6d401d }, .name = "sha1", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &.{}, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d91041e, .high = 0xa7a351053d6d401e }, .name = "sha256", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &.{}, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f092180601, .high = 0xa7a351053e708601 }, .name = "squashfs", .class = .volume, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &archive_base, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "squashfs", .params = "store" } },
    .{ .id = .{ .low = 0x6e6b82f08d910405, .high = 0xa7a351053d6d4005 }, .name = "tar", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &tar_params, .capabilities = 15, .command_mask = 7, .volumes = 6, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "tar", .params = "store" } },
    .{ .id = .{ .low = 0x6e6b82f08d910401, .high = 0xa7a351053d6d4001 }, .name = "test_echo", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{}, .capabilities = 63, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910402, .high = 0xa7a351053d6d4002 }, .name = "test_read", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .decode }, .parameters = &.{}, .capabilities = 63, .command_mask = 3, .volumes = 0, .sizing = .metadata_exact, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08de17c2d, .high = 0xa7a351053e6e5008 }, .name = "wim", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &(archive_base ++ volume_params), .capabilities = 15, .command_mask = 7, .volumes = 6, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08de17c2c, .high = 0xa7a351053e6e5007 }, .name = "xar", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &archive_meta, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08de17c2e, .high = 0xa7a351053e6e5009 }, .name = "xip", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &archive_meta, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d91041b, .high = 0xa7a351053d6d401b }, .name = "xxh32", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &seed_param, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d91041c, .high = 0xa7a351053d6d401c }, .name = "xxh64", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &seed_param, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d91040d, .high = 0xa7a351053d6d400d }, .name = "xz", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal, .encode_stream, .decoded_size }, .parameters = &.{ .{ .name = "check", .family = 7, .ordinal = 1, .representation = .scalar_words }, .{ .name = "filters", .family = 7, .ordinal = 2, .representation = .scalar_words }, .{ .name = "block_size", .family = 7, .ordinal = 3, .representation = .scalar_words }, .{ .name = "dictionary", .family = 7, .ordinal = 4, .representation = .scalar_words }, .{ .name = "delta_distance", .family = 7, .ordinal = 5, .representation = .scalar_words }, .{ .name = "match_finder_depth", .family = 7, .ordinal = 6, .representation = .scalar_words }, .{ .name = "lazy", .family = 7, .ordinal = 7, .representation = .scalar_words }, .{ .name = "nice_len", .family = 7, .ordinal = 8, .representation = .scalar_words }, .{ .name = "match_finder", .family = 7, .ordinal = 9, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 8388608, .block = 0, .history = 0 }, .benchmark = .{ .row = "xz", .params = "" } },
    .{ .id = .{ .low = 0x6e6b82f08d910417, .high = 0xa7a351053d6d4017 }, .name = "zdict", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{ .{ .name = "sample_size", .family = 13, .ordinal = 2, .representation = .scalar_words }, .{ .name = "dictionary_size", .family = 13, .ordinal = 3, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910406, .high = 0xa7a351053d6d4006 }, .name = "zip", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &(zip_params ++ volume_params), .capabilities = 15, .command_mask = 7, .volumes = 6, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "zip", .params = "store" } },
    .{ .id = .{ .low = 0x6e6b82f08d910414, .high = 0xa7a351053d6d4014 }, .name = "zlib", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal, .encode_stream, .decoded_size }, .parameters = &.{ .{ .name = "good", .family = 8, .ordinal = 1, .representation = .scalar_words }, .{ .name = "nice", .family = 8, .ordinal = 2, .representation = .scalar_words }, .{ .name = "lazy", .family = 8, .ordinal = 3, .representation = .scalar_words }, .{ .name = "chain", .family = 8, .ordinal = 4, .representation = .scalar_words }, .{ .name = "optimal", .family = 8, .ordinal = 5, .representation = .scalar_words }, .{ .name = "strategy", .family = 8, .ordinal = 6, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 32768, .block = 0, .history = 0 }, .benchmark = .{ .row = "zlib", .params = "zlib -6" } },
    .{ .id = .{ .low = 0x6e6b82f08d910407, .high = 0xa7a351053d6d4007 }, .name = "zstd", .class = .streaming, .verbs = &.{ .encode_stream, .decode_stream, .decoded_size, .encoded_size_bound }, .parameters = &.{ .{ .name = "window", .family = 4, .ordinal = 1, .representation = .scalar_words }, .{ .name = "dictionary", .family = 4, .ordinal = 2, .representation = .bytes }, .{ .name = "hash_bits", .family = 4, .ordinal = 3, .representation = .scalar_words }, .{ .name = "max_chain", .family = 4, .ordinal = 4, .representation = .scalar_words }, .{ .name = "nice_len", .family = 4, .ordinal = 5, .representation = .scalar_words }, .{ .name = "search_window", .family = 4, .ordinal = 6, .representation = .scalar_words }, .{ .name = "lazy", .family = 4, .ordinal = 7, .representation = .scalar_words }, .{ .name = "skip_interior_insert", .family = 4, .ordinal = 8, .representation = .scalar_words }, .{ .name = "double_hash", .family = 4, .ordinal = 9, .representation = .scalar_words }, .{ .name = "row_match", .family = 4, .ordinal = 10, .representation = .scalar_words }, .{ .name = "strategy", .family = 4, .ordinal = 11, .representation = .scalar_words }, .{ .name = "entropy", .family = 4, .ordinal = 12, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 8388608, .block = 0, .history = 0 }, .benchmark = .{ .row = "zstd", .params = "" } },
    .{ .id = .{ .low = 0x6e6b82f08d910416, .high = 0xa7a351053d6d4016 }, .name = "zstd-seekable", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal, .decoded_size }, .parameters = &.{.{ .name = "frame_size", .family = 13, .ordinal = 1, .representation = .scalar_words }}, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 8388608, .block = 131072, .history = 0 } },
};

comptime {
    @setEvalBranchQuota(1_000_000);
    for (descriptors, 0..) |descriptor, index| {
        for (descriptors[index + 1 ..]) |other| {
            if (std.mem.eql(u8, descriptor.name, other.name)) @compileError("duplicate format name: " ++ descriptor.name);
        }
        for (descriptor.verbs, 0..) |verb, verb_index| {
            for (descriptor.verbs[verb_index + 1 ..]) |other_verb| {
                if (verb == other_verb) @compileError("duplicate format mode: " ++ descriptor.name);
            }
        }
        for (descriptor.parameters, 0..) |parameter, parameter_index| {
            for (descriptor.parameters[parameter_index + 1 ..]) |other_parameter| {
                if (parameter.family == other_parameter.family and parameter.ordinal == other_parameter.ordinal)
                    @compileError("duplicate option tag: " ++ descriptor.name);
            }
        }
    }
}

pub fn idFor(comptime name: []const u8) contract.Id {
    inline for (descriptors) |descriptor| {
        if (comptime std.mem.eql(u8, descriptor.name, name)) return descriptor.id;
    }
    @compileError("no profile named " ++ name);
}

pub const ProviderTarget = enum { none, zlib, bzip2, liblzma, zstd, lz4, libzip, libarchive, openssl };
pub const ProviderCapability = enum { none, adler32, crc32, sha1, sha256, hmac, aes, pbkdf2 };

pub const ProviderPolicy = struct {
    target: ProviderTarget = .none,
    capability: ProviderCapability = .none,
    onprem_only: bool = false,
};

const Classification = struct {
    name: []const u8,
    namespaced: bool,
    policy: ?ProviderPolicy,
};

const onprem_only_policy: ProviderPolicy = .{ .onprem_only = true };
const empty_policy: ProviderPolicy = .{};

const classifications = [_]Classification{
    .{ .name = "adler32", .namespaced = true, .policy = .{ .target = .zlib, .capability = .adler32 } },
    .{ .name = "aes", .namespaced = true, .policy = .{ .target = .openssl, .capability = .aes } },
    .{ .name = "age", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "apfs", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "bcj", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "bcj2", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "brotli", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "bzip2", .namespaced = true, .policy = .{ .target = .bzip2 } },
    .{ .name = "cpio", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "crc32", .namespaced = true, .policy = .{ .target = .zlib, .capability = .crc32 } },
    .{ .name = "crypto", .namespaced = false, .policy = null },
    .{ .name = "deflate", .namespaced = true, .policy = .{ .target = .zlib } },
    .{ .name = "delta", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "dwarfs", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "gzip", .namespaced = true, .policy = .{ .target = .zlib } },
    .{ .name = "hmac_sha1", .namespaced = true, .policy = .{ .target = .openssl, .capability = .hmac } },
    .{ .name = "hmac_sha256", .namespaced = true, .policy = .{ .target = .openssl, .capability = .hmac } },
    .{ .name = "iso", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "lz4", .namespaced = true, .policy = .{ .target = .lz4 } },
    .{ .name = "lzma", .namespaced = true, .policy = .{ .target = .liblzma } },
    .{ .name = "lzma-file", .namespaced = true, .policy = null },
    .{ .name = "lzma2", .namespaced = true, .policy = .{ .target = .liblzma } },
    .{ .name = "lzo", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "pbkdf2", .namespaced = true, .policy = .{ .target = .openssl, .capability = .pbkdf2 } },
    .{ .name = "pkg", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "ppmd", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "rar", .namespaced = true, .policy = null },
    .{ .name = "sevenzip", .namespaced = true, .policy = .{ .target = .libarchive } },
    .{ .name = "sha1", .namespaced = true, .policy = .{ .target = .openssl, .capability = .sha1 } },
    .{ .name = "sha256", .namespaced = true, .policy = .{ .target = .openssl, .capability = .sha256 } },
    .{ .name = "squashfs", .namespaced = true, .policy = empty_policy },
    .{ .name = "tar", .namespaced = true, .policy = null },
    .{ .name = "test_echo", .namespaced = false, .policy = null },
    .{ .name = "test_read", .namespaced = false, .policy = null },
    .{ .name = "wim", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "xar", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "xip", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "xxh32", .namespaced = true, .policy = empty_policy },
    .{ .name = "xxh64", .namespaced = true, .policy = empty_policy },
    .{ .name = "xz", .namespaced = true, .policy = null },
    .{ .name = "zdict", .namespaced = true, .policy = onprem_only_policy },
    .{ .name = "zip", .namespaced = true, .policy = .{ .target = .libzip } },
    .{ .name = "zlib", .namespaced = true, .policy = .{ .target = .zlib } },
    .{ .name = "zstd", .namespaced = true, .policy = .{ .target = .zstd } },
    .{ .name = "zstd-seekable", .namespaced = true, .policy = null },
};

fn classify(name: []const u8) ?Classification {
    for (classifications) |row| {
        if (std.mem.eql(u8, row.name, name)) return row;
    }
    return null;
}

pub fn providerPolicy(name: []const u8) ?ProviderPolicy {
    const row = classify(name) orelse return null;
    return row.policy;
}

pub fn publicNamespace(comptime name: []const u8) bool {
    const row = comptime classify(name) orelse @compileError("representation descriptor is not classified: " ++ name);
    return row.namespaced;
}

comptime {
    @setEvalBranchQuota(10_000);
    for (descriptors) |descriptor| {
        _ = classify(descriptor.name) orelse @compileError("representation descriptor is not classified: " ++ descriptor.name);
    }
}

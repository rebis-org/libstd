const std = @import("std");

const contract = @import("interface").contract;

const archive_base = [_]contract.Parameter{
    .{ .name = "ordinal", .family = 2, .ordinal = 1, .representation = .scalar_words },
    .{ .name = "entry_count", .family = 2, .ordinal = 2, .representation = .scalar_words },
    .{ .name = "entry_name", .family = 2, .ordinal = 3, .representation = .bytes },
    .{ .name = "entry_size", .family = 2, .ordinal = 4, .representation = .scalar_words },
    .{ .name = "entry", .family = 2, .ordinal = 5, .representation = .node_chain },
    .{ .name = "entry_data", .family = 2, .ordinal = 6, .representation = .bytes },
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
};

const volume_params = [_]contract.Parameter{
    .{ .name = "archive_volumes", .family = 2, .ordinal = 14, .representation = .bytes },
    .{ .name = "archive_volume_size", .family = 2, .ordinal = 15, .representation = .scalar_words },
};

const tar_params = archive_base ++ [_]contract.Parameter{
    .{ .name = "entry_method", .family = 2, .ordinal = 7, .representation = .scalar_words },
    .{ .name = "comment", .family = 2, .ordinal = 8, .representation = .bytes },
    .{ .name = "entry_typeflag", .family = 2, .ordinal = 9, .representation = .scalar_words },
    .{ .name = "entry_link_name", .family = 2, .ordinal = 10, .representation = .bytes },
    .{ .name = "entry_uid", .family = 2, .ordinal = 11, .representation = .scalar_words },
    .{ .name = "entry_mtime", .family = 2, .ordinal = 12, .representation = .scalar_words },
    .{ .name = "entry_filter", .family = 2, .ordinal = 13, .representation = .scalar_words },
} ++ volume_params ++ [_]contract.Parameter{
    .{ .name = "entry_mode", .family = 2, .ordinal = 16, .representation = .scalar_words },
    .{ .name = "entry_encrypted", .family = 2, .ordinal = 17, .representation = .scalar_words },
};

const zip_params = crypto_credentials ++ [_]contract.Parameter{
    .{ .name = "data_descriptor", .family = 1, .ordinal = 5, .representation = .scalar_words },
    .{ .name = "ordinal", .family = 2, .ordinal = 1, .representation = .scalar_words },
    .{ .name = "entry_count", .family = 2, .ordinal = 2, .representation = .scalar_words },
    .{ .name = "entry_size", .family = 2, .ordinal = 4, .representation = .scalar_words },
    .{ .name = "entry_mtime", .family = 2, .ordinal = 12, .representation = .scalar_words },
    .{ .name = "entry_mode", .family = 2, .ordinal = 16, .representation = .scalar_words },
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
    .{ .id = .{ .low = 0x6e6b82f08d910404, .high = 0xa7a351053d6d4004 }, .name = "gzip", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal, .encode_stream, .decoded_size }, .parameters = &.{ .{ .name = "modification_time", .family = 3, .ordinal = 1, .representation = .scalar_words }, .{ .name = "extra_flags", .family = 3, .ordinal = 2, .representation = .scalar_words }, .{ .name = "operating_system", .family = 3, .ordinal = 3, .representation = .scalar_words }, .{ .name = "text", .family = 3, .ordinal = 4, .representation = .scalar_words }, .{ .name = "header_crc", .family = 3, .ordinal = 5, .representation = .scalar_words }, .{ .name = "extra", .family = 3, .ordinal = 6, .representation = .bytes }, .{ .name = "name", .family = 3, .ordinal = 7, .representation = .bytes }, .{ .name = "comment", .family = 3, .ordinal = 8, .representation = .bytes } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 32768, .block = 0, .history = 0 }, .benchmark = .{ .row = "gzip", .params = "gzip -6" } },
    .{ .id = .{ .low = 0x6e6b82f08d91041f, .high = 0xa7a351053d6d401f }, .name = "hmac_sha1", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &key_param, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910420, .high = 0xa7a351053d6d4020 }, .name = "hmac_sha256", .class = .digest, .verbs = &.{ .required_size, .encoded_size_bound, .encode }, .parameters = &key_param, .capabilities = 9, .command_mask = 5, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f092190701, .high = 0xa7a351053e709701 }, .name = "iso", .class = .volume, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &archive_base, .capabilities = 15, .command_mask = 7, .volumes = 0, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "iso", .params = "store" } },
    .{ .id = .{ .low = 0x6e6b82f08d910415, .high = 0xa7a351053d6d4015 }, .name = "lz4", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{ .{ .name = "block_size", .family = 12, .ordinal = 1, .representation = .scalar_words }, .{ .name = "block_checksum", .family = 12, .ordinal = 2, .representation = .scalar_words }, .{ .name = "content_checksum", .family = 12, .ordinal = 3, .representation = .scalar_words }, .{ .name = "acceleration", .family = 12, .ordinal = 4, .representation = .scalar_words }, .{ .name = "search_depth", .family = 12, .ordinal = 5, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 65535, .block = 4194304, .history = 0 }, .benchmark = .{ .row = "lz4", .params = "lz4 -1" } },
    .{ .id = .{ .low = 0x6e6b82f08d91040a, .high = 0xa7a351053d6d400a }, .name = "lzma", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{ .{ .name = "dictionary", .family = 6, .ordinal = 1, .representation = .scalar_words }, .{ .name = "match_finder_depth", .family = 6, .ordinal = 2, .representation = .scalar_words }, .{ .name = "lazy", .family = 6, .ordinal = 3, .representation = .scalar_words }, .{ .name = "nice_len", .family = 6, .ordinal = 4, .representation = .scalar_words }, .{ .name = "match_finder", .family = 6, .ordinal = 5, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 8388608, .block = 0, .history = 0 }, .benchmark = .{ .row = "lzma", .params = "" } },
    .{ .id = .{ .low = 0x6e6b82f08d91040b, .high = 0xa7a351053d6d400b }, .name = "lzma-file", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .decoded_size, .encode_ordinal, .required_size, .encoded_size_bound }, .parameters = &.{ .{ .name = "dictionary", .family = 6, .ordinal = 1, .representation = .scalar_words }, .{ .name = "properties", .family = 6, .ordinal = 6, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "lzma_file", .params = "decode-only" } },
    .{ .id = .{ .low = 0x6e6b82f08d91040c, .high = 0xa7a351053d6d400c }, .name = "lzma2", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{ .{ .name = "dictionary", .family = 6, .ordinal = 1, .representation = .scalar_words }, .{ .name = "match_finder_depth", .family = 6, .ordinal = 2, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 8388608, .block = 0, .history = 0 }, .benchmark = .{ .row = "lzma2", .params = "" } },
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
    .{ .id = .{ .low = 0x6e6b82f08d91040d, .high = 0xa7a351053d6d400d }, .name = "xz", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal, .encode_stream, .decoded_size }, .parameters = &.{ .{ .name = "check", .family = 7, .ordinal = 1, .representation = .scalar_words }, .{ .name = "filters", .family = 7, .ordinal = 2, .representation = .node_chain }, .{ .name = "block_size", .family = 7, .ordinal = 3, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 8388608, .block = 0, .history = 0 }, .benchmark = .{ .row = "xz", .params = "" } },
    .{ .id = .{ .low = 0x6e6b82f08d910417, .high = 0xa7a351053d6d4017 }, .name = "zdict", .class = .slice, .verbs = &.{ .required_size, .decoded_size, .encoded_size_bound, .encode, .decode }, .parameters = &.{ .{ .name = "sample_size", .family = 13, .ordinal = 2, .representation = .scalar_words }, .{ .name = "dictionary_size", .family = 13, .ordinal = 3, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 } },
    .{ .id = .{ .low = 0x6e6b82f08d910406, .high = 0xa7a351053d6d4006 }, .name = "zip", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal }, .parameters = &(zip_params ++ volume_params), .capabilities = 15, .command_mask = 7, .volumes = 6, .sizing = .metadata_exact, .commit = .irreversible, .limits = .{ .window = 0, .block = 0, .history = 0 }, .benchmark = .{ .row = "zip", .params = "store" } },
    .{ .id = .{ .low = 0x6e6b82f08d910414, .high = 0xa7a351053d6d4014 }, .name = "zlib", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal, .encode_stream, .decoded_size }, .parameters = &.{}, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 32768, .block = 0, .history = 0 }, .benchmark = .{ .row = "zlib", .params = "zlib -6" } },
    .{ .id = .{ .low = 0x6e6b82f08d910407, .high = 0xa7a351053d6d4007 }, .name = "zstd", .class = .streaming, .verbs = &.{ .encode_stream, .decode_stream, .decoded_size, .encoded_size_bound }, .parameters = &.{ .{ .name = "window", .family = 4, .ordinal = 1, .representation = .scalar_words }, .{ .name = "dictionary", .family = 4, .ordinal = 2, .representation = .bytes }, .{ .name = "hash_bits", .family = 4, .ordinal = 3, .representation = .scalar_words }, .{ .name = "max_chain", .family = 4, .ordinal = 4, .representation = .scalar_words }, .{ .name = "nice_len", .family = 4, .ordinal = 5, .representation = .scalar_words }, .{ .name = "search_window", .family = 4, .ordinal = 6, .representation = .scalar_words }, .{ .name = "lazy", .family = 4, .ordinal = 7, .representation = .scalar_words }, .{ .name = "skip_interior_insert", .family = 4, .ordinal = 8, .representation = .scalar_words }, .{ .name = "double_hash", .family = 4, .ordinal = 9, .representation = .scalar_words }, .{ .name = "row_match", .family = 4, .ordinal = 10, .representation = .scalar_words }, .{ .name = "strategy", .family = 4, .ordinal = 11, .representation = .scalar_words }, .{ .name = "entropy", .family = 4, .ordinal = 12, .representation = .scalar_words } }, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .revertible, .limits = .{ .window = 8388608, .block = 0, .history = 0 }, .benchmark = .{ .row = "zstd", .params = "" } },
    .{ .id = .{ .low = 0x6e6b82f08d910416, .high = 0xa7a351053d6d4016 }, .name = "zstd-seekable", .class = .grammar, .verbs = &.{ .inspect, .decode_ordinal, .encode_ordinal, .decoded_size }, .parameters = &.{.{ .name = "frame_size", .family = 13, .ordinal = 1, .representation = .scalar_words }}, .capabilities = 9, .command_mask = 7, .volumes = 0, .sizing = .measured, .commit = .irreversible, .limits = .{ .window = 8388608, .block = 131072, .history = 0 } },
};

pub const ProfileTag = enum {
    adler32,
    aes,
    age,
    apfs,
    bcj,
    bcj2,
    brotli,
    bzip2,
    cpio,
    crc32,
    crypto,
    deflate,
    delta,
    dwarfs,
    gzip,
    hmac_sha1,
    hmac_sha256,
    iso,
    lz4,
    lzma,
    lzma_file,
    lzma2,
    lzo,
    pbkdf2,
    pkg,
    ppmd,
    rar,
    sevenzip,
    sha1,
    sha256,
    squashfs,
    tar,
    test_echo,
    test_read,
    wim,
    xar,
    xip,
    xxh32,
    xxh64,
    xz,
    zdict,
    zip,
    zlib,
    zstd,
    zstd_seekable,
};

pub fn tagForName(name: []const u8) ?ProfileTag {
    if (std.mem.eql(u8, name, "adler32")) return .adler32;
    if (std.mem.eql(u8, name, "aes")) return .aes;
    if (std.mem.eql(u8, name, "age")) return .age;
    if (std.mem.eql(u8, name, "apfs")) return .apfs;
    if (std.mem.eql(u8, name, "bcj")) return .bcj;
    if (std.mem.eql(u8, name, "bcj2")) return .bcj2;
    if (std.mem.eql(u8, name, "brotli")) return .brotli;
    if (std.mem.eql(u8, name, "bzip2")) return .bzip2;
    if (std.mem.eql(u8, name, "cpio")) return .cpio;
    if (std.mem.eql(u8, name, "crc32")) return .crc32;
    if (std.mem.eql(u8, name, "crypto")) return .crypto;
    if (std.mem.eql(u8, name, "deflate")) return .deflate;
    if (std.mem.eql(u8, name, "delta")) return .delta;
    if (std.mem.eql(u8, name, "dwarfs")) return .dwarfs;
    if (std.mem.eql(u8, name, "gzip")) return .gzip;
    if (std.mem.eql(u8, name, "hmac_sha1")) return .hmac_sha1;
    if (std.mem.eql(u8, name, "hmac_sha256")) return .hmac_sha256;
    if (std.mem.eql(u8, name, "iso")) return .iso;
    if (std.mem.eql(u8, name, "lz4")) return .lz4;
    if (std.mem.eql(u8, name, "lzma")) return .lzma;
    if (std.mem.eql(u8, name, "lzma-file")) return .lzma_file;
    if (std.mem.eql(u8, name, "lzma2")) return .lzma2;
    if (std.mem.eql(u8, name, "lzo")) return .lzo;
    if (std.mem.eql(u8, name, "pbkdf2")) return .pbkdf2;
    if (std.mem.eql(u8, name, "pkg")) return .pkg;
    if (std.mem.eql(u8, name, "ppmd")) return .ppmd;
    if (std.mem.eql(u8, name, "rar")) return .rar;
    if (std.mem.eql(u8, name, "sevenzip")) return .sevenzip;
    if (std.mem.eql(u8, name, "sha1")) return .sha1;
    if (std.mem.eql(u8, name, "sha256")) return .sha256;
    if (std.mem.eql(u8, name, "squashfs")) return .squashfs;
    if (std.mem.eql(u8, name, "tar")) return .tar;
    if (std.mem.eql(u8, name, "test_echo")) return .test_echo;
    if (std.mem.eql(u8, name, "test_read")) return .test_read;
    if (std.mem.eql(u8, name, "wim")) return .wim;
    if (std.mem.eql(u8, name, "xar")) return .xar;
    if (std.mem.eql(u8, name, "xip")) return .xip;
    if (std.mem.eql(u8, name, "xxh32")) return .xxh32;
    if (std.mem.eql(u8, name, "xxh64")) return .xxh64;
    if (std.mem.eql(u8, name, "xz")) return .xz;
    if (std.mem.eql(u8, name, "zdict")) return .zdict;
    if (std.mem.eql(u8, name, "zip")) return .zip;
    if (std.mem.eql(u8, name, "zlib")) return .zlib;
    if (std.mem.eql(u8, name, "zstd")) return .zstd;
    if (std.mem.eql(u8, name, "zstd-seekable")) return .zstd_seekable;
    return null;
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

pub fn providerPolicy(name: []const u8) ?ProviderPolicy {
    const tag = tagForName(name) orelse return null;
    return switch (tag) {
        .deflate => .{ .target = .zlib },
        .gzip => .{ .target = .zlib },
        .zstd => .{ .target = .zstd },
        .bzip2 => .{ .target = .bzip2 },
        .lzma => .{ .target = .liblzma },
        .lzma2 => .{ .target = .liblzma },
        .zlib => .{ .target = .zlib },
        .lz4 => .{ .target = .lz4 },
        .crc32 => .{ .target = .zlib, .capability = .crc32 },
        .adler32 => .{ .target = .zlib, .capability = .adler32 },
        .xxh32 => .{},
        .xxh64 => .{},
        .sha1 => .{ .target = .openssl, .capability = .sha1 },
        .sha256 => .{ .target = .openssl, .capability = .sha256 },
        .hmac_sha1 => .{ .target = .openssl, .capability = .hmac },
        .hmac_sha256 => .{ .target = .openssl, .capability = .hmac },
        .aes => .{ .target = .openssl, .capability = .aes },
        .pbkdf2 => .{ .target = .openssl, .capability = .pbkdf2 },
        .zip => .{ .target = .libzip },
        .sevenzip => .{ .target = .libarchive },
        .squashfs => .{},
        .age, .cpio, .wim, .xar, .xip, .brotli, .lzo, .apfs, .dwarfs, .iso => .{ .onprem_only = true },
        else => null,
    };
}

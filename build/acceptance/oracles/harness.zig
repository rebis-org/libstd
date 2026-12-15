const std = @import("std");

const options = @import("options");

const abi = @import("abi.zig");
pub const catalog = @import("catalog.zig");

pub const Call = abi.Call;
pub const Callback = abi.Callback;
pub const Id = abi.Id;
pub const Node = abi.Node;
pub const Status = abi.Status;
pub const isIdEqual = abi.isIdEqual;

pub const NodeList = struct {
    nodes: []Node,
    count: usize = 0,

    pub fn push(self: *NodeList, entry: Node) void {
        self.nodes[self.count] = entry;
        self.count += 1;
    }

    pub fn pushAll(self: *NodeList, extra: []const Node) void {
        @memcpy(self.nodes[self.count..][0..extra.len], extra);
        self.count += extra.len;
    }

    pub fn items(self: *const NodeList) []Node {
        return self.nodes[0..self.count];
    }
};

pub const cap_read: u32 = 1 << 0;
pub const cap_write: u32 = 1 << 1;
pub const cap_size: u32 = 1 << 2;
pub const cap_replay: u32 = 1 << 3;
pub const cap_seek: u32 = 1 << 4;
pub const cap_range: u32 = 1 << 5;
pub const size_metadata_exact: u64 = 1;
pub const size_measured: u64 = 2;
pub const commit_tentative: u64 = 0;
pub const commit_confirmed: u64 = 1;
pub const cmd_query: u32 = 1 << 0;
pub const cmd_read: u32 = 1 << 1;
pub const cmd_write: u32 = 1 << 2;
pub const cmds: u32 = cmd_query | cmd_read | cmd_write;
pub const cmd_query_write: u32 = cmd_query | cmd_write;
pub const param_family_protocol: u16 = 0;
pub const param_family_crypto: u16 = 1;
pub const param_family_archive: u16 = 2;
pub const param_family_gzip: u16 = 3;
pub const param_family_zstd: u16 = 4;
pub const param_family_seekable: u16 = 13;
pub const param_family_bzip2: u16 = 5;
pub const param_family_lzma: u16 = 6;
pub const param_family_lz4: u16 = 12;
pub const param_family_deflate: u16 = 8;
pub const param_family_xz: u16 = 7;
pub const protocol_resource_limit: u32 = 2;
pub const protocol_resource_capabilities: u32 = 3;
pub const protocol_sizing_mode: u32 = 4;
pub const protocol_commit_mode: u32 = 5;
pub const protocol_provider: u32 = 6;

const capability_impls = .{
    options.sha256_impl,  options.sha1_impl,       options.hmac_impl,
    options.pbkdf2_impl,  options.adler32_impl,    options.xxh32_impl,
    options.xxh64_impl,   options.aes_impl,        options.crc32_impl,
    options.crc64xz_impl, options.bzip2crc32_impl,
};

pub const offprem_servable = blk: {
    if (options.leaf_impl != .offprem and options.leaf_impl != .mergeable) break :blk false;
    for (capability_impls) |impl| {
        if (impl != .onprem) break :blk true;
    }
    break :blk false;
};

pub const onprem_servable = blk: {
    for (capability_impls) |impl| {
        if (impl != .offprem) break :blk true;
    }
    break :blk false;
};

pub const both_servable = offprem_servable and onprem_servable;

pub const leaf_offprem_default = options.leaf_impl != .onprem;

const system_leaf_default = options.leaf_system or options.leaf_impl == .mergeable;
pub const system_gzip_servable = system_leaf_default and options.system_zlib;
pub const system_bzip2_servable = system_leaf_default and options.system_bzip2;
pub const system_liblzma_servable = system_leaf_default and options.system_liblzma;
pub const system_zstd_servable = system_leaf_default and options.system_zstd;
pub const system_lz4_servable = system_leaf_default and options.system_lz4;
pub const grammar_offprem_default = options.grammar_impl != .onprem;
pub const crypto_password: u32 = 1;
pub const crypto_algorithm: u32 = 2;
pub const crypto_kdf_rounds_limit: u32 = 3;
pub const crypto_password_lifetime: u32 = 4;
pub const archive_ordinal: u32 = 1;
pub const archive_entry_name: u32 = 3;
pub const archive_entry_size: u32 = 4;
pub const archive_entry: u32 = 5;
pub const archive_entry_data: u32 = 6;
pub const archive_entry_method: u32 = 7;
pub const archive_comment: u32 = 8;
pub const archive_entry_typeflag: u32 = 9;
pub const archive_entry_link_name: u32 = 10;
pub const archive_entry_uid: u32 = 11;
pub const archive_entry_mtime: u32 = 12;
pub const archive_entry_filter: u32 = 13;
pub const archive_entry_mode: u32 = 16;
pub const param_family_filter: u16 = 10;
pub const delta_distance: u32 = 1;
pub const filter_kind: u32 = 2;
pub const bcj2_unpacked_size: u32 = 7;
pub const param_family_ppmd: u16 = 11;
pub const ppmd_order: u32 = 1;
pub const ppmd_memory: u32 = 2;
pub const ppmd_unpack_size: u32 = 3;
pub const zdict_sample_size: u32 = 2;
pub const zdict_dictionary_size: u32 = 3;
pub const gzip_modification_time: u32 = 1;
pub const gzip_extra_flags: u32 = 2;
pub const gzip_operating_system: u32 = 3;
pub const gzip_text: u32 = 4;
pub const gzip_header_crc: u32 = 5;
pub const gzip_extra: u32 = 6;
pub const gzip_name: u32 = 7;
pub const gzip_comment: u32 = 8;
pub const bzip2_block_size: u32 = 1;
pub const lzma_dictionary: u32 = 1;
pub const zstd_window: u32 = 1;
pub const zstd_dictionary: u32 = 2;
pub const zstd_hash_bits: u32 = 3;
pub const zstd_lazy: u32 = 7;
pub const zstd_skip_interior_insert: u32 = 8;
pub const lz4_search_depth: u32 = 5;
pub const zstd_double_hash: u32 = 9;
pub const zstd_row_match: u32 = 10;
pub const zstd_strategy: u32 = 11;
pub const zstd_entropy: u32 = 12;
pub const lzma_match_finder_depth: u32 = 2;
pub const lzma_lazy: u32 = 3;
pub const lzma_match_finder: u32 = 5;
pub const deflate_good: u32 = 1;
pub const deflate_nice: u32 = 2;
pub const deflate_lazy: u32 = 3;
pub const deflate_chain: u32 = 4;
pub const deflate_optimal: u32 = 5;
pub const xz_check: u32 = 1;
pub const xz_filters: u32 = 2;
pub var ids: catalog.Ids = undefined;
pub var catalog_descriptors: []catalog.DescriptorJson = &.{};
pub var oracle_io: std.Io = undefined;

pub fn loadCatalog(path: []const u8) !catalog.Catalog {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(oracle_io, path, std.heap.page_allocator, .limited(1 << 20));
    const parsed = try catalog.parse(std.heap.page_allocator, bytes);
    ids = try catalog.loadIds(&parsed);
    catalog_descriptors = parsed.descriptors;
    return parsed;
}

pub const Scenario = struct {
    name: []const u8,
    suite: []const u8,
    run: *const fn (r: *Runner) anyerror!void,
    workspace_size: usize,
    output_size: usize,
    encoded_size: usize,
    corpus: usize = 0,
};

pub const Plan = struct {
    label: []const u8,
    run: *const fn (r: *Runner) anyerror!void,
    workspace_size: usize,
    output_size: usize,
    encoded_size: usize,
};

pub const PlanRow = struct {
    label: []const u8,
    run: *const fn (r: *Runner) anyerror!void,
    workspace_size: ?usize = null,
    output_size: ?usize = null,
    encoded_size: ?usize = null,
};

pub fn planRows(comptime base: Plan, comptime rows: []const PlanRow) []const Plan {
    const built = comptime blk: {
        @setEvalBranchQuota(10_000);
        var list: [rows.len]Plan = undefined;
        for (rows, 0..) |row, i| {
            list[i] = .{
                .label = row.label,
                .run = row.run,
                .workspace_size = row.workspace_size orelse base.workspace_size,
                .output_size = row.output_size orelse base.output_size,
                .encoded_size = row.encoded_size orelse base.encoded_size,
            };
        }
        break :blk list;
    };
    return &built;
}

pub const Single = struct {
    name: []const u8,
    run: *const fn (r: *Runner) anyerror!void,
    workspace_size: usize,
    output_size: usize,
    encoded_size: usize,
    suite: ?[]const u8 = null,
    corpus: usize = 0,
};

pub fn scenarios(comptime suite: []const u8, comptime plans: []const Plan, comptime singles: []const Single) [plans.len * 4 + singles.len]Scenario {
    @setEvalBranchQuota(100_000);
    var list: [plans.len * 4 + singles.len]Scenario = undefined;
    var index: usize = 0;
    for (plans) |plan| {
        for (0..4) |i| {
            list[index] = .{
                .name = std.fmt.comptimePrint("{s} corpus_0{d}", .{ plan.label, i + 1 }),
                .suite = suite,
                .run = plan.run,
                .workspace_size = plan.workspace_size,
                .output_size = plan.output_size,
                .encoded_size = plan.encoded_size,
                .corpus = i,
            };
            index += 1;
        }
    }
    for (singles) |single| {
        list[index] = .{
            .name = single.name,
            .suite = single.suite orelse suite,
            .run = single.run,
            .workspace_size = single.workspace_size,
            .output_size = single.output_size,
            .encoded_size = single.encoded_size,
            .corpus = single.corpus,
        };
        index += 1;
    }
    return list;
}

pub const Mode = struct {
    sizing: u64,
    commit_write: u64,
    commit_read: u64,
    caps_query: u64,
    caps_io: u64,
};

pub const mode_stream = Mode{
    .sizing = size_measured,
    .commit_write = commit_tentative,
    .commit_read = commit_tentative,
    .caps_query = cap_read | cap_size | cap_replay,
    .caps_io = cap_read | cap_write | cap_size | cap_replay,
};

pub const mode_archive = Mode{
    .sizing = size_metadata_exact,
    .commit_write = commit_confirmed,
    .commit_read = commit_tentative,
    .caps_query = cap_read | cap_write | cap_size | cap_replay,
    .caps_io = cap_read | cap_write | cap_size | cap_replay,
};

pub const mode_xz = Mode{
    .sizing = size_measured,
    .commit_write = commit_confirmed,
    .commit_read = commit_confirmed,
    .caps_query = cap_read | cap_size | cap_replay,
    .caps_io = cap_read | cap_write | cap_size | cap_replay,
};

pub const mode_protocol = Mode{
    .sizing = size_metadata_exact,
    .commit_write = commit_tentative,
    .commit_read = commit_tentative,
    .caps_query = cap_read | cap_write | cap_size | cap_replay | cap_seek | cap_range,
    .caps_io = cap_read | cap_write | cap_size | cap_replay | cap_seek | cap_range,
};

pub fn setup(r: *Runner, profile_id: Id, mode: Mode) void {
    r.profile_id = profile_id;
    r.sizing = mode.sizing;
    r.commit_write = mode.commit_write;
    r.commit_read = mode.commit_read;
    r.caps_query = mode.caps_query;
    r.caps_io = mode.caps_io;
}

pub const Runner = struct {
    gpa: std.mem.Allocator,
    scenario_name: []const u8,
    corpus_index: usize = 0,
    corpus_buffer: [32]u8,
    workspace: []u8 = &.{},
    output: []u8 = &.{},
    encoded: []u8 = &.{},
    response: Node = Node.init(),
    status: u32 = 0,
    required: usize = 0,
    encoded_len: usize = 0,
    profile_id: Id = .{ .low = 0, .high = 0 },
    lzma_dictionary: u64 = 0,
    lzma_match_finder: ?u64 = null,
    sink_accept: u64 = 0,
    input: []const u8 = &.{},
    caps_query: u64 = 0,
    caps_io: u64 = 0,
    sizing: u64 = 0,
    commit_write: u64 = 0,
    commit_read: u64 = 0,
    invalid: []const u8 = &.{},
    invalid_status: u32 = 0,
    corrupt_status: u32 = 0,
    write_exact: bool = false,
    unverified: ?[]const u8 = null,
    unverified_storage: [192]u8 = undefined,
};

pub fn unverified(r: *Runner, reason: []const u8) void {
    if (r.unverified != null) return;
    const length = @min(reason.len, r.unverified_storage.len);
    @memcpy(r.unverified_storage[0..length], reason[0..length]);
    r.unverified = r.unverified_storage[0..length];
}

pub fn unverifiedPrint(r: *Runner, comptime format: []const u8, args: anytype) void {
    var writer: std.Io.Writer = std.Io.Writer.fixed(&r.unverified_storage);
    writer.print(format, args) catch {};
    r.unverified = writer.buffered();
}

pub const leaf_vendor_only = options.leaf_impl == .vendor;

pub fn leafVendorSkip(r: *Runner, reason: []const u8) bool {
    if (!leaf_vendor_only) return false;
    unverified(r, reason);
    return true;
}

pub const grammar_vendor_only = options.grammar_impl == .vendor;

pub fn grammarVendorSkip(r: *Runner, reason: []const u8) bool {
    if (!grammar_vendor_only) return false;
    unverified(r, reason);
    return true;
}

pub fn leafArmSkip(r: *Runner, reason: []const u8) bool {
    if (!leaf_offprem_default) return false;
    unverified(r, reason);
    return true;
}

pub fn node(bytes: ?[*]u8, capacity: u64) Node {
    var value = Node.init();
    value.bytes = bytes;
    value.byte_capacity = capacity;
    return value;
}

pub fn inputNode(bytes: []const u8) Node {
    var value = node(@ptrCast(@constCast(bytes.ptr)), bytes.len);
    value.byte_length = bytes.len;
    return value;
}

pub fn scalarNode(id: Id) Node {
    var result = node(null, 0);
    result.id = id;
    return result;
}

pub fn paramProfile(id: Id) Node {
    var result = scalarNode(ids.profile);
    result.value_low = id.low;
    result.value_high = id.high;
    return result;
}

pub fn paramTargetCommand(id: Id) Node {
    var result = scalarNode(ids.target_command);
    result.value_low = id.low;
    result.value_high = id.high;
    return result;
}

pub fn paramSizingBound() Node {
    return scalarNode(ids.size_bound);
}

pub fn paramSelector(family: u16, ordinal: u32, attributes: u8, command_mask: u32) u64 {
    return (@as(u64, family) << 48) | (@as(u64, ordinal) << 16) | (@as(u64, attributes) << 8) | @as(u64, command_mask & 0x07);
}

pub fn paramScalar(family: u16, ordinal: u32, commands: u32, value: u64) Node {
    var result = scalarNode(ids.parameter);
    result.value_high = paramSelector(family, ordinal, 0x11, commands);
    result.value_low = value;
    return result;
}

pub fn paramBytes(family: u16, ordinal: u32, commands: u32, bytes: []const u8) Node {
    return paramBytesWithAttributes(family, ordinal, 0x12, commands, bytes);
}

pub fn paramBytesWithAttributes(family: u16, ordinal: u32, attributes: u8, commands: u32, bytes: []const u8) Node {
    var result = scalarNode(ids.parameter);
    result.value_high = paramSelector(family, ordinal, attributes, commands);
    result.bytes = @ptrCast(@constCast(bytes.ptr));
    result.byte_capacity = bytes.len;
    result.byte_length = bytes.len;
    return result;
}

pub fn capabilityParam(value: u64) Node {
    return paramScalar(param_family_protocol, protocol_resource_capabilities, cmds, value);
}

pub fn sizingModeParam(value: u64) Node {
    return paramScalar(param_family_protocol, protocol_sizing_mode, cmds, value);
}

pub fn commitModeParam(value: u64) Node {
    return paramScalar(param_family_protocol, protocol_commit_mode, cmds, value);
}

pub fn providerParam(value: u64) Node {
    return paramScalar(param_family_protocol, protocol_provider, cmds, value);
}

pub fn resourceLimitParam(value: u64) Node {
    return paramScalar(param_family_protocol, protocol_resource_limit, cmds, value);
}

pub fn bzip2BlockParam(value: u64) Node {
    return paramScalar(param_family_bzip2, bzip2_block_size, cmd_query_write, value);
}

pub fn lzmaDictionaryParam(value: u64) Node {
    return paramScalar(param_family_lzma, lzma_dictionary, cmds, value);
}

pub fn xzCheckParam(value: u64) Node {
    return paramScalar(param_family_xz, xz_check, cmd_query_write, value);
}

pub fn xzFiltersParam(value: u64) Node {
    return paramScalar(param_family_xz, xz_filters, cmd_query_write, value);
}

pub const param_family_sevenzip: u16 = 14;
pub const sevenzip_header_encode: u32 = 1;
pub fn sevenzipHeaderEncodeParam(value: u64) Node {
    return paramScalar(param_family_sevenzip, sevenzip_header_encode, cmds, value);
}

pub fn cryptoPasswordParam(bytes: []const u8) Node {
    return paramBytes(param_family_crypto, crypto_password, cmds, bytes);
}

pub fn cryptoAlgorithmParam(value: u64) Node {
    return paramScalar(param_family_crypto, crypto_algorithm, cmds, value);
}

pub const zip_data_descriptor: u32 = 5;
pub const param_family_rar: u16 = 15;
pub const rar_header_encode: u32 = 1;
pub const rar_recovery_percent: u32 = 2;
pub fn rarHeaderEncodeParam(value: u64) Node {
    return paramScalar(param_family_rar, rar_header_encode, cmds, value);
}
pub fn zipDataDescriptorParam(value: u64) Node {
    return paramScalar(param_family_crypto, zip_data_descriptor, cmds, value);
}

pub fn cryptoKdfLimitParam(value: u64) Node {
    return paramScalar(param_family_crypto, crypto_kdf_rounds_limit, cmds, value);
}

pub fn cryptoPasswordLifetimeParam(value: u64) Node {
    return paramScalar(param_family_crypto, crypto_password_lifetime, cmds, value);
}

pub fn gzipMtimeParam(value: u64) Node {
    return paramScalar(param_family_gzip, gzip_modification_time, cmd_query_write, value);
}

pub fn gzipExtraFlagsParam(value: u64) Node {
    return paramScalar(param_family_gzip, gzip_extra_flags, cmd_query_write, value);
}

pub fn gzipOsParam(value: u64) Node {
    return paramScalar(param_family_gzip, gzip_operating_system, cmd_query_write, value);
}

pub fn gzipTextParam(value: u64) Node {
    return paramScalar(param_family_gzip, gzip_text, cmd_query_write, value);
}

pub fn gzipHeaderCrcParam(value: u64) Node {
    return paramScalar(param_family_gzip, gzip_header_crc, cmd_query_write, value);
}

pub fn gzipNameParam(bytes: []const u8) Node {
    return paramBytes(param_family_gzip, gzip_name, cmd_query_write, bytes);
}

pub fn gzipCommentParam(bytes: []const u8) Node {
    return paramBytes(param_family_gzip, gzip_comment, cmd_query_write, bytes);
}

pub fn gzipExtraParam(bytes: []const u8) Node {
    return paramBytes(param_family_gzip, gzip_extra, cmd_query_write, bytes);
}

pub fn archiveTypeFlagParam(value: u64) Node {
    return paramScalar(param_family_archive, archive_entry_typeflag, cmd_query_write, value);
}

pub fn archiveModeParam(value: u64) Node {
    return paramScalar(param_family_archive, archive_entry_mode, cmd_query_write, value);
}

pub fn rarRecoveryParam(value: u64) Node {
    return paramScalar(param_family_rar, rar_recovery_percent, cmds, value);
}

pub fn filterKindParam(value: u64) Node {
    return paramScalar(param_family_filter, filter_kind, cmds, value);
}

pub fn deltaDistanceParam(value: u64) Node {
    return paramScalar(param_family_filter, delta_distance, cmds, value);
}

pub fn archiveLinkNameParam(bytes: []const u8) Node {
    return paramBytes(param_family_archive, archive_entry_link_name, cmd_query_write, bytes);
}

pub fn archiveUidParam(value: u64) Node {
    return paramScalar(param_family_archive, archive_entry_uid, cmd_query_write, value);
}

pub fn archiveOrdinalParam(value: u64) Node {
    return paramScalar(param_family_archive, archive_ordinal, cmd_read, value);
}

pub fn callbackNode(token_low: u64, token_high: u64) Node {
    var value = node(null, 0);
    value.flags = abi.node_flag_callback_resource;
    value.value_low = token_low;
    value.value_high = token_high;
    return value;
}

pub fn sourceSpan(bytes: []const u8) Node {
    var value = inputNode(bytes);
    value.id = ids.source;
    return value;
}

pub fn sinkSpan(bytes: []u8) Node {
    var value = node(bytes.ptr, bytes.len);
    value.id = ids.sink;
    return value;
}

pub fn sourceCallbackNode(token_low: u64, token_high: u64) Node {
    var value = callbackNode(token_low, token_high);
    value.id = ids.source;
    return value;
}

pub fn sinkCallbackNode(token_low: u64, token_high: u64) Node {
    var value = callbackNode(token_low, token_high);
    value.id = ids.sink;
    return value;
}

pub fn archiveEntryNode(name_node: *Node, data_node: *Node, name: []const u8, data: []const u8) Node {
    var entry = node(null, 0);
    entry.id = ids.parameter;
    entry.value_high = paramSelector(param_family_archive, archive_entry, 0x17, cmd_query_write);
    name_node.* = paramBytesWithAttributes(param_family_archive, archive_entry_name, 0x32, cmds, name);
    data_node.* = paramBytes(param_family_archive, archive_entry_data, cmds, data);
    entry.child = name_node;
    name_node.next = data_node;
    return entry;
}

pub fn archiveEntryWithMethod(
    name_node: *Node,
    data_node: *Node,
    method_node: *Node,
    name: []const u8,
    data: []const u8,
    method: u64,
) Node {
    const entry = archiveEntryNode(name_node, data_node, name, data);
    method_node.* = paramScalar(param_family_archive, archive_entry_method, cmd_query_write, method);
    data_node.next = method_node;
    return entry;
}

pub const ArchiveEntryNodes = struct {
    name: Node = undefined,
    data: Node = undefined,
    method: Node = undefined,
    type: Node = undefined,
    link: Node = undefined,
    uid: Node = undefined,
};

pub fn archiveEntryMethod(nodes: *ArchiveEntryNodes, name: []const u8, data: []const u8, method: u64) Node {
    return archiveEntryWithMethod(&nodes.name, &nodes.data, &nodes.method, name, data, method);
}

pub fn archiveEntryWithMethodAndFilter(
    name_node: *Node,
    data_node: *Node,
    filter_node: *Node,
    method_node: *Node,
    name: []const u8,
    data: []const u8,
    method: u64,
    filter: u64,
) Node {
    const entry = archiveEntryNode(name_node, data_node, name, data);
    method_node.* = paramScalar(param_family_archive, archive_entry_method, cmd_query_write, method);
    filter_node.* = paramScalar(param_family_archive, archive_entry_filter, cmd_query_write, filter);
    method_node.next = filter_node;
    data_node.next = method_node;
    return entry;
}

pub fn cryptoDiag(diag: *CryptoDiag) void {
    diag.wrong_password = scalarNode(ids.crypto_wrong_password);
    diag.kdf_limit = scalarNode(ids.crypto_kdf_limit);
    diag.password_lifetime = scalarNode(ids.crypto_password_lifetime);
    diag.unsupported_algorithm = scalarNode(ids.crypto_unsupported_algorithm);
    diag.diagnostic = node(null, 0);
    diag.diagnostic.child = &diag.wrong_password;
    diag.wrong_password.next = &diag.kdf_limit;
    diag.kdf_limit.next = &diag.password_lifetime;
    diag.password_lifetime.next = &diag.unsupported_algorithm;
}

pub fn cryptoProfile() Node {
    var result = scalarNode(ids.crypto_profile);
    result.value_low = ids.crypto.low;
    result.value_high = ids.crypto.high;
    return result;
}

pub fn linkNodes(nodes: []Node) void {
    for (nodes[0 .. nodes.len - 1], 1..) |*current, index| {
        current.next = &nodes[index];
    }
}

pub fn archiveWriteWithProvider(r: *Runner, provider: u64, caps: u64, entries: Node, archive: []u8) !usize {
    var calls: [8]Node = undefined;
    var list = NodeList{ .nodes = &calls };
    list.push(paramTargetCommand(ids.write));
    list.push(scalarNode(ids.source));
    list.push(capabilityParam(caps));
    list.push(sizingModeParam(size_metadata_exact));
    list.push(commitModeParam(commit_confirmed));
    list.push(providerParam(provider));
    list.push(entries);
    _ = call(r, ids.query, list.items(), .{});
    try requireStatus(r, abi.Status.ok);
    const size = std.math.cast(usize, r.response.byte_length) orelse return error.ProviderQueryCapacity;
    if (size == 0 or size > archive.len) return error.ProviderQueryCapacity;
    list.count = 0;
    list.push(scalarNode(ids.source));
    list.push(sinkSpan(archive[0..size]));
    list.push(capabilityParam(caps));
    list.push(sizingModeParam(size_metadata_exact));
    list.push(commitModeParam(commit_confirmed));
    list.push(providerParam(provider));
    list.push(entries);
    _ = call(r, ids.write, list.items(), .{});
    try requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != size) return error.ProviderWriteLengthMismatch;
    return size;
}

pub fn archiveReadWithProvider(r: *Runner, provider: u64, archive: []const u8, ordinal: u64, output: []u8) !usize {
    var calls: [4]Node = undefined;
    var list = NodeList{ .nodes = &calls };
    list.push(archiveOrdinalParam(ordinal));
    list.push(sourceSpan(archive));
    list.push(sinkSpan(output));
    list.push(providerParam(provider));
    _ = call(r, ids.read, list.items(), .{ .ctx = true });
    try requireStatus(r, abi.Status.ok);
    return std.math.cast(usize, r.response.byte_length) orelse error.ProviderReadLength;
}

pub fn archiveRejectWithProvider(r: *Runner, provider: u64, caps: u64, entry: Node, sink: []u8, comptime with_target: bool) !void {
    var calls: [8]Node = undefined;
    var list = NodeList{ .nodes = &calls };
    if (with_target) list.push(paramTargetCommand(ids.write));
    list.push(scalarNode(ids.source));
    list.push(sinkSpan(sink));
    list.push(capabilityParam(caps));
    list.push(sizingModeParam(size_metadata_exact));
    list.push(commitModeParam(commit_confirmed));
    list.push(providerParam(provider));
    list.push(entry);
    try reject(r, ids.write, list.items(), .{}, abi.Status.unsupported, sink);
}

pub fn invoke(
    operation: Id,
    request: ?*Node,
    response: *Node,
    workspace: ?[*]u8,
    workspace_capacity: usize,
    callback: ?Callback,
    callback_context: ?*anyopaque,
    diagnostic: ?*Node,
) u32 {
    var envelope = Call.init();
    envelope.operation = operation;
    envelope.request = request;
    envelope.response = response;
    envelope.workspace = workspace;
    envelope.workspace_capacity = workspace_capacity;
    envelope.callback = callback;
    envelope.callback_context = callback_context;
    envelope.diagnostic = diagnostic;
    return abi.stdk_call(&envelope);
}

fn linkAndInvoke(
    operation: Id,
    nodes: []Node,
    response: *Node,
    workspace: ?[*]u8,
    workspace_capacity: usize,
    callback: ?Callback,
    callback_context: ?*anyopaque,
    diagnostic: ?*Node,
) u32 {
    linkNodes(nodes);
    return invoke(operation, &nodes[0], response, workspace, workspace_capacity, callback, callback_context, diagnostic);
}

pub const CallOpts = struct {
    profile: bool = true,
    ctx: bool = false,
    workspace: []u8 = &.{},
    callback: ?Callback = null,
    context: ?*anyopaque = null,
    diagnostic: ?*Node = null,
};

pub fn call(r: *Runner, operation: Id, nodes: []const Node, opts: CallOpts) u32 {
    var list: [16]Node = @splat(Node.init());
    const prefix: usize = if (opts.profile) 1 else 0;
    const suffix: usize = if (opts.ctx) 3 else 0;
    std.debug.assert(nodes.len + prefix + suffix <= list.len);
    var count: usize = 0;
    if (opts.profile) {
        list[count] = paramProfile(r.profile_id);
        count += 1;
    }
    @memcpy(list[count .. count + nodes.len], nodes);
    count += nodes.len;
    if (opts.ctx) {
        list[count] = capabilityParam(capabilitiesForOperation(r, operation));
        count += 1;
        list[count] = sizingModeParam(r.sizing);
        count += 1;
        list[count] = commitModeParam(commitModeForOperation(r, operation));
        count += 1;
    }
    const workspace = if (opts.workspace.len != 0) opts.workspace else r.workspace;
    r.status = linkAndInvoke(operation, list[0..count], &r.response, workspace.ptr, workspace.len, opts.callback, opts.context, opts.diagnostic);
    return r.status;
}

fn capabilitiesForOperation(r: *Runner, operation: Id) u64 {
    return if (abi.isIdEqual(operation, ids.query)) r.caps_query else r.caps_io;
}

fn commitModeForOperation(r: *Runner, operation: Id) u64 {
    return if (abi.isIdEqual(operation, ids.read)) r.commit_read else r.commit_write;
}

pub fn requireStatus(r: *Runner, expected: u32) !void {
    if (r.status != expected) {
        std.debug.print("Scenario \"{s}\" failed: unexpected status {d}, expected {d}.\n", .{ r.scenario_name, r.status, expected });
        return error.UnexpectedStatus;
    }
}

pub fn expect(r: *Runner, operation: Id, nodes: []const Node, opts: CallOpts, status: u32) !void {
    _ = call(r, operation, nodes, opts);
    try requireStatus(r, status);
}

pub fn reject(r: *Runner, operation: Id, nodes: []const Node, opts: CallOpts, status: u32, unchanged: []u8) !void {
    @memset(unchanged, 0xa5);
    _ = call(r, operation, nodes, opts);
    try requireStatus(r, status);
    if (!allBytesEqual(unchanged, 0xa5)) return error.OutputChanged;
}

pub fn rejectAny(r: *Runner, operation: Id, nodes: []const Node, opts: CallOpts, unchanged: []u8) !void {
    @memset(unchanged, 0xa5);
    _ = call(r, operation, nodes, opts);
    if (r.status == Status.ok or !allBytesEqual(unchanged, 0xa5)) return error.UnexpectedAcceptance;
}

pub fn spanCall(r: *Runner, operation: Id, source: []const u8, sink: []u8) !void {
    return spanProduce(r, operation, &.{ sourceSpan(source), sinkSpan(sink) });
}

pub fn spanProduce(r: *Runner, operation: Id, nodes: []const Node) !void {
    try expect(r, operation, nodes, .{ .ctx = true }, Status.ok);
    if (abi.isIdEqual(operation, ids.write)) r.encoded_len = @intCast(r.response.byte_length);
}

pub fn capacityDiagnostic(required_id: Id, available_id: Id, required: *Node, available: *Node) Node {
    required.* = scalarNode(required_id);
    available.* = scalarNode(available_id);
    var diagnostic = node(null, 0);
    diagnostic.child = required;
    required.next = available;
    return diagnostic;
}

pub const CryptoDiag = struct {
    wrong_password: Node,
    kdf_limit: Node,
    password_lifetime: Node,
    unsupported_algorithm: Node,
    diagnostic: Node,
};

pub fn xorshiftFill(buffer: []u8, seed_base: u64) void {
    var seed = seed_base;
    for (buffer) |*byte| {
        byte.* = @truncate(seed >> 56);
        seed = seed *% 0x9e3779b97f4a7c15 +% 0x70d5e2f72d5a9c0b;
    }
}

pub fn oracleFixture(
    r: *Runner,
    comptime reference_encoder: fn ([]const u8, []u8) ?usize,
    input: []const u8,
    compressed: []u8,
    output: []u8,
) !void {
    const encoded_len = reference_encoder(input, compressed) orelse return error.OracleRejectedInput;
    if (encoded_len == 0 or encoded_len >= compressed.len) return error.OracleOutputSize;
    try spanCall(r, ids.read, compressed[0..encoded_len], output);
    if (r.response.byte_length != input.len) return error.OracleDecodeLengthMismatch;
    if (!std.mem.eql(u8, output[0..input.len], input)) return error.OracleContentMismatch;
}

fn expectCapacityIds(
    required_id: Id,
    available_id: Id,
    r: *Runner,
    operation: Id,
    nodes: []const Node,
    opts: CallOpts,
    expected_required: ?u64,
    expected_available: u64,
    unchanged: []u8,
) !void {
    var required: Node = undefined;
    var available: Node = undefined;
    var diagnostic = capacityDiagnostic(required_id, available_id, &required, &available);
    @memset(unchanged, 0xa5);
    _ = call(r, operation, nodes, .{ .profile = opts.profile, .ctx = opts.ctx, .workspace = opts.workspace, .diagnostic = &diagnostic });
    try requireStatus(r, Status.insufficient_capacity);
    if (expected_required) |value| {
        if (required.value_low != value) return error.CapacityRequiredMismatch;
    } else if (required.value_low == 0) {
        return error.CapacityRequiredMissing;
    }
    if (available.value_low != expected_available) return error.CapacityAvailableMismatch;
    if (!allBytesEqual(unchanged, 0xa5)) return error.CapacityChangedOutput;
}

pub fn expectCapacity(r: *Runner, operation: Id, nodes: []const Node, opts: CallOpts, expected_required: ?u64, expected_available: u64, unchanged: []u8) !void {
    return expectCapacityIds(ids.diagnostic_required_capacity, ids.diagnostic_available_capacity, r, operation, nodes, opts, expected_required, expected_available, unchanged);
}

pub fn expectWorkspaceCapacity(r: *Runner, operation: Id, nodes: []const Node, opts: CallOpts, expected_required: ?u64, expected_available: u64, unchanged: []u8) !void {
    return expectCapacityIds(ids.workspace_required_capacity, ids.workspace_available_capacity, r, operation, nodes, opts, expected_required, expected_available, unchanged);
}

pub const SourceCursor = struct {
    data: []const u8,
    offset: usize = 0,
};

pub const SinkBudget = struct {
    accepted_total: usize = 0,
    fail_after: usize,
    last_status: u32 = Status.ok,
};

pub fn sinkFailureInit(sink_context: *SinkBudget, downstream: *Node, diagnostic: *Node) void {
    sink_context.* = .{ .fail_after = 5 };
    downstream.* = scalarNode(ids.diagnostic_downstream_status);
    diagnostic.* = node(null, 0);
    diagnostic.child = downstream;
}

pub fn expectSinkFailure(r: *Runner, sink_context: *const SinkBudget, downstream: *const Node) !void {
    try requireStatus(r, Status.io_failure);
    if (sink_context.accepted_total != 4) return error.CallbackAcceptedTotalMismatch;
    if (downstream.value_low != Status.insufficient_capacity) return error.DownstreamStatusMismatch;
}

pub const SinkBuffer = struct {
    buffer: []u8,
    offset: usize = 0,
    accept_limit: usize,
};

pub fn sourceCallback(envelope: *Call) callconv(.c) u32 {
    const source_context: *SourceCursor = @ptrCast(@alignCast(envelope.callback_context orelse return Status.unsupported));
    const response = envelope.response orelse return Status.unsupported;
    if (abi.isIdEqual(envelope.operation, catalog.callback_size)) {
        response.value_low = source_context.data.len;
        return Status.ok;
    }
    if (abi.isIdEqual(envelope.operation, catalog.callback_rewind)) {
        source_context.offset = 0;
        return Status.ok;
    }
    if (abi.isIdEqual(envelope.operation, catalog.callback_seek)) {
        source_context.offset = @intCast(envelope.request.?.value_low);
        return Status.ok;
    }
    if (abi.isIdEqual(envelope.operation, catalog.callback_read)) {
        const remaining = source_context.data.len - source_context.offset;
        const capacity: usize = @intCast(response.byte_capacity);
        const n = @min(capacity, remaining);
        if (n > 0) {
            const dst = response.bytes orelse return Status.unsupported;
            @memcpy(dst[0..n], source_context.data[source_context.offset .. source_context.offset + n]);
        }
        source_context.offset += n;
        response.byte_length = n;
        return Status.ok;
    }
    return Status.unsupported;
}

pub fn sinkCallback(envelope: *Call) callconv(.c) u32 {
    const sink_context: *SinkBudget = @ptrCast(@alignCast(envelope.callback_context orelse return Status.unsupported));
    const response = envelope.response orelse return Status.unsupported;
    if (abi.isIdEqual(envelope.operation, catalog.callback_write)) {
        var n: usize = @intCast(envelope.request.?.byte_length);
        if (n > 2) n = 2;
        const new_total = sink_context.accepted_total + n;
        if (new_total >= sink_context.fail_after) {
            sink_context.last_status = Status.insufficient_capacity;
            return sink_context.last_status;
        }
        sink_context.accepted_total = new_total;
        response.byte_length = n;
        return Status.ok;
    }
    return Status.unsupported;
}

pub fn sinkBufferCallback(envelope: *Call) callconv(.c) u32 {
    const sink_context: *SinkBuffer = @ptrCast(@alignCast(envelope.callback_context orelse return Status.unsupported));
    const response = envelope.response orelse return Status.unsupported;
    if (abi.isIdEqual(envelope.operation, catalog.callback_write)) {
        var n: usize = @intCast(envelope.request.?.byte_length);
        if (n > sink_context.accept_limit) n = sink_context.accept_limit;
        if (sink_context.offset + n > sink_context.buffer.len) n = sink_context.buffer.len - sink_context.offset;
        if (n > 0) {
            @memcpy(sink_context.buffer[sink_context.offset .. sink_context.offset + n], envelope.request.?.bytes.?[0..n]);
        }
        sink_context.offset += n;
        response.byte_length = n;
        return Status.ok;
    }
    return Status.unsupported;
}

pub fn allBytesEqual(bytes: []const u8, expected: u8) bool {
    for (bytes) |byte| {
        if (byte != expected) return false;
    }
    return true;
}

pub fn containsBytes(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    var index: usize = 0;
    while (index + needle.len <= haystack.len) : (index += 1) {
        if (std.mem.eql(u8, haystack[index .. index + needle.len], needle)) return true;
    }
    return false;
}

pub fn crc32Ieee(bytes: []const u8) u32 {
    var crc: u32 = 0xffff_ffff;
    for (bytes) |byte| {
        var shifted = crc ^ byte;
        var bit: u5 = 0;
        while (bit < 8) : (bit += 1) {
            crc = if ((shifted & 1) != 0) (shifted >> 1) ^ 0xedb8_8320 else shifted >> 1;
            shifted = crc;
        }
    }
    return ~crc;
}

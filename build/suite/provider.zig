const std = @import("std");

const components = @import("components");
const options = @import("options");

const abi = @import("abi.zig");
const corpus = @import("corpus.zig");
const harness = @import("harness.zig");
const steps = @import("steps.zig");

const Surface = abi.surface;
const Runner = harness.Runner;

var provider_input: [64 * 1024]u8 = undefined;
var provider_encoded: [80 * 1024]u8 = undefined;
var provider_reference: [80 * 1024]u8 = undefined;
var provider_output: [64 * 1024]u8 = undefined;

fn readWithProvider(r: *Runner, profile_id: harness.Id, provider: ?u64, extra_read: []const steps.Option, encoded: []const u8) !void {
    r.profile_id = profile_id;
    const plan_provider: ?u32 = if (provider) |value| @intCast(value) else null;
    _ = steps.read(r, .{ .profile = profile_id, .extra = extra_read, .provider = plan_provider }, encoded, &provider_output);
    if (r.status != abi.Status.ok) {
        std.debug.print("provider roundtrip read failed: status {d} provider {?d}.\n", .{ r.status, provider });
        return error.ProviderRoundtripReadFailed;
    }
    if (r.response.byte_length != provider_input.len) return error.ProviderRoundtripLengthMismatch;
    if (!std.mem.eql(u8, provider_output[0..provider_input.len], &provider_input)) return error.ProviderRoundtripContentMismatch;
}

fn roundtripWithProvider(r: *Runner, profile_id: harness.Id, provider: ?u64, extra_write: []const steps.Option, extra_read: []const steps.Option, encoded: []u8) !void {
    r.profile_id = profile_id;
    corpus.fillTiled(r.corpus_index, &provider_input);
    const plan_provider: ?u32 = if (provider) |value| @intCast(value) else null;
    _ = steps.write(r, .{ .profile = profile_id, .extra = extra_write, .provider = plan_provider }, &provider_input, encoded);
    try harness.requireStatus(r, abi.Status.ok);
    r.encoded_len = @intCast(r.response.byte_length);
    try readWithProvider(r, profile_id, provider, extra_read, encoded[0..r.encoded_len]);
}

fn providersAgree(r: *Runner, profile_id: harness.Id, extra_write: []const steps.Option, extra_read: []const steps.Option, identical_bytes: bool) anyerror!void {
    if (!harness.offprem_servable) return;
    try roundtripWithProvider(r, profile_id, null, extra_write, extra_read, &provider_encoded);
    const reference_len = r.encoded_len;
    @memcpy(provider_reference[0..reference_len], provider_encoded[0..reference_len]);
    try roundtripWithProvider(r, profile_id, 1, extra_write, extra_read, &provider_encoded);
    if (identical_bytes) {
        if (r.encoded_len != reference_len) return error.ProviderWriteLengthMismatch;
        if (!std.mem.eql(u8, provider_encoded[0..r.encoded_len], provider_reference[0..reference_len])) return error.ProviderWriteContentMismatch;
        return;
    }
    try readWithProvider(r, profile_id, 1, extra_read, provider_reference[0..reference_len]);
    try readWithProvider(r, profile_id, null, extra_read, provider_encoded[0..r.encoded_len]);
}

pub fn runGzipProvider(r: *Runner) anyerror!void {
    try providersAgree(r, harness.ids.gzip, &.{}, &.{}, true);
}

pub fn runZstdProvider(r: *Runner) anyerror!void {
    const window = [_]steps.Option{steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 1 << 22)};
    try providersAgree(r, harness.ids.zstd, &window, &window, true);
}

pub fn runXzSha256Provider(r: *Runner) anyerror!void {
    const write_params = [_]steps.Option{
        steps.scalarOption(harness.param_family_xz, 4, 4096),
        steps.scalarOption(harness.param_family_xz, harness.xz_check, 0x0A),
    };
    const read_params = [_]steps.Option{steps.scalarOption(harness.param_family_xz, 4, 4096)};
    try providersAgree(r, harness.ids.xz, &write_params, &read_params, true);
}

pub fn runBzip2Provider(r: *Runner) anyerror!void {
    try providersAgree(r, harness.ids.bzip2, &.{}, &.{}, true);
}

pub fn runLz4Provider(r: *Runner) anyerror!void {
    try providersAgree(r, harness.ids.lz4, &.{}, &.{}, false);
}

pub fn runUnsupportedProvider(r: *Runner) anyerror!void {
    if (harness.both_servable) return;
    const unserved: u32 = if (comptime options.primitives_impl == .onprem) 1 else 0;
    r.profile_id = harness.ids.gzip;
    corpus.fillTiled(r.corpus_index, &provider_input);
    _ = steps.read(r, .{ .provider = unserved }, &provider_input, &provider_output);
    try harness.requireStatus(r, abi.Status.unsupported);
}

pub fn runInvalidProviderValue(r: *Runner) anyerror!void {
    r.profile_id = harness.ids.gzip;
    corpus.fillTiled(r.corpus_index, &provider_input);
    _ = steps.read(r, .{ .provider = 4 }, &provider_input, &provider_output);
    try harness.requireStatus(r, abi.Status.invalid_call);
}

fn unavailableProvider(r: *Runner, wire: u64) anyerror!void {
    r.profile_id = harness.ids.gzip;
    corpus.fillTiled(r.corpus_index, &provider_input);
    _ = steps.read(r, .{ .provider = @intCast(wire) }, &provider_input, &provider_output);
    try harness.requireStatus(r, abi.Status.unsupported);
}

pub fn runVendorProviderUnavailable(r: *Runner) anyerror!void {
    if (comptime options.leaf_impl == .vendor or options.leaf_impl == .mergeable) {
        if (comptime options.crc32_impl == .vendor or options.crc32_impl == .mergeable) {
            try roundtripWithProvider(r, harness.ids.gzip, 2, &.{}, &.{}, &provider_encoded);
        }
        try roundtripWithProvider(r, harness.ids.deflate, 2, &.{}, &.{}, &provider_encoded);
        try roundtripWithProvider(r, harness.ids.bzip2, 2, &.{}, &.{}, &provider_encoded);
        try roundtripWithProvider(r, harness.ids.lz4, 2, &.{}, &.{}, &provider_encoded);
        const window = [_]steps.Option{steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 1 << 22)};
        try roundtripWithProvider(r, harness.ids.zstd, 2, &window, &window, &provider_encoded);
        const dictionary = [_]steps.Option{steps.scalarOption(harness.param_family_lzma, harness.lzma_dictionary, 4096)};
        try roundtripWithProvider(r, harness.ids.lzma, 2, &dictionary, &dictionary, &provider_encoded);
        return;
    }
    try unavailableProvider(r, 2);
}

fn systemProfileUnsupported(r: *Runner, profile_id: harness.Id, extra_write: []const steps.Option, extra_read: []const steps.Option) anyerror!void {
    r.profile_id = profile_id;
    corpus.fillTiled(r.corpus_index, &provider_input);
    _ = steps.write(r, .{ .profile = profile_id, .extra = extra_write, .provider = 3 }, &provider_input, &provider_encoded);
    if (r.status == abi.Status.unsupported) return;
    _ = steps.read(r, .{ .profile = profile_id, .extra = extra_read, .provider = 3 }, &provider_input, &provider_output);
    try harness.requireStatus(r, abi.Status.unsupported);
}

pub fn runSystemProviderUnavailable(r: *Runner) anyerror!void {
    if (harness.system_gzip_servable) {
        try roundtripWithProvider(r, harness.ids.gzip, 3, &.{}, &.{}, &provider_encoded);
    } else {
        try unavailableProvider(r, 3);
    }
    if (harness.system_bzip2_servable) {
        try roundtripWithProvider(r, harness.ids.bzip2, 3, &.{}, &.{}, &provider_encoded);
    }
    const dictionary = [_]steps.Option{steps.scalarOption(harness.param_family_lzma, harness.lzma_dictionary, 4096)};
    if (harness.system_liblzma_servable) {
        try roundtripWithProvider(r, harness.ids.lzma, 3, &dictionary, &dictionary, &provider_encoded);
        try roundtripWithProvider(r, harness.ids.lzma2, 3, &dictionary, &dictionary, &provider_encoded);
    } else {
        try systemProfileUnsupported(r, harness.ids.lzma, &dictionary, &dictionary);
    }
    const window = [_]steps.Option{steps.scalarOption(harness.param_family_zstd, harness.zstd_window, 1 << 22)};
    if (harness.system_zstd_servable) {
        try roundtripWithProvider(r, harness.ids.zstd, 3, &window, &window, &provider_encoded);
    } else {
        try systemProfileUnsupported(r, harness.ids.zstd, &window, &window);
    }
    if (harness.system_lz4_servable) {
        try roundtripWithProvider(r, harness.ids.lz4, 3, &.{}, &.{}, &provider_encoded);
    } else {
        try systemProfileUnsupported(r, harness.ids.lz4, &.{}, &.{});
    }
}

const PolicyExpectation = struct {
    name: []const u8,
    target: components.ProviderTarget = .none,
    capability: components.ProviderCapability = .none,
};

const external_policies = [_]PolicyExpectation{
    .{ .name = "adler32", .target = .zlib, .capability = .adler32 },
    .{ .name = "crc32", .target = .zlib, .capability = .crc32 },
    .{ .name = "deflate", .target = .zlib },
    .{ .name = "gzip", .target = .zlib },
    .{ .name = "zlib", .target = .zlib },
    .{ .name = "bzip2", .target = .bzip2 },
    .{ .name = "lzma", .target = .liblzma },
    .{ .name = "lzma2", .target = .liblzma },
    .{ .name = "zstd", .target = .zstd },
    .{ .name = "lz4", .target = .lz4 },
    .{ .name = "zip", .target = .libzip },
    .{ .name = "sevenzip", .target = .libarchive },
    .{ .name = "squashfs" },
    .{ .name = "sha1", .target = .openssl, .capability = .sha1 },
    .{ .name = "sha256", .target = .openssl, .capability = .sha256 },
    .{ .name = "hmac_sha1", .target = .openssl, .capability = .hmac },
    .{ .name = "hmac_sha256", .target = .openssl, .capability = .hmac },
    .{ .name = "pbkdf2", .target = .openssl, .capability = .pbkdf2 },
    .{ .name = "aes", .target = .openssl, .capability = .aes },
    .{ .name = "xxh32" },
    .{ .name = "xxh64" },
};

const onprem_only_profiles = [_][]const u8{
    "age", "apfs", "bcj", "bcj2", "brotli", "cpio",  "delta", "dwarfs", "iso", "lzo",
    "pkg", "ppmd", "wim", "xar",  "xip",    "zdict",
};

const internal_profiles = [_][]const u8{
    "crypto", "lzma-file", "rar", "tar", "test_echo", "test_read", "xz", "zstd-seekable",
};

fn policyExpectation(name: []const u8) ?PolicyExpectation {
    for (external_policies) |row| {
        if (std.mem.eql(u8, row.name, name)) return row;
    }
    return null;
}

fn listed(names: []const []const u8, name: []const u8) bool {
    for (names) |entry| {
        if (std.mem.eql(u8, entry, name)) return true;
    }
    return false;
}

pub fn runProviderPolicy(r: *Runner) anyerror!void {
    _ = r;
    var classified: usize = 0;
    for (components.descriptors) |descriptor| {
        if (policyExpectation(descriptor.name)) |expected| {
            const policy = components.providerPolicy(descriptor.name) orelse return error.MissingProviderPolicy;
            if (policy.onprem_only or policy.target != expected.target or policy.capability != expected.capability) {
                std.debug.print("provider policy mismatch for external row {s}.\n", .{descriptor.name});
                return error.ProviderPolicyMismatch;
            }
        } else if (listed(&onprem_only_profiles, descriptor.name)) {
            const policy = components.providerPolicy(descriptor.name) orelse return error.MissingProviderPolicy;
            if (!policy.onprem_only or policy.target != .none or policy.capability != .none) {
                std.debug.print("provider policy mismatch for onprem-only row {s}.\n", .{descriptor.name});
                return error.ProviderPolicyMismatch;
            }
        } else if (listed(&internal_profiles, descriptor.name)) {
            if (components.providerPolicy(descriptor.name) != null) return error.UnexpectedProviderPolicy;
        } else {
            std.debug.print("provider policy: unclassified registry row {s}.\n", .{descriptor.name});
            return error.UnclassifiedRegistryRow;
        }
        classified += 1;
    }
    if (classified != components.descriptors.len) return error.ProviderPolicyRowCount;
    if (classified != external_policies.len + onprem_only_profiles.len + internal_profiles.len) return error.ProviderPolicyClassificationCount;
}

fn expectProviderRejected(r: *Runner, profile_id: harness.Id, provider: u32) !void {
    r.profile_id = profile_id;
    corpus.fillTiled(r.corpus_index, &provider_input);
    _ = steps.read(r, .{ .profile = profile_id, .provider = provider }, &provider_input, &provider_output);
    try harness.requireStatus(r, abi.Status.unsupported);
}

pub fn runOnpremOnlyProviderRejected(r: *Runner) anyerror!void {
    const pkg_id = harness.ids.pkg;
    for ([_]u32{ 1, 2, 3 }) |provider| {
        try expectProviderRejected(r, pkg_id, provider);
        try expectProviderRejected(r, harness.ids.ppmd, provider);
        try expectProviderRejected(r, harness.ids.zdict, provider);
    }
}

extern fn stdk_probe(plan: ?*align(1) const Surface.Plan, out: ?*align(1) Surface.Resolution, fault: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;
extern fn stdk_open(
    plan: ?*align(1) const Surface.Plan,
    storage: ?*anyopaque,
    storage_len: u64,
    alloc: ?*align(1) const Surface.Allocator,
    out: ?*align(1) ?*Surface.Handle,
    fault: ?*align(1) Surface.Fault,
) callconv(.c) Surface.Status;
extern fn stdk_advance(handle: ?*align(1) Surface.Handle, op: Surface.Op, out: ?*align(1) Surface.Progress) callconv(.c) Surface.Status;
extern fn stdk_control(handle: ?*align(1) Surface.Handle, op: Surface.Op) callconv(.c) Surface.Status;
extern fn stdk_foreign(op: Surface.Op, frame: ?*align(1) Surface.Frame, fault: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;

fn machineEmptyRead(_: ?*anyopaque, _: ?*anyopaque, _: u64, length: *u64, state: *Surface.State, fault: *Surface.Fault) callconv(.c) Surface.Status {
    fault.* = std.mem.zeroes(Surface.Fault);
    length.* = 0;
    state.* = Surface.state.end;
    return Surface.status.ok;
}

fn machineAcceptWrite(_: ?*anyopaque, _: ?*const anyopaque, length: u64, written: *u64, fault: *Surface.Fault) callconv(.c) Surface.Status {
    fault.* = std.mem.zeroes(Surface.Fault);
    written.* = length;
    return Surface.status.ok;
}

fn machinePlan(provider: u32, source: *const Surface.Stream, sink: *const Surface.Stream) Surface.Plan {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Plan), .kind = Surface.kind.plan },
        .family = Surface.family.transform,
        .verb = Surface.verb.decode,
        .format = 0,
        .provider = provider,
        .flags = 0,
        .options = null,
        .options_size = 0,
        .source = source,
        .sink = sink,
        .manifest = null,
        .manifest_count = 0,
        .prefix = null,
        .prefix_len = 0,
        .limits = .{
            .header = .{ .structure_size = @sizeOf(Surface.Limits), .kind = Surface.kind.limits },
            .encoded = 0,
            .decoded = 0,
            .work = 0,
            .entries = 0,
            .step = 0,
        },
        .reserved = null,
        .reserved_size = 0,
    };
}

fn machineStreams() struct { source: Surface.Stream, sink: Surface.Stream } {
    return .{
        .source = .{
            .header = .{ .structure_size = @sizeOf(Surface.Stream), .kind = Surface.kind.stream },
            .flags = Surface.stream_flags.read,
            .userdata = null,
            .read = machineEmptyRead,
            .write = null,
            .seek = null,
            .size = null,
            .commit = null,
        },
        .sink = .{
            .header = .{ .structure_size = @sizeOf(Surface.Stream), .kind = Surface.kind.stream },
            .flags = Surface.stream_flags.write,
            .userdata = null,
            .read = null,
            .write = machineAcceptWrite,
            .seek = null,
            .size = null,
            .commit = null,
        },
    };
}

fn machineProbe(provider: u32) ?u64 {
    var streams = machineStreams();
    const plan = machinePlan(provider, &streams.source, &streams.sink);
    var resolution = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_probe(&plan, &resolution, &fault) != Surface.status.ok) return null;
    if (resolution.storage_size == 0) return null;
    return resolution.storage_size;
}

var session_storage: [512 * 1024]u8 align(16) = undefined;

pub fn runProviderPartialOpenClose(r: *Runner) anyerror!void {
    _ = r;
    var served: ?u32 = null;
    for ([_]u32{ 0, 1, 2, 3 }) |candidate| {
        if (machineProbe(candidate) != null) {
            served = candidate;
            break;
        }
    }
    const provider = served orelse return error.NoServedSessionProvider;
    const required = machineProbe(provider) orelse return error.NoServedSessionProvider;
    if (required == 0 or required > session_storage.len) return error.SessionStorageBound;
    const storage: [*]u8 = session_storage[0..].ptr;

    {
        var streams = machineStreams();
        const plan = machinePlan(provider, &streams.source, &streams.sink);
        var handle: ?*Surface.Handle = null;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_open(&plan, storage, required, null, &handle, &fault) != Surface.status.ok) return error.CloseOnceCreate;
        if (handle == null) return error.CloseOnceCreate;
        if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.CloseOnceDestroy;
        if (stdk_control(handle, Surface.op.close) == Surface.status.ok) return error.CloseOnceDoubleDestroy;
    }

    @memset(session_storage[0..@intCast(required)], 0xa5);
    {
        var streams = machineStreams();
        const plan = machinePlan(provider, &streams.source, &streams.sink);
        var handle: ?*Surface.Handle = null;
        var fault = std.mem.zeroes(Surface.Fault);
        if (stdk_open(&plan, storage, required - 1, null, &handle, &fault) != Surface.status.fail) return error.PartialOpenStatus;
        if (handle != null or fault.cause != Surface.cause.capacity) return error.PartialOpenCause;
        if (fault.required != required or fault.available != required - 1) return error.PartialOpenRequirement;
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.PartialOpenStep;
        if (stdk_control(handle, Surface.op.close) == Surface.status.ok) return error.PartialOpenDestroy;
        if (stdk_control(handle, Surface.op.close) == Surface.status.ok) return error.PartialOpenDoubleDestroy;
    }
}

const module_impls = .{
    options.primitives_impl, options.leaf_impl,       options.grammar_impl,
    options.sha256_impl,     options.sha1_impl,       options.hmac_impl,
    options.pbkdf2_impl,     options.adler32_impl,    options.xxh32_impl,
    options.xxh64_impl,      options.aes_impl,        options.crc32_impl,
    options.crc64xz_impl,    options.bzip2crc32_impl,
};

const foreign_linked = blk: {
    for (module_impls) |impl| {
        if (impl == .vendor or impl == .mergeable or impl == .system) break :blk true;
    }
    break :blk false;
};

const ForeignProvider = struct {
    provider: u32,
    library: u32 = 1,
};

fn suiteStatusForCause(cause: Surface.Cause) u32 {
    return switch (cause) {
        Surface.cause.none => abi.Status.ok,
        Surface.cause.call => abi.Status.invalid_call,
        Surface.cause.unsupported => abi.Status.unsupported,
        Surface.cause.capacity => abi.Status.insufficient_capacity,
        Surface.cause.data => abi.Status.invalid_data,
        Surface.cause.integrity => abi.Status.integrity_failure,
        Surface.cause.io => abi.Status.io_failure,
        Surface.cause.resource => abi.Status.resource_limit,
        else => abi.Status.internal_failure,
    };
}

fn foreignProvider() ?ForeignProvider {
    var output: [16]u8 = @splat(0);
    var diagnostic: [128]u8 = @splat(0);
    var frame = Surface.Frame{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = 0,
        .function = 0,
        .arguments = null,
        .arguments_size = 0,
        .output = &output,
        .output_size = output.len,
        .diagnostic = &diagnostic,
        .diagnostic_size = diagnostic.len,
        .workspace = null,
        .workspace_size = 0,
        .callback = null,
        .callback_context = null,
    };
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_foreign(Surface.op.version, &frame, &fault) != Surface.status.ok) return null;
    if (frame.output_size != 16) return null;
    const provider_mask = std.mem.readInt(u32, output[8..12], .little);
    if ((provider_mask & (@as(u32, 1) << 2)) != 0) return .{ .provider = 2 };
    if ((provider_mask & (@as(u32, 1) << 3)) != 0) return .{ .provider = 3 };
    return null;
}

fn foreignFunctionId(provider: u32, library: u32, name: []const u8) !u32 {
    _ = provider;
    var section: [65536]u8 = undefined;
    var diagnostic: [128]u8 = undefined;
    var frame = Surface.Frame{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = library,
        .function = 1,
        .arguments = null,
        .arguments_size = 0,
        .output = &section,
        .output_size = section.len,
        .diagnostic = &diagnostic,
        .diagnostic_size = diagnostic.len,
        .workspace = null,
        .workspace_size = 0,
        .callback = null,
        .callback_context = null,
    };
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_foreign(Surface.op.query, &frame, &fault) != Surface.status.ok) return error.ForeignFunctionQuery;
    const section_length = frame.output_size;
    if (section_length == 0 or section_length > section.len) return error.ForeignFunctionQueryLength;
    const json = section[0..@intCast(section_length)];
    var needle_buffer: [128]u8 = undefined;
    const needle = std.mem.print(&needle_buffer, "\"name\":\"{s}\"", .{name}) catch return error.ForeignFunctionMissing;
    const name_at = std.mem.find(u8, json, needle) orelse return error.ForeignFunctionMissing;
    const key = "\"id\":";
    var scan: usize = 0;
    var value_at: ?usize = null;
    while (std.mem.findPos(u8, json[0..name_at], scan, key)) |at| {
        value_at = at + key.len;
        scan = at + key.len;
    }
    const start = value_at orelse return error.ForeignFunctionMissing;
    var end = start;
    while (end < name_at and json[end] >= '0' and json[end] <= '9') end += 1;
    if (end == start) return error.ForeignFunctionMissing;
    return std.fmt.parseInt(u32, json[start..end], 10) catch error.ForeignFunctionMissing;
}

const ForeignOutcome = struct {
    status: u32,
    output_length: u64 = 0,
    output_required: u64 = 0,
    diagnostic_length: u64 = 0,
    diagnostic: [128]u8 = undefined,
};

fn foreignCall(provider: u32, library: u32, function: u32, arguments: []const u8, output: []u8, workspace: []u8) ForeignOutcome {
    _ = provider;
    var outcome: ForeignOutcome = .{ .status = 0 };
    var frame = Surface.Frame{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = library,
        .function = function,
        .arguments = if (arguments.len == 0) null else arguments.ptr,
        .arguments_size = @intCast(arguments.len),
        .output = if (output.len == 0) null else output.ptr,
        .output_size = @intCast(output.len),
        .diagnostic = &outcome.diagnostic,
        .diagnostic_size = outcome.diagnostic.len,
        .workspace = if (workspace.len == 0) null else workspace.ptr,
        .workspace_size = @intCast(workspace.len),
        .callback = null,
        .callback_context = null,
    };
    var fault = std.mem.zeroes(Surface.Fault);
    const status = stdk_foreign(Surface.op.call, &frame, &fault);
    outcome.status = if (status == Surface.status.ok) abi.Status.ok else suiteStatusForCause(fault.cause);
    outcome.output_length = frame.output_size;
    outcome.output_required = fault.required;
    outcome.diagnostic_length = frame.diagnostic_size;
    return outcome;
}

const ForeignFrame = struct {
    data: [512]u8 = undefined,
    len: usize = 0,

    fn putU32(self: *ForeignFrame, value: u32) void {
        std.mem.writeInt(u32, self.data[self.len..][0..4], value, .little);
        self.len += 4;
    }

    fn putU64(self: *ForeignFrame, value: u64) void {
        std.mem.writeInt(u64, self.data[self.len..][0..8], value, .little);
        self.len += 8;
    }

    fn raw(self: *ForeignFrame, value: []const u8) void {
        @memcpy(self.data[self.len..][0..value.len], value);
        self.len += value.len;
    }

    fn argument(self: *ForeignFrame, parameter: u32, kind: u32, body: []const u8) void {
        self.putU32(1);
        self.putU32(@intCast(8 + body.len));
        self.putU32(parameter);
        self.putU32(kind);
        self.raw(body);
        while (self.len % 4 != 0) {
            self.data[self.len] = 0;
            self.len += 1;
        }
    }

    fn scalar(self: *ForeignFrame, parameter: u32, value: u64) void {
        var body: [8]u8 = undefined;
        std.mem.writeInt(u64, &body, value, .little);
        self.argument(parameter, 0, &body);
    }

    fn handle(self: *ForeignFrame, parameter: u32, address: usize) void {
        var body: [8]u8 = undefined;
        std.mem.writeInt(u64, &body, @intCast(address), .little);
        self.argument(parameter, 5, &body);
    }

    fn bytes(self: *ForeignFrame, parameter: u32, value: []const u8) void {
        var body: [264]u8 = undefined;
        std.mem.writeInt(u64, body[0..8], @intCast(value.len), .little);
        @memcpy(body[8..][0..value.len], value);
        self.argument(parameter, 1, body[0 .. 8 + value.len]);
    }
};

pub fn runForeignNullHandle(r: *Runner) anyerror!void {
    _ = r;
    const active = foreignProvider() orelse return error.ForeignProviderMissing;
    const deflate_end = try foreignFunctionId(active.provider, active.library, "deflateEnd");
    var output: [256]u8 = undefined;
    var workspace: [1024]u8 align(16) = @splat(0);
    var frame = ForeignFrame{};
    frame.handle(0, 0);
    const outcome = foreignCall(active.provider, active.library, deflate_end, frame.data[0..frame.len], output[0..], workspace[0..]);
    if (outcome.status != abi.Status.invalid_call) return error.ForeignNullHandleStatus;
    if (outcome.diagnostic_length == 0) return error.ForeignNullHandleDiagnostic;
}

pub fn runForeignConstArgument(r: *Runner) anyerror!void {
    _ = r;
    const active = foreignProvider() orelse return error.ForeignProviderMissing;
    const compress = try foreignFunctionId(active.provider, active.library, "compress");
    var output: [256]u8 = undefined;
    var workspace: [1024]u8 align(16) = @splat(0);
    var dest_len: c_ulong = 256;
    const source = "the foreign argument frame is read-only";
    var payload: [128]u8 = @splat(0xaa);
    var frame = ForeignFrame{};
    frame.bytes(0, payload[0..]);
    frame.handle(1, @intFromPtr(&dest_len));
    frame.bytes(2, source);
    frame.scalar(3, source.len);
    var saved: [512]u8 = undefined;
    @memcpy(saved[0..frame.len], frame.data[0..frame.len]);
    const outcome = foreignCall(active.provider, active.library, compress, frame.data[0..frame.len], output[0..], workspace[0..]);
    if (outcome.status != abi.Status.invalid_call) return error.ForeignConstArgumentStatus;
    if (outcome.diagnostic_length == 0) return error.ForeignConstArgumentDiagnostic;
    if (!std.mem.eql(u8, saved[0..frame.len], frame.data[0..frame.len])) return error.ForeignConstArgumentWritten;
}

pub const scenarios = harness.scenarios("provider", &.{
    .{ .label = "gzip providers agree", .run = runGzipProvider, .workspace_size = 65536 + 4096, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
    .{ .label = "zstd providers agree", .run = runZstdProvider, .workspace_size = 32 * 1024 * 1024, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
    .{ .label = "xz sha256 providers agree", .run = runXzSha256Provider, .workspace_size = 8 * 1024 * 1024, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 16384 },
    .{ .label = "bzip2 providers agree", .run = runBzip2Provider, .workspace_size = 32 * 1024 * 1024, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
    .{ .label = "lz4 providers agree", .run = runLz4Provider, .workspace_size = 8 * 1024 * 1024, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
    .{ .label = "unserved provider rejected", .run = runUnsupportedProvider, .workspace_size = 65536 + 4096, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
    .{ .label = "invalid provider value", .run = runInvalidProviderValue, .workspace_size = 65536 + 4096, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
}, &provider_singles);

const provider_singles = blk: {
    const base = [_]harness.Single{
        .{ .name = "vendor provider unavailable", .suite = "provider", .run = runVendorProviderUnavailable, .workspace_size = 65536 + 4096, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
        .{ .name = "system provider unavailable", .suite = "provider", .run = runSystemProviderUnavailable, .workspace_size = 32 * 1024 * 1024, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
        .{ .name = "provider policy matches served modules", .suite = "provider", .run = runProviderPolicy, .workspace_size = 65536 + 4096, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
        .{ .name = "onprem-only policy rejects external providers", .suite = "provider", .run = runOnpremOnlyProviderRejected, .workspace_size = 65536 + 4096, .output_size = 64 * 1024, .encoded_size = 64 * 1024 + 4096 },
        .{ .name = "provider session partial open closes once", .suite = "provider", .run = runProviderPartialOpenClose, .workspace_size = 1024, .output_size = 256, .encoded_size = 64 },
    };
    const foreign = [_]harness.Single{
        .{ .name = "foreign null handle rejected", .suite = "provider", .run = runForeignNullHandle, .workspace_size = 1024, .output_size = 256, .encoded_size = 64 },
        .{ .name = "foreign const argument rejected", .suite = "provider", .run = runForeignConstArgument, .workspace_size = 1024, .output_size = 256, .encoded_size = 64 },
    };
    const count = base.len + (if (foreign_linked) foreign.len else 0);
    var list: [count]harness.Single = undefined;
    for (base, 0..) |entry, index| list[index] = entry;
    if (foreign_linked) {
        for (foreign, 0..) |entry, index| list[base.len + index] = entry;
    }
    break :blk list;
};

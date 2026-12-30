const std = @import("std");

const abi = @import("abi.zig");
const harness = @import("harness.zig");
const steps = @import("steps.zig");
const typed = @import("typed.zig");

const Surface = abi.surface;
const Runner = harness.Runner;

const zstd_window = 1 << 20;
const zstd_block_max = 1 << 17;
const zstd_failed_len = zstd_window + zstd_block_max;
const zstd_failed_sink_len = zstd_failed_len + zstd_block_max;

var zstd_failed_input: [zstd_failed_len]u8 = undefined;
var zstd_failed_sink: [zstd_failed_sink_len]u8 = undefined;

fn zstdFailedParams(_: *Runner, out: *[steps.max_extra]steps.Option) usize {
    out[0] = steps.scalarOption(harness.param_family_zstd, harness.zstd_window, zstd_window);
    out[1] = steps.scalarOption(harness.param_family_zstd, harness.zstd_hash_bits, 17);
    return 2;
}

fn runZstdFailedDecode(r: *Runner) anyerror!void {
    if (harness.leafOffpremSkip(r, "the offprem zstd implementation skips frame-checksum verification.")) return;
    r.profile_id = harness.ids.zstd;
    harness.xorshiftFill(&zstd_failed_input, 0x8f3c2a19d7b64e05);
    _ = steps.write(r, .{ .params = &zstdFailedParams }, &zstd_failed_input, r.encoded);
    try harness.requireStatus(r, abi.Status.ok);
    const encoded_len: usize = @intCast(r.response.byte_length);
    if (encoded_len < 8 or encoded_len > r.encoded.len) return error.FailedDecodeFrameShape;
    r.encoded[encoded_len - 1] ^= 0xff;

    @memset(&zstd_failed_sink, 0xa5);
    _ = steps.read(r, .{ .params = &zstdFailedParams }, r.encoded[0..encoded_len], &zstd_failed_sink);
    try harness.requireStatus(r, abi.Status.integrity_failure);
    if (!harness.allBytesEqual(zstd_failed_sink[0..zstd_failed_len], 0)) return error.FailedDecodeNotCleared;
    if (!harness.allBytesEqual(zstd_failed_sink[zstd_failed_len..], 0xa5)) return error.FailedDecodeClearedBeyondDeclared;
}

fn runEmptySizedCallback(r: *Runner) anyerror!void {
    r.profile_id = harness.ids.gzip;
    var encoded: [64]u8 = @splat(0xa5);
    _ = steps.write(r, .{}, &.{}, &encoded);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length == 0) return error.EmptySizedSourceLength;
    var output: [16]u8 = @splat(0xa5);
    _ = steps.read(r, .{}, encoded[0..r.response.byte_length], &output);
    try harness.requireStatus(r, abi.Status.ok);
    if (r.response.byte_length != 0) return error.EmptySizedSourceLength;
    if (!harness.allBytesEqual(&output, 0xa5)) return error.EmptySizedSourceChangedOutput;
}

fn runEmptySizedArchive(r: *Runner) anyerror!void {
    if (harness.grammarOffpremSkip(r, "the offprem tar implementation accepts an empty archive as zero entries.")) return;
    r.profile_id = harness.ids.tar;
    var source = typed.Source.span(&.{});
    var sink = typed.Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var plan = typed.profilePlan(harness.ids.tar, typed.verb.read, &source_stream, &sink_stream, .{}).?;
    var session = typed.Session.init(&plan);
    var status_value = session.probe();
    var storage: ?[]u8 = null;
    defer if (storage) |slice| r.gpa.free(slice);
    if (status_value == typed.Status.ok) {
        var storage_len: usize = std.math.cast(usize, session.resolution.storage_size) orelse return error.EmptySizedArchiveStorage;
        var attempts: usize = 0;
        while (attempts < 64) : (attempts += 1) {
            if (storage) |slice| {
                r.gpa.free(slice);
                storage = null;
            }
            storage = r.gpa.alloc(u8, storage_len) catch return error.EmptySizedArchiveStorage;
            source.reset();
            status_value = session.open(storage.?);
            if (status_value != typed.Status.insufficient_capacity) break;
            const required = std.math.cast(usize, session.fault.required) orelse 0;
            if (session.fault.cause != typed.cause.capacity or required <= storage_len) break;
            storage_len = required;
        }
    }
    if (status_value == typed.Status.ok) {
        var meta = typed.emptyMetadata();
        status_value = session.entry(typed.op.count, &meta);
        _ = session.close();
    }
    r.status = status_value;
    r.fault = if (status_value == typed.Status.ok) typed.emptyFault() else session.fault;
    r.resolution = session.resolution;
    r.response.byte_length = 0;
    try harness.requireStatus(r, abi.Status.invalid_data);
    if (r.response.byte_length != 0) return error.EmptySizedArchiveLength;
}

fn runAbiSurface(r: *Runner) anyerror!void {
    _ = r;
    const s = abi.surface;
    if (s.status.ok != 0 or s.status.fail != 1) return error.AbiStatusVocabulary;
    if (s.cause.none != 0 or s.cause.cancelled != 10) return error.AbiCauseVocabulary;
    if (s.state.more != 0 or s.state.end != 1 or s.state.pending != 2) return error.AbiStateVocabulary;
    if (s.op.step != 1 or s.op.call != 11 or s.op_reserved != 12) return error.AbiOpVocabulary;
    if (s.family.transform != 0 or s.family.archive != 1 or s.family.volume != 2) return error.AbiFamilyVocabulary;
    if (s.family.primitive != 3 or s.family.protocol != 4) return error.AbiReservedFamilyVocabulary;
    if (s.verb.none != 0 or s.verb.encode != 1 or s.verb.decode != 2 or s.verb.read != 4 or s.verb.write != 8) return error.AbiVerbVocabulary;
    if (s.provider.onprem != 0 or s.provider.offprem != 1 or s.provider.vendor != 2 or s.provider.system != 3) return error.AbiProviderVocabulary;
    if (s.plan_flags.bounded != 1 or s.plan_flags.replay != 2) return error.AbiPlanFlagVocabulary;
    if (s.stream_flags.read != 1 or s.stream_flags.write != 2 or s.stream_flags.seek != 4 or s.stream_flags.size != 8 or s.stream_flags.rewind != 16 or s.stream_flags.commit != 32) return error.AbiStreamFlagVocabulary;
    if (s.kind.stream != 1 or s.kind.allocator != 2 or s.kind.plan != 3 or s.kind.limits != 12) return error.AbiKindVocabulary;
    if (s.metadata_flags.name != 1 or s.metadata_flags.link != 2 or s.metadata_flags.size != 4 or s.metadata_flags.mtime != 8 or s.metadata_flags.mode != 16 or s.metadata_flags.uid != 32 or s.metadata_flags.gid != 64 or s.metadata_flags.type != 128) return error.AbiMetadataVocabulary;
    if (s.metadata_flags.method != 256 or s.metadata_flags.encrypted != 512 or s.metadata_flags.encoding != 1024) return error.AbiMetadataVocabulary;
    if (s.compression_method.store != 0 or s.compression_method.deflate != 8 or s.compression_method.lzma2 != 256 or s.compression_method.rar != 259 or s.compression_method.lzms != 262) return error.AbiMethodVocabulary;
    if (s.name_encoding.utf8 != 0 or s.name_encoding.cp437 != 1 or s.name_encoding.bytes != 2) return error.AbiEncodingVocabulary;
    if (s.abi_version != 1 or s.catalog_version != 1) return error.AbiVersionVocabulary;
    if (@hasDecl(s, "Primitive") or @hasDecl(s, "Protocol") or @hasDecl(s, "Event") or @hasDecl(s, "Action")) return error.AbiReservedTypePresent;
    if (@sizeOf(usize) == 8) {
        if (@sizeOf(s.Header) != 8) return error.AbiHeaderLayout;
        if (@sizeOf(s.Stream) != 64) return error.AbiStreamLayout;
        if (@sizeOf(s.Allocator) != 32) return error.AbiAllocatorLayout;
        if (@sizeOf(s.Limits) != 48) return error.AbiLimitsLayout;
        if (@sizeOf(s.Plan) != 160) return error.AbiPlanLayout;
        if (@sizeOf(s.Resolution) != 48) return error.AbiResolutionLayout;
        if (@sizeOf(s.Progress) != 40) return error.AbiProgressLayout;
        if (@sizeOf(s.Fault) != 48) return error.AbiFaultLayout;
        if (@sizeOf(s.Metadata) != 176) return error.AbiMetadataLayout;
        if (@sizeOf(s.Frame) != 96) return error.AbiFrameLayout;
        if (@sizeOf(s.Descriptor) != 72) return error.AbiDescriptorLayout;
        if (@sizeOf(s.Index) != 32) return error.AbiIndexLayout;
        if (@sizeOf(s.Abi) != 16) return error.AbiVersionLayout;
        if (@offsetOf(s.Plan, "family") != 8) return error.AbiPlanFamilyOffset;
        if (@offsetOf(s.Plan, "options") != 32) return error.AbiPlanOptionsOffset;
        if (@offsetOf(s.Plan, "limits") != 96) return error.AbiPlanLimitsOffset;
        if (@offsetOf(s.Plan, "reserved") != 144) return error.AbiPlanReservedOffset;
        if (@offsetOf(s.Plan, "reserved_size") != 152) return error.AbiPlanReservedSizeOffset;
        if (@offsetOf(s.Fault, "required") != 24 or @offsetOf(s.Fault, "available") != 32 or @offsetOf(s.Fault, "detail") != 40) return error.AbiFaultOffsets;
        if (@offsetOf(s.Metadata, "uid") != 96 or @offsetOf(s.Metadata, "sink") != 120 or @offsetOf(s.Metadata, "part_offset") != 144 or @offsetOf(s.Metadata, "part_size") != 152) return error.AbiMetadataOffsets;
        if (@offsetOf(s.Metadata, "method") != 160 or @offsetOf(s.Metadata, "encrypted") != 164 or @offsetOf(s.Metadata, "encoding") != 168) return error.AbiMetadataOffsets;
        if (@offsetOf(s.Frame, "output") != 32 or @offsetOf(s.Frame, "callback") != 80 or @offsetOf(s.Frame, "callback_context") != 88) return error.AbiFrameOffsets;
        if (@offsetOf(s.Descriptor, "name") != 8 or @offsetOf(s.Descriptor, "option_tags") != 48 or @offsetOf(s.Descriptor, "provider_mask") != 68) return error.AbiDescriptorOffsets;
        if (@offsetOf(s.Index, "count") != 16 or @offsetOf(s.Index, "descriptors") != 24) return error.AbiIndexOffsets;
        if (@offsetOf(s.Resolution, "storage_size") != 24 or @offsetOf(s.Resolution, "prefix_needed") != 40) return error.AbiResolutionOffsets;
        if (@offsetOf(s.Progress, "consumed") != 16 or @offsetOf(s.Progress, "entries") != 32) return error.AbiProgressOffsets;
    }
}

fn runAbiCatalog(r: *Runner) anyerror!void {
    _ = r;
    const catalog = harness.catalog.last_abi orelse return error.AbiCatalogMissing;
    if (catalog.version != 1) return error.AbiCatalogVersion;
    if (catalog.count == 0 or catalog.count != catalog.descriptors.len) return error.AbiCatalogCount;
    if (!std.mem.eql(u8, catalog.descriptors[0].name, "deflate") or catalog.descriptors[0].format != 0) return error.AbiCatalogFirstRow;
    var previous_format: u32 = 0;
    var first = true;
    var found_lz4 = false;
    var found_ppmd = false;
    for (catalog.descriptors) |entry| {
        if (entry.name.len == 0) return error.AbiCatalogName;
        if (entry.format >= 100) return error.AbiCatalogFormat;
        if (!first and entry.format <= previous_format) return error.AbiCatalogOrder;
        first = false;
        previous_format = entry.format;
        if (entry.family > 2) return error.AbiCatalogFamily;
        if (entry.verbs == 0 or (entry.verbs & ~@as(u32, 15)) != 0) return error.AbiCatalogVerbs;
        if (entry.provider_mask == 0 or (entry.provider_mask & ~@as(u32, 15)) != 0) return error.AbiCatalogProviderMask;
        if (entry.option_tags.len != entry.option_count) return error.AbiCatalogOptionCount;
        if (std.mem.eql(u8, entry.name, "lz4")) {
            if (entry.format != 11) return error.AbiCatalogLz4Row;
            found_lz4 = true;
        }
        if (std.mem.eql(u8, entry.name, "ppmd")) {
            if (entry.format != 13) return error.AbiCatalogPpmdRow;
            found_ppmd = true;
        }
    }
    if (!found_lz4 or !found_ppmd) return error.AbiCatalogRows;
}

extern fn stdk_foreign(op: Surface.Op, frame: ?*align(1) Surface.Frame, fault: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;
extern fn stdk_version(out: ?*align(1) Surface.Abi, fault: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;
extern fn stdk_catalog(out: ?*align(1) Surface.Index, fault: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;

fn surfaceFrame(library: u32, function: u32) Surface.Frame {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Frame), .kind = Surface.kind.frame },
        .library = library,
        .function = function,
        .arguments = null,
        .arguments_size = 0,
        .output = null,
        .output_size = 0,
        .diagnostic = null,
        .diagnostic_size = 0,
        .workspace = null,
        .workspace_size = 0,
        .callback = null,
        .callback_context = null,
    };
}

fn surfaceFault() Surface.Fault {
    return std.mem.zeroes(Surface.Fault);
}

fn runForeignVersion(r: *Runner) anyerror!void {
    _ = r;
    var diagnostic: [128]u8 = @splat(0);
    var frame = surfaceFrame(2, 0);
    var output: [16]u8 = @splat(0xa5);
    frame.output = &output;
    frame.output_size = output.len;
    frame.diagnostic = &diagnostic;
    frame.diagnostic_size = diagnostic.len;
    var fault = surfaceFault();
    const refused = stdk_foreign(Surface.op.version, &frame, &fault);
    if (refused != Surface.status.fail or fault.cause != Surface.cause.unsupported) return error.ForeignVersionStatus;
    if (fault.header.kind != Surface.kind.fault or fault.header.structure_size != @sizeOf(Surface.Fault)) return error.ForeignFaultHeader;
    if (frame.output_size != 0) return error.ForeignVersionOutputAfterFailure;
    if (frame.diagnostic_size == 0 or frame.diagnostic_size > diagnostic.len) return error.ForeignVersionDiagnostic;
    if (std.mem.find(u8, diagnostic[0..@intCast(frame.diagnostic_size)], "version") == null) return error.ForeignVersionDiagnosticText;
    const detail = fault.detail orelse return error.ForeignVersionDetail;
    if (std.mem.find(u8, std.mem.sliceTo(detail, 0), "version") == null) return error.ForeignVersionDetailText;

    var descriptor_frame = surfaceFrame(0, 2);
    var descriptor_output: [16]u8 = @splat(0);
    descriptor_frame.output = &descriptor_output;
    descriptor_frame.output_size = descriptor_output.len;
    descriptor_frame.diagnostic = &diagnostic;
    descriptor_frame.diagnostic_size = diagnostic.len;
    fault = surfaceFault();
    const descriptor_status = stdk_foreign(Surface.op.version, &descriptor_frame, &fault);
    if (descriptor_status != Surface.status.fail or fault.cause != Surface.cause.unsupported) return error.ForeignDescriptorVersion;

    var ok_frame = surfaceFrame(0, 0);
    var reply: [16]u8 = @splat(0);
    ok_frame.output = &reply;
    ok_frame.output_size = reply.len;
    ok_frame.diagnostic = &diagnostic;
    ok_frame.diagnostic_size = diagnostic.len;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.version, &ok_frame, &fault) != Surface.status.ok) return error.ForeignVersionOk;
    if (fault.cause != Surface.cause.none or fault.detail != null) return error.ForeignVersionFault;
    if (ok_frame.output_size != 16 or ok_frame.diagnostic_size != 0) return error.ForeignVersionReply;
    if (std.mem.readInt(u32, reply[0..4], .little) != 1) return error.ForeignVersionAbi;
    if (std.mem.readInt(u32, reply[4..8], .little) != 1) return error.ForeignVersionDescriptor;
    const mask = std.mem.readInt(u32, reply[8..12], .little);
    const count = std.mem.readInt(u32, reply[12..16], .little);
    if ((mask & ~@as(u32, 12)) != 0) return error.ForeignVersionMask;
    if (mask == 0 and count != 0) return error.ForeignVersionEmptyCount;
    if (mask != 0 and count == 0) return error.ForeignVersionCount;

    var probe_frame = surfaceFrame(0, 0);
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.version, &probe_frame, &fault) != Surface.status.ok) return error.ForeignVersionProbe;
    if (probe_frame.output_size != 0) return error.ForeignVersionProbeOutput;
}

fn runForeignUnaligned(r: *Runner) anyerror!void {
    _ = r;
    var frame = surfaceFrame(0, 0);
    var storage: [@sizeOf(Surface.Frame) + 8]u8 align(8) = @splat(0);
    @memcpy(storage[1..][0..@sizeOf(Surface.Frame)], std.mem.asBytes(&frame));
    const bad: *align(1) Surface.Frame = @ptrCast(&storage[1]);
    var fault = surfaceFault();
    const status = stdk_foreign(Surface.op.version, bad, &fault);
    if (status != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignUnalignedStatus;
    if (fault.detail == null) return error.ForeignUnalignedDetail;
    if (!std.mem.eql(u8, storage[1..][0..@sizeOf(Surface.Frame)], std.mem.asBytes(&frame))) return error.ForeignUnalignedFrameWritten;

    var fault_storage: [@sizeOf(Surface.Fault) + 8]u8 align(8) = @splat(0x5a);
    const bad_fault: *align(1) Surface.Fault = @ptrCast(&fault_storage[1]);
    const fault_status = stdk_foreign(Surface.op.version, &frame, bad_fault);
    if (fault_status != Surface.status.fail) return error.ForeignUnalignedFaultStatus;
    for (fault_storage) |byte| {
        if (byte != 0x5a) return error.ForeignUnalignedFaultWritten;
    }
}

fn runForeignQuery(r: *Runner) anyerror!void {
    _ = r;
    var reply: [16]u8 = @splat(0);
    var version_frame = surfaceFrame(0, 0);
    version_frame.output = &reply;
    version_frame.output_size = reply.len;
    var fault = surfaceFault();
    if (stdk_foreign(Surface.op.version, &version_frame, &fault) != Surface.status.ok) return error.ForeignQueryVersion;
    const provider_mask = std.mem.readInt(u32, reply[8..12], .little);
    var diagnostic: [256]u8 = @splat(0);
    var output: [65536]u8 = undefined;

    if (provider_mask == 0) {
        var frame = surfaceFrame(1, 5);
        frame.output = &output;
        frame.output_size = output.len;
        frame.diagnostic = &diagnostic;
        frame.diagnostic_size = diagnostic.len;
        fault = surfaceFault();
        const status = stdk_foreign(Surface.op.query, &frame, &fault);
        if (status != Surface.status.fail or fault.cause != Surface.cause.unsupported) return error.ForeignQueryAbsentStatus;
        if (frame.diagnostic_size == 0 or frame.diagnostic_size > diagnostic.len) return error.ForeignQueryAbsentDiagnostic;
        if (std.mem.find(u8, diagnostic[0..@intCast(frame.diagnostic_size)], "library") == null) return error.ForeignQueryAbsentText;
        var library_frame = surfaceFrame(0, 0);
        library_frame.output = &output;
        library_frame.output_size = output.len;
        library_frame.diagnostic = &diagnostic;
        library_frame.diagnostic_size = diagnostic.len;
        fault = surfaceFault();
        const library_status = stdk_foreign(Surface.op.query, &library_frame, &fault);
        if (library_status != Surface.status.fail or fault.cause != Surface.cause.unsupported) return error.ForeignQueryListAbsent;
        if (std.mem.find(u8, diagnostic[0..@intCast(library_frame.diagnostic_size)], "provider") == null) return error.ForeignQueryListAbsentText;
        return;
    }

    var found_library: ?u32 = null;
    var found_length: u64 = 0;
    for (1..12) |library_id| {
        var frame = surfaceFrame(@intCast(library_id), 5);
        frame.output = &output;
        frame.output_size = output.len;
        frame.diagnostic = &diagnostic;
        frame.diagnostic_size = diagnostic.len;
        fault = surfaceFault();
        const status = stdk_foreign(Surface.op.query, &frame, &fault);
        if (status != Surface.status.ok) {
            if (fault.cause == Surface.cause.unsupported) continue;
            return error.ForeignQueryScanStatus;
        }
        if (frame.output_size == 0) continue;
        const rows = output[0..@intCast(frame.output_size)];
        if (std.mem.find(u8, rows, "\"reason\"") == null or std.mem.find(u8, rows, "\"kind\"") == null) return error.ForeignQueryRowsShape;
        if (std.mem.find(u8, rows, "\"name\"") == null) return error.ForeignQueryRowsName;
        found_library = @intCast(library_id);
        found_length = frame.output_size;
        break;
    }
    const library = found_library orelse return error.ForeignQueryNoRows;

    var small: [8]u8 = @splat(0xa5);
    var small_frame = surfaceFrame(library, 5);
    small_frame.output = &small;
    small_frame.output_size = small.len;
    small_frame.diagnostic = &diagnostic;
    small_frame.diagnostic_size = diagnostic.len;
    fault = surfaceFault();
    const capacity_status = stdk_foreign(Surface.op.query, &small_frame, &fault);
    if (capacity_status != Surface.status.fail or fault.cause != Surface.cause.capacity) return error.ForeignQueryCapacityCause;
    if (fault.required != found_length or fault.available != small.len) return error.ForeignQueryCapacityNumbers;
    if (small_frame.output_size != 0) return error.ForeignQueryCapacityOutput;
    if (!harness.allBytesEqual(&small, 0xa5)) return error.ForeignQueryWroteSmall;

    var list_output: [65536]u8 = undefined;
    var list_frame = surfaceFrame(0, 0);
    list_frame.output = &list_output;
    list_frame.output_size = list_output.len;
    list_frame.diagnostic = &diagnostic;
    list_frame.diagnostic_size = diagnostic.len;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.query, &list_frame, &fault) != Surface.status.ok) return error.ForeignQueryListStatus;
    if (list_frame.output_size < 2 or list_frame.output_size > list_output.len) return error.ForeignQueryListLength;
    if (list_output[0] != '[' or list_output[@intCast(list_frame.output_size - 1)] != ']') return error.ForeignQueryListShape;
}

fn runForeignFrames(r: *Runner) anyerror!void {
    _ = r;
    var diagnostic: [128]u8 = @splat(0);
    var frame = surfaceFrame(0, 0);
    frame.diagnostic = &diagnostic;
    frame.diagnostic_size = diagnostic.len;
    var fault = surfaceFault();
    if (stdk_foreign(Surface.op.version, null, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignNullFrame;

    var short_frame: [8]u8 align(8) = @splat(0);
    std.mem.writeInt(u32, short_frame[0..4], 8, .little);
    std.mem.writeInt(u32, short_frame[4..8], Surface.kind.frame, .little);
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.version, @ptrCast(&short_frame), &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignSmallFrame;

    frame.header.kind = Surface.kind.plan;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.version, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignKindFrame;

    frame = surfaceFrame(0, 0);
    frame.diagnostic = &diagnostic;
    frame.diagnostic_size = diagnostic.len;
    fault = surfaceFault();
    if (stdk_foreign(12, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignUnknownOp;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.step, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignWrongOp;

    frame = surfaceFrame(0, 0);
    frame.output_size = 4;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.version, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignOutputPair;

    frame = surfaceFrame(0, 0);
    frame.diagnostic_size = 4;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.version, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignDiagnosticPair;

    frame = surfaceFrame(0, 6);
    frame.diagnostic = &diagnostic;
    frame.diagnostic_size = diagnostic.len;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.query, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignQueryKindUnknown;

    frame = surfaceFrame(1, 0);
    frame.diagnostic = &diagnostic;
    frame.diagnostic_size = diagnostic.len;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.call, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignFunctionZero;

    frame = surfaceFrame(99, 1);
    frame.diagnostic = &diagnostic;
    frame.diagnostic_size = diagnostic.len;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.call, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignLibraryUnknownCall;

    frame = surfaceFrame(0, 0);
    frame.arguments = @ptrCast(&diagnostic);
    frame.arguments_size = 4;
    frame.diagnostic = &diagnostic;
    frame.diagnostic_size = diagnostic.len;
    fault = surfaceFault();
    if (stdk_foreign(Surface.op.version, &frame, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.ForeignVersionArguments;

    if (stdk_foreign(Surface.op.version, null, null) != Surface.status.fail) return error.ForeignNullFault;
}

fn runAbiVersionCatalog(r: *Runner) anyerror!void {
    _ = r;
    var fault: Surface.Fault = std.mem.zeroes(Surface.Fault);
    var version: Surface.Abi = std.mem.zeroes(Surface.Abi);
    if (stdk_version(&version, &fault) != Surface.status.ok) return error.AbiVersionStatus;
    if (version.header.structure_size != @sizeOf(Surface.Abi) or version.header.kind != Surface.kind.abi) return error.AbiVersionHeader;
    if (version.abi != Surface.abi_version or version.catalog != Surface.catalog_version) return error.AbiVersionValues;
    if (fault.cause != Surface.cause.none) return error.AbiVersionFault;
    var index: Surface.Index = std.mem.zeroes(Surface.Index);
    if (stdk_catalog(&index, &fault) != Surface.status.ok) return error.AbiCatalogStatus;
    if (index.header.structure_size != @sizeOf(Surface.Index) or index.header.kind != Surface.kind.index) return error.AbiCatalogHeader;
    if (index.version != Surface.catalog_version or index.count == 0) return error.AbiCatalogValues;
    const descriptors = index.descriptors orelse return error.AbiCatalogDescriptors;
    if (!std.mem.eql(u8, std.mem.sliceTo(descriptors[0].name[0..], 0), "deflate")) return error.AbiCatalogFirstRow;
    if (stdk_version(null, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.AbiVersionNullOut;
    if (stdk_catalog(null, &fault) != Surface.status.fail or fault.cause != Surface.cause.call) return error.AbiCatalogNullOut;
}

const machine_format_deflate: Surface.Format = 0;
const machine_format_gzip: Surface.Format = 1;
const machine_format_zstd: Surface.Format = 3;
const machine_format_brotli: Surface.Format = 5;
const machine_format_tar: Surface.Format = 19;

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
extern fn stdk_failure(handle: ?*align(1) const Surface.Handle, out: ?*align(1) Surface.Fault) callconv(.c) Surface.Status;
extern fn stdk_entry(handle: ?*align(1) Surface.Handle, op: Surface.Op, metadata: ?*align(1) Surface.Metadata) callconv(.c) Surface.Status;

const MachineSource = struct {
    data: []const u8,
    pos: usize = 0,
    max_chunk: usize = 0,
    pending_every: usize = 0,
    calls: usize = 0,
    pending_returns: usize = 0,
};

const MachineSink = struct {
    data: []u8,
    pos: usize = 0,
    max_per_call: usize = 0,
    stall_every: usize = 0,
    calls: usize = 0,
    stall_returns: usize = 0,
    commits: usize = 0,
};

fn machineRead(userdata: ?*anyopaque, out: ?*anyopaque, capacity: u64, length: *u64, state: *Surface.State, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const ctx: *MachineSource = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    ctx.calls += 1;
    if (ctx.pending_every != 0 and (ctx.calls % ctx.pending_every) == 0) {
        ctx.pending_returns += 1;
        length.* = 0;
        state.* = Surface.state.pending;
        return Surface.status.ok;
    }
    if (ctx.pos >= ctx.data.len) {
        length.* = 0;
        state.* = Surface.state.end;
        return Surface.status.ok;
    }
    var take: usize = @intCast(@min(capacity, @as(u64, ctx.data.len - ctx.pos)));
    if (ctx.max_chunk != 0 and take > ctx.max_chunk) take = ctx.max_chunk;
    if (take == 0) {
        length.* = 0;
        state.* = Surface.state.pending;
        return Surface.status.ok;
    }
    const destination: [*]u8 = @ptrCast(out.?);
    @memcpy(destination[0..take], ctx.data[ctx.pos..][0..take]);
    ctx.pos += take;
    length.* = take;
    state.* = if (ctx.pos == ctx.data.len) Surface.state.end else Surface.state.more;
    return Surface.status.ok;
}

fn machineWrite(userdata: ?*anyopaque, input: ?*const anyopaque, length: u64, written: *u64, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const ctx: *MachineSink = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    ctx.calls += 1;
    if (ctx.stall_every != 0 and (ctx.calls % ctx.stall_every) == 0) {
        ctx.stall_returns += 1;
        written.* = 0;
        return Surface.status.ok;
    }
    var take: usize = @intCast(@min(length, @as(u64, ctx.data.len - ctx.pos)));
    if (ctx.max_per_call != 0 and take > ctx.max_per_call) take = ctx.max_per_call;
    if (take > 0) {
        const source: [*]const u8 = @ptrCast(input.?);
        @memcpy(ctx.data[ctx.pos..][0..take], source[0..take]);
        ctx.pos += take;
    }
    written.* = take;
    return Surface.status.ok;
}

fn machineCommit(userdata: ?*anyopaque, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const ctx: *MachineSink = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    ctx.commits += 1;
    return Surface.status.ok;
}

fn machineAlloc(_: ?*anyopaque, _: u64, _: u64) callconv(.c) ?*anyopaque {
    return null;
}

fn machineFree(_: ?*anyopaque, _: ?*anyopaque, _: u64, _: u64) callconv(.c) void {}

const MachineArena = struct {
    allocs: usize = 0,
    frees: usize = 0,
    free_ok: bool = false,
    fail: bool = false,
    last_size: u64 = 0,
    last_align: u64 = 0,
};

var machine_arena_storage: [4 << 20]u8 align(16) = undefined;

fn machineArenaState(userdata: ?*anyopaque) *MachineArena {
    return @ptrCast(@alignCast(userdata.?));
}

fn machineArenaAlloc(userdata: ?*anyopaque, size: u64, alignment: u64) callconv(.c) ?*anyopaque {
    const arena = machineArenaState(userdata);
    arena.allocs += 1;
    if (arena.fail or size > @as(u64, machine_arena_storage.len) or alignment > 16) return null;
    arena.last_size = size;
    arena.last_align = alignment;
    return @ptrCast(&machine_arena_storage);
}

fn machineArenaFree(userdata: ?*anyopaque, ptr: ?*anyopaque, size: u64, alignment: u64) callconv(.c) void {
    const arena = machineArenaState(userdata);
    arena.frees += 1;
    const expected: *anyopaque = @ptrCast(&machine_arena_storage);
    if (ptr) |value| {
        if (@intFromPtr(value) == @intFromPtr(expected) and size == arena.last_size and alignment == arena.last_align) {
            arena.free_ok = true;
        }
    }
}

fn machineArenaAllocator(arena: *MachineArena) Surface.Allocator {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Allocator), .kind = Surface.kind.allocator },
        .userdata = arena,
        .alloc = machineArenaAlloc,
        .free = machineArenaFree,
    };
}

fn machineSourceStream(ctx: *MachineSource) Surface.Stream {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Stream), .kind = Surface.kind.stream },
        .flags = Surface.stream_flags.read,
        .userdata = ctx,
        .read = machineRead,
        .write = null,
        .seek = null,
        .size = null,
        .commit = null,
    };
}

fn machineSinkStream(ctx: *MachineSink, with_commit: bool) Surface.Stream {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Stream), .kind = Surface.kind.stream },
        .flags = Surface.stream_flags.write | (if (with_commit) Surface.stream_flags.commit else 0),
        .userdata = ctx,
        .read = null,
        .write = machineWrite,
        .seek = null,
        .size = null,
        .commit = machineCommit,
    };
}

fn machineAllocator() Surface.Allocator {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Allocator), .kind = Surface.kind.allocator },
        .userdata = null,
        .alloc = machineAlloc,
        .free = machineFree,
    };
}

fn machinePlan(
    family: Surface.Family,
    verb: Surface.Verb,
    format: Surface.Format,
    source: ?*const Surface.Stream,
    sink: ?*const Surface.Stream,
) Surface.Plan {
    const provider: u32 = switch (format) {
        machine_format_deflate => typed.defaultProvider(harness.ids.deflate),
        machine_format_gzip => typed.defaultProvider(harness.ids.gzip),
        machine_format_zlib => typed.defaultProvider(harness.ids.zlib),
        machine_format_zstd => typed.defaultProvider(harness.ids.zstd),
        machine_format_brotli => typed.defaultProvider(harness.ids.brotli),
        machine_format_lz4, machine_format_lz4_legacy => typed.defaultProvider(harness.ids.lz4),
        machine_format_ppmd => typed.defaultProvider(harness.ids.ppmd),
        machine_format_zdict => typed.defaultProvider(harness.ids.zdict),
        machine_format_tar => typed.defaultProvider(harness.ids.tar),
        machine_format_zip => typed.defaultProvider(harness.ids.zip),
        machine_format_cpio => typed.defaultProvider(harness.ids.cpio),
        machine_format_wim => typed.defaultProvider(harness.ids.wim),
        4 => typed.defaultProvider(harness.ids.zstd_seekable),
        6 => typed.defaultProvider(harness.ids.bzip2),
        7 => typed.defaultProvider(harness.ids.lzma),
        8 => typed.defaultProvider(harness.ids.lzma2),
        9 => typed.defaultProvider(harness.ids.lzma_file),
        10 => typed.defaultProvider(harness.ids.xz),
        15 => typed.defaultProvider(harness.ids.bcj),
        16 => typed.defaultProvider(harness.ids.bcj2),
        17 => typed.defaultProvider(harness.ids.delta),
        18 => typed.defaultProvider(harness.ids.lzo),
        else => Surface.provider.onprem,
    };
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Plan), .kind = Surface.kind.plan },
        .family = family,
        .verb = verb,
        .format = format,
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

fn machineProbe(plan: *const Surface.Plan, res: *Surface.Resolution, fault: *Surface.Fault) !void {
    if (stdk_probe(plan, res, fault) != Surface.status.ok) return error.MachineProbeFailed;
    if (res.header.structure_size != @sizeOf(Surface.Resolution) or res.header.kind != Surface.kind.resolution) return error.MachineResolutionHeader;
    if (res.family != plan.family or res.verb != plan.verb or res.format != plan.format) return error.MachineResolutionEcho;
    if (res.storage_size == 0 or res.storage_align == 0) return error.MachineResolutionStorage;
}

fn machineProbeFails(plan: *const Surface.Plan, cause: Surface.Cause) bool {
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    fault.cause = Surface.cause.internal;
    if (stdk_probe(plan, &res, &fault) != Surface.status.fail) return false;
    if (fault.header.structure_size != @sizeOf(Surface.Fault) or fault.header.kind != Surface.kind.fault) return false;
    return fault.cause == cause and fault.detail != null;
}

fn machineOpen(plan: *const Surface.Plan, storage: []u8, handle: *?*Surface.Handle, fault: *Surface.Fault) !void {
    handle.* = null;
    const storage_ptr: ?*anyopaque = @ptrCast(&storage[0]);
    if (stdk_open(plan, storage_ptr, storage.len, null, handle, fault) != Surface.status.ok) return error.MachineOpenFailed;
    if (handle.* == null) return error.MachineHandleMissing;
}

fn machineOpenFails(plan: *const Surface.Plan, storage: ?*anyopaque, storage_len: u64, alloc: ?*const Surface.Allocator, cause: Surface.Cause) bool {
    var handle: ?*Surface.Handle = null;
    var fault = std.mem.zeroes(Surface.Fault);
    fault.cause = Surface.cause.internal;
    if (stdk_open(plan, storage, storage_len, alloc, &handle, &fault) != Surface.status.fail) return false;
    if (handle != null) return false;
    if (fault.header.structure_size != @sizeOf(Surface.Fault) or fault.header.kind != Surface.kind.fault) return false;
    return fault.cause == cause;
}

fn machineHandleFailure(handle: ?*Surface.Handle, cause: Surface.Cause) bool {
    var fault = std.mem.zeroes(Surface.Fault);
    if (stdk_failure(handle, &fault) != Surface.status.ok) return false;
    if (fault.header.structure_size != @sizeOf(Surface.Fault) or fault.header.kind != Surface.kind.fault) return false;
    return fault.cause == cause and fault.detail != null;
}

fn runMachineGzipRoundtrip(r: *Runner) anyerror!void {
    r.profile_id = harness.ids.gzip;
    var payload: [4096]u8 = undefined;
    harness.xorshiftFill(&payload, 0x2f6e2b1a9c4d7e31);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (source_ctx.pos != 0) return error.MachineProbeConsumed;
    if (res.prefix_needed != 0) return error.MachinePrefixNeeded;
    if (fault.cause != Surface.cause.none) return error.MachineProbeFaultDirty;
    if (res.storage_size > r.workspace.len) return error.MachineWorkspaceTooSmall;
    if (@intFromPtr(r.workspace.ptr) % @as(usize, @intCast(res.storage_align)) != 0) return error.MachineWorkspaceAlignment;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    if (fault.cause != Surface.cause.none) return error.MachineOpenFaultDirty;
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineEncodeAdvance;
    if (progress.header.structure_size != @sizeOf(Surface.Progress) or progress.header.kind != Surface.kind.progress) return error.MachineProgressHeader;
    if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.MachineEncodeState;
    if (progress.consumed != payload.len or progress.produced != sink_ctx.pos) return error.MachineEncodeProgress;
    if (progress.entries != 0) return error.MachineEncodeEntries;
    const encoded_len = sink_ctx.pos;
    if (encoded_len == 0 or encoded_len > r.encoded.len) return error.MachineEncodeLength;
    if (sink_ctx.commits != 1) return error.MachineEncodeCommitCount;
    var none_fault = std.mem.zeroes(Surface.Fault);
    if (stdk_failure(handle, &none_fault) != Surface.status.fail or none_fault.cause != Surface.cause.none) return error.MachineNoFault;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineEncodeClose;
    if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.MachineClosedAdvance;

    source_ctx = .{ .data = r.encoded[0..encoded_len] };
    @memset(r.output, 0xa5);
    sink_ctx = .{ .data = r.output };
    source = machineSourceStream(&source_ctx);
    sink = machineSinkStream(&sink_ctx, true);
    plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_gzip, &source, &sink);
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    if (source_ctx.pos != 0) return error.MachineProbeConsumedDecode;
    handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineDecodeAdvance;
    if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.MachineDecodeState;
    if (progress.consumed != encoded_len or progress.produced != payload.len) return error.MachineDecodeProgress;
    if (!std.mem.eql(u8, r.output[0..payload.len], &payload)) return error.MachineDecodeMismatch;
    if (sink_ctx.commits != 1) return error.MachineDecodeCommitCount;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineDecodeClose;
}

fn runMachineShortResume(r: *Runner) anyerror!void {
    var payload: [512]u8 = undefined;
    harness.xorshiftFill(&payload, 0x71d3a50e8b6c2f49);
    var source_ctx = MachineSource{ .data = &payload, .max_chunk = 1, .pending_every = 2 };
    var sink_ctx = MachineSink{ .data = r.encoded, .max_per_call = 1, .stall_every = 3 };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, false);
    var plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.MachineShortWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);

    var consumed: u64 = 0;
    var produced: u64 = 0;
    var pending_count: usize = 0;
    var more_count: usize = 0;
    var guard: usize = 0;
    while (guard < 200000) : (guard += 1) {
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.MachineShortEncodeStep;
        if (progress.cause != Surface.cause.none) return error.MachineShortEncodeCause;
        consumed += progress.consumed;
        produced += progress.produced;
        switch (progress.state) {
            Surface.state.end => break,
            Surface.state.pending => {
                if (progress.consumed != 0 or progress.produced != 0) return error.MachinePendingWithProgress;
                pending_count += 1;
            },
            Surface.state.more => {
                if (progress.consumed == 0 and progress.produced == 0) return error.MachineMoreWithoutProgress;
                more_count += 1;
            },
            else => return error.MachineShortUnknownState,
        }
    }
    if (guard == 200000) return error.MachineShortEncodeLoop;
    if (consumed != payload.len or produced != sink_ctx.pos) return error.MachineShortEncodeTotals;
    if (pending_count == 0 or more_count == 0) return error.MachineShortEncodeNoPending;
    if (source_ctx.pending_returns == 0 or sink_ctx.stall_returns == 0) return error.MachineShortEncodeCallbacks;
    const encoded_len = sink_ctx.pos;
    if (encoded_len == 0 or encoded_len > r.encoded.len) return error.MachineShortEncodeLength;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineShortEncodeClose;

    source_ctx = .{ .data = r.encoded[0..encoded_len], .max_chunk = 2, .pending_every = 3 };
    @memset(r.output, 0xa5);
    var decoded_sink = MachineSink{ .data = r.output, .max_per_call = 2, .stall_every = 4 };
    source = machineSourceStream(&source_ctx);
    sink = machineSinkStream(&decoded_sink, true);
    plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_gzip, &source, &sink);
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);

    consumed = 0;
    produced = 0;
    pending_count = 0;
    more_count = 0;
    guard = 0;
    while (guard < 200000) : (guard += 1) {
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.MachineShortDecodeStep;
        if (progress.cause != Surface.cause.none) return error.MachineShortDecodeCause;
        consumed += progress.consumed;
        produced += progress.produced;
        switch (progress.state) {
            Surface.state.end => break,
            Surface.state.pending => {
                if (progress.consumed != 0 or progress.produced != 0) return error.MachineDecodePendingWithProgress;
                pending_count += 1;
            },
            Surface.state.more => {
                if (progress.consumed == 0 and progress.produced == 0) return error.MachineDecodeMoreWithoutProgress;
                more_count += 1;
            },
            else => return error.MachineShortDecodeUnknownState,
        }
    }
    if (guard == 200000) return error.MachineShortDecodeLoop;
    if (consumed != encoded_len or produced != payload.len) return error.MachineShortDecodeTotals;
    if (pending_count == 0 or more_count == 0) return error.MachineShortDecodeNoPending;
    if (source_ctx.pending_returns == 0 or decoded_sink.stall_returns == 0) return error.MachineShortDecodeCallbacks;
    if (!std.mem.eql(u8, r.output[0..payload.len], &payload)) return error.MachineShortDecodeMismatch;
    if (decoded_sink.commits != 1) return error.MachineShortDecodeCommit;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineShortDecodeClose;
}

fn runMachineMalformed(r: *Runner) anyerror!void {
    var payload: [64]u8 = undefined;
    harness.xorshiftFill(&payload, 0x4b8f2c1d6a9e7f03);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_gzip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);

    if (machineProbeFails(&plan, Surface.cause.none)) return error.MachineProbeNoneFailure;
    var bad = plan;
    bad.header.kind = Surface.kind.frame;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanKind;
    bad = plan;
    bad.header.structure_size = 8;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanSmall;
    bad = plan;
    bad.family = Surface.family.primitive;
    if (!machineProbeFails(&bad, Surface.cause.unsupported)) return error.MachinePlanPrimitive;
    bad = plan;
    bad.family = Surface.family.protocol;
    if (!machineProbeFails(&bad, Surface.cause.unsupported)) return error.MachinePlanProtocol;
    bad = plan;
    bad.family = 99;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanFamilyUnknown;
    bad = plan;
    bad.verb = Surface.verb.none;
    if (!machineProbeFails(&bad, Surface.cause.unsupported)) return error.MachinePlanVerbNone;
    bad = plan;
    bad.verb = 7;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanVerbUnknown;
    bad = plan;
    bad.format = 99;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanFormatUnknown;
    bad = plan;
    bad.format = 100;
    if (!machineProbeFails(&bad, Surface.cause.unsupported)) return error.MachinePlanFormatReserved;
    bad = plan;
    bad.family = Surface.family.archive;
    bad.verb = Surface.verb.write;
    bad.format = machine_format_gzip;
    if (!machineProbeFails(&bad, Surface.cause.unsupported)) return error.MachinePlanFamilyMismatch;
    bad = plan;
    bad.format = machine_format_brotli;
    bad.verb = Surface.verb.encode;
    if (!machineProbeFails(&bad, Surface.cause.unsupported)) return error.MachinePlanBrotliEncode;
    bad = plan;
    bad.format = machine_format_zstd;
    bad.verb = Surface.verb.encode;
    if (!machineProbeFails(&bad, Surface.cause.unsupported)) return error.MachinePlanZstdEncode;
    bad = plan;
    bad.family = Surface.family.archive;
    bad.verb = Surface.verb.read;
    bad.format = machine_format_tar;
    if (!machineProbeFails(&bad, Surface.cause.unsupported)) return error.MachinePlanTarRead;
    bad = plan;
    bad.provider = 5;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanProvider;
    bad = plan;
    bad.flags = 0x80;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanFlags;
    bad = plan;
    bad.flags = Surface.plan_flags.replay;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanReplayNoRewind;
    var rewind_no_seek = source;
    rewind_no_seek.flags = Surface.stream_flags.read | Surface.stream_flags.rewind;
    bad = plan;
    bad.source = &rewind_no_seek;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanRewindCallback;
    bad = plan;
    bad.options = @ptrCast(&payload);
    bad.options_size = 0;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanOptionsPair;
    bad.options_size = 8;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanOptions;
    var metadata = std.mem.zeroes(Surface.Metadata);
    metadata.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    bad = plan;
    bad.manifest = &metadata;
    bad.manifest_count = 0;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanManifestPair;
    bad.manifest_count = 1;
    if (!machineProbeFails(&bad, Surface.cause.unsupported)) return error.MachinePlanManifest;
    bad = plan;
    bad.prefix_len = 1;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanPrefixPair;
    bad = plan;
    bad.reserved = @ptrCast(&metadata);
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanReservedNull;
    bad.reserved_size = 8;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanReservedSize;
    bad = plan;
    bad.limits.header.kind = Surface.kind.plan;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanLimitsKind;
    bad.limits.header.kind = Surface.kind.limits;
    bad.limits.header.structure_size = 8;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanLimitsSmall;

    var bad_source = source;
    bad_source.header.kind = Surface.kind.plan;
    bad = plan;
    bad.source = &bad_source;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanSourceKind;
    bad_source = source;
    bad_source.flags |= 0x100;
    bad = plan;
    bad.source = &bad_source;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanSourceFlags;
    bad_source = source;
    bad_source.read = null;
    bad = plan;
    bad.source = &bad_source;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanSourcePointer;
    var bad_sink = sink;
    bad_sink.commit = null;
    bad = plan;
    bad.sink = &bad_sink;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanSinkCommit;
    bad = plan;
    bad.source = &bad_sink;
    bad.sink = &bad_sink;
    if (!machineProbeFails(&bad, Surface.cause.call)) return error.MachinePlanStreamOverlap;

    var misaligned_storage: [@sizeOf(Surface.Plan) + 8]u8 align(8) = @splat(0);
    @memcpy(misaligned_storage[1..][0..@sizeOf(Surface.Plan)], std.mem.asBytes(&plan));
    const misaligned_plan: *align(1) const Surface.Plan = @ptrCast(&misaligned_storage[1]);
    var misaligned_res = std.mem.zeroes(Surface.Resolution);
    var misaligned_fault = std.mem.zeroes(Surface.Fault);
    if (stdk_probe(misaligned_plan, &misaligned_res, &misaligned_fault) != Surface.status.fail or misaligned_fault.cause != Surface.cause.call) return error.MachineProbeMisalignedPlan;
    if (stdk_probe(null, &misaligned_res, &misaligned_fault) != Surface.status.fail or misaligned_fault.cause != Surface.cause.call) return error.MachineProbeNullPlan;
    if (stdk_probe(&plan, null, &misaligned_fault) != Surface.status.fail or misaligned_fault.cause != Surface.cause.call) return error.MachineProbeNullOut;

    var allocator = machineAllocator();
    var no_read = source;
    no_read.flags = 0;
    bad = plan;
    bad.source = &no_read;
    if (!machineOpenFails(&bad, @ptrCast(&r.workspace[0]), res.storage_size, null, Surface.cause.call)) return error.MachineOpenSourceFlag;
    var no_write = sink;
    no_write.flags = Surface.stream_flags.commit;
    bad = plan;
    bad.sink = &no_write;
    if (!machineOpenFails(&bad, @ptrCast(&r.workspace[0]), res.storage_size, null, Surface.cause.call)) return error.MachineOpenSinkFlag;
    if (!machineOpenFails(&plan, null, 0, null, Surface.cause.call)) return error.MachineOpenNoMemory;
    if (!machineOpenFails(&plan, @ptrCast(&r.workspace[0]), res.storage_size, &allocator, Surface.cause.call)) return error.MachineOpenBothMemory;
    var bad_allocator = allocator;
    bad_allocator.header.kind = Surface.kind.plan;
    if (!machineOpenFails(&plan, null, 0, &bad_allocator, Surface.cause.call)) return error.MachineOpenAllocatorKind;

    var replay_source_ctx = MachineSource{ .data = &payload, .pos = payload.len };
    var replay_sink_ctx = MachineSink{ .data = r.encoded };
    var replay_source = machineSourceStreamSized(&replay_source_ctx);
    var replay_sink = machineSinkStream(&replay_sink_ctx, false);
    var replay_plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &replay_source, &replay_sink);
    replay_plan.flags = Surface.plan_flags.replay;
    var replay_res = std.mem.zeroes(Surface.Resolution);
    var replay_fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&replay_plan, &replay_res, &replay_fault);
    var replay_handle: ?*Surface.Handle = null;
    try machineOpen(&replay_plan, r.workspace[0..@intCast(replay_res.storage_size)], &replay_handle, &replay_fault);
    if (replay_source_ctx.pos != 0) return error.MachineReplayRewind;
    if (stdk_control(replay_handle, Surface.op.close) != Surface.status.ok) return error.MachineReplayClose;

    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, 99, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.MachineAdvanceUnknownOp;
    if (!machineHandleFailure(handle, Surface.cause.call)) return error.MachineAdvanceUnknownOpFault;
    if (stdk_control(handle, Surface.op.step) != Surface.status.fail) return error.MachineControlWrongOp;
    if (!machineHandleFailure(handle, Surface.cause.call)) return error.MachineControlWrongOpFault;
    var meta = std.mem.zeroes(Surface.Metadata);
    const metadata_size = @sizeOf(Surface.Metadata);
    meta.header = .{ .structure_size = metadata_size, .kind = Surface.kind.metadata };
    if (stdk_entry(handle, Surface.op.count, &meta) != Surface.status.fail) return error.MachineEntryShouldFail;
    if (!machineHandleFailure(handle, Surface.cause.unsupported)) return error.MachineEntryUnsupported;
    if (stdk_entry(handle, 99, &meta) != Surface.status.fail) return error.MachineEntryUnknownOp;
    if (!machineHandleFailure(handle, Surface.cause.call)) return error.MachineEntryUnknownOpFault;
    meta.header.kind = Surface.kind.plan;
    if (stdk_entry(handle, Surface.op.count, &meta) != Surface.status.fail) return error.MachineEntryBadMetadata;
    if (!machineHandleFailure(handle, Surface.cause.call)) return error.MachineEntryBadMetadataFault;
    if (stdk_entry(handle, Surface.op.count, null) != Surface.status.fail) return error.MachineEntryNullMetadata;
    if (!machineHandleFailure(handle, Surface.cause.call)) return error.MachineEntryNullMetadataFault;
    var unaligned_progress_storage: [@sizeOf(Surface.Progress) + 8]u8 align(8) = @splat(0);
    const bad_progress: *align(1) Surface.Progress = @ptrCast(&unaligned_progress_storage[1]);
    if (stdk_advance(handle, Surface.op.step, bad_progress) != Surface.status.fail) return error.MachineAdvanceMisalignedProgress;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineMalformedClose;

    if (stdk_advance(null, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.MachineAdvanceNullHandle;
    if (stdk_control(null, Surface.op.close) != Surface.status.fail) return error.MachineControlNullHandle;
    var null_handle_fault = std.mem.zeroes(Surface.Fault);
    if (stdk_failure(null, &null_handle_fault) != Surface.status.fail or null_handle_fault.cause != Surface.cause.call) return error.MachineFailureNullHandle;
    var handle_bytes: [@sizeOf(?*Surface.Handle) + 8]u8 align(8) = @splat(0);
    const bad_handle: *align(1) Surface.Handle = @ptrFromInt(@intFromPtr(&handle_bytes[1]));
    if (stdk_advance(bad_handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.MachineAdvanceMisalignedHandle;
}

fn runMachineStorage(r: *Runner) anyerror!void {
    var payload: [64]u8 = undefined;
    harness.xorshiftFill(&payload, 0x1d4c6a8f0b3e5279);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.output };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_gzip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.MachineStorageWorkspace;
    if (res.storage_align < 1 or (res.storage_align & (res.storage_align - 1)) != 0) return error.MachineStorageAlignShape;

    var short_handle: ?*Surface.Handle = null;
    fault = std.mem.zeroes(Surface.Fault);
    if (stdk_open(&plan, @ptrCast(&r.workspace[0]), res.storage_size - 1, null, &short_handle, &fault) != Surface.status.fail) return error.MachineStorageShortAccepted;
    if (short_handle != null) return error.MachineStorageShortHandle;
    if (fault.cause != Surface.cause.capacity) return error.MachineStorageShortCause;
    if (fault.required != res.storage_size or fault.available != res.storage_size - 1) return error.MachineStorageShortNumbers;
    if (fault.format != machine_format_gzip or fault.header.kind != Surface.kind.fault or fault.header.structure_size != @sizeOf(Surface.Fault)) return error.MachineStorageShortFaultShape;

    var misaligned_handle: ?*Surface.Handle = null;
    fault = std.mem.zeroes(Surface.Fault);
    const misaligned_storage: ?*anyopaque = @ptrFromInt(@intFromPtr(r.workspace.ptr) + 1);
    if (stdk_open(&plan, misaligned_storage, res.storage_size, null, &misaligned_handle, &fault) != Surface.status.fail) return error.MachineStorageMisalignedAccepted;
    if (fault.cause != Surface.cause.call or misaligned_handle != null) return error.MachineStorageMisalignedCause;

    var allocator = machineAllocator();
    if (!machineOpenFails(&plan, null, 0, &allocator, Surface.cause.memory)) return error.MachineAllocatorMode;
    if (!machineOpenFails(&plan, @ptrCast(&r.workspace[0]), res.storage_size, &allocator, Surface.cause.call)) return error.MachineBothMemoryModes;
    if (!machineOpenFails(&plan, null, 0, null, Surface.cause.call)) return error.MachineNoMemoryMode;

    if (stdk_open(&plan, @ptrCast(&r.workspace[0]), res.storage_size - 1, null, null, &fault) != Surface.status.fail) return error.MachineNullOutAccepted;
    if (fault.cause != Surface.cause.call) return error.MachineNullOutCause;

    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineStorageClose;
}

fn runMachineAllocator(r: *Runner) anyerror!void {
    var payload: [2048]u8 = undefined;
    harness.xorshiftFill(&payload, 0x4a7d2c91e6b3058f);
    var arena = MachineArena{};
    var allocator = machineArenaAllocator(&arena);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    arena.fail = true;
    var handle: ?*Surface.Handle = null;
    if (stdk_open(&plan, null, 0, &allocator, &handle, &fault) != Surface.status.fail) return error.MachineAllocatorOomAccepted;
    if (handle != null or fault.cause != Surface.cause.memory or arena.allocs != 1 or arena.frees != 0) return error.MachineAllocatorOomShape;
    arena.fail = false;
    handle = null;
    fault = std.mem.zeroes(Surface.Fault);
    if (stdk_open(&plan, null, 0, &allocator, &handle, &fault) != Surface.status.ok) return error.MachineAllocatorOpen;
    if (handle == null or arena.allocs != 2 or arena.frees != 0) return error.MachineAllocatorOpenShape;
    if (arena.last_size != res.storage_size or arena.last_align != res.storage_align) return error.MachineAllocatorRequest;
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineAllocatorEncodeAdvance;
    if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.MachineAllocatorEncodeState;
    if (progress.consumed != payload.len or progress.produced != sink_ctx.pos) return error.MachineAllocatorEncodeProgress;
    const encoded_len = sink_ctx.pos;
    if (encoded_len == 0 or encoded_len > r.encoded.len) return error.MachineAllocatorEncodeLength;
    if (arena.frees != 0) return error.MachineAllocatorEarlyFree;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineAllocatorClose;
    if (arena.frees != 1 or !arena.free_ok) return error.MachineAllocatorFree;

    source_ctx = .{ .data = r.encoded[0..encoded_len] };
    @memset(r.output, 0xa5);
    sink_ctx = .{ .data = r.output };
    source = machineSourceStream(&source_ctx);
    sink = machineSinkStream(&sink_ctx, true);
    plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_gzip, &source, &sink);
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    handle = null;
    fault = std.mem.zeroes(Surface.Fault);
    if (stdk_open(&plan, null, 0, &allocator, &handle, &fault) != Surface.status.ok) return error.MachineAllocatorDecodeOpen;
    if (arena.allocs != 3 or arena.frees != 1) return error.MachineAllocatorDecodeAlloc;
    progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineAllocatorDecodeAdvance;
    if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.MachineAllocatorDecodeState;
    if (progress.consumed != encoded_len or progress.produced != payload.len) return error.MachineAllocatorDecodeProgress;
    if (!std.mem.eql(u8, r.output[0..payload.len], &payload)) return error.MachineAllocatorDecodeMismatch;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineAllocatorDecodeClose;
    if (arena.frees != 2 or !arena.free_ok) return error.MachineAllocatorDecodeFree;
}

fn runMachinePrefix(r: *Runner) anyerror!void {
    var payload: [1024]u8 = undefined;
    harness.xorshiftFill(&payload, 0x5a6c1d3e9b8f2074);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok or progress.state != Surface.state.end) return error.MachinePrefixEncode;
    const encoded_len = sink_ctx.pos;
    if (encoded_len < 16 or encoded_len > r.encoded.len) return error.MachinePrefixEncodeLength;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachinePrefixClose;

    const prefix_len: usize = 8;
    source_ctx = .{ .data = r.encoded[prefix_len..encoded_len] };
    @memset(r.output, 0xa5);
    sink_ctx = .{ .data = r.output };
    source = machineSourceStream(&source_ctx);
    sink = machineSinkStream(&sink_ctx, true);
    plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_gzip, &source, &sink);
    plan.prefix = r.encoded.ptr;
    plan.prefix_len = prefix_len;
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    if (source_ctx.pos != 0) return error.MachinePrefixProbeConsumed;
    handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    if (source_ctx.pos != 0) return error.MachinePrefixOpenConsumed;
    progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachinePrefixDecode;
    if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.MachinePrefixDecodeState;
    if (progress.produced != payload.len or source_ctx.pos != encoded_len - prefix_len) return error.MachinePrefixProgress;
    if (!std.mem.eql(u8, r.output[0..payload.len], &payload)) return error.MachinePrefixMismatch;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachinePrefixDecodeClose;

    plan.prefix_len = 20_000;
    var large_res = std.mem.zeroes(Surface.Resolution);
    var large_fault = std.mem.zeroes(Surface.Fault);
    if (stdk_probe(&plan, &large_res, &large_fault) != Surface.status.fail) return error.MachinePrefixLargeAccepted;
    if (large_fault.cause != Surface.cause.capacity or large_fault.required != 20_000 or large_fault.available != 16 * 1024) return error.MachinePrefixLargeShape;
}

const CancelGate = struct {
    entered: std.atomic.Value(u32) = .init(0),
    done: std.atomic.Value(u32) = .init(0),
    handle: ?*Surface.Handle = null,
    control_status: Surface.Status = Surface.status.fail,

    fn cancelThread(self: *CancelGate) void {
        while (self.entered.load(.acquire) == 0) std.atomic.spinLoopHint();
        if (self.handle) |handle| {
            self.control_status = stdk_control(handle, Surface.op.cancel);
        }
        self.done.store(1, .release);
    }
};

fn cancelRead(userdata: ?*anyopaque, _: ?*anyopaque, _: u64, length: *u64, state: *Surface.State, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const gate: *CancelGate = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    if (gate.entered.swap(1, .acq_rel) == 0) {
        while (gate.done.load(.acquire) == 0) std.atomic.spinLoopHint();
    }
    length.* = 0;
    state.* = Surface.state.pending;
    return Surface.status.ok;
}

var machine_close_input: [64 * 1024]u8 = undefined;

fn runMachineControl(r: *Runner) anyerror!void {
    harness.xorshiftFill(&machine_close_input, 0x6c2e9a4f1d7b8305);
    var source_ctx = MachineSource{ .data = &machine_close_input };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, false);
    var plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.MachineCloseWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.ok) return error.MachineCloseFirstStep;
    if (progress.state != Surface.state.more or progress.consumed == 0) return error.MachineCloseFirstState;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineCloseUnfinished;
    if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.call) return error.MachineCloseAdvance;
    if (stdk_control(handle, Surface.op.close) != Surface.status.fail) return error.MachineDoubleClose;
    if (stdk_control(handle, Surface.op.cancel) != Surface.status.fail) return error.MachineCancelAfterClose;
    var closed_fault = std.mem.zeroes(Surface.Fault);
    if (stdk_failure(handle, &closed_fault) != Surface.status.fail or closed_fault.cause != Surface.cause.call) return error.MachineFailureAfterClose;

    var gate = CancelGate{};
    var sink_ctx2 = MachineSink{ .data = r.output };
    var sink2 = machineSinkStream(&sink_ctx2, false);
    var cancel_stream = Surface.Stream{
        .header = .{ .structure_size = @sizeOf(Surface.Stream), .kind = Surface.kind.stream },
        .flags = Surface.stream_flags.read,
        .userdata = &gate,
        .read = cancelRead,
        .write = null,
        .seek = null,
        .size = null,
        .commit = null,
    };
    var cancel_plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_gzip, &cancel_stream, &sink2);
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&cancel_plan, &res, &fault);
    handle = null;
    try machineOpen(&cancel_plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    gate.handle = handle;
    const thread = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, CancelGate.cancelThread, .{&gate});
    progress = std.mem.zeroes(Surface.Progress);
    const cancel_status = stdk_advance(handle, Surface.op.step, &progress);
    if (gate.entered.load(.acquire) == 0) gate.entered.store(1, .release);
    thread.join();
    if (gate.control_status != Surface.status.ok) return error.MachineCancelControlStatus;
    if (cancel_status != Surface.status.fail or progress.cause != Surface.cause.cancelled) return error.MachineCancelObserved;
    if (!machineHandleFailure(handle, Surface.cause.cancelled)) return error.MachineCancelFault;
    var retry = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.step, &retry) != Surface.status.fail or retry.cause != Surface.cause.cancelled) return error.MachineCancelSticky;
    if (stdk_control(handle, Surface.op.cancel) != Surface.status.ok) return error.MachineCancelIdempotent;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineCancelClose;
}

const machine_format_zlib: Surface.Format = 2;
const machine_format_lz4: Surface.Format = 11;
const machine_format_lz4_legacy: Surface.Format = 12;

fn machineRoundtripFormat(r: *Runner, format: Surface.Format, payload: []const u8) !void {
    var source_ctx = MachineSource{ .data = payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = if (format == machine_format_lz4) machineSourceStreamSized(&source_ctx) else machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.transform, Surface.verb.encode, format, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.MachineMatrixWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineMatrixEncode;
    if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.MachineMatrixEncodeState;
    if (progress.consumed != payload.len or progress.produced != sink_ctx.pos) return error.MachineMatrixEncodeProgress;
    const encoded_len = sink_ctx.pos;
    if (encoded_len == 0 or encoded_len > r.encoded.len) return error.MachineMatrixEncodeLength;
    if (sink_ctx.commits != 1) return error.MachineMatrixEncodeCommit;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineMatrixEncodeClose;

    var decode_source_ctx = MachineSource{ .data = r.encoded[0..encoded_len] };
    @memset(r.output, 0xa5);
    var decode_sink_ctx = MachineSink{ .data = r.output };
    source = if (format == machine_format_lz4) machineSourceStreamSized(&decode_source_ctx) else machineSourceStream(&decode_source_ctx);
    sink = machineSinkStream(&decode_sink_ctx, true);
    plan = machinePlan(Surface.family.transform, Surface.verb.decode, format, &source, &sink);
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineMatrixDecode;
    if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.MachineMatrixDecodeState;
    if (progress.consumed != encoded_len or progress.produced != payload.len) return error.MachineMatrixDecodeProgress;
    if (!std.mem.eql(u8, r.output[0..payload.len], payload)) return error.MachineMatrixMismatch;
    if (decode_sink_ctx.commits != 1) return error.MachineMatrixDecodeCommit;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineMatrixDecodeClose;
}

fn runMachineFormatMatrix(r: *Runner) anyerror!void {
    var payload: [4096]u8 = undefined;
    harness.xorshiftFill(&payload, 0x39a7c5e21b4d6f08);
    try machineRoundtripFormat(r, machine_format_deflate, &payload);
    try machineRoundtripFormat(r, machine_format_gzip, &payload);
    try machineRoundtripFormat(r, machine_format_zlib, &payload);
    try machineRoundtripFormat(r, machine_format_lz4, &payload);

    var empty_source_ctx = MachineSource{ .data = &.{} };
    var sink_ctx = MachineSink{ .data = r.output };
    var source = machineSourceStream(&empty_source_ctx);
    var sink = machineSinkStream(&sink_ctx, false);
    var plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_brotli, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    if (!harness.leaf_offprem_only) {
        try machineProbe(&plan, &res, &fault);
        if (res.storage_size > r.workspace.len) return error.MachineBrotliWorkspace;
        var handle: ?*Surface.Handle = null;
        try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
        if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineBrotliClose;
    }

    if (!harness.grammar_offprem_only) {
        var tar_input: [517]u8 = @splat(0);
        @memset(tar_input[124..136], '0');
        tar_input[135] = '5';
        @memcpy(tar_input[512..517], "hello");
        var tar_source_ctx = MachineSource{ .data = &tar_input };
        var tar_sink_ctx = MachineSink{ .data = r.output };
        source = machineSourceStream(&tar_source_ctx);
        sink = machineSinkStream(&tar_sink_ctx, true);
        plan = machinePlan(Surface.family.archive, Surface.verb.write, machine_format_tar, &source, &sink);
        res = std.mem.zeroes(Surface.Resolution);
        try machineProbe(&plan, &res, &fault);
        if (res.storage_size > r.workspace.len) return error.MachineTarWorkspace;
        var handle: ?*Surface.Handle = null;
        try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineTarAdvance;
        if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.MachineTarState;
        if (progress.consumed != tar_input.len or progress.produced != 2048 or tar_sink_ctx.pos != 2048) return error.MachineTarProgress;
        if (!std.mem.eql(u8, r.output[0..512], tar_input[0..512])) return error.MachineTarHeader;
        if (!std.mem.eql(u8, r.output[512..517], "hello")) return error.MachineTarData;
        if (!harness.allBytesEqual(r.output[517..2048], 0)) return error.MachineTarPadding;
        if (tar_sink_ctx.commits != 1) return error.MachineTarCommit;
        var entry_meta = std.mem.zeroes(Surface.Metadata);
        entry_meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
        if (stdk_entry(handle, Surface.op.begin, &entry_meta) != Surface.status.fail) return error.MachineTarEntry;
        if (!machineHandleFailure(handle, Surface.cause.unsupported)) return error.MachineTarEntryCause;
        if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineTarClose;
    }

    plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_lz4_legacy, &source, &sink);
    if (!machineProbeFails(&plan, Surface.cause.unsupported)) return error.MachineLz4LegacyGap;

    if (!harness.leaf_offprem_only) {
        try deflateTruncationPrefix(r);
    }
}
fn deflateTruncationPrefix(r: *Runner) !void {
    var payload: [65536]u8 = undefined;
    const phrase = "the quick brown fox jumps over the lazy dog. ";
    for (&payload, 0..) |*byte, index| {
        byte.* = @truncate(phrase[index % phrase.len] + (index / 900) % 4);
    }
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, false);
    var plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_deflate, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.MachineDeflateTruncWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineDeflateTruncEncode;
    if (progress.state != Surface.state.end or sink_ctx.pos != 593) return error.MachineDeflateTruncFrame;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineDeflateTruncEncodeClose;

    @memset(r.output, 0xa5);
    var trunc_source_ctx = MachineSource{ .data = r.encoded[0 .. sink_ctx.pos - 1] };
    var trunc_sink_ctx = MachineSink{ .data = r.output };
    source = machineSourceStream(&trunc_source_ctx);
    sink = machineSinkStream(&trunc_sink_ctx, false);
    plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_deflate, &source, &sink);
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    progress = std.mem.zeroes(Surface.Progress);
    const status = stdk_advance(handle, Surface.op.run, &progress);
    if (status != Surface.status.fail or progress.cause != Surface.cause.data) return error.MachineDeflateTruncStatus;
    if (progress.consumed != 592 or progress.produced != 32683) return error.MachineDeflateTruncCounts;
    if (trunc_sink_ctx.pos != 32683) return error.MachineDeflateTruncSink;
    if (!std.mem.eql(u8, r.output[0..32683], payload[0..32683])) return error.MachineDeflateTruncPrefix;
    if (!harness.allBytesEqual(r.output[32683..], 0xa5)) return error.MachineDeflateTruncOverrun;
    if (!machineHandleFailure(handle, Surface.cause.data)) return error.MachineDeflateTruncFailure;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineDeflateTruncClose;
}

fn runMachineEmptySource(r: *Runner) anyerror!void {
    var source_ctx = MachineSource{ .data = &.{} };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.MachineEmptyWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineEmptyEncode;
    if (progress.state != Surface.state.end or progress.consumed != 0) return error.MachineEmptyEncodeState;
    if (progress.produced == 0 or progress.produced != sink_ctx.pos) return error.MachineEmptyEncodeProduced;
    const encoded_len = sink_ctx.pos;
    if (sink_ctx.commits != 1) return error.MachineEmptyEncodeCommit;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineEmptyEncodeClose;

    var decode_source_ctx = MachineSource{ .data = r.encoded[0..encoded_len] };
    @memset(r.output, 0xa5);
    var decode_sink_ctx = MachineSink{ .data = r.output };
    source = machineSourceStream(&decode_source_ctx);
    sink = machineSinkStream(&decode_sink_ctx, true);
    plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_gzip, &source, &sink);
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.MachineEmptyDecode;
    if (progress.state != Surface.state.end or progress.consumed != encoded_len or progress.produced != 0) return error.MachineEmptyDecodeState;
    if (decode_sink_ctx.pos != 0) return error.MachineEmptyDecodeWrote;
    if (!harness.allBytesEqual(r.output, 0xa5)) return error.MachineEmptyDecodeTouched;
    if (decode_sink_ctx.commits != 1) return error.MachineEmptyDecodeCommit;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineEmptyDecodeClose;
}

fn runMachineLimits(r: *Runner) anyerror!void {
    var payload: [1024]u8 = undefined;
    harness.xorshiftFill(&payload, 0x5c8e2a7d1f4b9036);

    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, false);
    var plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &source, &sink);
    plan.limits.decoded = 64;
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.MachineLimitsWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.resource) return error.MachineDecodedLimit;
    if (progress.consumed != payload.len) return error.MachineDecodedLimitProgress;
    var limit_fault = std.mem.zeroes(Surface.Fault);
    if (stdk_failure(handle, &limit_fault) != Surface.status.ok or limit_fault.cause != Surface.cause.resource) return error.MachineDecodedLimitFault;
    if (limit_fault.required != payload.len or limit_fault.available != 64) return error.MachineDecodedLimitNumbers;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineDecodedLimitClose;

    source_ctx = .{ .data = &payload };
    sink_ctx = .{ .data = r.encoded };
    source = machineSourceStream(&source_ctx);
    sink = machineSinkStream(&sink_ctx, false);
    plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &source, &sink);
    plan.limits.step = 1;
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.resource) return error.MachineStepLimit;
    limit_fault = std.mem.zeroes(Surface.Fault);
    if (stdk_failure(handle, &limit_fault) != Surface.status.ok or limit_fault.cause != Surface.cause.resource) return error.MachineStepLimitFault;
    if (limit_fault.available != 1 or limit_fault.required <= 1) return error.MachineStepLimitNumbers;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineStepLimitClose;

    source_ctx = .{ .data = &payload };
    sink_ctx = .{ .data = r.encoded };
    source = machineSourceStream(&source_ctx);
    sink = machineSinkStream(&sink_ctx, false);
    plan = machinePlan(Surface.family.transform, Surface.verb.encode, machine_format_gzip, &source, &sink);
    plan.limits.encoded = 4;
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.step, &progress) != Surface.status.fail or progress.cause != Surface.cause.resource) return error.MachineEncodedLimit;
    limit_fault = std.mem.zeroes(Surface.Fault);
    if (stdk_failure(handle, &limit_fault) != Surface.status.ok or limit_fault.cause != Surface.cause.resource) return error.MachineEncodedLimitFault;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.MachineEncodedLimitClose;
}

fn machineSize(userdata: ?*anyopaque, bytes: *u64, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const ctx: *MachineSource = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    bytes.* = ctx.data.len;
    return Surface.status.ok;
}

fn machineSeek(userdata: ?*anyopaque, offset: i64, origin: u32, position: *u64, fault: *Surface.Fault) callconv(.c) Surface.Status {
    const ctx: *MachineSource = @ptrCast(@alignCast(userdata.?));
    fault.* = std.mem.zeroes(Surface.Fault);
    const base: i128 = switch (origin) {
        0 => 0,
        1 => @intCast(ctx.pos),
        2 => @intCast(ctx.data.len),
        else => return Surface.status.fail,
    };
    const target = base + offset;
    if (target < 0) return Surface.status.fail;
    ctx.pos = @intCast(target);
    position.* = @intCast(target);
    return Surface.status.ok;
}

fn machineSourceStreamSized(ctx: *MachineSource) Surface.Stream {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Stream), .kind = Surface.kind.stream },
        .flags = Surface.stream_flags.read | Surface.stream_flags.size | Surface.stream_flags.seek | Surface.stream_flags.rewind,
        .userdata = ctx,
        .read = machineRead,
        .write = null,
        .seek = machineSeek,
        .size = machineSize,
        .commit = null,
    };
}

fn optTag(family: u32, ordinal: u32) u32 {
    return (family << 16) | ordinal;
}

fn optScalar(buf: []u8, pos: *usize, tag: u32, value: u64) void {
    std.mem.writeInt(u32, buf[pos.*..][0..4], tag, .little);
    std.mem.writeInt(u32, buf[pos.* + 4 ..][0..4], 0, .little);
    std.mem.writeInt(u64, buf[pos.* + 8 ..][0..8], value, .little);
    pos.* += 16;
}

fn optBytes(buf: []u8, pos: *usize, tag: u32, value: []const u8) void {
    std.mem.writeInt(u32, buf[pos.*..][0..4], tag, .little);
    std.mem.writeInt(u32, buf[pos.* + 4 ..][0..4], 1, .little);
    std.mem.writeInt(u64, buf[pos.* + 8 ..][0..8], value.len, .little);
    pos.* += 16;
    @memcpy(buf[pos.*..][0..value.len], value);
    pos.* += value.len;
    const aligned = std.mem.alignForward(usize, pos.*, 8);
    @memset(buf[pos.*..aligned], 0);
    pos.* = aligned;
}

fn optChainOpen(buf: []u8, pos: *usize, tag: u32) void {
    std.mem.writeInt(u32, buf[pos.*..][0..4], tag, .little);
    std.mem.writeInt(u32, buf[pos.* + 4 ..][0..4], 2, .little);
    pos.* += 8;
}

fn optChainClose(buf: []u8, pos: *usize) void {
    std.mem.writeInt(u32, buf[pos.*..][0..4], 0, .little);
    std.mem.writeInt(u32, buf[pos.* + 4 ..][0..4], 0, .little);
    pos.* += 8;
}

fn bufferedPlan(
    verb: Surface.Verb,
    format: Surface.Format,
    source: ?*const Surface.Stream,
    sink: ?*const Surface.Stream,
    options: []const u8,
) Surface.Plan {
    var plan = machinePlan(Surface.family.transform, verb, format, source, sink);
    if (options.len > 0) {
        plan.options = @ptrCast(&options[0]);
        plan.options_size = options.len;
    }
    return plan;
}

fn bufferedRoundtrip(r: *Runner, format: Surface.Format, enc_options: []const u8, dec_options: []const u8, payload: []const u8) !usize {
    var source_ctx = MachineSource{ .data = payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStreamSized(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = bufferedPlan(Surface.verb.encode, format, &source, &sink, enc_options);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.BufferedWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.BufferedEncode;
    if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.BufferedEncodeState;
    if (progress.consumed != payload.len or progress.produced != sink_ctx.pos) return error.BufferedEncodeProgress;
    const encoded_len = sink_ctx.pos;
    if (encoded_len == 0 or encoded_len > r.encoded.len) return error.BufferedEncodeLength;
    if (sink_ctx.commits != 1) return error.BufferedEncodeCommit;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.BufferedEncodeClose;

    var decode_source_ctx = MachineSource{ .data = r.encoded[0..encoded_len] };
    @memset(r.output, 0xa5);
    var decode_sink_ctx = MachineSink{ .data = r.output };
    source = machineSourceStreamSized(&decode_source_ctx);
    sink = machineSinkStream(&decode_sink_ctx, true);
    plan = bufferedPlan(Surface.verb.decode, format, &source, &sink, dec_options);
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.BufferedDecodeWorkspace;
    var storage_len: usize = @intCast(res.storage_size);
    var attempt: usize = 0;
    while (attempt < 4) : (attempt += 1) {
        handle = null;
        try machineOpen(&plan, r.workspace[0..storage_len], &handle, &fault);
        progress = std.mem.zeroes(Surface.Progress);
        const status = stdk_advance(handle, Surface.op.run, &progress);
        if (status == Surface.status.ok) break;
        var fail_fault = std.mem.zeroes(Surface.Fault);
        if (stdk_failure(handle, &fail_fault) != Surface.status.ok) return error.BufferedDecodeFailure;
        if (fail_fault.cause != Surface.cause.capacity) return error.BufferedDecodeStatus;
        const required: usize = @intCast(fail_fault.required);
        if (required <= storage_len or required > r.workspace.len) return error.BufferedDecodeCapacity;
        if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.BufferedDecodeCloseRetry;
        decode_source_ctx.pos = 0;
        decode_sink_ctx.pos = 0;
        decode_sink_ctx.commits = 0;
        storage_len = required;
    }
    if (attempt == 4) return error.BufferedDecodeLoop;
    if (progress.state != Surface.state.end or progress.cause != Surface.cause.none) return error.BufferedDecodeState;
    if (progress.consumed != encoded_len or progress.produced != payload.len) return error.BufferedDecodeProgress;
    if (!std.mem.eql(u8, r.output[0..payload.len], payload)) return error.BufferedDecodeMismatch;
    if (decode_sink_ctx.commits != 1) return error.BufferedDecodeCommit;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.BufferedDecodeClose;
    return encoded_len;
}

fn runMachineBufferedZstd(r: *Runner) anyerror!void {
    var payload: [4096]u8 = undefined;
    harness.xorshiftFill(&payload, 0x51ab3c9d77e21f08);
    var options: [64]u8 = undefined;
    var pos: usize = 0;
    optScalar(&options, &pos, optTag(4, 1), 1 << 20);
    _ = try bufferedRoundtrip(r, machine_format_zstd, options[0..pos], options[0..pos], &payload);
}

fn runMachineBufferedMatrixA(r: *Runner) anyerror!void {
    var payload: [4096]u8 = undefined;
    harness.xorshiftFill(&payload, 0x2c41d8a90f63b527);
    _ = try bufferedRoundtrip(r, 6, &.{}, &.{}, &payload);
    _ = try bufferedRoundtrip(r, 18, &.{}, &.{}, &payload);
    var quality: [32]u8 = undefined;
    var qpos: usize = 0;
    optScalar(&quality, &qpos, optTag(4, 1), 5);
    _ = try bufferedRoundtrip(r, machine_format_brotli, quality[0..qpos], &.{}, &payload);
    var delta_opts: [32]u8 = undefined;
    var dpos: usize = 0;
    optScalar(&delta_opts, &dpos, optTag(10, 1), 4);
    _ = try bufferedRoundtrip(r, 17, delta_opts[0..dpos], delta_opts[0..dpos], &payload);
    var bcj_opts: [48]u8 = undefined;
    var bpos: usize = 0;
    optScalar(&bcj_opts, &bpos, optTag(10, 2), 4);
    optScalar(&bcj_opts, &bpos, optTag(10, 3), 0);
    _ = try bufferedRoundtrip(r, 15, bcj_opts[0..bpos], bcj_opts[0..bpos], &payload);
}

fn runMachineBufferedMatrixB(r: *Runner) anyerror!void {
    var payload: [4096]u8 = undefined;
    harness.xorshiftFill(&payload, 0x77d02b51ac194e63);
    var xz_opts: [64]u8 = undefined;
    var xpos: usize = 0;
    optScalar(&xz_opts, &xpos, optTag(7, 1), 4);
    optScalar(&xz_opts, &xpos, optTag(7, 4), 1 << 20);
    _ = try bufferedRoundtrip(r, 10, xz_opts[0..xpos], xz_opts[0..xpos], &payload);
    var dict_opts: [32]u8 = undefined;
    var dictpos: usize = 0;
    optScalar(&dict_opts, &dictpos, optTag(6, 1), 1 << 20);
    _ = try bufferedRoundtrip(r, 7, dict_opts[0..dictpos], dict_opts[0..dictpos], &payload);
    _ = try bufferedRoundtrip(r, 8, dict_opts[0..dictpos], dict_opts[0..dictpos], &payload);
    _ = try bufferedRoundtrip(r, 9, dict_opts[0..dictpos], &.{}, &payload);
    var seek_opts: [32]u8 = undefined;
    var spos: usize = 0;
    optScalar(&seek_opts, &spos, optTag(13, 1), 65536);
    _ = try bufferedRoundtrip(r, 4, seek_opts[0..spos], seek_opts[0..spos], &payload);
}

fn runMachineBufferedSpecial(r: *Runner) anyerror!void {
    var payload: [4096]u8 = undefined;
    harness.xorshiftFill(&payload, 0x13579bdf2468ace0);
    var ppmd_enc: [64]u8 = undefined;
    var ppos: usize = 0;
    optScalar(&ppmd_enc, &ppos, optTag(11, 1), 6);
    optScalar(&ppmd_enc, &ppos, optTag(11, 2), 1 << 20);
    var ppmd_dec: [96]u8 = undefined;
    var pdpos: usize = 0;
    optScalar(&ppmd_dec, &pdpos, optTag(11, 1), 6);
    optScalar(&ppmd_dec, &pdpos, optTag(11, 2), 1 << 20);
    optScalar(&ppmd_dec, &pdpos, optTag(11, 3), payload.len);
    _ = try bufferedRoundtrip(r, machine_format_ppmd, ppmd_enc[0..ppos], ppmd_dec[0..pdpos], &payload);

    var zdict_opts: [64]u8 = undefined;
    var zpos: usize = 0;
    optScalar(&zdict_opts, &zpos, optTag(13, 2), 1024);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStreamSized(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = bufferedPlan(Surface.verb.encode, machine_format_zdict, &source, &sink, zdict_opts[0..zpos]);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.ZdictWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.ZdictEncode;
    const dict_len = sink_ctx.pos;
    if (dict_len == 0 or dict_len > r.encoded.len) return error.ZdictLength;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.ZdictClose;
    var decode_source_ctx = MachineSource{ .data = r.encoded[0..dict_len] };
    @memset(r.output, 0xa5);
    var decode_sink_ctx = MachineSink{ .data = r.output };
    source = machineSourceStreamSized(&decode_source_ctx);
    sink = machineSinkStream(&decode_sink_ctx, true);
    plan = bufferedPlan(Surface.verb.decode, machine_format_zdict, &source, &sink, &.{});
    res = std.mem.zeroes(Surface.Resolution);
    try machineProbe(&plan, &res, &fault);
    handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.ZdictDecode;
    if (progress.produced == 0 or progress.produced != decode_sink_ctx.pos) return error.ZdictDecodeProgress;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.ZdictDecodeClose;

    var bcj2_ctx = MachineSource{ .data = &payload };
    var bcj2_sink_ctx = MachineSink{ .data = r.output };
    var bcj2_source = machineSourceStreamSized(&bcj2_ctx);
    var bcj2_sink = machineSinkStream(&bcj2_sink_ctx, false);
    const bcj2_plan = bufferedPlan(Surface.verb.decode, 16, &bcj2_source, &bcj2_sink, &.{});
    if (!machineProbeFails(&bcj2_plan, Surface.cause.call)) return error.Bcj2MissingStreams;
}

const machine_format_ppmd: Surface.Format = 13;
const machine_format_zdict: Surface.Format = 14;

fn runMachineBufferedOptions(r: *Runner) anyerror!void {
    var payload: [1024]u8 = undefined;
    harness.xorshiftFill(&payload, 0x0badf00d12345678);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var sized_source = machineSourceStreamSized(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var options: [64]u8 = undefined;
    var pos: usize = 0;
    optScalar(&options, &pos, optTag(4, 1), 1 << 20);

    var plain_source = machineSourceStream(&source_ctx);
    var plan = bufferedPlan(Surface.verb.decode, machine_format_zstd, &plain_source, &sink, options[0..pos]);
    if (!machineProbeFails(&plan, Surface.cause.unsupported)) return error.BufferedForwardOnly;

    plan = bufferedPlan(Surface.verb.encode, machine_format_zstd, &sized_source, &sink, options[0..pos]);
    plan.flags = Surface.plan_flags.bounded;
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    const bound = res.prefix_needed;
    if (bound == 0) return error.BufferedBoundZero;
    plan.flags = 0;
    const encoded_len = try bufferedRoundtrip(r, machine_format_zstd, options[0..pos], options[0..pos], &payload);
    if (bound < encoded_len) return error.BufferedBoundTooSmall;

    var bad_opts: [32]u8 = undefined;
    var bpos: usize = 0;
    optScalar(&bad_opts, &bpos, optTag(99, 1), 7);
    plan = bufferedPlan(Surface.verb.encode, machine_format_zstd, &sized_source, &sink, bad_opts[0..bpos]);
    if (!machineProbeFails(&plan, Surface.cause.call)) return error.BufferedUnknownTag;

    var quality_opts: [32]u8 = undefined;
    var qpos: usize = 0;
    optScalar(&quality_opts, &qpos, optTag(4, 1), 9);
    plan = bufferedPlan(Surface.verb.encode, machine_format_brotli, &sized_source, &sink, quality_opts[0..qpos]);
    if (!machineProbeFails(&plan, Surface.cause.unsupported)) return error.BufferedBrotliQuality;

    plan = bufferedPlan(Surface.verb.decode, machine_format_ppmd, &sized_source, &sink, &.{});
    if (!machineProbeFails(&plan, Surface.cause.call)) return error.BufferedPpmdUnpack;
}

const machine_format_zip: Surface.Format = 20;
const machine_format_cpio: Surface.Format = 23;
const machine_format_wim: Surface.Format = 27;

fn metaEntry(name: []const u8, size: u64, typeflag: u32) Surface.Metadata {
    return .{
        .header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata },
        .ordinal = 0,
        .count = 0,
        .name = @constCast(name.ptr),
        .name_capacity = name.len,
        .name_length = name.len,
        .link = null,
        .link_capacity = 0,
        .link_length = 0,
        .size = size,
        .mtime = 1_700_000_000,
        .mode = 0o644,
        .uid = 1000,
        .gid = 1000,
        .type = typeflag,
        .flags = Surface.metadata_flags.name | Surface.metadata_flags.size | Surface.metadata_flags.mtime |
            Surface.metadata_flags.mode | Surface.metadata_flags.uid | Surface.metadata_flags.gid |
            Surface.metadata_flags.type,
        .sink = null,
        .part_index = 0,
        .part_count = 0,
        .part_offset = 0,
        .part_size = 0,
        .method = 0,
        .encrypted = 0,
        .encoding = 0,
    };
}

fn archiveWrite(r: *Runner, format: Surface.Format, metas: []Surface.Metadata, data: []const u8, options: []const u8) !usize {
    var source_ctx = MachineSource{ .data = data };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStreamSized(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.archive, Surface.verb.write, format, &source, &sink);
    if (metas.len > 0) {
        plan.manifest = &metas[0];
        plan.manifest_count = metas.len;
    }
    if (options.len > 0) {
        plan.options = @ptrCast(&options[0]);
        plan.options_size = options.len;
    }
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.ArchiveWriteWorkspace;
    var handle: ?*Surface.Handle = null;
    var storage_len: usize = @intCast(res.storage_size);
    var open_attempt: usize = 0;
    while (true) : (open_attempt += 1) {
        handle = null;
        fault = std.mem.zeroes(Surface.Fault);
        if (stdk_open(&plan, @ptrCast(&r.workspace[0]), storage_len, null, &handle, &fault) == Surface.status.ok) break;
        if (fault.cause != Surface.cause.capacity) {
            std.debug.print("archive open fault cause={d} required={d} detail={s}\n", .{ fault.cause, fault.required, if (fault.detail) |d| std.mem.sliceTo(d, 0) else "(null)" });
            return error.MachineOpenFailed;
        }
        const required: usize = @intCast(fault.required);
        if (required <= storage_len or required > r.workspace.len or open_attempt >= 4) return error.MachineOpenFailed;
        source_ctx.pos = 0;
        sink_ctx.pos = 0;
        storage_len = required;
    }
    var progress = std.mem.zeroes(Surface.Progress);
    const status = stdk_advance(handle, Surface.op.run, &progress);
    if (status != Surface.status.ok) {
        var fail_fault = std.mem.zeroes(Surface.Fault);
        _ = stdk_failure(handle, &fail_fault);
        std.debug.print("archive write fault cause={d} detail={s}\n", .{ fail_fault.cause, if (fail_fault.detail) |d| std.mem.sliceTo(d, 0) else "(null)" });
        return error.ArchiveWriteAdvance;
    }
    if (progress.state != Surface.state.end or progress.produced != sink_ctx.pos) return error.ArchiveWriteProgress;
    if (sink_ctx.commits != 1) return error.ArchiveWriteCommit;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.ArchiveWriteClose;
    return sink_ctx.pos;
}

fn runMachineArchiveTar(r: *Runner) anyerror!void {
    if (harness.grammarOffpremSkip(r, "the offprem tar implementation serves only the zero uid and gid encode subset.")) return;
    var metas = [_]Surface.Metadata{
        metaEntry("a.txt", 5, '0'),
        metaEntry("dir/b.bin", 6, '0'),
    };
    metas[1].uid = 0;
    const encoded_len = try archiveWrite(r, machine_format_tar, &metas, "helloworld!", &.{});
    if (encoded_len == 0) return error.TarEmpty;

    var source_ctx = MachineSource{ .data = r.encoded[0..encoded_len] };
    var sink_ctx = MachineSink{ .data = r.output };
    var source = machineSourceStreamSized(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.archive, Surface.verb.read, machine_format_tar, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.TarReadWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);

    var meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    if (stdk_entry(handle, Surface.op.count, &meta) != Surface.status.ok) return error.TarCount;
    if (meta.count != 2) return error.TarCountValue;

    var name_buf: [64]u8 = undefined;
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.ordinal = 0;
    meta.name = &name_buf;
    meta.name_capacity = name_buf.len;
    if (stdk_entry(handle, Surface.op.info, &meta) != Surface.status.ok) {
        var ff = std.mem.zeroes(Surface.Fault);
        _ = stdk_failure(handle, &ff);
        std.debug.print("tar info fault cause={d} detail={s}\n", .{ ff.cause, if (ff.detail) |d| std.mem.sliceTo(d, 0) else "(null)" });
        return error.TarInfo;
    }
    if (meta.size != 5 or meta.name_length != 5 or !std.mem.eql(u8, name_buf[0..5], "a.txt")) return error.TarInfoFields;
    const tar_info_flags = Surface.metadata_flags.name | Surface.metadata_flags.size | Surface.metadata_flags.mtime | Surface.metadata_flags.uid | Surface.metadata_flags.type | Surface.metadata_flags.method | Surface.metadata_flags.encrypted | Surface.metadata_flags.encoding;
    if (meta.flags != tar_info_flags) return error.TarInfoFlags;
    if (meta.method != Surface.compression_method.store or meta.encrypted != 0 or meta.encoding != Surface.name_encoding.utf8) return error.TarMetadataFacts;

    var zero_uid_name: [64]u8 = undefined;
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.ordinal = 1;
    meta.name = &zero_uid_name;
    meta.name_capacity = zero_uid_name.len;
    if (stdk_entry(handle, Surface.op.info, &meta) != Surface.status.ok) return error.TarZeroUidInfo;
    if (meta.uid != 0 or (meta.flags & Surface.metadata_flags.uid) == 0) return error.TarZeroUidAbsent;
    if (meta.name_length != "dir/b.bin".len or !std.mem.eql(u8, zero_uid_name[0..meta.name_length], "dir/b.bin")) return error.TarZeroUidName;

    var progress = std.mem.zeroes(Surface.Progress);
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.ordinal = 0;
    if (stdk_entry(handle, Surface.op.begin, &meta) != Surface.status.ok) return error.TarBegin;
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.TarAdvance;
    if (progress.state != Surface.state.end or progress.produced != 5) return error.TarAdvanceProgress;
    if (!std.mem.eql(u8, r.output[0..5], "hello")) return error.TarEntryBytes;

    @memset(r.output, 0xa5);
    sink_ctx.pos = 0;
    sink_ctx.commits = 0;
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.ordinal = 1;
    if (stdk_entry(handle, Surface.op.begin, &meta) != Surface.status.ok) return error.TarBeginSecond;
    progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.TarAdvanceSecond;
    if (!std.mem.eql(u8, r.output[0..6], "world!")) return error.TarEntrySecondBytes;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.TarReadClose;
}

fn runMachineArchiveZip(r: *Runner) anyerror!void {
    var payload: [2048]u8 = undefined;
    harness.xorshiftFill(&payload, 0x8f3c2a19d7b64e05);
    var metas = [_]Surface.Metadata{metaEntry("x.bin", payload.len, '0')};
    const encoded_len = try archiveWrite(r, machine_format_zip, &metas, &payload, &.{});
    if (encoded_len == 0) return error.ZipEmpty;

    var source_ctx = MachineSource{ .data = r.encoded[0..encoded_len] };
    @memset(r.output, 0xa5);
    var sink_ctx = MachineSink{ .data = r.output };
    var source = machineSourceStreamSized(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.archive, Surface.verb.read, machine_format_zip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.ZipReadWorkspace;
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    if (stdk_entry(handle, Surface.op.count, &meta) != Surface.status.ok or meta.count != 1) return error.ZipCount;
    var name_buf: [64]u8 = undefined;
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.name = &name_buf;
    meta.name_capacity = name_buf.len;
    if (stdk_entry(handle, Surface.op.info, &meta) != Surface.status.ok) return error.ZipInfo;
    if (meta.size != payload.len or meta.name_length != 5 or !std.mem.eql(u8, name_buf[0..5], "x.bin")) return error.ZipInfoFields;
    const zip_info_flags = Surface.metadata_flags.name | Surface.metadata_flags.size | Surface.metadata_flags.type | Surface.metadata_flags.method | Surface.metadata_flags.encrypted | Surface.metadata_flags.encoding;
    if (meta.flags != zip_info_flags) return error.ZipInfoFlags;
    if (meta.method != Surface.compression_method.deflate or meta.encrypted != 0 or meta.encoding != Surface.name_encoding.utf8) return error.ZipMetadataFacts;
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    if (stdk_entry(handle, Surface.op.begin, &meta) != Surface.status.ok) return error.ZipBegin;
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.ZipAdvance;
    if (progress.produced != payload.len or !std.mem.eql(u8, r.output[0..payload.len], &payload)) return error.ZipBytes;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.ZipReadClose;
}

fn runMachineArchiveZipCorrupt(r: *Runner) anyerror!void {
    var metas = [_]Surface.Metadata{metaEntry("f.bin", 5, '0')};
    const encoded_len = try archiveWrite(r, machine_format_zip, &metas, "hello", &.{});
    if (encoded_len == 0) return error.ZipCorruptEmpty;
    var corrupted = false;
    var scan: usize = 0;
    while (scan + 20 <= encoded_len) : (scan += 1) {
        if (std.mem.eql(u8, r.encoded[scan..][0..4], "PK\x01\x02")) {
            r.encoded[scan + 16] ^= 0xff;
            corrupted = true;
            break;
        }
    }
    if (!corrupted) return error.ZipCorruptSetup;
    var source_ctx = MachineSource{ .data = r.encoded[0..encoded_len] };
    @memset(r.output, 0xa5);
    var sink_ctx = MachineSink{ .data = r.output };
    var source = machineSourceStreamSized(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.archive, Surface.verb.read, machine_format_zip, &source, &sink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    if (stdk_entry(handle, Surface.op.begin, &meta) != Surface.status.ok) {
        var fail_fault = std.mem.zeroes(Surface.Fault);
        if (stdk_failure(handle, &fail_fault) != Surface.status.ok) return error.ZipCorruptBeginCause;
        if (fail_fault.cause != Surface.cause.integrity and fail_fault.cause != Surface.cause.data) return error.ZipCorruptBeginCause;
    } else {
        var progress = std.mem.zeroes(Surface.Progress);
        if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.fail) return error.ZipCorruptAdvanceAccepted;
        if (progress.cause != Surface.cause.integrity and progress.cause != Surface.cause.data) return error.ZipCorruptAdvanceCause;
    }
    if (!harness.allBytesEqual(r.output, 0xa5)) return error.ZipCorruptSinkTouched;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.ZipCorruptClose;
}

fn runMachineArchiveSplit(r: *Runner) anyerror!void {
    if (harness.grammarOffpremSkip(r, "the offprem tar implementation serves only the zero uid and gid encode subset.")) return;
    var payload: [3000]u8 = undefined;
    harness.xorshiftFill(&payload, 0x44aa10c55e7d2091);
    const metas = [_]Surface.Metadata{metaEntry("big.bin", payload.len, '0')};
    var options: [32]u8 = undefined;
    var pos: usize = 0;
    optScalar(&options, &pos, optTag(2, 15), 1024);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.encoded };
    var source = machineSourceStreamSized(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.archive, Surface.verb.write, machine_format_tar, &source, &sink);
    plan.manifest = &metas[0];
    plan.manifest_count = 1;
    plan.options = @ptrCast(&options[0]);
    plan.options_size = pos;
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    if (res.storage_size > r.workspace.len) return error.SplitWorkspace;
    var handle: ?*Surface.Handle = null;
    var storage_len: usize = @intCast(res.storage_size);
    var open_attempt: usize = 0;
    while (true) : (open_attempt += 1) {
        handle = null;
        fault = std.mem.zeroes(Surface.Fault);
        if (stdk_open(&plan, @ptrCast(&r.workspace[0]), storage_len, null, &handle, &fault) == Surface.status.ok) break;
        if (fault.cause != Surface.cause.capacity) return error.SplitOpen;
        const required: usize = @intCast(fault.required);
        if (required <= storage_len or required > r.workspace.len or open_attempt >= 4) return error.SplitOpen;
        source_ctx.pos = 0;
        sink_ctx.pos = 0;
        storage_len = required;
    }
    var progress = std.mem.zeroes(Surface.Progress);
    if (stdk_advance(handle, Surface.op.run, &progress) != Surface.status.ok) return error.SplitAdvance;
    const total = sink_ctx.pos;
    if (total == 0 or progress.produced != total) return error.SplitProgress;
    var meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.part_index = 0;
    if (stdk_entry(handle, Surface.op.part, &meta) != Surface.status.ok) return error.SplitPart;
    const count = meta.part_count;
    if (count < 2) return error.SplitCount;
    var covered: u64 = 0;
    var index: u64 = 0;
    while (index < count) : (index += 1) {
        meta = std.mem.zeroes(Surface.Metadata);
        meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
        meta.part_index = index;
        if (stdk_entry(handle, Surface.op.part, &meta) != Surface.status.ok) return error.SplitPartIndex;
        if (meta.part_offset != covered) return error.SplitCoverage;
        covered += meta.part_size;
    }
    if (covered != total) return error.SplitCoverageTotal;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.SplitClose;
}

fn runMachineArchiveProbe(r: *Runner) anyerror!void {
    if (harness.grammarOffpremSkip(r, "the offprem tar implementation serves only the zero uid and gid encode subset.")) return;
    var payload: [512]u8 = undefined;
    harness.xorshiftFill(&payload, 0x600d1eaf12345678);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.output };
    var plain_source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, false);
    var plan = machinePlan(Surface.family.archive, Surface.verb.read, machine_format_tar, &plain_source, &sink);
    if (!machineProbeFails(&plan, Surface.cause.unsupported)) return error.ArchiveForwardOnly;

    var metas = [_]Surface.Metadata{metaEntry("a.txt", 5, '0')};
    const encoded_len = try archiveWrite(r, machine_format_tar, &metas, "hello", &.{});
    var read_ctx = MachineSource{ .data = r.encoded[0..encoded_len] };
    var read_sink_ctx = MachineSink{ .data = r.output };
    var sized = machineSourceStreamSized(&read_ctx);
    var rsink = machineSinkStream(&read_sink_ctx, false);
    plan = machinePlan(Surface.family.archive, Surface.verb.read, machine_format_tar, &sized, &rsink);
    var res = std.mem.zeroes(Surface.Resolution);
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&plan, &res, &fault);
    var handle: ?*Surface.Handle = null;
    try machineOpen(&plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    var name_buf: [2]u8 = undefined;
    var meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.name = &name_buf;
    meta.name_capacity = name_buf.len;
    if (stdk_entry(handle, Surface.op.info, &meta) != Surface.status.fail) return error.ArchiveInfoCapacityAccepted;
    var fail_fault = std.mem.zeroes(Surface.Fault);
    if (stdk_failure(handle, &fail_fault) != Surface.status.ok) return error.ArchiveInfoCapacityFault;
    if (fail_fault.cause != Surface.cause.capacity or fail_fault.required != 5 or fail_fault.available != 2) return error.ArchiveInfoCapacityNumbers;
    if (meta.name_length != 5) return error.ArchiveInfoCapacityLength;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.ArchiveProbeClose;
}

fn runMachineHardening(r: *Runner) anyerror!void {
    if (harness.grammarOffpremSkip(r, "the offprem tar implementation serves only the zero uid and gid encode subset.")) return;
    var payload: [64]u8 = undefined;
    harness.xorshiftFill(&payload, 0x5eed5eed5eed5eed);
    var source_ctx = MachineSource{ .data = &payload };
    var sink_ctx = MachineSink{ .data = r.output };
    var source = machineSourceStream(&source_ctx);
    var sink = machineSinkStream(&sink_ctx, true);
    var plan = machinePlan(Surface.family.transform, Surface.verb.decode, machine_format_gzip, &source, &sink);

    var overlay: [@sizeOf(Surface.Plan) + @sizeOf(Surface.Fault)]u8 align(8) = @splat(0xa5);
    @memcpy(overlay[0..@sizeOf(Surface.Plan)], std.mem.asBytes(&plan));
    const aliased_plan: *const Surface.Plan = @ptrCast(@alignCast(&overlay[0]));
    const aliased_fault: *Surface.Fault = @ptrCast(@alignCast(&overlay[@sizeOf(Surface.Plan) - 8]));
    var res = std.mem.zeroes(Surface.Resolution);
    if (stdk_probe(aliased_plan, &res, aliased_fault) != Surface.status.fail) return error.HardeningFaultOverlapAccepted;
    if (!std.mem.eql(u8, overlay[0..@sizeOf(Surface.Plan)], std.mem.asBytes(&plan))) return error.HardeningFaultOverlapWritten;

    var handle: ?*Surface.Handle = null;
    const fault_in_storage: *Surface.Fault = @ptrCast(@alignCast(&r.workspace[64]));
    @memset(r.workspace[64..][0..@sizeOf(Surface.Fault)], 0xa5);
    var fault_snapshot: [@sizeOf(Surface.Fault)]u8 = undefined;
    @memcpy(&fault_snapshot, r.workspace[64..][0..@sizeOf(Surface.Fault)]);
    if (stdk_open(&plan, @ptrCast(&r.workspace[0]), 4096, null, &handle, fault_in_storage) != Surface.status.fail) return error.HardeningFaultStorageAccepted;
    if (handle != null) return error.HardeningFaultStorageHandle;
    if (!std.mem.eql(u8, r.workspace[64..][0..@sizeOf(Surface.Fault)], &fault_snapshot)) return error.HardeningFaultStorageWritten;

    var metas = [_]Surface.Metadata{metaEntry("a.txt", 5, '0')};
    var write_ctx = MachineSource{ .data = "hello" };
    var write_sink_ctx = MachineSink{ .data = r.output };
    var write_source = machineSourceStreamSized(&write_ctx);
    var write_sink = machineSinkStream(&write_sink_ctx, true);
    var write_plan = machinePlan(Surface.family.archive, Surface.verb.write, machine_format_tar, &write_source, &write_sink);
    write_plan.manifest = &metas[0];
    write_plan.manifest_count = 1;
    metas[0].name_length = metas[0].name_capacity + 1;
    if (!machineProbeFails(&write_plan, Surface.cause.call)) return error.HardeningManifestNameLength;

    metas[0] = metaEntry("a.txt", 5, '0');
    var link_buf: [4]u8 = undefined;
    metas[0].link = &link_buf;
    metas[0].link_capacity = link_buf.len;
    metas[0].link_length = link_buf.len + 1;
    metas[0].flags |= Surface.metadata_flags.link;
    if (!machineProbeFails(&write_plan, Surface.cause.call)) return error.HardeningManifestLinkLength;

    metas[0] = metaEntry("a.txt", 5, '0');
    var chain_opts: [96]u8 = undefined;
    var cpos: usize = 0;
    optChainOpen(&chain_opts, &cpos, optTag(2, 5));
    optChainClose(&chain_opts, &cpos);
    write_plan.options = @ptrCast(&chain_opts[0]);
    write_plan.options_size = cpos;
    var fault = std.mem.zeroes(Surface.Fault);
    try machineProbe(&write_plan, &res, &fault);

    cpos = 0;
    optChainOpen(&chain_opts, &cpos, optTag(2, 5));
    optScalar(&chain_opts, &cpos, optTag(2, 1), 0);
    optScalar(&chain_opts, &cpos, optTag(2, 1), 0);
    optChainClose(&chain_opts, &cpos);
    write_plan.options_size = cpos;
    try machineProbe(&write_plan, &res, &fault);

    cpos = 0;
    optScalar(&chain_opts, &cpos, optTag(2, 1), 0);
    optScalar(&chain_opts, &cpos, optTag(2, 1), 0);
    write_plan.options_size = cpos;
    if (!machineProbeFails(&write_plan, Surface.cause.call)) return error.HardeningDuplicatePeer;

    var read_metas = [_]Surface.Metadata{metaEntry("a.txt", 5, '0')};
    const encoded_len = try archiveWrite(r, machine_format_tar, &read_metas, "hello", &.{});
    var read_ctx = MachineSource{ .data = r.encoded[0..encoded_len] };
    var read_sink_ctx = MachineSink{ .data = r.output };
    var read_source = machineSourceStreamSized(&read_ctx);
    var read_sink = machineSinkStream(&read_sink_ctx, true);
    var read_plan = machinePlan(Surface.family.archive, Surface.verb.read, machine_format_tar, &read_source, &read_sink);
    try machineProbe(&read_plan, &res, &fault);
    try machineOpen(&read_plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);

    var meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.ordinal = 99;
    meta.flags = 0x7777;
    meta.name_length = 12345;
    meta.link_length = 54321;
    if (stdk_entry(handle, Surface.op.info, &meta) != Surface.status.fail) return error.HardeningInfoOrdinalAccepted;
    if (meta.flags != 0x7777 or meta.name_length != 12345 or meta.link_length != 54321) return error.HardeningInfoMutatedOnFailure;
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.ordinal = 99;
    meta.flags = 0x7777;
    meta.name_length = 12345;
    meta.link_length = 54321;
    if (stdk_entry(handle, Surface.op.begin, &meta) != Surface.status.fail) return error.HardeningBeginOrdinalAccepted;
    if (meta.flags != 0x7777 or meta.name_length != 12345 or meta.link_length != 54321) return error.HardeningBeginMutatedOnFailure;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.HardeningReadClose;

    const empty_len = try archiveWrite(r, machine_format_tar, &.{}, "", &.{});
    read_ctx = MachineSource{ .data = r.encoded[0..empty_len] };
    read_sink_ctx = MachineSink{ .data = r.output };
    read_source = machineSourceStreamSized(&read_ctx);
    read_sink = machineSinkStream(&read_sink_ctx, true);
    read_plan = machinePlan(Surface.family.archive, Surface.verb.read, machine_format_tar, &read_source, &read_sink);
    try machineProbe(&read_plan, &res, &fault);
    try machineOpen(&read_plan, r.workspace[0..@intCast(res.storage_size)], &handle, &fault);
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    if (stdk_entry(handle, Surface.op.count, &meta) != Surface.status.ok or meta.count != 0) return error.HardeningEmptyCount;
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    meta.flags = 0x7777;
    if (stdk_entry(handle, Surface.op.info, &meta) != Surface.status.fail) return error.HardeningEmptyInfoAccepted;
    if (meta.flags != 0x7777) return error.HardeningEmptyInfoMutated;
    meta = std.mem.zeroes(Surface.Metadata);
    meta.header = .{ .structure_size = @sizeOf(Surface.Metadata), .kind = Surface.kind.metadata };
    if (stdk_entry(handle, Surface.op.begin, &meta) != Surface.status.fail) return error.HardeningEmptyBeginAccepted;
    if (stdk_control(handle, Surface.op.close) != Surface.status.ok) return error.HardeningEmptyClose;
}

pub const scenarios = harness.scenarios("boundary", &.{}, &.{
    .{
        .name = "boundary zstd failed in-place decode",
        .run = runZstdFailedDecode,
        .workspace_size = 64 << 20,
        .output_size = 2 << 20,
        .encoded_size = 2 << 20,
    },
    .{
        .name = "boundary empty sized callback source",
        .run = runEmptySizedCallback,
        .workspace_size = 64 * 1024,
        .output_size = 64,
        .encoded_size = 64,
    },
    .{
        .name = "boundary empty sized archive source",
        .run = runEmptySizedArchive,
        .workspace_size = 64 * 1024,
        .output_size = 64,
        .encoded_size = 64,
    },
    .{
        .name = "boundary abi type surface",
        .run = runAbiSurface,
        .workspace_size = 1,
        .output_size = 1,
        .encoded_size = 1,
    },
    .{
        .name = "boundary foreign version refused",
        .run = runForeignVersion,
        .workspace_size = 1,
        .output_size = 16,
        .encoded_size = 1,
    },
    .{
        .name = "boundary foreign unaligned pointer",
        .run = runForeignUnaligned,
        .workspace_size = 1,
        .output_size = 1,
        .encoded_size = 1,
    },
    .{
        .name = "boundary foreign query unsupported rows",
        .run = runForeignQuery,
        .workspace_size = 1,
        .output_size = 65536,
        .encoded_size = 1,
    },
    .{
        .name = "boundary foreign frame validation",
        .run = runForeignFrames,
        .workspace_size = 1,
        .output_size = 1,
        .encoded_size = 1,
    },
    .{
        .name = "abi type surface",
        .suite = "abi",
        .run = runAbiSurface,
        .workspace_size = 1,
        .output_size = 1,
        .encoded_size = 1,
    },
    .{
        .name = "boundary abi version and catalog",
        .run = runAbiVersionCatalog,
        .workspace_size = 1,
        .output_size = 1,
        .encoded_size = 1,
    },
    .{
        .name = "boundary machine gzip roundtrip",
        .run = runMachineGzipRoundtrip,
        .workspace_size = 2 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine short read write resume",
        .run = runMachineShortResume,
        .workspace_size = 2 << 20,
        .output_size = 4096,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine malformed plan and handle",
        .run = runMachineMalformed,
        .workspace_size = 2 << 20,
        .output_size = 65536,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine storage shortfall",
        .run = runMachineStorage,
        .workspace_size = 2 << 20,
        .output_size = 65536,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine plan prefix",
        .run = runMachinePrefix,
        .workspace_size = 2 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine allocator mode",
        .run = runMachineAllocator,
        .workspace_size = 2 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine control close and cancel",
        .run = runMachineControl,
        .workspace_size = 2 << 20,
        .output_size = 65536,
        .encoded_size = 262144,
    },
    .{
        .name = "boundary machine format matrix",
        .run = runMachineFormatMatrix,
        .workspace_size = 32 << 20,
        .output_size = 65536,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine empty source",
        .run = runMachineEmptySource,
        .workspace_size = 2 << 20,
        .output_size = 64,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine resource ceilings",
        .run = runMachineLimits,
        .workspace_size = 2 << 20,
        .output_size = 65536,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine buffered zstd roundtrip",
        .run = runMachineBufferedZstd,
        .workspace_size = 32 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine buffered matrix a",
        .run = runMachineBufferedMatrixA,
        .workspace_size = 64 << 20,
        .output_size = 8192,
        .encoded_size = 131072,
    },
    .{
        .name = "boundary machine buffered matrix b",
        .run = runMachineBufferedMatrixB,
        .workspace_size = 64 << 20,
        .output_size = 8192,
        .encoded_size = 131072,
    },
    .{
        .name = "boundary machine buffered special formats",
        .run = runMachineBufferedSpecial,
        .workspace_size = 64 << 20,
        .output_size = 16384,
        .encoded_size = 131072,
    },
    .{
        .name = "boundary machine buffered options probe",
        .run = runMachineBufferedOptions,
        .workspace_size = 32 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine archive tar manifest",
        .run = runMachineArchiveTar,
        .workspace_size = 4 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine archive zip roundtrip",
        .run = runMachineArchiveZip,
        .workspace_size = 32 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine archive zip corrupt crc",
        .run = runMachineArchiveZipCorrupt,
        .workspace_size = 32 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine archive tar split parts",
        .run = runMachineArchiveSplit,
        .workspace_size = 4 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine archive probe negotiation",
        .run = runMachineArchiveProbe,
        .workspace_size = 4 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "boundary machine hardening checks",
        .run = runMachineHardening,
        .workspace_size = 4 << 20,
        .output_size = 8192,
        .encoded_size = 65536,
    },
    .{
        .name = "catalog abi projection",
        .suite = "catalog",
        .run = runAbiCatalog,
        .workspace_size = 1,
        .output_size = 1,
        .encoded_size = 1,
    },
});

const std = @import("std");

const kernel = @import("kernel");
const contract = @import("interface").contract;
const surface = @import("interface").surface;

const CatalogEntry = struct {
    name: []const u8,
    kind: []const u8,
};

const LibraryEntry = struct {
    id: u32,
    name: []const u8,
};

const VendorCatalog = struct {
    descriptor_version: u32 = 0,
    libraries: []const LibraryEntry = &.{},
};

const Catalog = struct {
    epoch: u32 = 0,
    descriptors: []CatalogEntry,
    vendor: VendorCatalog = .{},
};

var failures: usize = 0;

fn check(ok_condition: bool, label: []const u8) void {
    if (ok_condition) {
        std.debug.print("ok {s}.\n", .{label});
    } else {
        std.debug.print("fail {s}.\n", .{label});
        failures += 1;
    }
}

const MockSource = struct {
    data: []const u8,
    offset: usize = 0,
    seen_low: u64 = 0,
    seen_high: u64 = 0,
    seek_calls: usize = 0,
    seek_target: u64 = 0,
    rewind_calls: usize = 0,
};

const MockSink = struct {
    buffer: [64]u8 = undefined,
    written: usize = 0,
    accept: usize = 0,
    calls: usize = 0,
    zero_first: bool = false,
};

fn mockSourceCallback(call: *kernel.envelope.Call) callconv(.c) u32 {
    const source: *MockSource = @ptrCast(@alignCast(call.callback_context orelse return kernel.envelope.Status.unsupported));
    const response = call.response orelse return kernel.envelope.Status.unsupported;
    const request = call.request orelse return kernel.envelope.Status.unsupported;
    source.seen_low = request.value_low;
    source.seen_high = request.value_high;
    if (call.operation.eql(kernel.vocabulary.ids.callback_size)) {
        response.value_low = source.data.len;
        return kernel.envelope.Status.ok;
    }
    if (call.operation.eql(kernel.vocabulary.ids.callback_rewind)) {
        source.rewind_calls += 1;
        source.offset = 0;
        return kernel.envelope.Status.ok;
    }
    if (call.operation.eql(kernel.vocabulary.ids.callback_seek)) {
        source.seek_calls += 1;
        source.seek_target = request.value_low;
        source.offset = std.math.cast(usize, request.value_low) orelse return kernel.envelope.Status.invalid_data;
        return kernel.envelope.Status.ok;
    }
    if (!call.operation.eql(kernel.vocabulary.ids.callback_read)) return kernel.envelope.Status.unsupported;
    const remaining = source.data.len - source.offset;
    const capacity: usize = @intCast(response.byte_capacity);
    const count = @min(capacity, remaining);
    if (count > 0) {
        const destination = response.bytes orelse return kernel.envelope.Status.unsupported;
        @memcpy(destination[0..count], source.data[source.offset..][0..count]);
    }
    source.offset += count;
    response.byte_length = count;
    return kernel.envelope.Status.ok;
}

fn mockSinkCallback(call: *kernel.envelope.Call) callconv(.c) u32 {
    const sink: *MockSink = @ptrCast(@alignCast(call.callback_context orelse return kernel.envelope.Status.unsupported));
    const response = call.response orelse return kernel.envelope.Status.unsupported;
    if (!call.operation.eql(kernel.vocabulary.ids.callback_write)) return kernel.envelope.Status.unsupported;
    sink.calls += 1;
    if (sink.zero_first) {
        if (sink.calls > 1) return kernel.envelope.Status.io_failure;
        response.byte_length = 0;
        return kernel.envelope.Status.ok;
    }
    const request = call.request orelse return kernel.envelope.Status.unsupported;
    const source = request.bytes orelse return kernel.envelope.Status.unsupported;
    const request_len = std.math.cast(usize, request.byte_length) orelse return kernel.envelope.Status.unsupported;
    var count = @min(request_len, sink.accept);
    if (sink.written + count > sink.buffer.len) count = sink.buffer.len - sink.written;
    if (count > 0) @memcpy(sink.buffer[sink.written..][0..count], source[0..count]);
    sink.written += count;
    response.byte_length = count;
    return kernel.envelope.Status.ok;
}

fn checkResourceStreamContract() void {
    var input: [37]u8 = undefined;
    for (&input, 0..) |*byte, index| byte.* = @intCast((index * 7 + 3) % 251);
    var source_context = MockSource{ .data = &input };
    var source_call = kernel.envelope.Call.init();
    source_call.callback = &mockSourceCallback;
    source_call.callback_context = &source_context;
    var source = kernel.resource.Resource.callbackRead(&source_call, 0, 0, 0);
    var sink_context = MockSink{ .accept = 2 };
    var sink_call = kernel.envelope.Call.init();
    sink_call.callback = &mockSinkCallback;
    sink_call.callback_context = &sink_context;
    var sink = kernel.resource.Resource.callbackWrite(&sink_call, 0, 1, 0);
    var bounded_writer = kernel.resource.BoundedWriter.init(&sink, 1 << 20);
    var bounded_reader: kernel.resource.BoundedReader = undefined;
    bounded_reader.init(&source, input.len);
    var reader_ok = true;
    const total = bounded_reader.reader.streamRemaining(&bounded_writer.writer) catch blk: {
        reader_ok = false;
        break :blk 0;
    };
    check(reader_ok and total == input.len and sink_context.written == input.len and bounded_reader.limit == 0 and std.mem.eql(u8, sink_context.buffer[0..input.len], &input), "bounded reader preserves partial writes");
    var zero_context = MockSink{ .zero_first = true };
    sink_call.callback_context = &zero_context;
    var zero_sink = kernel.resource.Resource.callbackWrite(&sink_call, 0, 1, 0);
    var zero_writer = kernel.resource.BoundedWriter.init(&zero_sink, 16);
    var zero_failed = false;
    zero_writer.writer.writeAll("abc") catch |err| {
        zero_failed = err == error.WriteFailed;
    };
    check(zero_failed and zero_context.calls == 1 and zero_context.written == 0, "bounded writer rejects zero progress");
}

fn containsMacro(header: []const u8, name: []const u8, value: anytype) bool {
    var buffer: [96]u8 = undefined;
    const line = std.mem.print(&buffer, "#define {s} UINT32_C({d})", .{ name, value }) catch return false;
    return std.mem.find(u8, header, line) != null;
}

fn checkWorkspaceContract() void {
    var plan = kernel.resource.WorkspacePlan.init(null);
    plan.take(u64, 1) catch unreachable;
    plan.take(u8, 1) catch unreachable;
    plan.take(u64, 1) catch unreachable;
    check(plan.required() == 24 + @alignOf(u64) - 1, "workspace plan reports worst-case alignment slack");
    var storage: [64]u8 align(@alignOf(u64)) = undefined;
    var covered = true;
    var residue: usize = 0;
    while (residue < @alignOf(u64)) : (residue += 1) {
        var workspace = kernel.resource.Workspace.init(storage[residue..].ptr, plan.required()) catch {
            covered = false;
            continue;
        };
        _ = workspace.take(u64, 1) catch {
            covered = false;
            continue;
        };
        _ = workspace.take(u8, 1) catch {
            covered = false;
            continue;
        };
        _ = workspace.take(u64, 1) catch {
            covered = false;
            continue;
        };
    }
    check(covered, "workspace plan capacity covers every unaligned base residue");
    var zero_plan = kernel.resource.WorkspacePlan.init(null);
    zero_plan.take(u8, 1) catch unreachable;
    zero_plan.take(u64, 0) catch unreachable;
    zero_plan.take(u8, 1) catch unreachable;
    check(zero_plan.required() == 2, "zero-count plan take is a no-op");
    var zero_workspace = kernel.resource.Workspace.init(null, 0) catch unreachable;
    _ = zero_workspace.take(u64, 0) catch unreachable;
    check(zero_workspace.cursor == 0 and zero_workspace.remaining() == 0, "zero-count workspace take is a no-op");
    var raw: [1]u8 = undefined;
    const zero_slice = kernel.resource.checkedMutBytes(raw[0..].ptr, 0) catch unreachable;
    check(zero_slice.len == 0 and zero_slice.ptr == raw[0..].ptr, "zero-length checked slice preserves the supplied pointer");
}

fn checkKernelAuthorities(catalog: Catalog) void {
    const id: contract.Id = kernel.envelope.Id{ .low = 3, .high = 7 };
    check(id.low == 3 and id.high == 7, "envelope id is the interface contract id");
    check(id.eql(contract.Id{ .low = 3, .high = 7 }) and contract.eql(id, kernel.envelope.Id{ .low = 3, .high = 7 }), "id equality helpers agree");
    check(!id.isZero() and (kernel.envelope.Id{ .low = 0, .high = 0 }).isZero(), "id zero detection");
    check((kernel.envelope.Id{ .low = 1, .high = 2 }).lessThan(kernel.envelope.Id{ .low = 9, .high = 2 }), "id order compares high then low");
    check(kernel.envelope.abi_epoch == 13 and catalog.epoch == kernel.envelope.abi_epoch, "catalog epoch matches the kernel epoch authority");
    const header = kernel.render.header;
    check(std.mem.find(u8, header, "@STDK_") == null, "rendered header has no unresolved marker");
    check(containsMacro(header, "STDK_ABI_EPOCH", kernel.envelope.abi_epoch), "rendered header carries the kernel epoch");
    check(kernel.envelope.Status.definitions.len == 10, "status definitions cover the vocabulary");
    for (kernel.envelope.Status.definitions, 0..) |definition, index| {
        check(definition.value == index, "status definitions follow the enum order");
        var name_buffer: [48]u8 = undefined;
        const macro_name = std.mem.print(&name_buffer, "STDK_STATUS_{s}", .{definition.name}) catch unreachable;
        check(containsMacro(header, macro_name, definition.value), definition.name);
    }
    const error_map = [_]struct { failure: kernel.vocabulary.Exception, status: u32 }{
        .{ .failure = error.CallException, .status = kernel.envelope.Status.invalid_call },
        .{ .failure = error.UnsupportedException, .status = kernel.envelope.Status.unsupported },
        .{ .failure = error.InternalException, .status = kernel.envelope.Status.internal_failure },
        .{ .failure = error.ResourceException, .status = kernel.envelope.Status.resource_limit },
        .{ .failure = error.CapacityException, .status = kernel.envelope.Status.insufficient_capacity },
        .{ .failure = error.DataException, .status = kernel.envelope.Status.invalid_data },
        .{ .failure = error.IntegrityException, .status = kernel.envelope.Status.integrity_failure },
        .{ .failure = error.IoException, .status = kernel.envelope.Status.io_failure },
    };
    for (error_map) |row| {
        check(kernel.vocabulary.statusFor(row.failure) == row.status, @errorName(row.failure));
    }
    check(containsMacro(header, "STDK_PROVIDER_ONPREM", kernel.envelope.provider.onprem), "provider onprem macro");
    check(containsMacro(header, "STDK_PROVIDER_OFFPREM", kernel.envelope.provider.offprem), "provider offprem macro");
    check(containsMacro(header, "STDK_PROVIDER_VENDOR", kernel.envelope.provider.vendor), "provider vendor macro");
    check(containsMacro(header, "STDK_PROVIDER_SYSTEM", kernel.envelope.provider.system), "provider system macro");
    check(containsMacro(header, "STDK_FOREIGN_ABI_VERSION", kernel.foreign.abi_version), "foreign abi version macro");
    check(containsMacro(header, "STDK_FOREIGN_DESCRIPTOR_VERSION", kernel.foreign.descriptor_version), "foreign descriptor version macro");
    check(containsMacro(header, "STDK_FOREIGN_QUERY_LIBRARIES", kernel.foreign.query_libraries), "foreign libraries macro");
    check(containsMacro(header, "STDK_FOREIGN_QUERY_FUNCTIONS", kernel.foreign.query_functions), "foreign functions macro");
    check(containsMacro(header, "STDK_FOREIGN_QUERY_LAYOUTS", kernel.foreign.query_layouts), "foreign layouts macro");
    check(containsMacro(header, "STDK_FOREIGN_QUERY_ENUMS", kernel.foreign.query_enums), "foreign enums macro");
    check(containsMacro(header, "STDK_FOREIGN_QUERY_CONSTANTS", kernel.foreign.query_constants), "foreign constants macro");
    check(containsMacro(header, "STDK_FOREIGN_QUERY_UNSUPPORTED", kernel.foreign.query_unsupported), "foreign unsupported macro");
    check(containsMacro(header, "STDK_COMPLETION_IN_PROGRESS", kernel.envelope.Completion.in_progress), "completion in-progress macro");
    check(containsMacro(header, "STDK_COMPLETION_DONE", kernel.envelope.Completion.done), "completion done macro");
    check(containsMacro(header, "STDK_COMPLETION_CANCELLING", kernel.envelope.Completion.cancelling), "completion cancelling macro");
    check(containsMacro(header, "STDK_COMPLETION_PENDING", kernel.envelope.Completion.pending), "completion pending macro");
    check(@sizeOf(kernel.envelope.Completion) == 16 and @sizeOf(kernel.envelope.Submission) == 16, "completion records keep their ABI size");
    var completion = kernel.envelope.Completion.init();
    check(completion.structure_size == 16 and completion.isValid(), "completion starts in progress");
    completion.state = kernel.envelope.Completion.cancelling;
    check(completion.isValid() and kernel.envelope.Completion.cancelling == 2, "completion accepts the cancelling state");
    check(kernel.envelope.Completion.pending == std.math.maxInt(u32), "completion pending sentinel");
    check(containsMacro(header, "STDK_SIZEOF_ID", @sizeOf(kernel.envelope.Id)), "id size macro");
    check(containsMacro(header, "STDK_SIZEOF_NODE", @sizeOf(kernel.envelope.Node)), "node size macro");
    check(containsMacro(header, "STDK_SIZEOF_CALL", @sizeOf(kernel.envelope.Call)), "call size macro");
    check(containsMacro(header, "STDK_SIZEOF_FOREIGN_VERSION", @sizeOf(kernel.foreign.VersionInfo)), "foreign version size macro");
    check(containsMacro(header, "STDK_SIZEOF_FOREIGN_QUERY", @sizeOf(kernel.foreign.QueryRequest)), "foreign query size macro");
    check(containsMacro(header, "STDK_SIZEOF_FOREIGN_CALL", @sizeOf(kernel.foreign.CallRequest)), "foreign call size macro");
    check(containsMacro(header, "STDK_SIZEOF_COMPLETION", @sizeOf(kernel.envelope.Completion)), "completion size macro");
    check(containsMacro(header, "STDK_SIZEOF_SUBMISSION", @sizeOf(kernel.envelope.Submission)), "submission size macro");
    check(std.mem.find(u8, header, "#define STDK_SIZEOF_TASK ") != null and std.mem.find(u8, header, "#define STDK_SIZEOF_EXECUTOR_VTABLE ") != null and std.mem.find(u8, header, "#define STDK_SIZEOF_EXECUTOR ") != null, "execution layout macros rendered");
    check(kernel.foreign.libraries.len == 11, "foreign library table count");
    for (kernel.foreign.libraries, 0..) |library, index| {
        const library_id: u32 = @intCast(index + 1);
        check(@backingInt(library) == library_id and kernel.foreign.Library.fromId(library_id) == library, "foreign library table order");
    }
    check(catalog.vendor.descriptor_version == kernel.foreign.descriptor_version, "catalog vendor descriptor version matches the authority");
    check(catalog.vendor.libraries.len == kernel.foreign.libraries.len, "catalog vendor library count matches the authority");
    for (catalog.vendor.libraries, 0..) |entry, index| {
        if (index >= kernel.foreign.libraries.len) break;
        const library = kernel.foreign.libraries[index];
        check(entry.id == @backingInt(library) and std.mem.eql(u8, entry.name, library.name()), "catalog vendor library row");
    }
    const external_profiles = [_][]const u8{
        "adler32", "crc32", "deflate",  "gzip",     "zlib", "bzip2",  "lzma",      "lzma2",       "zstd",
        "lz4",     "zip",   "sevenzip", "squashfs", "sha1", "sha256", "hmac_sha1", "hmac_sha256", "pbkdf2",
        "aes",     "xxh32", "xxh64",
    };
    inline for (external_profiles) |name| {
        if (kernel.catalog.findByName(name)) |descriptor| {
            check(kernel.availability.hasPolicy(descriptor.id), name);
        } else {
            check(false, name);
        }
    }
    check(!kernel.availability.hasPolicy(comptime kernel.catalog.idNamed("tar")), "internal-only profile has no availability policy");
}

fn checkCallbackTokenContract() void {
    var input: [37]u8 = undefined;
    for (&input, 0..) |*byte, index| byte.* = @intCast((index * 5 + 1) % 251);
    var source_context = MockSource{ .data = &input };
    var source_call = kernel.envelope.Call.init();
    source_call.callback = &mockSourceCallback;
    source_call.callback_context = &source_context;
    var source = kernel.resource.Resource.callbackRead(&source_call, 7, 11, 0);
    const declared = source.size() catch 0;
    check(declared == input.len and source_context.seen_low == 7 and source_context.seen_high == 11, "callback size carries both token words");
    var seek_ok = true;
    source.seek(5) catch {
        seek_ok = false;
    };
    check(seek_ok and source_context.seek_calls == 1 and source_context.seek_target == 5 and source_context.seen_low == 5 and source_context.seen_high == 0, "callback seek carries the offset in value_low and routes by callback context");
    var chunk: [8]u8 = undefined;
    const read_count = source.read(&chunk) catch 0;
    check(read_count == 8 and std.mem.eql(u8, &chunk, input[5..13]) and source_context.seen_low == 7 and source_context.seen_high == 11, "callback read after seek restores the token words");
    source.rewind() catch {};
    check(source_context.rewind_calls == 1 and source_context.seen_low == 7 and source_context.seen_high == 11 and source_context.offset == 0, "callback rewind carries both token words");
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    const allocator = arena.allocator();

    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next();
    const catalog_path = args.next() orelse return error.missing_argument;
    const text = try std.Io.Dir.cwd().readFileAlloc(init.io, catalog_path, allocator, .limited(1 << 24));
    const catalog = try std.json.parseFromSliceLeaky(Catalog, allocator, text, .{ .ignore_unknown_fields = true });

    const mapping = [_]struct { profile: []const u8, component: []const u8 }{
        .{ .profile = "deflate", .component = "deflate" },
        .{ .profile = "gzip", .component = "gzip" },
        .{ .profile = "tar", .component = "tar" },
        .{ .profile = "zip", .component = "zip" },
        .{ .profile = "zstd", .component = "zstd" },
        .{ .profile = "sevenzip", .component = "sevenzip" },
        .{ .profile = "bzip2", .component = "bzip2" },
        .{ .profile = "lzma", .component = "lzma" },
        .{ .profile = "lzma_file", .component = "lzma-file" },
        .{ .profile = "lzma2", .component = "lzma2" },
        .{ .profile = "xz", .component = "xz" },
        .{ .profile = "rar", .component = "rar" },
        .{ .profile = "zlib", .component = "zlib" },
        .{ .profile = "lz4", .component = "lz4" },
        .{ .profile = "zstd_seekable", .component = "zstd-seekable" },
        .{ .profile = "zdict", .component = "zdict" },
        .{ .profile = "crc32", .component = "crc32" },
        .{ .profile = "adler32", .component = "adler32" },
        .{ .profile = "xxh32", .component = "xxh32" },
        .{ .profile = "xxh64", .component = "xxh64" },
        .{ .profile = "sha1", .component = "sha1" },
        .{ .profile = "sha256", .component = "sha256" },
        .{ .profile = "hmac_sha1", .component = "hmac_sha1" },
        .{ .profile = "hmac_sha256", .component = "hmac_sha256" },
        .{ .profile = "pbkdf2", .component = "pbkdf2" },
        .{ .profile = "aes", .component = "aes" },
    };

    var catalog_profiles: usize = 0;
    for (catalog.descriptors) |entry| {
        if (!std.mem.eql(u8, entry.kind, "profile")) continue;
        catalog_profiles += 1;
        for (&mapping) |pair| {
            if (std.mem.eql(u8, entry.name, pair.profile)) {
                check(kernel.catalog.findByName(pair.component) != null, pair.profile);
            }
        }
    }
    const all = kernel.catalog.enumerate();
    check(catalog_profiles == all.len, "catalog profile count");
    check(all.len == 45, "descriptor count");
    for (all) |*descriptor| {
        check(kernel.catalog.findById(descriptor.id) == descriptor, "id lookup round trip");
    }

    for (all) |*descriptor| {
        var missing_non_encode = false;
        for (contract.verbsFor(descriptor.class)) |verb| {
            const encode_direction = verb == .encode or verb == .encode_stream or verb == .encode_ordinal;
            var present = false;
            for (descriptor.verbs) |declared| {
                if (declared == verb) present = true;
            }
            if (!present and !encode_direction) missing_non_encode = true;
        }
        check(!missing_non_encode, descriptor.name);
    }

    for (all) |*descriptor| {
        if (descriptor.volumes == 0) continue;
        var volumes_param = false;
        var volume_size_param = false;
        for (descriptor.parameters) |entry| {
            if (entry.family == 2 and entry.ordinal == 14) volumes_param = true;
            if (entry.family == 2 and entry.ordinal == 15) volume_size_param = true;
        }
        check(volumes_param, descriptor.name);
        check(volume_size_param, descriptor.name);
    }

    check(kernel.catalog.findByName("absent-component") == null, "absent lookup omitted");

    check(surface.status_ok == kernel.envelope.Status.ok, "surface ok matches the boundary status");
    check(surface.status_invalid_call == kernel.envelope.Status.invalid_call, "surface invalid_call matches the boundary status");
    check(surface.status_resource_limit == kernel.envelope.Status.resource_limit, "surface resource_limit matches the boundary status");

    checkResourceStreamContract();
    checkWorkspaceContract();
    checkKernelAuthorities(catalog);
    checkCallbackTokenContract();

    if (failures != 0) std.process.exit(1);
    std.debug.print("contract check: all checks passed.\n", .{});
}

const std = @import("std");

const libstd = @import("libstd");
const build_options = @import("options");

const abi = @import("abi.zig");
const catalog = @import("catalog.zig");
const harness = @import("harness.zig");

pub const machine = libstd.assembly.machine;
pub const Id = abi.Id;
pub const Status = abi.Status;
pub const records = abi.record;
pub const Allocator = records.Allocator;
pub const Cause = records.Cause;
pub const Family = records.Family;
pub const Fault = records.Fault;
pub const Format = records.Format;
pub const Handle = records.Handle;
pub const Limits = records.Limits;
pub const Metadata = records.Metadata;
pub const Op = records.Op;
pub const Plan = records.Plan;
pub const Progress = records.Progress;
pub const Resolution = records.Resolution;
pub const State = records.State;
pub const Stream = records.Stream;
pub const Verb = records.Verb;
pub const cause = records.cause;
pub const method = records.compression_method;
pub const family = records.family;
pub const kind = records.kind;
pub const metadata_flags = records.metadata_flags;
pub const encoding = records.name_encoding;
pub const op = records.op;
pub const plan_flags = records.plan_flags;
pub const provider = records.provider;
pub const state = records.state;
pub const machine_status = records.status;
pub const stream_flags = records.stream_flags;
pub const verb = records.verb;

pub const ReadFn = *const fn (?*anyopaque, ?*anyopaque, u64, *u64, *State, *Fault) callconv(.c) records.Status;
pub const WriteFn = *const fn (?*anyopaque, ?*const anyopaque, u64, *u64, *Fault) callconv(.c) records.Status;
pub const SeekFn = *const fn (?*anyopaque, i64, u32, *u64, *Fault) callconv(.c) records.Status;
pub const SizeFn = *const fn (?*anyopaque, *u64, *Fault) callconv(.c) records.Status;
pub const CommitFn = *const fn (?*anyopaque, *Fault) callconv(.c) records.Status;

const storage_alignment: usize = 16;

pub fn emptyFault() Fault {
    return .{
        .header = .{ .structure_size = @sizeOf(Fault), .kind = kind.fault },
        .cause = cause.none,
        .format = 0,
        .ordinal = 0,
        .required = 0,
        .available = 0,
        .detail = null,
    };
}

pub fn emptyResolution() Resolution {
    return .{
        .header = .{ .structure_size = @sizeOf(Resolution), .kind = kind.resolution },
        .family = 0,
        .verb = 0,
        .format = 0,
        .storage_size = 0,
        .storage_align = 0,
        .prefix_needed = 0,
    };
}

pub fn emptyProgress() Progress {
    return .{
        .header = .{ .structure_size = @sizeOf(Progress), .kind = kind.progress },
        .state = state.more,
        .cause = cause.none,
        .consumed = 0,
        .produced = 0,
        .entries = 0,
    };
}

pub fn emptyLimits() Limits {
    return .{
        .header = .{ .structure_size = @sizeOf(Limits), .kind = kind.limits },
        .encoded = 0,
        .decoded = 0,
        .work = 0,
        .entries = 0,
        .step = 0,
    };
}

pub fn emptyMetadata() Metadata {
    return .{
        .header = .{ .structure_size = @sizeOf(Metadata), .kind = kind.metadata },
        .ordinal = 0,
        .count = 0,
        .name = null,
        .name_capacity = 0,
        .name_length = 0,
        .link = null,
        .link_capacity = 0,
        .link_length = 0,
        .size = 0,
        .mtime = 0,
        .mode = 0,
        .uid = 0,
        .gid = 0,
        .type = 0,
        .flags = 0,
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

pub fn resetFault(fault: *Fault) void {
    fault.* = emptyFault();
}

pub fn detailText(fault: *const Fault) []const u8 {
    const pointer = fault.detail orelse return &.{};
    return std.mem.sliceTo(pointer, 0);
}

pub fn statusForCause(cause_value: Cause) u32 {
    return switch (cause_value) {
        cause.call => Status.invalid_call,
        cause.unsupported => Status.unsupported,
        cause.capacity, cause.memory => Status.insufficient_capacity,
        cause.data => Status.invalid_data,
        cause.integrity => Status.integrity_failure,
        cause.io => Status.io_failure,
        cause.resource => Status.resource_limit,
        cause.cancelled => Status.cancelled,
        else => Status.internal_failure,
    };
}

pub fn statusForFault(fault: *const Fault) u32 {
    return statusForCause(fault.cause);
}

pub fn statusOf(raw: records.Status, fault: *const Fault) u32 {
    if (raw == machine_status.ok) return Status.ok;
    return statusForCause(fault.cause);
}

pub fn capacityFault(required: u64, available: u64) Fault {
    var fault = emptyFault();
    fault.cause = cause.capacity;
    fault.required = required;
    fault.available = available;
    fault.detail = "stdk: the caller buffer is smaller than required";
    return fault;
}

pub fn spansOverlap(left: []const u8, right: []const u8) bool {
    if (left.len == 0 or right.len == 0) return false;
    const left_start = @intFromPtr(left.ptr);
    const right_start = @intFromPtr(right.ptr);
    return left_start < right_start + right.len and right_start < left_start + left.len;
}

pub fn overlapFault() Fault {
    var fault = emptyFault();
    fault.cause = cause.call;
    fault.detail = "stdk: the source and sink spans overlap";
    return fault;
}

pub fn guardOverlap(source: []const u8, sink: []const u8) ?Fault {
    if (!spansOverlap(source, sink)) return null;
    return overlapFault();
}

pub fn overlapStatus(source: []const u8, sink: []const u8) u32 {
    return if (spansOverlap(source, sink)) Status.invalid_call else Status.ok;
}

pub const LimitsSpec = struct {
    encoded: u64 = 0,
    decoded: u64 = 0,
    work: u64 = 0,
    entries: u64 = 0,
    step: u64 = 0,
};

pub fn limits(spec: LimitsSpec) Limits {
    return .{
        .header = .{ .structure_size = @sizeOf(Limits), .kind = kind.limits },
        .encoded = spec.encoded,
        .decoded = spec.decoded,
        .work = spec.work,
        .entries = spec.entries,
        .step = spec.step,
    };
}

pub fn attachLimits(plan: *Plan, spec: LimitsSpec) void {
    plan.limits = limits(spec);
}

pub fn uniformLimits(value: u64) LimitsSpec {
    return .{ .encoded = value, .decoded = value, .work = value, .entries = value };
}

pub const option_kind = struct {
    pub const scalar: u32 = 0;
    pub const bytes: u32 = 1;
};

pub const Option = struct {
    tag: u32,
    kind: u32 = option_kind.scalar,
    scalar: u64 = 0,
    bytes: []const u8 = &.{},
};

pub fn optionTag(family_value: u32, ordinal: u32) u32 {
    return (family_value << 16) | ordinal;
}

pub fn scalarOption(family_value: u32, ordinal: u32, value: u64) Option {
    return .{ .tag = optionTag(family_value, ordinal), .kind = option_kind.scalar, .scalar = value };
}

pub fn bytesOption(family_value: u32, ordinal: u32, bytes: []const u8) Option {
    return .{ .tag = optionTag(family_value, ordinal), .kind = option_kind.bytes, .bytes = bytes };
}

pub fn scalarOptionTag(tag: u32, value: u64) Option {
    return .{ .tag = tag, .kind = option_kind.scalar, .scalar = value };
}

pub fn bytesOptionTag(tag: u32, bytes: []const u8) Option {
    return .{ .tag = tag, .kind = option_kind.bytes, .bytes = bytes };
}

pub fn encodedOptionSize(option_records: []const Option) usize {
    var total: usize = 0;
    for (option_records) |record| {
        total += 16;
        if (record.kind == option_kind.bytes) {
            total += std.mem.alignForward(usize, record.bytes.len + 8, 8) - 8;
        }
    }
    return total;
}

pub fn encodeOptions(storage: []u8, option_records: []const Option) []u8 {
    const total = encodedOptionSize(option_records);
    std.debug.assert(total <= storage.len);
    var position: usize = 0;
    for (option_records) |record| {
        std.mem.writeInt(u32, storage[position..][0..4], record.tag, .little);
        std.mem.writeInt(u32, storage[position + 4 ..][0..4], record.kind, .little);
        position += 8;
        if (record.kind == option_kind.bytes) {
            std.mem.writeInt(u64, storage[position..][0..8], record.bytes.len, .little);
            position += 8;
            @memcpy(storage[position..][0..record.bytes.len], record.bytes);
            position += record.bytes.len;
            const aligned = std.mem.alignForward(usize, position, 8);
            @memset(storage[position..aligned], 0);
            position = aligned;
        } else {
            std.mem.writeInt(u64, storage[position..][0..8], record.scalar, .little);
            position += 8;
        }
    }
    return storage[0..position];
}

pub fn attachOptions(plan: *Plan, bytes: []const u8) void {
    plan.options = if (bytes.len == 0) null else @ptrCast(bytes.ptr);
    plan.options_size = bytes.len;
}

pub fn attachManifest(plan: *Plan, metas: []const Metadata) void {
    plan.manifest = if (metas.len == 0) null else &metas[0];
    plan.manifest_count = metas.len;
}

pub fn attachPrefix(plan: *Plan, bytes: []const u8) void {
    plan.prefix = if (bytes.len == 0) null else bytes.ptr;
    plan.prefix_len = bytes.len;
}

pub const Entry = struct {
    name: ?[]const u8 = null,
    link: ?[]const u8 = null,
    data: []const u8 = &.{},
    typeflag: ?u64 = null,
    uid: ?u64 = null,
    gid: ?u64 = null,
    mtime: ?u64 = null,
    mode: ?u64 = null,
};

pub fn metadataFor(item: Entry, ordinal: usize) Metadata {
    var meta = emptyMetadata();
    meta.ordinal = ordinal;
    if (item.name) |value| {
        meta.name = @constCast(value.ptr);
        meta.name_capacity = value.len;
        meta.name_length = value.len;
        meta.flags |= metadata_flags.name;
    }
    if (item.link) |value| {
        meta.link = @constCast(value.ptr);
        meta.link_capacity = value.len;
        meta.link_length = value.len;
        meta.flags |= metadata_flags.link;
    }
    meta.size = item.data.len;
    meta.flags |= metadata_flags.size;
    if (item.mtime) |value| {
        meta.mtime = value;
        meta.flags |= metadata_flags.mtime;
    }
    if (item.mode) |value| {
        meta.mode = @intCast(value);
        meta.flags |= metadata_flags.mode;
    }
    if (item.uid) |value| {
        meta.uid = value;
        meta.flags |= metadata_flags.uid;
    }
    if (item.gid) |value| {
        meta.gid = value;
        meta.flags |= metadata_flags.gid;
    }
    if (item.typeflag) |value| {
        meta.type = @intCast(value);
        meta.flags |= metadata_flags.type;
    }
    return meta;
}

pub fn manifest(storage: []Metadata, entries: []const Entry) []Metadata {
    std.debug.assert(entries.len <= storage.len);
    for (entries, 0..) |item, index| {
        storage[index] = metadataFor(item, index);
    }
    return storage[0..entries.len];
}

pub fn entryParts(entries: []const Entry, storage: [][]const u8) []const []const u8 {
    std.debug.assert(entries.len <= storage.len);
    for (entries, 0..) |item, index| {
        storage[index] = item.data;
    }
    return storage[0..entries.len];
}

pub fn descriptorForProfile(profile_id: Id) ?catalog.AbiDescriptor {
    const field = catalog.fieldNameForId(profile_id) orelse return null;
    const abi_catalog = catalog.last_abi orelse return null;
    for (abi_catalog.descriptors) |descriptor| {
        if (std.mem.eql(u8, descriptor.name, field) or catalog.hyphenatedEql(descriptor.name, field)) return descriptor;
    }
    return null;
}

pub fn formatForProfile(profile_id: Id) ?Format {
    const descriptor = descriptorForProfile(profile_id) orelse return null;
    return descriptor.format;
}

pub fn familyForProfile(profile_id: Id) ?Family {
    const descriptor = descriptorForProfile(profile_id) orelse return null;
    return descriptor.family;
}

pub fn providerDefaultField(field: []const u8, family_value: Family) u32 {
    const onprem_only = [_][]const u8{ "age", "cpio", "wim", "xar", "xip", "pkg", "brotli", "lzo", "ppmd", "zdict", "apfs", "dwarfs", "iso", "bcj", "bcj2", "delta" };
    for (onprem_only) |name| {
        if (std.mem.eql(u8, field, name)) return provider.onprem;
    }
    const impl: @TypeOf(build_options.leaf_impl) = if (family_value == 0 and !std.mem.eql(u8, field, "gzip") and !std.mem.eql(u8, field, "zlib") and !std.mem.eql(u8, field, "xz") and !std.mem.eql(u8, field, "lzma-file") and !std.mem.eql(u8, field, "zstd-seekable"))
        build_options.leaf_impl
    else
        build_options.grammar_impl;
    const system_flag: bool = if (family_value != 0)
        (build_options.leaf_system or build_options.grammar_system)
    else
        build_options.leaf_system;
    if (system_flag) return provider.system;
    return switch (impl) {
        .onprem, .mergeable, .system => provider.onprem,
        .offprem => provider.offprem,
        .vendor => provider.vendor,
    };
}

pub fn defaultProvider(profile_id: Id) u32 {
    const field = catalog.fieldNameForId(profile_id) orelse return provider.onprem;
    const family_value = familyForProfile(profile_id) orelse 0;
    return providerDefaultField(field, family_value);
}

pub const PlanSpec = struct {
    provider: ?u32 = null,
    flags: u32 = 0,
    options: []const u8 = &.{},
    manifest: []const Metadata = &.{},
    prefix: []const u8 = &.{},
    limits: LimitsSpec = .{},
};

pub const Request = struct {
    family: Family,
    verb: Verb,
    format: Format,
    provider: u32 = 0,
    flags: u32 = 0,
    options: []const u8 = &.{},
    manifest: []const Metadata = &.{},
    prefix: []const u8 = &.{},
    limits: LimitsSpec = .{},
    source: ?*const Stream = null,
    sink: ?*const Stream = null,
};

pub fn makePlan(request: Request) Plan {
    return .{
        .header = .{ .structure_size = @sizeOf(Plan), .kind = kind.plan },
        .family = request.family,
        .verb = request.verb,
        .format = request.format,
        .provider = request.provider,
        .flags = request.flags,
        .options = if (request.options.len == 0) null else @ptrCast(request.options.ptr),
        .options_size = request.options.len,
        .source = request.source,
        .sink = request.sink,
        .manifest = if (request.manifest.len == 0) null else &request.manifest[0],
        .manifest_count = request.manifest.len,
        .prefix = if (request.prefix.len == 0) null else request.prefix.ptr,
        .prefix_len = request.prefix.len,
        .limits = limits(request.limits),
        .reserved = null,
        .reserved_size = 0,
    };
}

pub fn transformPlan(verb_value: Verb, format_value: Format, source: ?*const Stream, sink: ?*const Stream) Plan {
    return makePlan(.{ .family = family.transform, .verb = verb_value, .format = format_value, .source = source, .sink = sink });
}

pub fn archivePlan(verb_value: Verb, format_value: Format, source: ?*const Stream, sink: ?*const Stream) Plan {
    return makePlan(.{ .family = family.archive, .verb = verb_value, .format = format_value, .source = source, .sink = sink });
}

pub fn profilePlan(profile_id: Id, verb_value: Verb, source: ?*const Stream, sink: ?*const Stream, spec: PlanSpec) ?Plan {
    const descriptor = descriptorForProfile(profile_id) orelse return null;
    return makePlan(.{
        .family = descriptor.family,
        .verb = verb_value,
        .format = descriptor.format,
        .provider = spec.provider orelse defaultProvider(profile_id),
        .flags = spec.flags,
        .options = spec.options,
        .manifest = spec.manifest,
        .prefix = spec.prefix,
        .limits = spec.limits,
        .source = source,
        .sink = sink,
    });
}

pub const SourceMode = enum { span, concat };

pub const Source = struct {
    mode: SourceMode = .span,
    data: []const u8 = &.{},
    parts: []const []const u8 = &.{},
    pos: usize = 0,
    part_index: usize = 0,
    part_pos: usize = 0,
    max_chunk: usize = 0,
    pending_first: bool = false,
    pending_every: usize = 0,
    calls: usize = 0,
    pending_returns: usize = 0,
    sized: bool = false,

    pub fn span(data: []const u8) Source {
        return .{ .data = data, .sized = true };
    }

    pub fn unsizedSpan(data: []const u8) Source {
        return .{ .data = data };
    }

    pub fn concat(parts: []const []const u8) Source {
        return .{ .mode = .concat, .parts = parts, .sized = true };
    }

    pub fn reset(self: *Source) void {
        self.pos = 0;
        self.part_index = 0;
        self.part_pos = 0;
        self.calls = 0;
        self.pending_returns = 0;
    }

    pub fn totalSize(self: *const Source) u64 {
        if (self.mode == .concat) {
            var total: u64 = 0;
            for (self.parts) |part| total += part.len;
            return total;
        }
        return self.data.len;
    }

    pub fn position(self: *const Source) u64 {
        if (self.mode == .concat) {
            var total: u64 = self.part_pos;
            for (self.parts[0..@min(self.part_index, self.parts.len)]) |part| total += part.len;
            return total;
        }
        return self.pos;
    }

    pub fn seekTo(self: *Source, target: u64) bool {
        switch (self.mode) {
            .span => {
                self.pos = std.math.cast(usize, target) orelse self.data.len;
                return true;
            },
            .concat => {
                var remaining = target;
                var index: usize = 0;
                while (index < self.parts.len) : (index += 1) {
                    const part = self.parts[index];
                    if (remaining <= part.len) {
                        self.part_index = index;
                        self.part_pos = @intCast(remaining);
                        return true;
                    }
                    remaining -= part.len;
                }
                self.part_index = self.parts.len;
                self.part_pos = 0;
                return remaining == 0;
            },
        }
    }

    pub fn materialized(self: *const Source) ?[]const u8 {
        if (self.mode != .span) return null;
        return self.data;
    }

    pub fn stream(self: *Source) Stream {
        return self.streamWithSize(self.sized);
    }

    pub fn streamWithSize(self: *Source, sized: bool) Stream {
        var flags: u32 = stream_flags.read;
        var seek_function: ?SeekFn = null;
        var size_function: ?SizeFn = null;
        if (sized) {
            flags |= stream_flags.size | stream_flags.seek | stream_flags.rewind;
            seek_function = sourceSeek;
            size_function = sourceSize;
        }
        return .{
            .header = .{ .structure_size = @sizeOf(Stream), .kind = kind.stream },
            .flags = flags,
            .userdata = self,
            .read = sourceRead,
            .write = null,
            .seek = seek_function,
            .size = size_function,
            .commit = null,
        };
    }
};

fn sourceRead(userdata: ?*anyopaque, out: ?*anyopaque, capacity: u64, length: *u64, state_out: *State, fault: *Fault) callconv(.c) records.Status {
    const self: *Source = @ptrCast(@alignCast(userdata orelse return machine_status.fail));
    fault.* = emptyFault();
    self.calls += 1;
    if ((self.pending_first and self.calls == 1) or (self.pending_every != 0 and self.calls % self.pending_every == 0)) {
        self.pending_returns += 1;
        length.* = 0;
        state_out.* = state.pending;
        return machine_status.ok;
    }
    const limit: usize = if (self.max_chunk != 0) @min(std.math.cast(usize, capacity) orelse std.math.maxInt(usize), self.max_chunk) else std.math.cast(usize, capacity) orelse std.math.maxInt(usize);
    switch (self.mode) {
        .span => {
            if (self.pos >= self.data.len) {
                length.* = 0;
                state_out.* = state.end;
                return machine_status.ok;
            }
            const take = @min(limit, self.data.len - self.pos);
            if (take == 0) {
                length.* = 0;
                state_out.* = state.pending;
                return machine_status.ok;
            }
            const destination: [*]u8 = @ptrCast(out orelse {
                length.* = 0;
                state_out.* = state.pending;
                return machine_status.ok;
            });
            @memcpy(destination[0..take], self.data[self.pos..][0..take]);
            self.pos += take;
            length.* = take;
            state_out.* = if (self.pos == self.data.len) state.end else state.more;
            return machine_status.ok;
        },
        .concat => {
            const destination: [*]u8 = @ptrCast(out orelse {
                length.* = 0;
                state_out.* = state.pending;
                return machine_status.ok;
            });
            var written: usize = 0;
            while (written < limit and self.part_index < self.parts.len) {
                const part = self.parts[self.part_index];
                const available = part.len - self.part_pos;
                if (available == 0) {
                    self.part_index += 1;
                    self.part_pos = 0;
                    continue;
                }
                const take = @min(limit - written, available);
                @memcpy(destination[written..][0..take], part[self.part_pos..][0..take]);
                self.part_pos += take;
                written += take;
                if (self.part_pos >= part.len) {
                    self.part_index += 1;
                    self.part_pos = 0;
                }
            }
            length.* = written;
            if (self.part_index >= self.parts.len) {
                state_out.* = state.end;
            } else if (written == 0) {
                state_out.* = state.pending;
            } else {
                state_out.* = state.more;
            }
            return machine_status.ok;
        },
    }
}

fn sourceSize(userdata: ?*anyopaque, bytes: *u64, fault: *Fault) callconv(.c) records.Status {
    const self: *Source = @ptrCast(@alignCast(userdata orelse return machine_status.fail));
    fault.* = emptyFault();
    bytes.* = self.totalSize();
    return machine_status.ok;
}

fn sourceSeek(userdata: ?*anyopaque, offset: i64, origin: u32, position: *u64, fault: *Fault) callconv(.c) records.Status {
    const self: *Source = @ptrCast(@alignCast(userdata orelse return machine_status.fail));
    fault.* = emptyFault();
    const base: i128 = switch (origin) {
        0 => 0,
        1 => @intCast(self.position()),
        2 => @intCast(self.totalSize()),
        else => return machine_status.fail,
    };
    const target = base + offset;
    if (target < 0 or target > std.math.maxInt(u64)) return machine_status.fail;
    if (!self.seekTo(@intCast(target))) return machine_status.fail;
    position.* = @intCast(target);
    return machine_status.ok;
}

pub const SinkMode = enum { span, staged, counting };

pub const Sink = struct {
    mode: SinkMode = .span,
    allocator: std.mem.Allocator = std.heap.page_allocator,
    data: []u8 = &.{},
    bytes: std.ArrayList(u8) = .empty,
    pos: usize = 0,
    total: u64 = 0,
    max_per_call: usize = 0,
    stall_every: usize = 0,
    calls: usize = 0,
    stall_returns: usize = 0,
    commits: usize = 0,
    with_commit: bool = false,
    fail_after: u64 = 0,
    fail_cause: Cause = cause.io,
    fail_code: u32 = 0,
    last_fail_status: u32 = 0,
    failed: bool = false,

    pub fn span(data: []u8) Sink {
        return .{ .mode = .span, .data = data };
    }

    pub fn staged(allocator: std.mem.Allocator, destination: []u8) Sink {
        return .{ .mode = .staged, .allocator = allocator, .data = destination };
    }

    pub fn counting() Sink {
        return .{ .mode = .counting };
    }

    pub fn reset(self: *Sink) void {
        self.bytes.clearRetainingCapacity();
        self.pos = 0;
        self.total = 0;
        self.calls = 0;
        self.stall_returns = 0;
        self.commits = 0;
        self.last_fail_status = 0;
        self.failed = false;
    }

    pub fn deinit(self: *Sink) void {
        self.bytes.deinit(self.allocator);
        self.bytes = .empty;
    }

    pub fn stagedBytes(self: *const Sink) []const u8 {
        return self.bytes.items;
    }

    pub fn publish(self: *Sink) u32 {
        if (self.mode != .staged) return Status.ok;
        const total_usize = std.math.cast(usize, self.total) orelse return Status.insufficient_capacity;
        if (total_usize > self.data.len) return Status.insufficient_capacity;
        if (total_usize > 0) @memcpy(self.data[0..total_usize], self.bytes.items[0..total_usize]);
        self.pos = total_usize;
        return Status.ok;
    }

    pub fn stream(self: *Sink) Stream {
        return self.streamWithCommit(self.with_commit);
    }

    pub fn streamWithCommit(self: *Sink, with_commit: bool) Stream {
        return .{
            .header = .{ .structure_size = @sizeOf(Stream), .kind = kind.stream },
            .flags = stream_flags.write | (if (with_commit) stream_flags.commit else 0),
            .userdata = self,
            .read = null,
            .write = sinkWrite,
            .seek = null,
            .size = null,
            .commit = if (with_commit) sinkCommit else null,
        };
    }
};

fn sinkFail(self: *Sink, fault: *Fault) records.Status {
    self.failed = true;
    self.last_fail_status = self.fail_code;
    fault.* = emptyFault();
    fault.cause = self.fail_cause;
    return machine_status.fail;
}

fn sinkCommit(userdata: ?*anyopaque, fault: *Fault) callconv(.c) records.Status {
    const self: *Sink = @ptrCast(@alignCast(userdata orelse return machine_status.fail));
    fault.* = emptyFault();
    self.commits += 1;
    return machine_status.ok;
}

fn sinkWrite(userdata: ?*anyopaque, input: ?*const anyopaque, length: u64, written: *u64, fault: *Fault) callconv(.c) records.Status {
    const self: *Sink = @ptrCast(@alignCast(userdata orelse return machine_status.fail));
    fault.* = emptyFault();
    self.calls += 1;
    if (self.stall_every != 0 and self.calls % self.stall_every == 0) {
        self.stall_returns += 1;
        written.* = 0;
        return machine_status.ok;
    }
    const requested = std.math.cast(usize, length) orelse {
        written.* = 0;
        return machine_status.fail;
    };
    var take: usize = requested;
    if (self.max_per_call != 0 and take > self.max_per_call) take = self.max_per_call;
    switch (self.mode) {
        .staged, .counting => {
            if (self.fail_after != 0 and self.total + take >= self.fail_after) return sinkFail(self, fault);
            if (self.mode == .staged) {
                const source: [*]const u8 = @ptrCast(input orelse {
                    written.* = 0;
                    return machine_status.ok;
                });
                self.bytes.appendSlice(self.allocator, source[0..take]) catch {
                    fault.* = emptyFault();
                    fault.cause = cause.memory;
                    return machine_status.fail;
                };
            }
            self.total += take;
            self.pos = @intCast(self.total);
            written.* = take;
            return machine_status.ok;
        },
        .span => {
            const room = if (self.pos < self.data.len) self.data.len - self.pos else 0;
            const accepted = @min(take, room);
            if (self.fail_after != 0 and self.total + accepted >= self.fail_after) return sinkFail(self, fault);
            if (accepted > 0) {
                const source: [*]const u8 = @ptrCast(input.?);
                @memcpy(self.data[self.pos..][0..accepted], source[0..accepted]);
            }
            self.pos += accepted;
            self.total += accepted;
            written.* = accepted;
            return machine_status.ok;
        },
    }
}

pub fn customReadStream(context: ?*anyopaque, read: ReadFn, seek: ?SeekFn, size: ?SizeFn) Stream {
    var flags: u32 = stream_flags.read;
    if (seek != null) flags |= stream_flags.seek | stream_flags.rewind;
    if (size != null) flags |= stream_flags.size;
    return .{
        .header = .{ .structure_size = @sizeOf(Stream), .kind = kind.stream },
        .flags = flags,
        .userdata = context,
        .read = read,
        .write = null,
        .seek = seek,
        .size = size,
        .commit = null,
    };
}

pub fn customWriteStream(context: ?*anyopaque, write: WriteFn, commit: ?CommitFn) Stream {
    return .{
        .header = .{ .structure_size = @sizeOf(Stream), .kind = kind.stream },
        .flags = stream_flags.write | (if (commit != null) stream_flags.commit else 0),
        .userdata = context,
        .read = null,
        .write = write,
        .seek = null,
        .size = null,
        .commit = commit,
    };
}

pub fn probe(plan: *const Plan, out: *Resolution, fault: *Fault) records.Status {
    return machine.probe(plan, out, fault);
}

pub fn open(plan: *const Plan, storage: ?*anyopaque, storage_len: u64, alloc: ?*const Allocator, out: *?*Handle, fault: *Fault) records.Status {
    return machine.open(plan, storage, storage_len, alloc, out, fault);
}

pub fn advance(handle: ?*Handle, op_value: Op, out: *Progress) records.Status {
    return machine.advance(handle, op_value, out);
}

pub fn control(handle: ?*Handle, op_value: Op) records.Status {
    return machine.control(handle, op_value);
}

pub fn failure(handle: ?*const Handle, out: *Fault) records.Status {
    return machine.lastFailure(handle, out);
}

pub fn entry(handle: ?*Handle, op_value: Op, metadata: *Metadata) records.Status {
    return machine.entry(handle, op_value, metadata);
}

pub const ProbeResult = struct {
    status: u32 = Status.ok,
    resolution: Resolution = std.mem.zeroes(Resolution),
    fault: Fault = std.mem.zeroes(Fault),
};

pub fn probePlan(plan: *const Plan) ProbeResult {
    var result = ProbeResult{
        .status = Status.ok,
        .resolution = emptyResolution(),
        .fault = emptyFault(),
    };
    const raw = machine.probe(plan, &result.resolution, &result.fault);
    result.status = statusOf(raw, &result.fault);
    return result;
}

pub fn prefixSource(plan: *Plan, source: *Source, needed: u64) usize {
    if (needed == 0) return 0;
    const bytes = source.materialized() orelse return 0;
    const take: usize = @intCast(@min(needed, @as(u64, bytes.len)));
    if (take == 0) return 0;
    plan.prefix = bytes.ptr;
    plan.prefix_len = take;
    if (!source.seekTo(take)) return 0;
    return take;
}

pub const Session = struct {
    plan: *Plan,
    resolution: Resolution = std.mem.zeroes(Resolution),
    progress: Progress = std.mem.zeroes(Progress),
    fault: Fault = std.mem.zeroes(Fault),
    handle: ?*Handle = null,
    consumed: u64 = 0,
    produced: u64 = 0,
    entries: u64 = 0,

    pub fn init(plan: *Plan) Session {
        return .{ .plan = plan };
    }

    pub fn probe(self: *Session) u32 {
        self.resolution = emptyResolution();
        self.fault = emptyFault();
        const raw = machine.probe(self.plan, &self.resolution, &self.fault);
        return statusOf(raw, &self.fault);
    }

    pub fn probeWithPrefix(self: *Session, source: *Source) u32 {
        var status_value = self.probe();
        if (status_value != Status.ok) return status_value;
        if (self.resolution.prefix_needed == 0) return status_value;
        if (prefixSource(self.plan, source, self.resolution.prefix_needed) == 0) return status_value;
        status_value = self.probe();
        return status_value;
    }

    pub fn openRaw(self: *Session, storage: ?*anyopaque, storage_len: u64, allocator: ?*const Allocator) u32 {
        self.handle = null;
        self.fault = emptyFault();
        const raw = machine.open(self.plan, storage, storage_len, allocator, &self.handle, &self.fault);
        return statusOf(raw, &self.fault);
    }

    pub fn open(self: *Session, storage: []u8) u32 {
        const pointer: ?*anyopaque = if (storage.len == 0) null else @ptrCast(storage.ptr);
        return self.openRaw(pointer, storage.len, null);
    }

    pub fn openAlloc(self: *Session, allocator: *const Allocator) u32 {
        return self.openRaw(null, 0, allocator);
    }

    pub fn advance(self: *Session, op_value: Op) u32 {
        self.progress = emptyProgress();
        const raw = machine.advance(self.handle, op_value, &self.progress);
        self.consumed += self.progress.consumed;
        self.produced += self.progress.produced;
        self.entries = self.progress.entries;
        if (raw == machine_status.ok) return Status.ok;
        self.fault = emptyFault();
        const failure_raw = machine.lastFailure(self.handle, &self.fault);
        if (failure_raw != machine_status.ok or self.fault.cause == cause.none) {
            self.fault.cause = self.progress.cause;
        }
        return statusForCause(self.fault.cause);
    }

    pub fn runToEnd(self: *Session) u32 {
        var guard: usize = 0;
        while (guard < 10_000) : (guard += 1) {
            const status_value = self.advance(op.run);
            if (status_value != Status.ok) return status_value;
            if (self.progress.state == state.end) return Status.ok;
        }
        self.fault = emptyFault();
        self.fault.cause = cause.io;
        return Status.io_failure;
    }

    pub fn close(self: *Session) u32 {
        const raw = machine.control(self.handle, op.close);
        if (raw == machine_status.ok) {
            self.handle = null;
            return Status.ok;
        }
        self.fault = emptyFault();
        _ = machine.lastFailure(self.handle, &self.fault);
        if (self.fault.cause == cause.none) self.fault.cause = cause.call;
        return statusForCause(self.fault.cause);
    }

    pub fn entry(self: *Session, entry_op: Op, metadata: *Metadata) u32 {
        const raw = machine.entry(self.handle, entry_op, metadata);
        if (raw == machine_status.ok) return Status.ok;
        self.fault = emptyFault();
        const failure_raw = machine.lastFailure(self.handle, &self.fault);
        if (failure_raw != machine_status.ok or self.fault.cause == cause.none) self.fault.cause = cause.call;
        return statusForCause(self.fault.cause);
    }
};

pub const InfoConfig = struct {
    provider: ?u32 = null,
    limits: LimitsSpec = .{},
};

pub const InfoOutcome = struct {
    status: u32 = Status.ok,
    fault: Fault = undefined,
    meta: Metadata = undefined,
};

pub fn openReadSession(r: *harness.Runner, session: *Session, source: *Source, storage_out: *?[]u8) u32 {
    var storage_len: usize = std.math.cast(usize, session.resolution.storage_size) orelse return Status.insufficient_capacity;
    var attempts: usize = 0;
    while (attempts < 64) : (attempts += 1) {
        if (storage_out.*) |slice| {
            r.gpa.free(slice);
            storage_out.* = null;
        }
        const storage = r.gpa.alloc(u8, storage_len) catch {
            session.fault = emptyFault();
            session.fault.cause = cause.memory;
            return Status.insufficient_capacity;
        };
        storage_out.* = storage;
        source.reset();
        if (session.plan.prefix_len > 0) _ = source.seekTo(session.plan.prefix_len);
        const status_value = session.open(storage);
        if (status_value == Status.ok) return Status.ok;
        if (status_value == Status.insufficient_capacity and session.fault.cause == cause.capacity) {
            const required = std.math.cast(usize, session.fault.required) orelse 0;
            if (required > storage_len and attempts < 63) {
                storage_len = required;
                continue;
            }
        }
        return status_value;
    }
    return Status.insufficient_capacity;
}

pub fn readInfo(r: *harness.Runner, profile_id: Id, archive: []const u8, ordinal: u64, name_buf: []u8, extra: []const Option, config: InfoConfig) InfoOutcome {
    var out = InfoOutcome{ .fault = emptyFault(), .meta = emptyMetadata() };
    var source = Source.span(archive);
    var sink = Sink.counting();
    var source_stream = source.stream();
    var sink_stream = sink.stream();
    var option_storage: [1024]u8 = undefined;
    const options = encodeOptions(&option_storage, extra);
    var plan = profilePlan(profile_id, verb.read, &source_stream, &sink_stream, .{
        .provider = config.provider,
        .options = options,
        .limits = config.limits,
    }).?;
    var session = Session.init(&plan);
    out.status = session.probe();
    if (out.status == Status.ok) {
        var storage: ?[]u8 = null;
        defer if (storage) |slice| r.gpa.free(slice);
        out.status = openReadSession(r, &session, &source, &storage);
        if (out.status == Status.ok) {
            var meta = emptyMetadata();
            meta.ordinal = ordinal;
            if (name_buf.len != 0) meta.name = name_buf.ptr;
            meta.name_capacity = name_buf.len;
            var link_buf: [4096]u8 = undefined;
            meta.link = &link_buf;
            meta.link_capacity = link_buf.len;
            out.status = session.entry(op.info, &meta);
            out.meta = meta;
            _ = session.close();
        }
    }
    out.fault = if (out.status == Status.ok) emptyFault() else session.fault;
    r.status = out.status;
    r.fault = out.fault;
    r.resolution = session.resolution;
    r.response.byte_length = if (out.status == Status.ok) out.meta.size else 0;
    return out;
}

pub const RunOptions = struct {
    workspace: ?[]u8 = null,
    negotiate: bool = true,
    prefix: bool = true,
    publish: bool = true,
    close: bool = true,
    op: Op = op.run,
    max_attempts: usize = 10_000,
    overlap_guard: bool = true,
    begin_ordinal: ?u64 = null,
};

pub const Outcome = struct {
    status: u32 = Status.ok,
    fault: Fault = std.mem.zeroes(Fault),
    resolution: Resolution = std.mem.zeroes(Resolution),
    progress: Progress = std.mem.zeroes(Progress),
    produced: u64 = 0,
    consumed: u64 = 0,
    entries: u64 = 0,
    advances: usize = 0,
    retries: usize = 0,
    storage_len: usize = 0,
    handle: ?*Handle = null,
};

pub fn execute(r: *harness.Runner, plan: *Plan, source: *Source, sink: *Sink, opts: RunOptions) Outcome {
    const outcome = executePlan(r, plan, source, sink, opts);
    r.status = outcome.status;
    r.fault = outcome.fault;
    r.resolution = outcome.resolution;
    r.progress = outcome.progress;
    r.response.byte_length = if (outcome.status == Status.ok) outcome.produced else 0;
    return outcome;
}

fn executePlan(r: *harness.Runner, plan: *Plan, source: *Source, sink: *Sink, opts: RunOptions) Outcome {
    var out = Outcome{ .status = Status.ok, .fault = emptyFault(), .resolution = emptyResolution(), .progress = emptyProgress() };
    if (opts.overlap_guard) {
        if (source.materialized()) |source_bytes| {
            if (guardOverlap(source_bytes, sink.data)) |fault| {
                out.status = Status.invalid_call;
                out.fault = fault;
                return out;
            }
        }
    }
    source.reset();
    sink.reset();
    var probe_result = probePlan(plan);
    out.resolution = probe_result.resolution;
    out.fault = probe_result.fault;
    if (probe_result.status != Status.ok) {
        out.status = probe_result.status;
        return out;
    }
    if (opts.prefix and out.resolution.prefix_needed > 0) {
        if (prefixSource(plan, source, out.resolution.prefix_needed) > 0) {
            probe_result = probePlan(plan);
            out.resolution = probe_result.resolution;
            out.fault = probe_result.fault;
            if (probe_result.status != Status.ok) {
                out.status = probe_result.status;
                return out;
            }
        }
    }
    const required_usize = std.math.cast(usize, out.resolution.storage_size) orelse {
        out.status = Status.insufficient_capacity;
        out.fault = capacityFault(out.resolution.storage_size, @intCast(std.math.maxInt(usize)));
        return out;
    };
    var explicit_cap: ?[]u8 = null;
    if (opts.workspace) |workspace| {
        if (workspace.len != 0) {
            if (required_usize > workspace.len) {
                out.status = Status.insufficient_capacity;
                out.fault = capacityFault(out.resolution.storage_size, @intCast(workspace.len));
                return out;
            }
            if (@intFromPtr(workspace.ptr) % storage_alignment == 0) explicit_cap = workspace;
        }
    }
    var storage_len: usize = required_usize;
    var owned: ?[]u8 = null;
    defer if (owned) |slice| r.gpa.free(slice);
    var negotiations: usize = 0;
    while (true) {
        var storage: []u8 = undefined;
        if (explicit_cap) |workspace| {
            storage = workspace;
            out.storage_len = workspace.len;
        } else {
            if (storage_len <= r.workspace.len and @intFromPtr(r.workspace.ptr) % storage_alignment == 0) {
                storage = r.workspace[0..storage_len];
            } else {
                if (owned) |slice| r.gpa.free(slice);
                owned = r.gpa.alloc(u8, storage_len) catch {
                    out.status = Status.internal_failure;
                    out.fault = emptyFault();
                    out.fault.cause = cause.memory;
                    return out;
                };
                storage = owned.?;
            }
            out.storage_len = storage_len;
        }
        source.reset();
        if (plan.prefix_len > 0 and plan.prefix != null) _ = source.seekTo(plan.prefix_len);
        sink.reset();
        out.fault = emptyFault();
        var handle: ?*Handle = null;
        const storage_pointer: ?*anyopaque = if (storage.len == 0) null else @ptrCast(storage.ptr);
        const open_raw = machine.open(plan, storage_pointer, storage.len, null, &handle, &out.fault);
        if (open_raw != machine_status.ok) {
            const open_status = statusOf(open_raw, &out.fault);
            if (open_status == Status.insufficient_capacity and explicit_cap == null and opts.negotiate and out.fault.cause == cause.capacity and negotiations < 64) {
                const required = std.math.cast(usize, out.fault.required) orelse 0;
                if (required > storage_len) {
                    storage_len = required;
                    negotiations += 1;
                    out.retries += 1;
                    continue;
                }
            }
            out.status = open_status;
            out.handle = null;
            return out;
        }
        out.handle = handle;
        if (opts.begin_ordinal) |ordinal| {
            var meta = emptyMetadata();
            meta.ordinal = ordinal;
            const entry_raw = machine.entry(handle, op.begin, &meta);
            if (entry_raw != machine_status.ok) {
                out.fault = emptyFault();
                _ = machine.lastFailure(handle, &out.fault);
                if (out.fault.cause == cause.none) out.fault.cause = cause.call;
                out.status = statusForCause(out.fault.cause);
                _ = machine.control(handle, op.close);
                out.handle = null;
                return out;
            }
        }
        var total_produced: u64 = 0;
        var total_consumed: u64 = 0;
        var last_entries: u64 = 0;
        var guard: usize = 0;
        var succeeded = false;
        var advance_status: u32 = Status.ok;
        while (guard < opts.max_attempts) : (guard += 1) {
            out.advances += 1;
            var progress = emptyProgress();
            const raw = machine.advance(handle, opts.op, &progress);
            out.progress = progress;
            total_produced += progress.produced;
            total_consumed += progress.consumed;
            last_entries = progress.entries;
            if (raw != machine_status.ok) {
                out.fault = emptyFault();
                const failure_raw = machine.lastFailure(handle, &out.fault);
                if (failure_raw != machine_status.ok or out.fault.cause == cause.none) out.fault.cause = progress.cause;
                advance_status = statusForCause(out.fault.cause);
                break;
            }
            if (progress.state == state.end) {
                succeeded = true;
                break;
            }
        }
        if (succeeded) {
            out.status = Status.ok;
            out.produced = total_produced;
            out.consumed = total_consumed;
            out.entries = last_entries;
            if (opts.close) {
                _ = machine.control(handle, op.close);
                out.handle = null;
            } else {
                out.handle = handle;
            }
            if (opts.publish and sink.mode == .staged) {
                const published = sink.publish();
                if (published != Status.ok) {
                    if (out.handle) |still_open| {
                        _ = machine.control(still_open, op.close);
                        out.handle = null;
                    }
                    out.status = published;
                    out.fault = capacityFault(sink.total, @intCast(sink.data.len));
                    return out;
                }
            }
            return out;
        }
        if (guard >= opts.max_attempts) {
            _ = machine.control(handle, op.close);
            out.handle = null;
            out.status = Status.io_failure;
            out.fault = emptyFault();
            out.fault.cause = cause.io;
            return out;
        }
        if (advance_status == Status.insufficient_capacity and explicit_cap == null and opts.negotiate and total_produced == 0 and out.fault.cause == cause.capacity and negotiations < 64) {
            const required = std.math.cast(usize, out.fault.required) orelse 0;
            if (required > storage_len) {
                _ = machine.control(handle, op.close);
                out.handle = null;
                storage_len = required;
                negotiations += 1;
                out.retries += 1;
                continue;
            }
        }
        out.status = advance_status;
        out.produced = total_produced;
        out.consumed = total_consumed;
        out.entries = last_entries;
        _ = machine.control(handle, op.close);
        out.handle = null;
        return out;
    }
}

fn forceFunctions(comptime T: type) void {
    for (@typeInfo(T).@"struct".decl_names) |name| {
        const value = @field(T, name);
        if (@typeInfo(@TypeOf(value)) == .@"fn") _ = &value;
    }
}

comptime {
    @setEvalBranchQuota(20_000);
    forceFunctions(@This());
    forceFunctions(Source);
    forceFunctions(Sink);
    forceFunctions(Session);
}

const std = @import("std");

const io = @import("../common/primitive/io.zig");
const envelope = @import("envelope.zig");
const vocabulary = @import("vocabulary.zig");
pub const Limits = @import("../common/primitive/limits.zig").Limits;

pub const Workspace = io.Workspace;
pub const WorkspacePlan = io.WorkspacePlan;
pub const checkedConstBytes = io.checkedConstBytes;
pub const checkedMutBytes = io.checkedMutBytes;
pub const Exception = vocabulary.Exception;
pub const capability_bit_range = vocabulary.resource_capability_bit_range;
pub const capability_bit_read = vocabulary.resource_capability_bit_read;
pub const capability_bit_replay = vocabulary.resource_capability_bit_replay;
pub const capability_bit_seek = vocabulary.resource_capability_bit_seek;
pub const capability_bit_size = vocabulary.resource_capability_bit_size;
pub const capability_bit_write = vocabulary.resource_capability_bit_write;

pub const Resource = struct {
    capabilities: u32,
    kind: Kind,
    offset: usize = 0,
    committed: u64 = 0,
    downstream_status: u32 = 0,

    pub const Callback = struct {
        call: *envelope.Call,
        token_low: u64,
        token_high: u64,
    };

    pub const Kind = union(enum) {
        direct_read: []const u8,
        direct_write: []u8,
        callback_read: Callback,
        callback_write: Callback,
    };

    pub fn directRead(bytes: []const u8, capabilities: u32) Resource {
        return .{ .capabilities = capabilities, .kind = .{ .direct_read = bytes } };
    }

    pub fn directWrite(bytes: []u8, capabilities: u32) Resource {
        return .{ .capabilities = capabilities, .kind = .{ .direct_write = bytes } };
    }

    pub fn callbackRead(call: *envelope.Call, token_low: u64, token_high: u64, capabilities: u32) Resource {
        return .{
            .capabilities = capabilities,
            .kind = .{ .callback_read = .{ .call = call, .token_low = token_low, .token_high = token_high } },
        };
    }

    pub fn callbackWrite(call: *envelope.Call, token_low: u64, token_high: u64, capabilities: u32) Resource {
        return .{
            .capabilities = capabilities,
            .kind = .{ .callback_write = .{ .call = call, .token_low = token_low, .token_high = token_high } },
        };
    }

    fn fromNode(call: *envelope.Call, node: *envelope.Node, capabilities: u32, comptime reading: bool) Exception!Resource {
        if (node.flags & envelope.node_flag_callback_resource == 0) {
            return if (reading)
                directRead(try checkedConstBytes(node.bytes, node.byte_length), capabilities)
            else
                directWrite(try checkedMutBytes(node.bytes, node.byte_capacity), capabilities);
        }
        return if (reading)
            callbackRead(call, node.value_low, node.value_high, capabilities)
        else
            callbackWrite(call, node.value_low, node.value_high, capabilities);
    }

    pub fn sourceFromNode(call: *envelope.Call, node: *envelope.Node, capabilities: u32) Exception!Resource {
        return fromNode(call, node, capabilities, true);
    }

    pub fn sinkFromNode(call: *envelope.Call, node: *envelope.Node, capabilities: u32) Exception!Resource {
        return fromNode(call, node, capabilities, false);
    }

    pub fn hasCapability(self: Resource, bit: u32) bool {
        return self.capabilities & bit != 0;
    }

    pub fn requireCapability(self: Resource, bit: u32) Exception!void {
        if (!self.hasCapability(bit)) return error.UnsupportedException;
    }

    pub fn size(self: *Resource) Exception!usize {
        switch (self.kind) {
            .direct_read => |bytes| return bytes.len,
            .callback_read => |callback| {
                const result = try self.invoke(callback, vocabulary.ids.callback_size, callback.token_low, callback.token_high, null, null);
                if (result.value_high != 0) return error.ResourceException;
                return std.math.cast(usize, result.value_low) orelse error.ResourceException;
            },
            else => return error.UnsupportedException,
        }
    }

    pub fn rewind(self: *Resource) Exception!void {
        switch (self.kind) {
            .direct_read, .direct_write => self.offset = 0,
            .callback_read => |callback| _ = try self.invoke(callback, vocabulary.ids.callback_rewind, callback.token_low, callback.token_high, null, null),
            .callback_write => {},
        }
    }

    pub fn seek(self: *Resource, offset: u64) Exception!void {
        switch (self.kind) {
            .direct_read => |bytes| {
                const target = std.math.cast(usize, offset) orelse return error.ResourceException;
                if (target > bytes.len) return error.DataException;
                self.offset = target;
            },
            .callback_read => |callback| _ = try self.invoke(callback, vocabulary.ids.callback_seek, offset, 0, null, null),
            else => return error.UnsupportedException,
        }
    }

    pub fn read(self: *Resource, staging: []u8) Exception!usize {
        if (staging.len == 0) return 0;
        switch (self.kind) {
            .direct_read => |bytes| {
                const remaining = bytes.len - self.offset;
                const byte_count = @min(staging.len, remaining);
                if (byte_count == 0) return 0;
                @memcpy(staging[0..byte_count], bytes[self.offset..][0..byte_count]);
                self.offset += byte_count;
                return byte_count;
            },
            .callback_read => |callback| {
                const result = try self.invoke(callback, vocabulary.ids.callback_read, callback.token_low, callback.token_high, null, staging);
                const bytes_read = std.math.cast(usize, result.bytes) orelse return error.IoException;
                if (bytes_read > staging.len) return error.IoException;
                return bytes_read;
            },
            else => return error.UnsupportedException,
        }
    }

    pub fn write(self: *Resource, chunk: []const u8) Exception!usize {
        if (chunk.len == 0) return 0;
        switch (self.kind) {
            .direct_write => |destination| {
                if (chunk.len > destination.len - self.offset) return error.CapacityException;
                @memcpy(destination[self.offset..][0..chunk.len], chunk);
                self.offset += chunk.len;
                return chunk.len;
            },
            .callback_write => |callback| {
                const initial = self.committed;
                const result = try self.invoke(callback, vocabulary.ids.callback_write, callback.token_low, callback.token_high, chunk, null);
                const bytes_written = std.math.cast(usize, result.bytes) orelse return error.IoException;
                if (bytes_written > chunk.len) return error.IoException;
                self.committed = std.math.add(u64, initial, bytes_written) catch return error.ResourceException;
                return bytes_written;
            },
            else => return error.UnsupportedException,
        }
    }

    pub fn writeAll(self: *Resource, chunk: []const u8) Exception!void {
        var cursor: usize = 0;
        while (cursor < chunk.len) {
            const bytes_written = try self.write(chunk[cursor..]);
            if (bytes_written == 0) return error.IoException;
            cursor += bytes_written;
        }
    }

    pub fn materialize(self: *Resource, staging: []u8) Exception![]const u8 {
        var cursor: usize = 0;
        while (cursor < staging.len) {
            const bytes_read = try self.read(staging[cursor..]);
            if (bytes_read == 0) break;
            cursor += bytes_read;
        }
        if (cursor == staging.len) {
            var extra: [1]u8 = undefined;
            const tail_read = try self.read(&extra);
            if (tail_read != 0) return error.ResourceException;
        }
        return staging[0..cursor];
    }

    fn invoke(self: *Resource, callback: Callback, verb: envelope.Id, value_low: u64, value_high: u64, request_bytes: ?[]const u8, response_bytes: ?[]u8) Exception!CallbackResult {
        const call = callback.call.callback orelse return error.CallException;
        var request = envelope.Node.init();
        request.value_low = value_low;
        request.value_high = value_high;
        if (request_bytes) |bytes| {
            request.bytes = if (bytes.len == 0) null else @constCast(bytes.ptr);
            request.byte_capacity = bytes.len;
            request.byte_length = bytes.len;
        }
        var response = envelope.Node.init();
        if (response_bytes) |bytes| {
            response.bytes = if (bytes.len == 0) null else bytes.ptr;
            response.byte_capacity = bytes.len;
        }
        var callback_call = envelope.Call.init();
        callback_call.operation = verb;
        callback_call.request = &request;
        callback_call.response = &response;
        callback_call.callback_context = callback.call.callback_context;
        const status = call(&callback_call);
        if (status != envelope.Status.ok) {
            self.downstream_status = status;
            return error.IoException;
        }
        if (response_bytes != null and response.byte_length > response.byte_capacity) return error.IoException;
        return .{ .bytes = response.byte_length, .value_low = response.value_low, .value_high = response.value_high };
    }
};

pub const BoundedReader = struct {
    resource: *Resource,
    limit: u64,
    reader: std.Io.Reader,
    staging: [4096]u8,

    pub fn init(self: *BoundedReader, resource: *Resource, limit: u64) void {
        self.* = .{
            .resource = resource,
            .limit = limit,
            .reader = undefined,
            .staging = undefined,
        };
        self.reader = .{
            .vtable = &reader_vtable,
            .buffer = &self.staging,
            .seek = 0,
            .end = 0,
        };
    }
};

const reader_vtable = std.Io.Reader.VTable{ .stream = boundedReaderStream };

fn boundedReaderStream(reader: *std.Io.Reader, writer: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
    const self: *BoundedReader = @alignCast(@fieldParentPtr("reader", reader));
    if (self.limit == 0) return error.EndOfStream;
    const requested = @min(@backingInt(limit), std.math.cast(usize, self.limit) orelse std.math.maxInt(usize));
    if (requested == 0) return 0;
    var staged: [4096]u8 = undefined;
    const chunk = staged[0..@min(staged.len, requested)];
    const bytes_read = self.resource.read(chunk) catch return error.ReadFailed;
    if (bytes_read == 0) return error.EndOfStream;
    const written = writer.write(chunk[0..bytes_read]) catch return error.WriteFailed;
    if (written > bytes_read) return error.WriteFailed;
    self.limit -= written;
    return written;
}

pub const BoundedWriter = struct {
    resource: *Resource,
    limit: u64,
    writer: std.Io.Writer,

    pub fn init(resource: *Resource, limit: u64) BoundedWriter {
        return .{
            .resource = resource,
            .limit = limit,
            .writer = .{
                .vtable = &writer_vtable,
                .buffer = &.{},
                .end = 0,
            },
        };
    }
};

const writer_vtable = std.Io.Writer.VTable{ .drain = boundedWriterDrain };

fn boundedWriterDrain(writer: *std.Io.Writer, chunks: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
    const self: *BoundedWriter = @alignCast(@fieldParentPtr("writer", writer));
    if (chunks.len == 0) return 0;
    var total: usize = 0;
    for (chunks[0 .. chunks.len - 1]) |part| {
        total = std.math.add(usize, total, part.len) catch return error.WriteFailed;
    }
    const splatted = std.math.mul(usize, chunks[chunks.len - 1].len, splat) catch return error.WriteFailed;
    total = std.math.add(usize, total, splatted) catch return error.WriteFailed;
    if (total == 0) return 0;
    if (total > self.limit) return error.WriteFailed;
    var cursor: usize = 0;
    defer self.limit -= cursor;
    for (chunks[0 .. chunks.len - 1]) |part| {
        const bytes_written = self.resource.write(part) catch return error.WriteFailed;
        cursor += bytes_written;
        if (bytes_written < part.len) return cursor;
    }
    const last = chunks[chunks.len - 1];
    for (0..splat) |_| {
        const bytes_written = self.resource.write(last) catch return error.WriteFailed;
        cursor += bytes_written;
        if (bytes_written < last.len) return cursor;
    }
    return cursor;
}

const CallbackResult = struct { bytes: u64, value_low: u64, value_high: u64 };

const CallbackHarness = struct {
    data: []const u8,
    cursor: usize = 0,
    sink: [256]u8 = undefined,
    sink_len: usize = 0,
    response_status: u32 = 0,
    over_report: bool = false,
    short_write: usize = std.math.maxInt(usize),
    seen_token_low: u64 = 0,
    seen_token_high: u64 = 0,
};

fn harnessCallback(callback_call: *envelope.Call) callconv(.c) u32 {
    const harness: *CallbackHarness = @ptrCast(@alignCast(callback_call.callback_context orelse return envelope.Status.internal_failure));
    const request = callback_call.request orelse return envelope.Status.invalid_call;
    const response = callback_call.response orelse return envelope.Status.invalid_call;
    harness.seen_token_low = request.value_low;
    harness.seen_token_high = request.value_high;
    if (harness.response_status != 0) return harness.response_status;
    if (vocabulary.eql(callback_call.operation, vocabulary.ids.callback_size)) {
        response.value_low = harness.data.len;
        return envelope.Status.ok;
    }
    if (vocabulary.eql(callback_call.operation, vocabulary.ids.callback_read)) {
        const capacity: usize = @intCast(response.byte_capacity);
        if (harness.over_report) {
            response.byte_length = capacity + 1;
            return envelope.Status.ok;
        }
        const remaining = harness.data.len - harness.cursor;
        const count = @min(capacity, remaining);
        const destination = response.bytes orelse return envelope.Status.invalid_call;
        @memcpy(destination[0..count], harness.data[harness.cursor..][0..count]);
        response.byte_length = count;
        harness.cursor += count;
        return envelope.Status.ok;
    }
    if (vocabulary.eql(callback_call.operation, vocabulary.ids.callback_write)) {
        const length: usize = @intCast(request.byte_length);
        const take = if (harness.short_write == std.math.maxInt(usize)) length else @min(harness.short_write, length);
        if (take != 0) {
            const source_bytes = request.bytes orelse return envelope.Status.invalid_call;
            @memcpy(harness.sink[harness.sink_len..][0..take], source_bytes[0..take]);
            harness.sink_len += take;
        }
        response.byte_length = if (harness.over_report) length + 1 else take;
        return envelope.Status.ok;
    }
    if (vocabulary.eql(callback_call.operation, vocabulary.ids.callback_rewind)) {
        harness.cursor = 0;
        return envelope.Status.ok;
    }
    if (vocabulary.eql(callback_call.operation, vocabulary.ids.callback_seek)) {
        harness.cursor = @intCast(request.value_low);
        return envelope.Status.ok;
    }
    return envelope.Status.unsupported;
}

fn bare_callback_source_seek() Exception!void {
    var bare_call = envelope.Call.init();
    var bare_node = envelope.Node.init();
    bare_node.flags = envelope.node_flag_callback_resource;
    var bare = try Resource.sourceFromNode(&bare_call, &bare_node, capability_bit_read);
    try bare.seek(0);
}

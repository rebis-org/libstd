const std = @import("std");

const generated_components = @import("components");
const layer_options = @import("options");
const Provider = @import("seam").Provider;

const measurement = @import("../common/primitive/measurement.zig");
const node_graph = @import("../kernel/node.zig");
const kernel_resource = @import("../kernel/resource.zig");
const vocabulary = @import("../kernel/vocabulary.zig");
const gzip = @import("../representation/grammar/gzip/onprem.zig");
const lzma_file = @import("../representation/grammar/lzma/onprem.zig");
const xz = @import("../representation/grammar/xz/onprem.zig");
const zlib = @import("../representation/grammar/zlib/onprem.zig");
const zstd_seekable = @import("../representation/grammar/zstd/onprem.zig");
const bcj = @import("../representation/leaf/bcj/onprem.zig");
const bcj2 = @import("../representation/leaf/bcj2/onprem.zig");
const brotli = @import("../representation/leaf/brotli/onprem.zig");
const bzip2 = @import("../representation/leaf/bzip2/onprem.zig");
const deflate = @import("../representation/leaf/deflate/onprem.zig");
const deflate_seam = @import("../representation/leaf/deflate/seam.zig");
const delta = @import("../representation/leaf/delta/onprem.zig");
const lz4_seam = @import("../representation/leaf/lz4/seam.zig");
const lzma = @import("../representation/leaf/lzma/onprem.zig");
const lzma2 = @import("../representation/leaf/lzma2/onprem.zig");
const lzo = @import("../representation/leaf/lzo/onprem.zig");
const zstd = @import("../representation/leaf/zstd/onprem.zig");
const zstd_seam = @import("../representation/leaf/zstd/seam.zig");
const invocation_mod = @import("invocation.zig");
const resource = @import("resource.zig");
const zstd_sizing = @import("sizing.zig");
const echo = @import("transform/echo.zig");
const options = @import("transform/options.zig");
const plan = @import("transform/plan.zig");
const run = @import("transform/run.zig");
const zdict = @import("transform/zdict.zig");
const ppmd = @import("../representation/leaf/ppmd/codec.zig").variant_h;

const options_impl = layer_options.leaf_impl;
const Exception = vocabulary.Exception;
const Invocation = invocation_mod.Invocation;
const Run = run.Run;

const external_leaf = options_impl == .vendor or options_impl == .mergeable;
const system_layer = layer_options.leaf_system or options_impl == .mergeable;
const system_bzip2_linked = layer_options.system_bzip2 and system_layer;
const system_liblzma_linked = layer_options.system_liblzma and system_layer;
const bzip2_system = if (system_bzip2_linked) @import("../representation/leaf/bzip2/system.zig").Parts else struct {};
const lzma_system = if (system_liblzma_linked) @import("../representation/leaf/lzma/system.zig") else struct {};
const lzma2_system = if (system_liblzma_linked) @import("../representation/leaf/lzma2/system.zig") else struct {};
const bzip2_vendor = if (external_leaf) @import("../representation/leaf/bzip2/vendor.zig").Parts else struct {};
const lzma2_vendor = if (external_leaf) @import("../representation/leaf/lzma2/vendor.zig") else struct {};

fn serveDeflate(running: *Run) Exception!void {
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const sizing = running.sizing();
    const limits = running.limits();
    const command_mask = running.commandMask();
    try run.requireReplay(running, false);
    const deflate_opts = try options.parseDeflateOptions(call.request, command_mask);
    const workspace = running.workspace();
    const history = try workspace.take(u8, deflate.history_size + @as(usize, if (deflate_opts.optimal) deflate.optimal_workspace_size else 0));
    if (command_mask == vocabulary.command_mask_read) {
        const input_len = try resource.measureSource(source_resource, limits.encoded_bytes);
        const output_size = try plan.planDeflateDecode(running.provider(), source_resource, history, limits.encoded_bytes, limits.decoded_bytes);
        if ((std.math.add(usize, input_len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            var bounded_source: kernel_resource.BoundedReader = undefined;
            bounded_source.init(source_resource, limits.encoded_bytes);
            var bounded_sink = kernel_resource.BoundedWriter.init(sink_resource, limits.decoded_bytes);
            var inflater = try deflate_seam.Decode.initBound(running.provider(), &bounded_source.reader, history);
            defer deflate_seam.deinitDecode(&inflater);
            _ = inflater.readerPtr().streamRemaining(&bounded_sink.writer) catch |err| return resource.mapSinkError(switch (err) {
                error.WriteFailed => error.IoException,
                else => deflate_seam.decodeFailureHint(&inflater) orelse error.DataException,
            }, call, sink_resource);
        }
        response.byte_length = output_size;
    } else if (command_mask == vocabulary.command_mask_write) {
        const output_size = if (sizing == .bounded) blk: {
            const input_len = try resource.measureSource(source_resource, limits.decoded_bytes);
            const bound = deflate.encodedSizeBound(input_len);
            if (bound > limits.encoded_bytes) return error.ResourceException;
            if ((std.math.add(usize, input_len, bound) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
            break :blk bound;
        } else try plan.planCountedEncode(source_resource, limits.decoded_bytes, limits.encoded_bytes, limits.codec_work, true, plan.deflateEncodeStream, .{ .history = history, .options = deflate_opts, .provider = running.provider() });
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            var bounded_source: kernel_resource.BoundedReader = undefined;
            bounded_source.init(source_resource, limits.decoded_bytes);
            if (running.provider() == .vendor or running.provider() == .system) {
                const target = try resource.SinkTarget.open(sink_resource, workspace, output_size, running.provider(), true);
                var staged_writer = std.Io.Writer.fixed(target.output);
                var compressor = try deflate_seam.initCompress(running.provider(), &staged_writer, history, deflate_opts);
                defer compressor.deinit();
                _ = std.Io.Reader.streamRemaining(&bounded_source.reader, &compressor.writer) catch return resource.mapSinkError(deflate_seam.compressFailureHint(&compressor) orelse error.IoException, call, sink_resource);
                compressor.finish() catch return resource.mapSinkError(deflate_seam.compressFailureHint(&compressor) orelse error.IoException, call, sink_resource);
                response.byte_length = try target.publishSized(sink_resource, call, sizing, output_size, staged_writer.end);
                return;
            }
            var bounded_sink = kernel_resource.BoundedWriter.init(sink_resource, limits.encoded_bytes);
            var compressor = try deflate_seam.initCompress(running.provider(), &bounded_sink.writer, history, deflate_opts);
            defer compressor.deinit();
            _ = std.Io.Reader.streamRemaining(&bounded_source.reader, &compressor.writer) catch return resource.mapSinkError(deflate_seam.compressFailureHint(&compressor) orelse error.IoException, call, sink_resource);
            compressor.finish() catch return resource.mapSinkError(deflate_seam.compressFailureHint(&compressor) orelse error.IoException, call, sink_resource);
            if (try resource.respondWrite(response, sizing, &bounded_sink, limits.encoded_bytes, output_size)) return;
        }
        response.byte_length = output_size;
    } else {
        return error.UnsupportedException;
    }
}

fn planStreamOutput(running: *Run, comptime encode: anytype, comptime bound: anytype, args: anytype) Exception!usize {
    const limits = running.limits();
    if (running.sizing() == .bounded) {
        const input_len = try resource.measureSource(running.source(), limits.decoded_bytes);
        const output_size = bound(input_len, args.options);
        if (output_size > limits.encoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input_len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        return output_size;
    }
    return plan.planCountedEncode(running.source(), limits.decoded_bytes, limits.encoded_bytes, limits.codec_work, true, encode, args);
}

fn commitStreamOutput(running: *Run, comptime encode: anytype, args: anytype, output_size: usize) Exception!void {
    const call = running.call();
    const response = running.response();
    const limits = running.limits();
    const sizing = running.sizing();
    const sink = running.sink() orelse {
        response.byte_length = output_size;
        return;
    };
    try resource.requireSink(sink, call, output_size);
    var bounded_source: kernel_resource.BoundedReader = undefined;
    bounded_source.init(running.source(), limits.decoded_bytes);
    if (running.provider() == .vendor or running.provider() == .system) {
        const target = try resource.SinkTarget.open(sink, running.workspace(), output_size, running.provider(), true);
        var staged_writer = std.Io.Writer.fixed(target.output);
        encode(&bounded_source.reader, &staged_writer, args) catch |err| return resource.mapSinkError(err, call, sink);
        response.byte_length = try target.publishSized(sink, call, sizing, output_size, staged_writer.end);
        return;
    }
    var bounded_sink = kernel_resource.BoundedWriter.init(sink, limits.encoded_bytes);
    encode(&bounded_source.reader, &bounded_sink.writer, args) catch |err| return resource.mapSinkError(err, call, sink);
    if (try resource.respondWrite(response, sizing, &bounded_sink, limits.encoded_bytes, output_size)) return;
    response.byte_length = output_size;
}

fn serveGzip(running: *Run) Exception!void {
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const limits = running.limits();
    const command_mask = running.commandMask();
    const provider = running.provider();
    try run.requireReplay(running, false);
    const workspace = running.workspace();
    const gzip_options = blk: {
        var parsed = try options.parseGzipOptions(call.request, command_mask);
        parsed.provider = provider;
        break :blk parsed;
    };
    const history = try workspace.take(u8, gzip.encodeWorkspaceSize(gzip_options));
    if (command_mask == vocabulary.command_mask_read) {
        const input = switch (source_resource.kind) {
            .direct_read => |bytes| bytes,
            .callback_read => try resource.materializeSource(.budget, source_resource, workspace, limits.encoded_bytes),
            else => return error.UnsupportedException,
        };
        if (input.len > limits.encoded_bytes) return error.ResourceException;
        if (sink == null) {
            const header_requested = options.optNode(call.request, "gzip", "modification_time") != null or
                options.optNode(call.request, "gzip", "operating_system") != null or
                options.optNode(call.request, "gzip", "extra_flags") != null or
                options.optNode(call.request, "gzip", "text") != null or
                options.optNode(call.request, "gzip", "header_crc") != null;
            if (header_requested) {
                const header = try gzip.inspect(input);
                if (options.optNode(call.request, "gzip", "operating_system") != null) {
                    response.byte_length = header.operating_system;
                } else if (options.optNode(call.request, "gzip", "extra_flags") != null) {
                    response.byte_length = header.extra_flags;
                } else if (options.optNode(call.request, "gzip", "text") != null) {
                    response.byte_length = @intFromBool(header.flags.text);
                } else if (options.optNode(call.request, "gzip", "header_crc") != null) {
                    response.byte_length = @intFromBool(header.flags.header_crc);
                } else {
                    response.byte_length = header.modification_time;
                }
                return;
            }
        }
        if (sink) |sink_resource| {
            if (provider == .onprem and sink_resource.kind == .direct_write and sink_resource.hasCapability(kernel_resource.capability_bit_write)) {
                const work_cap = limits.codec_work -| input.len;
                const single_cap = @min(limits.decoded_bytes, work_cap);
                switch (try gzip.decodeSinglePass(input, sink_resource.kind.direct_write, history, provider, single_cap)) {
                    .decoded => |produced| {
                        if (produced > limits.decoded_bytes) return error.ResourceException;
                        response.byte_length = produced;
                        return;
                    },
                    .fallback => |residual| {
                        if (residual > sink_resource.kind.direct_write.len) return error.InternalException;
                        @memset(sink_resource.kind.direct_write[0..residual], 0);
                    },
                }
            }
        }
        const output_size = try gzip.decodedSize(input, history, provider);
        if (output_size > limits.decoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            var bounded_sink = kernel_resource.BoundedWriter.init(sink_resource, limits.decoded_bytes);
            const produced = gzip.decode(input, &bounded_sink.writer, history, provider) catch |err| return resource.mapSinkError(err, call, sink_resource);
            response.byte_length = produced;
        } else {
            response.byte_length = output_size;
        }
    } else if (command_mask == vocabulary.command_mask_write) {
        const args = .{ .history = history, .options = gzip_options };
        const output_size = try planStreamOutput(running, plan.gzipEncodeStream, gzip.encodedSizeBound, args);
        try commitStreamOutput(running, plan.gzipEncodeStream, args, output_size);
    } else {
        return error.UnsupportedException;
    }
}

fn serveZlib(running: *Run) Exception!void {
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const limits = running.limits();
    const command_mask = running.commandMask();
    const provider = running.provider();
    try run.requireReplay(running, false);
    const workspace = running.workspace();
    const zlib_options = zlib.Options{ .deflate = try options.parseDeflateOptions(call.request, command_mask), .provider = provider };
    const history = try workspace.take(u8, zlib.encodeWorkspaceSize(zlib_options));
    if (command_mask == vocabulary.command_mask_read) {
        const input = switch (source_resource.kind) {
            .direct_read => |bytes| bytes,
            .callback_read => try resource.materializeSource(.budget, source_resource, workspace, limits.encoded_bytes),
            else => return error.UnsupportedException,
        };
        if (input.len > limits.encoded_bytes) return error.ResourceException;
        const output_size = try zlib.decodedSize(input, history, provider);
        if (output_size > limits.decoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            var bounded_sink = kernel_resource.BoundedWriter.init(sink_resource, limits.decoded_bytes);
            const produced = zlib.decode(input, &bounded_sink.writer, history, provider) catch |err| return resource.mapSinkError(err, call, sink_resource);
            response.byte_length = produced;
        } else {
            response.byte_length = output_size;
        }
    } else if (command_mask == vocabulary.command_mask_write) {
        const args = .{ .history = history, .options = zlib_options };
        const output_size = try planStreamOutput(running, plan.zlibEncodeStream, zlib.encodedSizeBound, args);
        try commitStreamOutput(running, plan.zlibEncodeStream, args, output_size);
    } else {
        return error.UnsupportedException;
    }
}

fn serveLzo(running: *Run) Exception!void {
    return bufferCodecHook(lzo, running, lzo.decodeWorkspaceSize(), lzo.encodeWorkspaceSize(), .{});
}

fn serveLz4(running: *Run) Exception!void {
    const provider = running.provider();
    var lz4_options = try options.parseLz4Options(running.call().request, running.commandMask());
    lz4_options.provider = provider;
    lz4_options.max_work = running.limits().codec_work;
    return bufferCodecHook(lz4_seam, running, lz4_seam.decodeWorkspaceSize(provider), lz4_seam.encodeWorkspaceSize(provider), lz4_options);
}

fn servePpmd(running: *Run) Exception!void {
    var ppmd_options = try options.parsePpmdOptions(running.call().request);
    ppmd_options.max_work = running.limits().codec_work;
    const mem = ppmd_options.mem_size;
    return bufferCodecHook(ppmd, running, ppmd.decodeWorkspaceSize(mem), ppmd.encodeWorkspaceSize(mem), ppmd_options);
}

fn filterHook(running: *Run, transform: anytype) Exception!void {
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const sizing = running.sizing();
    const limits = running.limits();
    const command_mask = running.commandMask();
    const workspace = running.workspace();
    try run.requireReplay(running, false);
    if (command_mask == vocabulary.command_mask_read) {
        const input = try resource.materializeSource(.require_size, source_resource, workspace, limits.encoded_bytes);
        if (input.len > limits.decoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, input.len) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSinkCapacity(sink_resource, call, input.len);
            if (sink_resource.kind == .direct_write) {
                const output = try resource.sinkDirectBuffer(sink_resource, input.len);
                @memcpy(output, input);
                transform.apply(output);
            } else {
                const staging = try workspace.take(u8, input.len);
                @memcpy(staging, input);
                transform.apply(staging);
                try resource.commitBytesToSink(sink_resource, call, staging);
            }
        }
        response.byte_length = input.len;
    } else if (command_mask == vocabulary.command_mask_write) {
        const input = try resource.materializeSource(.require_size, source_resource, workspace, limits.decoded_bytes);
        if (input.len > limits.encoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, input.len) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, input.len);
            const target = try resource.SinkTarget.open(sink_resource, workspace, input.len, running.provider(), true);
            @memcpy(target.output, input);
            transform.apply(target.output);
            response.byte_length = try target.publishSized(sink_resource, call, sizing, input.len, input.len);
            return;
        }
        response.byte_length = input.len;
    } else {
        return error.UnsupportedException;
    }
}

fn serveBcj(running: *Run) Exception!void {
    const id = (try options.optCast(running.call().request, "bcj", "kind", u8)) orelse return error.CallException;
    const kind = bcj.fromId(id) orelse return error.CallException;
    const start_offset = (try options.optCast(running.call().request, "bcj", "start_offset", u32)) orelse 0;
    if (start_offset % bcj.alignment(kind) != 0) return error.CallException;
    const encode = running.commandMask() == vocabulary.command_mask_write;
    return filterHook(running, struct {
        kind: bcj.Kind,
        start_offset: u32,
        encode: bool,
        pub fn apply(self: @This(), bytes: []u8) void {
            if (self.encode) bcj.encode(self.kind, self.start_offset, bytes) else bcj.decode(self.kind, self.start_offset, bytes);
        }
    }{ .kind = kind, .start_offset = start_offset, .encode = encode });
}

fn serveDelta(running: *Run) Exception!void {
    var distance = delta.Distance.one;
    if (options.optNode(running.call().request, "delta", "distance")) |node| {
        distance = delta.Distance.fromSpan(node.value_low) orelse return error.CallException;
    }
    const encode = running.commandMask() == vocabulary.command_mask_write;
    return filterHook(running, struct {
        distance: delta.Distance,
        encode: bool,
        pub fn apply(self: @This(), bytes: []u8) void {
            if (self.encode) delta.encode(bytes, self.distance) else delta.decode(bytes, self.distance);
        }
    }{ .distance = distance, .encode = encode });
}

fn serveBcj2(running: *Run) Exception!void {
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const limits = running.limits();
    const command_mask = running.commandMask();
    const workspace = running.workspace();
    if (command_mask != vocabulary.command_mask_read) return error.UnsupportedException;
    try run.requireReplay(running, false);
    const main = try resource.materializeSource(.require_size, source_resource, workspace, limits.encoded_bytes);
    const call_stream = (try options.optBytes(call.request, "bcj2", "call_stream")) orelse return error.CallException;
    const jump_stream = (try options.optBytes(call.request, "bcj2", "jump_stream")) orelse return error.CallException;
    const rc_stream = (try options.optBytes(call.request, "bcj2", "rc_stream")) orelse return error.CallException;
    const unpacked = (try options.optCast(call.request, "bcj2", "unpacked_size", u64)) orelse return error.CallException;
    const output_size = std.math.cast(usize, unpacked) orelse return error.ResourceException;
    if (output_size > limits.decoded_bytes) return error.ResourceException;
    var total = main.len;
    for ([_][]const u8{ call_stream, jump_stream, rc_stream }) |stream| {
        total = std.math.add(usize, total, stream.len) catch return error.ResourceException;
    }
    total = std.math.add(usize, total, output_size) catch return error.ResourceException;
    if (total > limits.codec_work) return error.ResourceException;
    const streams = bcj2.Streams{
        .main = main,
        .call = call_stream,
        .jump = jump_stream,
        .rc = rc_stream,
    };
    if (sink) |sink_resource| {
        try resource.requireSinkCapacity(sink_resource, call, output_size);
        const produced = if (sink_resource.kind == .direct_write) blk: {
            const output = try resource.sinkDirectBuffer(sink_resource, output_size);
            break :blk try bcj2.decode(streams, output);
        } else blk: {
            const staging = try workspace.take(u8, output_size);
            const produced = try bcj2.decode(streams, staging);
            try resource.commitBytesToSink(sink_resource, call, staging[0..produced]);
            break :blk produced;
        };
        if (produced != output_size) return error.DataException;
        response.byte_length = produced;
        return;
    }
    response.byte_length = output_size;
}

fn serveZstdSeekable(running: *Run) Exception!void {
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const sizing = running.sizing();
    const limits = running.limits();
    const command_mask = running.commandMask();
    const provider = running.provider();
    try run.requireReplay(running, false);
    var seekable_options = zstd_seekable.Options{ .tuning = .{ .provider = provider } };
    if (command_mask == vocabulary.command_mask_write or command_mask == vocabulary.command_mask_query) {
        if (try options.optCast(call.request, "zstd-seekable", "frame_size", u32)) |frame_size| {
            if (frame_size < zstd_seekable.frame_size_min or frame_size > zstd_seekable.frame_size_max) return error.CallException;
            seekable_options.frame_size = frame_size;
        }
    }
    const frame_options = zstd_seekable.frameOptions(seekable_options);
    const workspace = running.workspace();
    if (command_mask == vocabulary.command_mask_read) {
        const input = try resource.materializeSource(.budget, source_resource, workspace, limits.encoded_bytes);
        if (input.len > limits.encoded_bytes) return error.ResourceException;
        const history = try workspace.take(u8, zstd_seekable.historySize(seekable_options));
        const output_size = try zstd_seekable.decodedSize(input, history, seekable_options);
        if (output_size > limits.decoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            const target = try resource.SinkTarget.open(sink_resource, workspace, output_size, provider, false);
            var fixed = std.Io.Writer.fixed(target.output);
            _ = try zstd_seekable.decode(input, &fixed, history, seekable_options);
            _ = try target.publish(sink_resource, call, output_size);
        }
        response.byte_length = output_size;
    } else if (command_mask == vocabulary.command_mask_write) {
        const history = try workspace.take(u8, zstd_seekable.historySize(seekable_options));
        const workspace_u32 = try workspace.take(u32, zstd.encoderWorkspaceU32Count(0, seekable_options.frame_size, frame_options));
        const input = try resource.materializeSource(.require_size, source_resource, workspace, limits.decoded_bytes);
        const entries = try workspace.take(zstd_seekable.Record, zstd_seekable.frameCountFor(input.len, seekable_options));
        const output_size = if (sizing == .bounded) blk: {
            const bound = zstd_seekable.encodedSizeBound(input.len, seekable_options);
            if (bound > limits.encoded_bytes) return error.ResourceException;
            break :blk bound;
        } else blk: {
            var counter = measurement.Counter.init(null);
            try zstd_seekable.encodeToWriter(input, &counter.writer, history, workspace_u32, entries, seekable_options);
            const exact = try measurement.measuredLength(&counter);
            if (exact > limits.encoded_bytes) return error.ResourceException;
            break :blk exact;
        };
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            const target = try resource.SinkTarget.open(sink_resource, workspace, output_size, provider, true);
            const produced = try zstd_seekable.encode(input, target.output, history, workspace_u32, entries, seekable_options);
            response.byte_length = try target.publishSized(sink_resource, call, sizing, output_size, produced);
            return;
        }
        response.byte_length = output_size;
    } else {
        return error.UnsupportedException;
    }
}

fn serveZstd(running: *Run) Exception!void {
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const sizing = running.sizing();
    const limits = running.limits();
    const command_mask = running.commandMask();
    const provider = running.provider();
    try run.requireReplay(running, true);
    const zstd_options = blk: {
        var parsed = try options.parseZstdOptions(call.request, command_mask);
        parsed.provider = provider;
        break :blk parsed;
    };
    const window = zstd_options.window_size;
    const dictionary = zstd_options.dictionary;
    const window_history = std.math.add(usize, @as(usize, window), zstd.block_size_max) catch return error.ResourceException;
    const dictionary_history = if (dictionary) |dict| dict.len else 0;
    const history_base_size = std.math.add(usize, window_history, dictionary_history) catch return error.ResourceException;
    const workspace = running.workspace();
    if (command_mask == vocabulary.command_mask_read) {
        const input = try resource.materializeSource(.replay, source_resource, workspace, limits.encoded_bytes);
        var planned_history: ?[]u8 = null;
        const output_size = zstd_seam.frameContentSize(provider, input, window) catch |err| switch (err) {
            error.CapacityException => return error.CapacityException,
            error.UnsupportedException => blk: {
                const history = try workspace.take(u8, history_base_size);
                planned_history = history;
                break :blk try zstd_seam.decodedSize(provider, input, history, zstd_options);
            },
            else => return err,
        };
        if (output_size > limits.decoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            var source_reader = std.Io.Reader.fixed(input);
            if (dictionary == null and output_size >= history_base_size) {
                if (sink_resource.kind == .direct_write and resource.sinkCapacity(sink_resource) >= (std.math.add(usize, output_size, zstd.block_size_max) catch return error.ResourceException)) {
                    const output = try resource.sinkDirectBuffer(sink_resource, std.math.add(usize, output_size, zstd.block_size_max) catch return error.ResourceException);
                    var in_place_options = zstd_options;
                    in_place_options.max_decoded_bytes = output_size;
                    _ = zstd_seam.decodeInPlace(provider, &source_reader, output, in_place_options) catch |err| {
                        @memset(output, 0);
                        return err;
                    };
                } else {
                    const staging = try workspace.take(u8, std.math.add(usize, output_size, zstd.block_size_max) catch return error.ResourceException);
                    var in_place_options = zstd_options;
                    in_place_options.max_decoded_bytes = output_size;
                    _ = try zstd_seam.decodeInPlace(provider, &source_reader, staging, in_place_options);
                    try resource.commitBytesToSink(sink_resource, call, staging[0..output_size]);
                }
            } else {
                const history = planned_history orelse try workspace.take(u8, history_base_size);
                const staging = try workspace.take(u8, output_size);
                var decode_sink = std.Io.Writer.fixed(staging);
                _ = try zstd_seam.decodeStream(provider, &source_reader, &decode_sink, history, zstd_options);
                try resource.commitBytesToSink(sink_resource, call, staging);
            }
        }
        response.byte_length = output_size;
    } else if (command_mask == vocabulary.command_mask_write) {
        const dict_len = if (dictionary) |dict| dict.len else 0;
        const input_len = try resource.measureSource(source_resource, limits.decoded_bytes);
        const frame_budget = if (zstd.useDfast(zstd_options) or zstd.useRowMatch(zstd_options))
            @min(input_len, zstd.encoder_frame_size_max)
        else
            @min(window, zstd.encoder_frame_size_max);
        const history = try workspace.take(u8, zstd_sizing.encodeHistoryLen(input_len, dict_len, zstd_options));
        const encoder_workspace = try workspace.take(u32, zstd_seam.encoderWorkspaceU32Count(provider, dict_len, frame_budget, zstd_options));
        var encode_options = zstd_options;
        encode_options.max_encoded_bytes = limits.encoded_bytes;
        encode_options.max_decoded_bytes = limits.decoded_bytes;
        const output_size = if (sizing == .bounded) blk: {
            const bound = zstd_seam.encodedSizeBound(provider, input_len, encode_options);
            if (bound > limits.encoded_bytes) return error.ResourceException;
            if ((std.math.add(usize, input_len, bound) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
            break :blk bound;
        } else try plan.planCountedEncode(source_resource, limits.decoded_bytes, limits.encoded_bytes, limits.codec_work, false, plan.zstdEncodeStream, .{ .history = history, .workspace = encoder_workspace, .options = encode_options, .provider = provider });
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            const target = try resource.SinkTarget.open(sink_resource, workspace, output_size, provider, true);
            var bounded_source: kernel_resource.BoundedReader = undefined;
            bounded_source.init(source_resource, limits.decoded_bytes);
            var sink_writer = std.Io.Writer.fixed(target.output);
            const produced = try zstd_seam.encodeStream(provider, &bounded_source.reader, &sink_writer, history, encoder_workspace, encode_options);
            response.byte_length = try target.publishSized(sink_resource, call, sizing, output_size, produced);
            return;
        }
        response.byte_length = output_size;
    } else {
        return error.UnsupportedException;
    }
}

fn serveBzip2(running: *Run) Exception!void {
    var bzip2_options = try options.parseBzip2Options(running.call().request, running.commandMask());
    bzip2_options.max_work = running.limits().codec_work;
    bzip2_options.provider = running.provider();
    if (comptime layer_options.leaf_system) {
        return bufferCodecHook(bzip2_system, running, bzip2_system.decodeWorkspaceSize(bzip2.block_size_max), bzip2_system.encodeWorkspaceSize(bzip2_options.block_size), bzip2_options);
    }
    if (comptime options_impl == .vendor) {
        return bufferCodecHook(bzip2_vendor, running, bzip2_vendor.decodeWorkspaceSize(bzip2.block_size_max), bzip2_vendor.encodeWorkspaceSize(bzip2_options.block_size), bzip2_options);
    }
    if (comptime options_impl == .mergeable) {
        if (system_bzip2_linked and running.provider() == .system) return bufferCodecHook(bzip2_system, running, bzip2_system.decodeWorkspaceSize(bzip2.block_size_max), bzip2_system.encodeWorkspaceSize(bzip2_options.block_size), bzip2_options);
        if (running.provider() == .vendor) return bufferCodecHook(bzip2_vendor, running, bzip2_vendor.decodeWorkspaceSize(bzip2.block_size_max), bzip2_vendor.encodeWorkspaceSize(bzip2_options.block_size), bzip2_options);
    }
    return bufferCodecHook(bzip2, running, bzip2.decodeWorkspaceSize(bzip2.block_size_max), bzip2.encodeWorkspaceSize(bzip2_options.block_size), bzip2_options);
}

fn serveBrotli(running: *Run) Exception!void {
    const brotli_options = try options.parseBrotliOptions(running.call().request, running.commandMask());
    return bufferCodecHook(brotli, running, brotli.decodeWorkspaceSize(brotli_options), brotli.encodeWorkspaceSize(brotli_options), brotli_options);
}

fn lzmaFamilyHook(comptime Codec: type, running: *Run) Exception!void {
    const call = running.call();
    const limits = running.limits();
    const dictionary_size = try options.parseLzmaDictionary(call.request);
    const properties = lzma2.defaultProperties(dictionary_size);
    const params = try options.parseLzmaMatchParams(call.request, running.commandMask());
    if (Codec == lzma) {
        if (comptime layer_options.leaf_system) {
            if (comptime system_liblzma_linked) {
                return bufferCodecHook(lzma_system, running, lzma_system.decodeWorkspaceSize(properties), lzma_system.encodeWorkspaceSize(properties), .{
                    .properties = properties,
                    .unpack_size = null,
                    .marker_required = true,
                    .max_work = limits.codec_work,
                    .match_finder_depth = params.match_finder_depth,
                    .lazy = params.lazy,
                    .nice_len = params.nice_len,
                    .match_finder = params.match_finder,
                });
            }
            return error.UnsupportedException;
        }
        if (comptime options_impl == .mergeable and system_liblzma_linked) {
            if (running.provider() == .system) return bufferCodecHook(lzma_system, running, lzma_system.decodeWorkspaceSize(properties), lzma_system.encodeWorkspaceSize(properties), .{
                .properties = properties,
                .unpack_size = null,
                .marker_required = true,
                .max_work = limits.codec_work,
                .match_finder_depth = params.match_finder_depth,
                .lazy = params.lazy,
                .nice_len = params.nice_len,
                .match_finder = params.match_finder,
            });
        }
        const encode_workspace = if (params.match_finder == .bt4) lzma.encodeWorkspaceSizeBt(properties) else lzma.encodeWorkspaceSize(properties);
        return bufferCodecHook(lzma, running, lzma.decodeWorkspaceSize(properties), encode_workspace, .{
            .properties = properties,
            .unpack_size = null,
            .marker_required = true,
            .max_work = limits.codec_work,
            .match_finder_depth = params.match_finder_depth,
            .lazy = params.lazy,
            .nice_len = params.nice_len,
            .match_finder = params.match_finder,
        });
    }
    if (comptime layer_options.leaf_system) {
        if (comptime system_liblzma_linked) {
            return bufferCodecHook(lzma2_system, running, 0, 0, .{
                .dictionary_size = dictionary_size,
                .properties = properties,
                .max_work = limits.codec_work,
                .match_finder_depth = params.match_finder_depth,
                .lazy = params.lazy,
                .nice_len = params.nice_len,
                .match_finder = params.match_finder,
            });
        }
        return error.UnsupportedException;
    }
    if (comptime options_impl == .vendor) {
        return bufferCodecHook(lzma2_vendor, running, 0, 0, .{
            .dictionary_size = dictionary_size,
            .properties = properties,
            .max_work = limits.codec_work,
            .match_finder_depth = params.match_finder_depth,
            .lazy = params.lazy,
            .nice_len = params.nice_len,
            .match_finder = params.match_finder,
        });
    }
    if (comptime options_impl == .mergeable) {
        if (comptime system_liblzma_linked) {
            if (running.provider() == .system) return bufferCodecHook(lzma2_system, running, 0, 0, .{
                .dictionary_size = dictionary_size,
                .properties = properties,
                .max_work = limits.codec_work,
                .match_finder_depth = params.match_finder_depth,
                .lazy = params.lazy,
                .nice_len = params.nice_len,
                .match_finder = params.match_finder,
            });
        }
        if (running.provider() == .vendor) {
            return bufferCodecHook(lzma2_vendor, running, 0, 0, .{
                .dictionary_size = dictionary_size,
                .properties = properties,
                .max_work = limits.codec_work,
                .match_finder_depth = params.match_finder_depth,
                .lazy = params.lazy,
                .nice_len = params.nice_len,
                .match_finder = params.match_finder,
            });
        }
    }
    const encode_workspace = if (params.match_finder == .bt4) lzma2.encodeWorkspaceSizeBt(dictionary_size) else lzma2.encodeWorkspaceSize(dictionary_size);
    return bufferCodecHook(lzma2, running, lzma2.decodeWorkspaceSize(dictionary_size), encode_workspace, .{
        .dictionary_size = dictionary_size,
        .properties = properties,
        .max_work = limits.codec_work,
        .match_finder_depth = params.match_finder_depth,
        .lazy = params.lazy,
        .nice_len = params.nice_len,
        .match_finder = params.match_finder,
    });
}

fn serveLzma(running: *Run) Exception!void {
    return lzmaFamilyHook(lzma, running);
}

fn serveLzma2(running: *Run) Exception!void {
    return lzmaFamilyHook(lzma2, running);
}

fn tryStagingDecode(comptime Codec: type, comptime in_place: bool, running: *Run, sink_resource: anytype, input: []const u8, scratch: []u8, codec_options: Codec.Options, staging_len: usize, swallow_capacity: bool) Exception!bool {
    const staging = try running.workspace().take(u8, staging_len);
    const produced = blk: {
        const result = if (in_place)
            codecDecodeDirectInPlace(Codec, running.provider(), input, staging, scratch, codec_options)
        else
            codecDecodeDirect(Codec, running.provider(), input, staging, scratch, codec_options);
        break :blk result catch |err| {
            if (swallow_capacity and err == error.CapacityException) return false;
            return err;
        };
    };
    if (produced > running.limits().decoded_bytes) return error.ResourceException;
    try resource.requireSinkCapacity(sink_resource, running.call(), produced);
    try resource.commitBytesToSink(sink_resource, running.call(), staging[0..produced]);
    running.response().byte_length = produced;
    return true;
}

fn bufferCodecHook(comptime Codec: type, running: *Run, decode_workspace: usize, encode_workspace: usize, codec_options: Codec.Options) Exception!void {
    const provider = running.provider();
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const sizing = running.sizing();
    const limits = running.limits();
    const command_mask = running.commandMask();
    const workspace = running.workspace();
    try run.requireReplay(running, false);
    if (command_mask == vocabulary.command_mask_read) {
        const scratch = try workspace.take(u8, decode_workspace);
        const input = try resource.materializeSource(.require_size, source_resource, workspace, limits.encoded_bytes);
        if (sink) |sink_resource| {
            if (!sink_resource.hasCapability(kernel_resource.capability_bit_write)) return error.UnsupportedException;
            var direct_route = false;
            if (Codec == lz4_seam and sink_resource.kind == .direct_write) {
                if (try codecFrameContentSize(Codec, provider, input)) |declared| {
                    const size = std.math.cast(usize, declared) orelse return error.ResourceException;
                    if (size <= limits.decoded_bytes and (std.math.add(usize, input.len, size) catch return error.ResourceException) <= limits.codec_work and size <= workspace.remaining()) {
                        direct_route = try tryStagingDecode(Codec, true, running, sink_resource, input, scratch, codec_options, size, true);
                    }
                }
            }
            if (!direct_route and sink_resource.kind == .direct_write and resource.sinkCapacity(sink_resource) <= limits.decoded_bytes and try codecKnownOutputSize(Codec, codec_options) == null and (Codec == lzma or Codec == bzip2)) {
                const capacity = resource.sinkCapacity(sink_resource);
                if ((std.math.add(usize, input.len, capacity) catch return error.ResourceException) <= limits.codec_work and capacity <= workspace.remaining()) {
                    direct_route = try tryStagingDecode(Codec, false, running, sink_resource, input, scratch, codec_options, capacity, false);
                }
            }
            if (!direct_route and Codec == brotli and sink_resource.kind == .direct_write and try codecKnownOutputSize(Codec, codec_options) == null) {
                const capacity = resource.sinkCapacity(sink_resource);
                const staging_len = @min(@min(capacity, limits.decoded_bytes), workspace.remaining());
                if (staging_len > 0 and (std.math.add(usize, input.len, staging_len) catch return error.ResourceException) <= limits.codec_work) {
                    direct_route = try tryStagingDecode(Codec, false, running, sink_resource, input, scratch, codec_options, staging_len, true);
                }
            }
            if (!direct_route) {
                const output_size = if (try codecKnownOutputSize(Codec, codec_options)) |size| size else try codecDecodedSize(Codec, provider, input, scratch, codec_options);
                if (output_size > limits.decoded_bytes) return error.ResourceException;
                if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
                try resource.requireSinkCapacity(sink_resource, call, output_size);
                const produced = if (sink_resource.kind == .direct_write) blk: {
                    const output = try resource.sinkDirectBuffer(sink_resource, output_size);
                    break :blk try codecDecodeDirectInPlace(Codec, provider, input, output, scratch, codec_options);
                } else blk: {
                    const staging = try workspace.take(u8, output_size);
                    var fixed_writer = std.Io.Writer.fixed(staging);
                    codecDecodeToWriter(Codec, provider, input, &fixed_writer, scratch, codec_options) catch |err| return resource.mapSinkError(err, call, sink_resource);
                    try resource.commitBytesToSink(sink_resource, call, staging[0..fixed_writer.end]);
                    break :blk fixed_writer.end;
                };
                if (produced > limits.decoded_bytes) return error.ResourceException;
                response.byte_length = produced;
            }
        } else {
            const output_size = if (try codecKnownOutputSize(Codec, codec_options)) |size| size else try codecDecodedSize(Codec, provider, input, scratch, codec_options);
            if (output_size > limits.decoded_bytes) return error.ResourceException;
            if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
            response.byte_length = output_size;
        }
    } else if (command_mask == vocabulary.command_mask_write) {
        const scratch = try workspace.take(u8, encode_workspace);
        const input = try resource.materializeSource(.require_size, source_resource, workspace, limits.decoded_bytes);
        const output_size = if (sizing == .bounded) blk: {
            if (!@hasDecl(Codec, "encodedSizeBound")) return error.UnsupportedException;
            break :blk Codec.encodedSizeBound(input.len);
        } else try codecRequiredSize(Codec, provider, input, scratch, codec_options);
        if (output_size > limits.encoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            const target = try resource.SinkTarget.open(sink_resource, workspace, output_size, running.provider(), true);
            const produced = try codecEncode(Codec, provider, input, target.output, scratch, codec_options);
            response.byte_length = try target.publishSized(sink_resource, call, sizing, output_size, produced);
            return;
        }
        response.byte_length = output_size;
    } else {
        return error.UnsupportedException;
    }
}

fn codecKnownOutputSize(comptime Codec: type, codec_options: Codec.Options) Exception!?usize {
    if (!@hasField(Codec.Options, "unpack_size")) return null;
    const size = codec_options.unpack_size orelse return null;
    return std.math.cast(usize, size) orelse error.ResourceException;
}

fn codecDecodedSize(comptime Codec: type, provider: Provider, input: []const u8, scratch: []u8, codec_options: Codec.Options) Exception!usize {
    if (comptime @hasDecl(Codec, "provider_bound")) {
        return Codec.decodedSize(provider, input, scratch, codec_options);
    } else {
        return Codec.decodedSize(input, scratch, codec_options);
    }
}

fn codecDecodeToWriter(comptime Codec: type, provider: Provider, input: []const u8, writer: *std.Io.Writer, scratch: []u8, codec_options: Codec.Options) Exception!void {
    if (comptime @hasDecl(Codec, "provider_bound")) {
        return Codec.decodeToWriter(provider, input, writer, scratch, codec_options);
    } else {
        return Codec.decodeToWriter(input, writer, scratch, codec_options);
    }
}

fn codecDecodeDirect(comptime Codec: type, provider: Provider, input: []const u8, output: []u8, scratch: []u8, codec_options: Codec.Options) Exception!usize {
    if (comptime @hasDecl(Codec, "provider_bound")) {
        return Codec.decode(provider, input, output, scratch, codec_options);
    } else {
        return Codec.decode(input, output, scratch, codec_options);
    }
}

fn codecDecodeDirectInPlace(comptime Codec: type, provider: Provider, input: []const u8, output: []u8, scratch: []u8, codec_options: Codec.Options) Exception!usize {
    if (comptime @hasDecl(Codec, "provider_bound")) {
        if (@hasDecl(Codec, "in_place_result")) return (try Codec.decodeInPlace(provider, input, output, scratch, codec_options)).produced;
        return Codec.decodeInPlace(provider, input, output, scratch, codec_options);
    } else {
        if (@hasDecl(Codec, "in_place_result")) return (try Codec.decodeInPlace(input, output, scratch, codec_options)).produced;
        return Codec.decodeInPlace(input, output, scratch, codec_options);
    }
}

fn codecRequiredSize(comptime Codec: type, provider: Provider, input: []const u8, scratch: []u8, codec_options: Codec.Options) Exception!usize {
    if (comptime @hasDecl(Codec, "provider_bound")) {
        return Codec.requiredSize(provider, input, scratch, codec_options);
    } else {
        return Codec.requiredSize(input, scratch, codec_options);
    }
}

fn codecEncode(comptime Codec: type, provider: Provider, input: []const u8, output: []u8, scratch: []u8, codec_options: Codec.Options) Exception!usize {
    if (comptime @hasDecl(Codec, "provider_bound")) {
        return Codec.encode(provider, input, output, scratch, codec_options);
    } else {
        return Codec.encode(input, output, scratch, codec_options);
    }
}

fn codecFrameContentSize(comptime Codec: type, provider: Provider, input: []const u8) Exception!?u64 {
    return Codec.frameContentSize(provider, input);
}

fn serveLzmaFile(running: *Run) Exception!void {
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const sizing = running.sizing();
    const limits = running.limits();
    const command_mask = running.commandMask();
    const provider = running.provider();
    const workspace = running.workspace();
    try run.requireReplay(running, false);
    if (command_mask == vocabulary.command_mask_read) {
        const input = try resource.materializeSource(.require_size, source_resource, workspace, limits.encoded_bytes);
        if (sink == null) {
            if (options.optNode(call.request, "lzma-file", "properties") != null) {
                response.byte_length = try lzma_file.inspectProperties(input);
                return;
            }
        }
        const decode_options = try lzma_file.decodeOptions(input);
        const scratch = try workspace.take(u8, lzma.decodeWorkspaceSize(decode_options.properties));
        const output_size = if (decode_options.unpack_size) |size| std.math.cast(usize, size) orelse return error.ResourceException else try lzma_file.decodedSize(input, scratch, provider);
        if (output_size > limits.decoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            if (sink_resource.kind == .direct_write) {
                const output = try resource.sinkDirectBuffer(sink_resource, output_size);
                const produced = try lzma_file.decodeInPlace(input, output, scratch, provider);
                if (produced > limits.decoded_bytes) return error.ResourceException;
                response.byte_length = produced;
                return;
            } else {
                var bounded_sink = kernel_resource.BoundedWriter.init(sink_resource, limits.decoded_bytes);
                lzma_file.decodeToWriter(input, &bounded_sink.writer, scratch, provider) catch |err| return resource.mapSinkError(err, call, sink_resource);
            }
        }
        response.byte_length = output_size;
    } else if (command_mask == vocabulary.command_mask_write) {
        const dictionary = try options.parseLzmaFileDictionary(call.request);
        const params = try options.parseLzmaMatchParams(call.request, command_mask);
        const input = try resource.materializeSource(.require_size, source_resource, workspace, limits.decoded_bytes);
        var encode_options = try lzma_file.encodeOptions(dictionary, input.len);
        encode_options.match_finder_depth = params.match_finder_depth;
        encode_options.lazy = params.lazy;
        encode_options.nice_len = params.nice_len;
        encode_options.match_finder = params.match_finder;
        const encode_workspace = if (params.match_finder == .bt4) lzma.encodeWorkspaceSizeBt(encode_options.properties) else lzma.encodeWorkspaceSize(encode_options.properties);
        const scratch = try workspace.take(u8, encode_workspace);
        const output_size = if (sizing == .bounded) lzma_file.encodedSizeBound(input.len) else try lzma_file.requiredSize(input, scratch, encode_options);
        if (output_size > limits.encoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            const target = try resource.SinkTarget.open(sink_resource, workspace, output_size, provider, true);
            const produced = try lzma_file.encode(input, target.output, scratch, encode_options);
            response.byte_length = try target.publishSized(sink_resource, call, sizing, output_size, produced);
            return;
        }
        response.byte_length = output_size;
    } else {
        return error.UnsupportedException;
    }
}

fn serveXz(running: *Run) Exception!void {
    const call = running.call();
    const response = running.response();
    const source_resource = running.source();
    const sink = running.sink();
    const sizing = running.sizing();
    const limits = running.limits();
    const command_mask = running.commandMask();
    const provider = running.provider();
    const workspace = running.workspace();
    try run.requireReplay(running, true);
    const dictionary_size = try options.parseLzmaDictionary(call.request);
    const check = try options.parseXzCheck(options.optNode(call.request, "xz", "check"));
    const filters = try options.parseXzFilters(options.optNode(call.request, "xz", "filters"));
    var delta_distance: u16 = 1;
    if (filters == .delta) {
        if (options.optNode(call.request, "delta", "distance")) |node| {
            if (node.value_low < 1 or node.value_low > 256) return error.CallException;
            delta_distance = @intCast(node.value_low);
        }
    }
    const params = try options.parseLzmaMatchParams(call.request, command_mask);
    const block_size = std.math.cast(u32, node_graph.parseU64(options.optNode(call.request, "xz", "block_size"))) orelse return error.CallException;
    if (command_mask == vocabulary.command_mask_read) {
        const input = try resource.materializeSource(.require_size, source_resource, workspace, limits.encoded_bytes);
        if (input.len > limits.encoded_bytes) return error.ResourceException;
        if (sink == null) {
            if (options.optNode(call.request, "xz", "check") != null) {
                response.byte_length = try xz.inspectCheck(input);
                return;
            }
        }
        const output_size = try xz.decodedSize(input);
        if (output_size > limits.decoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            const staging = try workspace.take(u8, output_size);
            const scratch = try workspace.take(u8, xz.decodeWorkspaceSize(dictionary_size));
            const produced = try xz.decodeInPlace(input, staging, scratch, provider);
            if (produced != output_size) return error.InternalException;
            try resource.commitBytesToSink(sink_resource, call, staging);
        }
        response.byte_length = output_size;
    } else if (command_mask == vocabulary.command_mask_write) {
        const input = try resource.materializeSource(.require_size, source_resource, workspace, limits.decoded_bytes);
        if (input.len > limits.decoded_bytes) return error.ResourceException;
        const xz_options = xz.Options{
            .dictionary_size = dictionary_size,
            .check = check,
            .filters = filters,
            .delta_distance = delta_distance,
            .match_finder_depth = params.match_finder_depth,
            .lazy = params.lazy,
            .nice_len = params.nice_len,
            .match_finder = params.match_finder,
            .block_size = block_size,
        };
        const scratch = try workspace.take(u8, xz.encodeScratchSize(input.len, xz_options));
        const output_size = if (sizing == .bounded) xz.encodedSizeBound(input.len, xz_options.block_size) else try xz.requiredSize(input, scratch, xz_options);
        if (output_size > limits.encoded_bytes) return error.ResourceException;
        if ((std.math.add(usize, input.len, output_size) catch return error.ResourceException) > limits.codec_work) return error.ResourceException;
        if (sink) |sink_resource| {
            try resource.requireSink(sink_resource, call, output_size);
            const target = try resource.SinkTarget.open(sink_resource, workspace, output_size, provider, true);
            const produced = try xz.encode(input, target.output, scratch, xz_options);
            response.byte_length = try target.publishSized(sink_resource, call, sizing, output_size, produced);
            return;
        }
        response.byte_length = output_size;
    } else {
        return error.UnsupportedException;
    }
}

fn bind(comptime hook: run.Hook) *const fn (*Invocation) Exception!void {
    return struct {
        fn entry(invocation: *Invocation) Exception!void {
            return run.serve(invocation, hook);
        }
    }.entry;
}

pub const testHook = bind(echo.hook);
pub const deflateHook = bind(serveDeflate);
pub const gzipHook = bind(serveGzip);
pub const zlibHook = bind(serveZlib);
pub const lzoHook = bind(serveLzo);
pub const lz4Hook = bind(serveLz4);
pub const ppmdHook = bind(servePpmd);
pub const bcjHook = bind(serveBcj);
pub const bcj2Hook = bind(serveBcj2);
pub const deltaHook = bind(serveDelta);
pub const zstd_seekableHook = bind(serveZstdSeekable);
pub const zdictHook = bind(zdict.hook);
pub const zstdHook = bind(serveZstd);
pub const bzip2Hook = bind(serveBzip2);
pub const brotliHook = bind(serveBrotli);
pub const lzmaHook = bind(serveLzma);
pub const lzma2Hook = bind(serveLzma2);
pub const lzma_fileHook = bind(serveLzmaFile);
pub const xzHook = bind(serveXz);

pub fn hookFor(tag: generated_components.ProfileTag) ?*const fn (*Invocation) Exception!void {
    return switch (tag) {
        .test_echo, .test_read => testHook,
        .deflate => deflateHook,
        .gzip => gzipHook,
        .zlib => zlibHook,
        .lzo => lzoHook,
        .lz4 => lz4Hook,
        .ppmd => ppmdHook,
        .bcj => bcjHook,
        .bcj2 => bcj2Hook,
        .delta => deltaHook,
        .zstd_seekable => zstd_seekableHook,
        .zdict => zdictHook,
        .zstd => zstdHook,
        .bzip2 => bzip2Hook,
        .brotli => brotliHook,
        .lzma => lzmaHook,
        .lzma2 => lzma2Hook,
        .lzma_file => lzma_fileHook,
        .xz => xzHook,
        else => null,
    };
}

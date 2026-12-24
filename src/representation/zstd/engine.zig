const std = @import("std");

const transform = @import("../transform.zig");
const zstd_seam = @import("seam.zig");

pub const Options = zstd_seam.Options;

const Layout = struct { history: usize, workspace: usize, total: usize };

fn layoutFor(plan: zstd_seam.EncodePlan) Layout {
    const offset = std.mem.alignForward(usize, plan.history_len, @alignOf(u32));
    return .{ .history = plan.history_len, .workspace = offset, .total = offset + plan.workspace_u32_count * @sizeOf(u32) };
}

fn encodePlan(input_len: usize, options: Options) transform.Exception!zstd_seam.EncodePlan {
    return zstd_seam.encodePlan(options.provider, options.dictionary orelse &.{}, input_len, options);
}

fn splitScratch(input_len: usize, scratch: []u8, options: Options) transform.Exception!struct { history: []u8, workspace: []u32 } {
    const layout = layoutFor(try encodePlan(input_len, options));
    if (scratch.len < layout.total) return error.CapacityException;
    if (@intFromPtr(scratch.ptr + layout.workspace) % @alignOf(u32) != 0) return error.CapacityException;
    const workspace_ptr: [*]u32 = @ptrCast(@alignCast(scratch.ptr + layout.workspace));
    const workspace = workspace_ptr[0 .. (layout.total - layout.workspace) / @sizeOf(u32)];
    return .{ .history = scratch[0..layout.history], .workspace = workspace };
}

fn encodeStream(input: []const u8, output: *std.Io.Writer, scratch: []u8, options: Options) transform.Exception!void {
    const parts = try splitScratch(input.len, scratch, options);
    var source = std.Io.Reader.fixed(input);
    _ = try zstd_seam.encodeStream(options.provider, &source, output, parts.history, parts.workspace, options);
}

fn decodeStream(input: []const u8, output: *std.Io.Writer, scratch: []u8, options: Options) transform.Exception!void {
    var source = std.Io.Reader.fixed(input);
    _ = try zstd_seam.decodeStream(options.provider, &source, output, scratch, options);
}

fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = scratch;
    var source = std.Io.Reader.fixed(input);
    return zstd_seam.decodeInPlace(options.provider, &source, output, options);
}

fn decodedSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    return zstd_seam.decodedSize(options.provider, input, scratch, options);
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    return zstd_seam.encodedSizeBound(options.provider, input_len, options);
}

fn frameContentSize(input: []const u8, options: Options) transform.Exception!?u64 {
    const declared = zstd_seam.frameContentSize(options.provider, input, options.window_size) catch |err| return err;
    return declared;
}

fn decodeWorkspaceSize(options: Options) usize {
    return zstd_seam.decodeHistorySize(options.provider, options);
}

fn encodeWorkspaceSize(options: Options) usize {
    _ = options;
    return 0;
}

fn encodeWorkspaceSizeFor(input_len: usize, options: Options) usize {
    return layoutFor(encodePlan(input_len, options) catch return 0).total;
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "zstd",
    .encode_stream = encodeStream,
    .encoded_size_bound = encodedSizeBound,
    .decode = decodeInPlace,
    .decode_in_place = decodeInPlace,
    .decode_stream = decodeStream,
    .decoded_size = decodedSize,
    .frame_content_size = frameContentSize,
    .decode_workspace_size = decodeWorkspaceSize,
    .encode_workspace_size = encodeWorkspaceSize,
    .encode_workspace_size_for = encodeWorkspaceSizeFor,
};

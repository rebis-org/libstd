const std = @import("std");

const lane_driver = @import("../../../common/lanes.zig");
const exception = @import("../../../common/primitive/exception.zig");
const zstd = @import("../../leaf/zstd/onprem.zig");
const frame = @import("frame.zig");
const table = @import("table.zig");

const FrameSource = struct {
    pub const Exception = exception.Exception;

    input: []const u8,
    output: []u8,
    frame_options: zstd.Options,
    cursor: table.Cursor,
    written: usize = 0,

    pub fn nextUnit(self: *FrameSource, ordinal: u32, staging: []u8) Exception!?lane_driver.Unit {
        _ = staging;
        const span = try self.cursor.next() orelse return null;
        const size: usize = span.decompressed_size;
        const end = std.math.add(usize, self.written, size) catch return error.CapacityException;
        if (end > self.output.len) return error.CapacityException;
        const target = self.output[self.written..end];
        self.written = end;
        return .{
            .ordinal = ordinal,
            .input = self.input[span.offset..][0..span.compressed_size],
            .output = target,
            .decoded_size = span.decompressed_size,
        };
    }

    pub fn decode(self: *FrameSource, unit: lane_driver.Unit, scratch: []u8) Exception!usize {
        const expected = try self.cursor.checksumAt(unit.ordinal);
        const size = std.math.cast(u32, unit.decoded_size) orelse return error.InternalException;
        var sink = std.Io.Writer.fixed(unit.output);
        return frame.decode(unit.input, size, expected, &sink, scratch, self.frame_options) catch |err| switch (err) {
            error.IoException => return error.IntegrityException,
            else => |other| return other,
        };
    }
};

pub fn decode(
    input: []const u8,
    output: []u8,
    workspace: []u8,
    history: usize,
    frame_options: zstd.Options,
    lane_options: lane_driver.Options,
) exception.Exception!usize {
    if (lane_options.lanes == 0 or lane_options.lanes > lane_driver.max_lanes) return error.CallException;
    const lane_bytes = std.math.mul(usize, history, @as(usize, lane_options.lanes)) catch
        return error.CapacityException;
    if (workspace.len < lane_bytes) return error.CapacityException;
    var buffers: [lane_driver.max_lanes]lane_driver.Lane = @splat(.{});
    for (0..@as(usize, lane_options.lanes)) |index| {
        buffers[index].scratch = workspace[index * history ..][0..history];
    }
    const source: FrameSource = .{
        .input = input,
        .output = output,
        .frame_options = frame_options,
        .cursor = (try table.Table.parse(input)).cursor(),
    };
    var decoder = try lane_driver.Decoder(FrameSource).init(source, lane_options, buffers);
    var total: usize = 0;
    while (try decoder.next()) |unit| {
        total = std.math.add(usize, total, unit.output.len) catch return error.ResourceException;
    }
    return total;
}

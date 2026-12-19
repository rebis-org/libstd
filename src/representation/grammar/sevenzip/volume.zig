const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const model = @import("model.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;

pub fn extents(total_len: usize, volume_size: u64) Exception!model.VolumeLayout {
    if (volume_size <= model.start_header_size) return error.CallException;
    if (total_len == 0) return error.DataException;
    const first_data = volume_size - model.start_header_size;
    if (total_len <= model.start_header_size + first_data) {
        return .{ .total_len = total_len, .volumes = 1 };
    }
    const rest = total_len - model.start_header_size - first_data;
    const later = std.math.divCeil(u64, rest, volume_size) catch return error.ResourceException;
    return .{ .total_len = total_len, .volumes = 1 + later };
}

pub fn join(volumes: []const []const u8, workspace: *Workspace, limits: Limits) Exception![]const u8 {
    if (volumes.len == 0) return error.DataException;
    var payload_total: usize = 0;
    for (volumes, 0..) |volume, index| {
        if (index == 0 and volume.len < model.start_header_size) return error.DataException;
        const payload = if (index == 0) volume[model.start_header_size..] else volume;
        payload_total = try bounds.addUsize(payload_total, payload.len);
        if (payload_total > limits.encoded_bytes) return error.ResourceException;
    }
    const full_len = try bounds.addUsize(model.start_header_size, payload_total);
    const full = try workspace.take(u8, full_len);
    @memcpy(full[0..model.start_header_size], volumes[0][0..model.start_header_size]);
    var cursor: usize = model.start_header_size;
    for (volumes, 0..) |volume, index| {
        const payload = if (index == 0) volume[model.start_header_size..] else volume;
        @memcpy(full[cursor..][0..payload.len], payload);
        cursor += payload.len;
    }
    return full[0..full_len];
}

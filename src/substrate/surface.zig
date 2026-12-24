const exception = @import("primitive/exception.zig");
const span = @import("span.zig");

const Exception = span.Exception;

fn Crossing(comptime Pointer: type) type {
    return extern struct {
        ptr: ?Pointer,
        len: u64,
    };
}

pub const Surface = Crossing([*]u8);
pub const ConstSurface = Crossing([*]const u8);

pub const status_ok: u32 = 0;
pub const status_invalid_call: u32 = 1;
pub const status_resource_limit: u32 = 7;

pub fn copy(sink_surface: Surface, origin_surface: ConstSurface) callconv(.c) u32 {
    const sink = span.mutSpan(sink_surface.ptr, sink_surface.len) catch |failure| return exception.statusFor(failure);
    const origin = span.constSpan(origin_surface.ptr, origin_surface.len) catch |failure| return exception.statusFor(failure);
    span.requireDisjoint(sink.asConst(), origin, "surface copy regions overlap.");
    const limit = @min(sink.len, origin.len);
    sink.write(0, origin.read(0, limit));
    return status_ok;
}

const std = @import("std");

const diagnostic = @import("interface").diagnostic;

const invoke = @import("compose/dispatch.zig").invoke;
const Call = @import("kernel/envelope.zig").Call;

pub const panic = std.debug.FullPanic(struct {
    fn panicFn(msg: []const u8, first_trace_addr: ?usize) noreturn {
        _ = first_trace_addr;
        diagnostic.writeStderr(msg);
        diagnostic.writeStderr("\n");
        if (comptime diagnostic.has_libc) {
            std.c.abort();
            unreachable;
        }
        @trap();
    }
}.panicFn);

comptime {
    _ = @import("compose/api.zig");
}

pub export fn stdk_call(call: ?*Call) callconv(.c) u32 {
    return invoke(call);
}

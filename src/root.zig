const std = @import("std");

const diagnostic = @import("substrate").diagnostic;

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
    _ = @import("abi/exports.zig");
    _ = @import("abi/machine.zig");
    _ = @import("foreign/surface.zig");
}

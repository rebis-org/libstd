const threaded = @import("compose/threaded.zig");

comptime {
    if (threaded.supported) @compileError("the threaded executor must stay gated off on this target.");
}

pub export fn stdk_threaded_gate() void {}

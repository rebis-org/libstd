const std = @import("std");

const checks = @import("checks.zig");
const context = @import("context.zig");
const dist = @import("dist.zig");
const oracles = @import("oracles.zig");
const targets = @import("targets.zig");

pub fn expand(b: *std.Build, ctx: *context.Settings) void {
    oracles.expand(b, ctx);
    dist.expand(b, ctx);
    checks.expand(b, ctx);
    targets.expand(b, ctx);
}

const std = @import("std");

const plan = @import("../plan/options.zig");
const system = @import("../providers/system.zig");

pub fn putCapability(options: *std.Build.Step.Options, comptime capability: []const u8, selected: plan.Implementation, portable_flag: bool) void {
    options.addOption(plan.Implementation, capability ++ "_impl", selected);
    options.addOption(bool, capability ++ "_portable", portable_flag);
}

pub fn putUniformOptions(options: *std.Build.Step.Options, impl: plan.Implementation, portable_flag: bool) void {
    putLayerOptions(options, impl, impl, impl, portable_flag);
}

pub fn putLayerOptions(options: *std.Build.Step.Options, primitives: plan.Implementation, leaf: plan.Implementation, grammar: plan.Implementation, portable_flag: bool) void {
    options.addOption(bool, "portable", portable_flag);
    options.addOption(plan.Implementation, "primitives_impl", primitives);
    options.addOption(plan.Implementation, "leaf_impl", leaf);
    options.addOption(plan.Implementation, "grammar_impl", grammar);
    inline for (plan.capabilities) |capability| putCapability(options, capability, primitives, portable_flag);
}

pub fn putSystemLayers(options: *std.Build.Step.Options, flags: system.Flags, primitives_system: bool, leaf_system: bool, grammar_system: bool) void {
    system.putOptions(options, flags);
    options.addOption(bool, "primitives_system", primitives_system);
    options.addOption(bool, "leaf_system", leaf_system);
    options.addOption(bool, "grammar_system", grammar_system);
}

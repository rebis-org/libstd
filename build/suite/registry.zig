const std = @import("std");

const harness = @import("harness.zig");

fn require(ok: bool) !void {
    if (!ok) return error.RegistryCheckFailed;
}

fn descriptorByName(name: []const u8) ?*const harness.catalog.AbiDescriptor {
    for (harness.catalog_descriptors, 0..) |*descriptor, index| {
        _ = index;
        if (std.mem.eql(u8, descriptor.name, name)) return descriptor;
    }
    return null;
}

fn requireDescriptor(name: []const u8) !*const harness.catalog.AbiDescriptor {
    return descriptorByName(name) orelse return error.MissingDescriptor;
}

pub fn run(_: *harness.Runner) anyerror!void {
    const descriptors = harness.catalog_descriptors;
    try require(descriptors.len != 0);
    const abi_catalog = harness.catalog.last_abi orelse return error.MissingAbiCatalog;
    try require(abi_catalog.count == descriptors.len);
    try require(abi_catalog.version == 1);
    for (descriptors, 0..) |descriptor, index| {
        try require(descriptor.name.len != 0);
        try require(descriptor.format < 100);
        try require(descriptor.family <= 2);
        try require(descriptor.verbs != 0 and (descriptor.verbs & ~@as(u32, 15)) == 0);
        try require(descriptor.provider_mask != 0);
        for (descriptors[index + 1 ..]) |other| {
            if (std.mem.eql(u8, descriptor.name, other.name)) return error.DuplicateDescriptorName;
            if (descriptor.format == other.format) return error.DuplicateDescriptorFormat;
        }
    }
    const deflate = try requireDescriptor("deflate");
    try require(deflate.family == 0);
    try require((deflate.verbs & 3) == 3);
    const tar = try requireDescriptor("tar");
    try require(tar.family == 1);
    const zstd = try requireDescriptor("zstd");
    try require(zstd.format == 3);
    const xz = try requireDescriptor("xz");
    try require(xz.format == 10);
    const squashfs = try requireDescriptor("squashfs");
    try require(squashfs.family == 2);
}

pub const scenario = harness.Scenario{
    .name = "registry derivation",
    .suite = "registry",
    .run = run,
    .workspace_size = 256,
    .output_size = 64,
    .encoded_size = 64,
};

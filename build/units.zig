const std = @import("std");

const acceptance = @import("acceptance.zig");
const bench_env = @import("acceptance/benchmark/env.zig");
const reference = @import("acceptance/benchmark/refs.zig");
const checks = @import("checks.zig");
const dist = @import("dist.zig");
const common = @import("platform/common.zig");
const targets = @import("targets.zig");

pub const Category = enum {
    distribution,
    acceptance,
    checks,
    targets,
};

pub const registry = .{
    .acceptance = .{ .category = Category.acceptance, .units = acceptance.units, .expand = acceptance.expand },
    .distribution = .{ .category = Category.distribution, .units = dist.units, .expand = dist.expand },
    .checks = .{ .category = Category.checks, .units = checks.units, .expand = checks.expand },
    .targets = .{ .category = Category.targets, .units = targets.units, .expand = targets.expand },
};

const registry_fields = @typeInfo(@TypeOf(registry)).@"struct";

comptime {
    @setEvalBranchQuota(4_000_000);
    for (registry_fields.field_names) |name| {
        if (!@hasField(Category, name)) @compileError("registry field is not a category: " ++ name ++ ".");
        const layer = @field(registry, name);
        for (layer.units, 0..) |unit, index| {
            for (layer.units[0..index]) |other| {
                if (std.mem.eql(u8, unit.name, other.name)) @compileError("duplicate unit name: " ++ unit.name ++ ".");
            }
        }
    }
}

pub fn expand(b: *std.Build, ctx: *common.Settings) void {
    addCorpusStep(b);
    ctx.refs = reference.add(b, ctx);
    inline for (registry_fields.field_names) |name| {
        @field(registry, name).expand(b, ctx);
    }
}

fn addCorpusStep(b: *std.Build) void {
    const root_entry = bench_env.paths.corpus_dir ++ "/mozilla";
    const nested_entry = bench_env.paths.corpus_dir ++ "/silesia/mozilla";
    const corpus_script = b.fmt(
        \\if [ ! -f {s} ] && [ ! -f {s} ]; then
        \\  mkdir -p {s} &&
        \\  curl -fsSL -o {s} {s} &&
        \\  echo "{s}  {s}" | shasum -a 256 -c - &&
        \\  unzip -q -o {s} -d {s}
        \\fi
    , .{
        root_entry,
        nested_entry,
        bench_env.paths.corpus_dir,
        bench_env.paths.corpus_zip,
        bench_env.silesia_url,
        bench_env.silesia_sha256,
        bench_env.paths.corpus_zip,
        bench_env.paths.corpus_zip,
        bench_env.paths.corpus_dir,
    });
    const corpus_run = std.Build.Step.Run.create(b, "corpus download");
    corpus_run.addArgs(&.{ "sh", "-c", corpus_script });
    b.step("corpus", "Materialize the Silesia benchmark corpus").dependOn(&corpus_run.step);
}

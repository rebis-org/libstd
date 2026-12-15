const std = @import("std");

const acceptance = @import("acceptance.zig");
const bench_env = @import("acceptance/benchmark/env.zig");
const reference = @import("acceptance/benchmark/refs.zig");
const checks = @import("checks.zig");
const dist = @import("dist.zig");
const common = @import("platform/common.zig");
const targets = @import("targets.zig");

pub fn expand(b: *std.Build, ctx: *common.Settings) void {
    addCorpusStep(b);
    ctx.refs = reference.add(b, ctx);
    acceptance.expand(b, ctx);
    dist.expand(b, ctx);
    checks.expand(b, ctx);
    targets.expand(b, ctx);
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

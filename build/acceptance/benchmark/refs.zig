const std = @import("std");

const modules = @import("../../modules.zig");
const common = @import("../../platform/common.zig");

pub const Refs = struct {
    sevenzz: *std.Build.Step.InstallFile,
    zstd_cmd: *std.Build.Step.InstallFile,
    zstd_lib: std.Build.LazyPath,
    xz_cmd: *std.Build.Step.InstallFile,
    xz_lib: std.Build.LazyPath,
    bzip2_cmd: *std.Build.Step.InstallFile,
    bzip2_lib: std.Build.LazyPath,
    bzip2_lib_install: *std.Build.Step.InstallFile,
    gzip_cmd: *std.Build.Step.InstallFile,
    lzma_cmd: *std.Build.Step.InstallFile,
    lz4_cmd: *std.Build.Step.InstallFile,
    lz4_lib: std.Build.LazyPath,
    tar_cmd: *std.Build.Step.InstallFile,
    ziptool_cmd: *std.Build.Step.InstallFile,
    libzip_lib: std.Build.LazyPath,
    libzip_configure: *std.Build.Step.Run,
    libzip_build: *std.Build.Step.Run,
    unrar_cmd: *std.Build.Step.InstallFile,
    brotli_cmd: *std.Build.Step.InstallFile,
    wimlib_cmd: *std.Build.Step.InstallFile,
    mksquashfs_cmd: *std.Build.Step.InstallFile,
    unsquashfs_cmd: *std.Build.Step.InstallFile,
    mkdwarfs_cmd: *std.Build.Step.InstallFile,
    dwarfsck_cmd: *std.Build.Step.InstallFile,
    dwarfsextract_cmd: *std.Build.Step.InstallFile,
    libunrar_lib: std.Build.LazyPath,
    fast_lzma2_lib: std.Build.LazyPath,
    fast_lzma2_test: *std.Build.Step.Run,
    sevenzz_bin: *std.Build.Step.InstallFile,
    rar_bin: *std.Build.Step.InstallFile,
    unrar_bin: *std.Build.Step.InstallFile,

    pub fn link(self: Refs, b: *std.Build, module: *std.Build.Module) void {
        module.addObjectFile(self.zstd_lib);
        module.addObjectFile(self.xz_lib);
        module.addObjectFile(self.bzip2_lib);
        module.addObjectFile(self.libzip_lib);
        module.addObjectFile(self.libunrar_lib);
        module.addObjectFile(self.fast_lzma2_lib);
        module.addObjectFile(self.lz4_lib);
        module.addIncludePath(b.path("vendor/libzip/lib"));
        module.addIncludePath(b.path(libzip_build_dir));
        module.addIncludePath(b.path("vendor/unrar"));
    }

    pub fn dependOnTools(self: Refs, step: *std.Build.Step) void {
        step.dependOn(&self.sevenzz.step);
        step.dependOn(&self.zstd_cmd.step);
        step.dependOn(&self.xz_cmd.step);
        step.dependOn(&self.bzip2_cmd.step);
        step.dependOn(&self.bzip2_lib_install.step);
        step.dependOn(&self.gzip_cmd.step);
        step.dependOn(&self.lzma_cmd.step);
        step.dependOn(&self.lz4_cmd.step);
        step.dependOn(&self.tar_cmd.step);
        step.dependOn(&self.ziptool_cmd.step);
        step.dependOn(&self.unrar_cmd.step);
        step.dependOn(&self.brotli_cmd.step);
        step.dependOn(&self.wimlib_cmd.step);
        step.dependOn(&self.mksquashfs_cmd.step);
        step.dependOn(&self.unsquashfs_cmd.step);
        step.dependOn(&self.mkdwarfs_cmd.step);
        step.dependOn(&self.dwarfsck_cmd.step);
        step.dependOn(&self.dwarfsextract_cmd.step);
        step.dependOn(&self.fast_lzma2_test.step);
        step.dependOn(&self.libzip_build.step);
    }

    pub fn dependOnBins(self: Refs, step: *std.Build.Step) void {
        step.dependOn(&self.sevenzz_bin.step);
        step.dependOn(&self.rar_bin.step);
        step.dependOn(&self.unrar_bin.step);
    }
};

pub const Binary = enum { sevenzz, rar, unrar };

pub const BinaryRef = struct {
    version: []const u8,
    url: []const u8,
    sha256: []const u8,
    installs: []const struct { member: []const u8, binary: Binary },
};

pub const binary_refs = [_]BinaryRef{
    .{
        .version = "26.06",
        .url = "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-mac.tar.xz",
        .sha256 = "b6f17920b4240940461dac8ef4009891881ac44d2a5ead625ede2ec8472185dd",
        .installs = &.{.{ .member = "7zz", .binary = .sevenzz }},
    },
    .{
        .version = "7.30b2",
        .url = "https://www.rarlab.com/rar/rarmacos-arm64-730b2.tar.gz",
        .sha256 = "947076c3a04181d8684c7118fb079ff9c5b679b67128a9cd8cc733fb06315646",
        .installs = &.{
            .{ .member = "rar/rar", .binary = .rar },
            .{ .member = "rar/unrar", .binary = .unrar },
        },
    },
};

const bin_pkgs_dir = "zig-out/benchmark/bin/pkgs";

pub const libzip_build_dir = "zig-out/benchmark/build/libzip";

fn binaryName(binary: Binary) []const u8 {
    return switch (binary) {
        .sevenzz => "7zz",
        .rar => "rar",
        .unrar => "unrar",
    };
}

const Product = struct { source: []const u8, name: []const u8 };

const Products = struct { paths: []std.Build.LazyPath, step: *std.Build.Step.Run };

fn treeDigest(b: *std.Build, root: []const u8) ?[]const u8 {
    const head = std.process.run(b.allocator, b.graph.io, .{ .argv = &.{ "git", "-C", root, "rev-parse", "HEAD" } }) catch return null;
    if (head.term != .exited or head.term.exited != 0) return null;
    const status = std.process.run(b.allocator, b.graph.io, .{ .argv = &.{ "git", "-C", root, "status", "--porcelain", "--untracked-files=no" } }) catch return null;
    if (status.term != .exited or status.term.exited != 0) return null;
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(head.stdout);
    hash.update(status.stdout);
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    const hex = std.fmt.bytesToHex(digest, .lower);
    return b.fmt("{s}", .{hex});
}

fn productStep(b: *std.Build, cwd: []const u8, pre: ?*std.Build.Step, argv: []const []const u8, products: []const Product) Products {
    var buffer: [8192]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    writer.writeAll("set -eu\n") catch @panic("oom");
    for (products, 0..) |_, index| {
        writer.print("o{d}=\"${d}\"\n", .{ index + 1, index + 1 }) catch @panic("oom");
    }
    writer.print("shift {d}\n\"$@\"\n", .{products.len}) catch @panic("oom");
    for (products, 0..) |product, index| {
        writer.print("cp {s} \"$o{d}\"\n", .{ product.source, index + 1 }) catch @panic("oom");
    }
    const step = b.addSystemCommand(&.{ "sh", "-c", writer.buffered(), "sh" });
    var paths: [8]std.Build.LazyPath = undefined;
    for (products, 0..) |product, index| paths[index] = step.addOutputFileArg(product.name);
    step.addArgs(argv);
    step.setCwd(b.path(cwd));
    if (pre) |dep| step.step.dependOn(dep);
    if (treeDigest(b, cwd)) |digest| step.setEnvironmentVariable("STDK_TREE", digest) else step.has_side_effects = true;
    const list = b.allocator.alloc(std.Build.LazyPath, products.len) catch @panic("oom");
    @memcpy(list, paths[0..products.len]);
    return .{ .paths = list, .step = step };
}

fn relativeTo(cwd: []const u8, path: []const u8) []const u8 {
    if (std.mem.startsWith(u8, path, cwd) and path.len > cwd.len and path[cwd.len] == '/') return path[cwd.len + 1 ..];
    return path;
}

fn gnu(b: *std.Build, cwd: []const u8, argv: []const []const u8, dummy_dir: std.Build.LazyPath) *std.Build.Step.Run {
    const step = b.addSystemCommand(&.{
        "sh", "-c",
        \\dummy="$(cd "$1" && pwd)"
        \\export MAKEINFO="$dummy/makeinfo" TEXI2PDF="$dummy/texi2pdf"
        \\export PATH="$dummy:$PATH"
        \\shift
        \\exec "$@"
        ,
        "sh",
    });
    step.addDirectoryArg2(dummy_dir, .{});
    step.addArgs(argv);
    step.setCwd(b.path(cwd));
    return step;
}

fn gnuTool(b: *std.Build, cwd: []const u8, script: []const u8, dummy_dir: std.Build.LazyPath, pre: ?*std.Build.Step, name: []const u8) *std.Build.Step.InstallFile {
    const step = gnu(b, cwd, &.{ "sh", "-c", script, "sh" }, dummy_dir);
    if (pre) |dep| step.step.dependOn(dep);
    if (treeDigest(b, cwd)) |digest| step.setEnvironmentVariable("STDK_TREE", digest) else step.has_side_effects = true;
    const bin = step.addOutputFileArg(name);
    return b.addInstallFileWithDir(bin, .{ .custom = "benchmark/bin" }, name);
}
fn archiveFileName(url: []const u8) []const u8 {
    return url[std.mem.findScalarLast(u8, url, '/').? + 1 ..];
}

const Fetched = struct { step: *std.Build.Step.Run, paths: []std.Build.LazyPath };

fn addBinaryFetch(b: *std.Build, ctx: *const common.Settings, ref: BinaryRef) Fetched {
    const stage = b.fmt("{s}/{s}.d", .{ bin_pkgs_dir, archiveFileName(ref.url) });
    const fetch_exe = b.addExecutable(.{
        .name = "binary_fetch",
        .root_module = b.createModule(.{
            .root_source_file = b.path("build/acceptance/benchmark/binary.zig"),
            .target = b.graph.host,
            .optimize = .debug,
            .imports = &.{.{ .name = "run", .module = modules.create(b, modules.run, ctx) }},
        }),
    });
    const fetch = b.addRunArtifact(fetch_exe);
    fetch.addArgs(&.{ ref.url, ref.sha256, bin_pkgs_dir, archiveFileName(ref.url), stage });
    fetch.addArg(b.fmt("{d}", .{ref.installs.len}));
    for (ref.installs) |install| fetch.addArg(install.member);
    const paths = b.allocator.alloc(std.Build.LazyPath, ref.installs.len) catch @panic("oom");
    for (ref.installs, 0..) |install, index| paths[index] = fetch.addOutputFileArg(binaryName(install.binary));
    return .{ .step = fetch, .paths = paths };
}

fn addBinaryRefs(b: *std.Build, ctx: *const common.Settings) struct { sevenzz: *std.Build.Step.InstallFile, rar: *std.Build.Step.InstallFile, unrar: *std.Build.Step.InstallFile } {
    var fetches: [binary_refs.len]?Fetched = @splat(null);
    var installs: [3]?*std.Build.Step.InstallFile = .{ null, null, null };
    for (binary_refs, 0..) |ref, i| {
        const fetch = blk: {
            for (0..i) |j| {
                if (std.mem.eql(u8, binary_refs[j].url, ref.url)) break :blk fetches[j].?;
            }
            const created = addBinaryFetch(b, ctx, ref);
            fetches[i] = created;
            break :blk created;
        };
        for (ref.installs, 0..) |install, index| {
            const slot = @backingInt(install.binary);
            if (installs[slot] != null) continue;
            const target = b.addInstallFileWithDir(fetch.paths[index], .{ .custom = "benchmark/bin/bins" }, binaryName(install.binary));
            installs[slot] = target;
        }
    }
    return .{ .sevenzz = installs[0].?, .rar = installs[1].?, .unrar = installs[2].? };
}

fn addSevenZz(b: *std.Build) struct { sevenzz: *std.Build.Step.InstallFile, lzma: *std.Build.Step.InstallFile } {
    const sevenzz = productStep(b, "vendor/7zip/CPP/7zip/Bundles/Alone2", null, &.{ "make", "-f", "../../cmpl_mac_arm64.mak", "DISABLE_RAR_COMPRESS=1", "CFLAGS_WARN_WALL=-Werror -Wall -Wextra -Wno-lifetime-safety-intra-tu-suggestions -Wno-lifetime-safety-cross-tu-suggestions" }, &.{.{ .source = "b/m_arm64/7zz", .name = "7zz" }});
    const lzma = productStep(b, "vendor/7zip/CPP/7zip/Bundles/LzmaCon", null, &.{ "make", "-f", "makefile.gcc", "-j4" }, &.{.{ .source = "_o/lzma", .name = "lzma" }});
    return .{
        .sevenzz = b.addInstallFileWithDir(sevenzz.paths[0], .{ .custom = "benchmark/bin" }, "7zz"),
        .lzma = b.addInstallFileWithDir(lzma.paths[0], .{ .custom = "benchmark/bin" }, "lzma"),
    };
}

fn addMakePair(b: *std.Build, cwd: []const u8, cmd_arg: []const u8, cmd_src: []const u8, cmd_name: []const u8, lib_arg: []const u8, lib_src: []const u8, lib_name: []const u8) MakePair {
    const cmd = productStep(b, cwd, null, &.{ "make", cmd_arg }, &.{.{ .source = relativeTo(cwd, cmd_src), .name = cmd_name }});
    const lib = productStep(b, cwd, &cmd.step.step, &.{ "make", lib_arg }, &.{.{ .source = relativeTo(cwd, lib_src), .name = lib_name }});
    return .{
        .cmd = b.addInstallFileWithDir(cmd.paths[0], .{ .custom = "benchmark/bin" }, cmd_name),
        .lib = lib.paths[0],
    };
}

const MakePair = struct { cmd: *std.Build.Step.InstallFile, lib: std.Build.LazyPath };

fn addZstd(b: *std.Build) MakePair {
    return addMakePair(b, "vendor/zstd", "zstd-release", "vendor/zstd/programs/zstd", "zstd", "lib-release", "vendor/zstd/lib/libzstd.a", "libzstd.a");
}

fn addXz(b: *std.Build) struct { cmd: *std.Build.Step.InstallFile, lib: std.Build.LazyPath } {
    const products = productStep(b, ".", null, &.{ "sh", "-c", "cmake -S vendor/xz -B zig-out/benchmark/build/xz -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DXZ_TOOL_XZ=ON -DXZ_TOOL_XZDEC=OFF -DXZ_TOOL_LZMADEC=OFF -DXZ_TOOL_LZMAINFO=OFF -DXZ_NLS=OFF -DXZ_DOC=OFF -DXZ_DOXYGEN=OFF && cmake --build zig-out/benchmark/build/xz -j4" }, &.{
        .{ .source = "zig-out/benchmark/build/xz/xz", .name = "xz" },
        .{ .source = "zig-out/benchmark/build/xz/liblzma.a", .name = "liblzma.a" },
    });
    return .{
        .cmd = b.addInstallFileWithDir(products.paths[0], .{ .custom = "benchmark/bin" }, "xz"),
        .lib = products.paths[1],
    };
}

fn addBzip2(b: *std.Build) struct { cmd: *std.Build.Step.InstallFile, lib: std.Build.LazyPath, lib_install: *std.Build.Step.InstallFile } {
    const products = productStep(b, ".", null, &.{ "sh", "-c", "cmake -S vendor/bzip2 -B zig-out/benchmark/build/bzip2 -DCMAKE_BUILD_TYPE=Release -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF && cmake --build zig-out/benchmark/build/bzip2 -j4" }, &.{
        .{ .source = "zig-out/benchmark/build/bzip2/bzip2", .name = "bzip2" },
        .{ .source = "zig-out/benchmark/build/bzip2/libbz2_static.a", .name = "libbz2.a" },
    });
    return .{
        .cmd = b.addInstallFileWithDir(products.paths[0], .{ .custom = "benchmark/bin" }, "bzip2"),
        .lib = products.paths[1],
        .lib_install = b.addInstallFileWithDir(products.paths[1], .{ .custom = "benchmark/bin" }, "libbz2.a"),
    };
}

fn addTexinfoDummy(b: *std.Build) std.Build.LazyPath {
    const texinfo = b.addSystemCommand(&.{
        "sh", "-c",
        \\set -eu
        \\mkdir -p "$1"
        \\printf '%s\n' '#!/bin/sh' 'if [ "$1" = "--version" ]; then echo "makeinfo (GNU texinfo) 7.1"; fi' 'exit 0' > "$1/makeinfo"
        \\printf '%s\n' '#!/bin/sh' 'if [ "$1" = "--version" ]; then echo "texi2pdf (GNU texinfo) 7.1"; fi' 'exit 0' > "$1/texi2pdf"
        \\chmod +x "$1/makeinfo" "$1/texi2pdf"
        ,
        "sh",
    });
    return texinfo.addOutputDirectoryArg("texinfo-dummy");
}

fn addGzip(b: *std.Build, dummy_dir: std.Build.LazyPath) *std.Build.Step.InstallFile {
    const patch = b.addSystemCommand(&.{
        "sh", "-c",
        \\if grep -q 'defined __cplusplus ?  : 0' vendor/gzip/lib/stdckdint.h 2>/dev/null; then
        \\  git -C vendor/gzip apply ../../patch/gzip/stdckdint.patch
        \\fi
        ,
        "sh",
    });
    const script =
        \\set -eu
        \\./bootstrap --skip-po
        \\./configure
        \\make -j4
        \\cp gzip "$1"
    ;
    return gnuTool(b, "vendor/gzip", script, dummy_dir, &patch.step, "gzip");
}

fn addTar(b: *std.Build, dummy_dir: std.Build.LazyPath) *std.Build.Step.InstallFile {
    const check_bison = b.addSystemCommand(&.{ "sh", "-c", "if [ ! -x /opt/homebrew/opt/bison/bin/bison ]; then echo 'GNU tar build requires bison >= 2.4 (for example Homebrew bison); install it and retry' >&2; exit 1; fi" });
    const script =
        \\set -eu
        \\export PATH="/opt/homebrew/opt/bison/bin:$PATH"
        \\export CXX="${CXX:-c++}"
        \\./bootstrap --skip-po
        \\./configure --disable-nls
        \\make -j4 LIBS=-liconv MAKEINFO=true
        \\cp src/tar "$1"
    ;
    return gnuTool(b, "vendor/tar", script, dummy_dir, &check_bison.step, "tar");
}

fn addLibzip(b: *std.Build) struct { cmd: *std.Build.Step.InstallFile, lib: std.Build.LazyPath, configure: *std.Build.Step.Run, build: *std.Build.Step.Run } {
    const script = b.fmt("cmake -S vendor/libzip -B {s} -DCMAKE_BUILD_TYPE=Release -DBUILD_TOOLS=ON -DBUILD_SHARED_LIBS=OFF -DBUILD_DOC=OFF -DBUILD_EXAMPLES=OFF -DBUILD_REGRESS=OFF -DBUILD_OSSFUZZ=OFF && cmake --build {s} -j4", .{ libzip_build_dir, libzip_build_dir });
    const products = productStep(b, ".", null, &.{ "sh", "-c", script }, &.{
        .{ .source = libzip_build_dir ++ "/src/ziptool", .name = "ziptool" },
        .{ .source = libzip_build_dir ++ "/lib/libzip.a", .name = "liblibzip_a.a" },
    });
    return .{
        .cmd = b.addInstallFileWithDir(products.paths[0], .{ .custom = "benchmark/bin" }, "ziptool"),
        .lib = products.paths[1],
        .configure = products.step,
        .build = products.step,
    };
}

fn addUnrar(b: *std.Build) struct { cmd: *std.Build.Step.InstallFile, lib: std.Build.LazyPath } {
    const lib = productStep(b, "vendor/unrar", null, &.{ "sh", "-c", "make clean && make -j4 lib" }, &.{.{ .source = "libunrar.a", .name = "libunrar.a" }});
    const cmd = productStep(b, "vendor/unrar", &lib.step.step, &.{ "sh", "-c", "make clean && make -j4" }, &.{.{ .source = "unrar", .name = "unrar" }});
    return .{
        .cmd = b.addInstallFileWithDir(cmd.paths[0], .{ .custom = "benchmark/bin" }, "unrar"),
        .lib = lib.paths[0],
    };
}

fn addFastLzma2(b: *std.Build) struct { lib: std.Build.LazyPath, test_run: *std.Build.Step.Run } {
    const products = productStep(b, "vendor/fast-lzma2", null, &.{ "sh", "-c", "make -j4 $(ls *.c | sed 's/\\.c$/.o/') && ar rcs libfast-lzma2.a *.o" }, &.{.{ .source = "libfast-lzma2.a", .name = "libfast-lzma2.a" }});
    const make_test = b.addSystemCommand(&.{ "make", "-j4", "CFLAGS=-Wall -O1 -pthread -I.." });
    make_test.addFileArg2(products.paths[0], .{ .prefix = "LIB=" });
    make_test.setCwd(b.path("vendor/fast-lzma2/test"));
    make_test.step.dependOn(&products.step.step);
    return .{ .lib = products.paths[0], .test_run = make_test };
}

fn addWimlib(b: *std.Build, dummy_dir: std.Build.LazyPath) *std.Build.Step.InstallFile {
    const script =
        \\set -eu
        \\export LIBTOOLIZE=glibtoolize
        \\autoreconf -i
        \\./configure --without-fuse --without-ntfs-3g --disable-shared
        \\make clean >/dev/null 2>&1 || true
        \\make -j4 wimlib-imagex
        \\cp wimlib-imagex "$1"
    ;
    return gnuTool(b, "vendor/wimlib", script, dummy_dir, null, "wimlib-imagex");
}

fn addSquashfsTools(b: *std.Build) struct { mksquashfs: *std.Build.Step.InstallFile, unsquashfs: *std.Build.Step.InstallFile } {
    const apply_patch = b.addSystemCommand(&.{
        "sh",                                                                                                                                                     "-c",
        "git -C vendor/squashfs-tools checkout -- squashfs-tools/mksquashfs.c && git -C vendor/squashfs-tools apply ../../patch/squashfs-tools/mksquashfs.patch",
    });
    const products = productStep(b, "vendor/squashfs-tools/squashfs-tools", &apply_patch.step, &.{
        "sh",                                                                                                                                                                                                               "-c",
        "make clean >/dev/null 2>&1; exec make -j4 XZ_SUPPORT=1 LZO_SUPPORT=1 LZ4_SUPPORT=1 ZSTD_SUPPORT=1 LZMA_XZ_SUPPORT=1 EXTRA_CFLAGS=-I/opt/homebrew/include EXTRA_LDFLAGS=-L/opt/homebrew/lib mksquashfs unsquashfs",
    }, &.{
        .{ .source = "mksquashfs", .name = "mksquashfs" },
        .{ .source = "unsquashfs", .name = "unsquashfs" },
    });
    return .{
        .mksquashfs = b.addInstallFileWithDir(products.paths[0], .{ .custom = "benchmark/bin" }, "mksquashfs"),
        .unsquashfs = b.addInstallFileWithDir(products.paths[1], .{ .custom = "benchmark/bin" }, "unsquashfs"),
    };
}

fn addDwarfsTools(b: *std.Build) struct { mkdwarfs: *std.Build.Step.InstallFile, dwarfsck: *std.Build.Step.InstallFile, dwarfsextract: *std.Build.Step.InstallFile } {
    const script = b.fmt("export PKG_CONFIG_PATH=/opt/homebrew/opt/libarchive/lib/pkgconfig:$PKG_CONFIG_PATH; cmake -S vendor/dwarfs -B zig-out/benchmark/build/dwarfs -DCMAKE_BUILD_TYPE=Release -DNIXPKGS_DWARFS_VERSION_OVERRIDE=v0.11.3 -ULIBCRYPTO* -Upkgcfg_lib_LIBCRYPTO* -DWITH_FUSE_DRIVER=OFF -DWITH_TESTS=OFF -DWITH_BENCHMARKS=OFF -DWITH_MAN_PAGES=OFF -DWITH_MAN_OPTION=OFF -DWITH_DESKTOP_INTEGRATION=OFF -DENABLE_STACKTRACE=OFF -DTRY_ENABLE_FLAC=OFF -DFETCHCONTENT_SOURCE_DIR_RANGE-V3=/tmp/range-v3 -DCMAKE_CXX_FLAGS=-I/tmp/date_include && cmake --build zig-out/benchmark/build/dwarfs -j4 --target mkdwarfs dwarfsck dwarfsextract", .{});
    const products = productStep(b, ".", null, &.{ "sh", "-c", script }, &.{
        .{ .source = "zig-out/benchmark/build/dwarfs/mkdwarfs", .name = "mkdwarfs" },
        .{ .source = "zig-out/benchmark/build/dwarfs/dwarfsck", .name = "dwarfsck" },
        .{ .source = "zig-out/benchmark/build/dwarfs/dwarfsextract", .name = "dwarfsextract" },
    });
    return .{
        .mkdwarfs = b.addInstallFileWithDir(products.paths[0], .{ .custom = "benchmark/bin" }, "mkdwarfs"),
        .dwarfsck = b.addInstallFileWithDir(products.paths[1], .{ .custom = "benchmark/bin" }, "dwarfsck"),
        .dwarfsextract = b.addInstallFileWithDir(products.paths[2], .{ .custom = "benchmark/bin" }, "dwarfsextract"),
    };
}

fn addBrotli(b: *std.Build) *std.Build.Step.InstallFile {
    const products = productStep(b, ".", null, &.{ "sh", "-c", "cmake -S vendor/brotli -B zig-out/benchmark/build/brotli -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DBROTLI_DISABLE_TESTS=ON && cmake --build zig-out/benchmark/build/brotli -j4" }, &.{
        .{ .source = "zig-out/benchmark/build/brotli/brotli", .name = "brotli" },
    });
    return b.addInstallFileWithDir(products.paths[0], .{ .custom = "benchmark/bin" }, "brotli");
}

fn addLz4(b: *std.Build) MakePair {
    return addMakePair(b, "vendor/lz4", "lz4-release", "vendor/lz4/programs/lz4", "lz4", "lib-release", "vendor/lz4/lib/liblz4.a", "liblz4.a");
}

pub fn add(b: *std.Build, ctx: *const common.Settings) Refs {
    const seven = addSevenZz(b);
    const zstd = addZstd(b);
    const xz = addXz(b);
    const bzip2 = addBzip2(b);
    const dummy_dir = addTexinfoDummy(b);
    const gzip_cmd = addGzip(b, dummy_dir);
    const tar_cmd = addTar(b, dummy_dir);
    const libzip = addLibzip(b);
    const unrar = addUnrar(b);
    const fast_lzma2 = addFastLzma2(b);
    const lz4 = addLz4(b);
    const bin_refs = addBinaryRefs(b, ctx);
    const brotli_cmd = addBrotli(b);
    const wimlib_cmd = addWimlib(b, dummy_dir);
    const squashfs_tools = addSquashfsTools(b);
    const dwarfs_tools = addDwarfsTools(b);

    return .{
        .sevenzz = seven.sevenzz,
        .zstd_cmd = zstd.cmd,
        .zstd_lib = zstd.lib,
        .xz_cmd = xz.cmd,
        .xz_lib = xz.lib,
        .bzip2_cmd = bzip2.cmd,
        .bzip2_lib = bzip2.lib,
        .bzip2_lib_install = bzip2.lib_install,
        .gzip_cmd = gzip_cmd,
        .lzma_cmd = seven.lzma,
        .lz4_cmd = lz4.cmd,
        .lz4_lib = lz4.lib,
        .tar_cmd = tar_cmd,
        .ziptool_cmd = libzip.cmd,
        .libzip_lib = libzip.lib,
        .libzip_configure = libzip.configure,
        .libzip_build = libzip.build,
        .unrar_cmd = unrar.cmd,
        .brotli_cmd = brotli_cmd,
        .wimlib_cmd = wimlib_cmd,
        .mksquashfs_cmd = squashfs_tools.mksquashfs,
        .unsquashfs_cmd = squashfs_tools.unsquashfs,
        .mkdwarfs_cmd = dwarfs_tools.mkdwarfs,
        .dwarfsck_cmd = dwarfs_tools.dwarfsck,
        .dwarfsextract_cmd = dwarfs_tools.dwarfsextract,
        .libunrar_lib = unrar.lib,
        .fast_lzma2_lib = fast_lzma2.lib,
        .fast_lzma2_test = fast_lzma2.test_run,
        .sevenzz_bin = bin_refs.sevenzz,
        .rar_bin = bin_refs.rar,
        .unrar_bin = bin_refs.unrar,
    };
}

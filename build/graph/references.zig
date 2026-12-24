const std = @import("std");

const host_tool = @import("host.zig");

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
    digest: std.Build.LazyPath,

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
};

pub const libzip_build_dir = "zig-out/benchmark/build/libzip";

const Product = struct { source: []const u8, name: []const u8 };

const Products = struct { paths: []std.Build.LazyPath, step: *std.Build.Step.Run };

const patch_files = [_][]const u8{
    "patch/gzip/stdckdint.patch",
    "patch/squashfs-tools/mksquashfs.patch",
    "patch/7zip/Sha512.stdio.patch",
    "patch/zstd/playTests.patch",
    "patch/fast-lzma2/fuzzer.patch",
};

const patch_dirs = [_][]const u8{
    "patch/gzip",
    "patch/squashfs-tools",
    "patch/7zip",
    "patch/zstd",
    "patch/fast-lzma2",
};

pub fn declareInputs(b: *std.Build) void {
    for (patch_dirs) |dir| b.dependOnDirectoryContents(b.path(dir));
    for (patch_files) |file| b.dependOnFileContents(b.path(file));
}

var digest_registry: ?std.StringHashMap(std.Build.LazyPath) = null;

const DigestFormat = enum { hex, zig };

fn treeDigest(b: *std.Build, trees: []const []const u8, patches: []const []const u8) std.Build.LazyPath {
    return digestFile(b, trees, patches, .hex);
}

fn digestFile(b: *std.Build, trees: []const []const u8, patches: []const []const u8, format: DigestFormat) std.Build.LazyPath {
    if (digest_registry == null) digest_registry = std.StringHashMap(std.Build.LazyPath).init(b.allocator);
    var key_buffer: std.ArrayList(u8) = .empty;
    key_buffer.appendSlice(b.allocator, @tagName(format)) catch @panic("the digest key is out of memory.");
    key_buffer.append(b.allocator, ':') catch @panic("the digest key is out of memory.");
    for (trees) |tree| {
        key_buffer.appendSlice(b.allocator, tree) catch @panic("the digest key is out of memory.");
        key_buffer.append(b.allocator, '|') catch @panic("the digest key is out of memory.");
    }
    key_buffer.append(b.allocator, '#') catch @panic("the digest key is out of memory.");
    for (patches) |patch| {
        key_buffer.appendSlice(b.allocator, patch) catch @panic("the digest key is out of memory.");
        key_buffer.append(b.allocator, '|') catch @panic("the digest key is out of memory.");
    }
    const key = key_buffer.items;
    if (digest_registry.?.get(key)) |path| return path;
    const run = host_tool.run(b, "digest");
    run.addArg("--git");
    run.addFileArg(b.findProgramLazy(.{ .names = &.{"git"} }));
    for (trees) |tree| {
        run.addArg("--tree");
        run.addDirectoryArg2(b.path(tree), .{ .make_absolute = true });
    }
    for (patches) |patch| {
        run.addArg("--patch");
        run.addFileArg2(b.path(patch), .{ .make_absolute = true });
    }
    run.addArg("--format");
    run.addArg(@tagName(format));
    const output = run.addOutputFileArg(if (format == .zig) "digest.zig" else "tree.digest");
    run.has_side_effects = true;
    digest_registry.?.put(key, output) catch @panic("the digest registry is out of memory.");
    return output;
}

fn productStep(b: *std.Build, cwd: []const u8, pre: ?*std.Build.Step, tree: ?std.Build.LazyPath, argv: []const []const u8, products: []const Product) Products {
    var buffer: [8192]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    writer.writeAll("set -eu\n") catch @panic("the reference build script does not fit the 8192-byte buffer.");
    for (products, 0..) |_, index| {
        writer.print("o{d}=\"${d}\"\n", .{ index + 1, index + 1 }) catch @panic("the reference build script does not fit the 8192-byte buffer.");
    }
    if (tree != null) writer.print("tree=\"${d}\"\n", .{products.len + 1}) catch @panic("the reference build script does not fit the 8192-byte buffer.");
    writer.print("shift {d}\n", .{products.len + @as(usize, if (tree != null) 1 else 0)}) catch @panic("the reference build script does not fit the 8192-byte buffer.");
    if (tree != null) writer.writeAll("export STDK_TREE=\"$(cat \"$tree\")\"\n") catch @panic("the reference build script does not fit the 8192-byte buffer.");
    writer.writeAll("\"$@\"\n") catch @panic("the reference build script does not fit the 8192-byte buffer.");
    for (products, 0..) |product, index| {
        writer.print("cp {s} \"$o{d}\"\n", .{ product.source, index + 1 }) catch @panic("the reference build script does not fit the 8192-byte buffer.");
    }
    const step = b.addSystemCommand(&.{ "sh", "-c", writer.buffered(), "sh" });
    var paths: [8]std.Build.LazyPath = undefined;
    for (products, 0..) |product, index| paths[index] = step.addOutputFileArg(product.name);
    if (tree) |digest| step.addFileArg(digest);
    step.addArgs(argv);
    step.setCwd(b.path(cwd));
    if (pre) |dep| step.step.dependOn(dep);
    if (tree == null) step.has_side_effects = true;
    const list = b.allocator.alloc(std.Build.LazyPath, products.len) catch @panic("the reference product list is out of memory.");
    @memcpy(list, paths[0..products.len]);
    return .{ .paths = list, .step = step };
}

fn relativeTo(cwd: []const u8, path: []const u8) []const u8 {
    if (std.mem.startsWith(u8, path, cwd) and path.len > cwd.len and path[cwd.len] == '/') return path[cwd.len + 1 ..];
    return path;
}

fn gnu(b: *std.Build, cwd: []const u8, argv: []const []const u8, dummy_dir: std.Build.LazyPath, tree: ?std.Build.LazyPath) *std.Build.Step.Run {
    const plain =
        \\dummy="$(cd "$1" && pwd)"
        \\export MAKEINFO="$dummy/makeinfo" TEXI2PDF="$dummy/texi2pdf"
        \\export PATH="$dummy:$PATH"
        \\shift
        \\exec "$@"
    ;
    const digest_script =
        \\dummy="$(cd "$1" && pwd)"
        \\export STDK_TREE="$(cat "$2")"
        \\shift 2
        \\export MAKEINFO="$dummy/makeinfo" TEXI2PDF="$dummy/texi2pdf"
        \\export PATH="$dummy:$PATH"
        \\exec "$@"
    ;
    const run_script = if (tree != null) digest_script else plain;
    const step = b.addSystemCommand(&.{ "sh", "-c", run_script, "sh" });
    step.addDirectoryArg2(dummy_dir, .{});
    if (tree) |digest| step.addFileArg(digest);
    step.addArgs(argv);
    step.setCwd(b.path(cwd));
    return step;
}

fn gnuTool(b: *std.Build, cwd: []const u8, script: []const u8, dummy_dir: std.Build.LazyPath, pre: ?*std.Build.Step, tree: ?std.Build.LazyPath, name: []const u8) *std.Build.Step.InstallFile {
    const step = gnu(b, cwd, &.{ "sh", "-c", script, "sh" }, dummy_dir, tree);
    if (pre) |dep| step.step.dependOn(dep);
    if (tree == null) step.has_side_effects = true;
    const bin = step.addOutputFileArg(name);
    return b.addInstallFileWithDir(bin, .{ .custom = "benchmark/bin" }, name);
}

fn addSevenZz(b: *std.Build) struct { sevenzz: *std.Build.Step.InstallFile, lzma: *std.Build.Step.InstallFile } {
    const patch = b.addSystemCommand(&.{
        "sh",
        "-c",
        \\if git -C vendor/7zip apply --reverse --check ../../patch/7zip/Sha512.stdio.patch 2>/dev/null; then
        \\  exit 0
        \\fi
        \\git -C vendor/7zip checkout -- C/Sha512.c
        \\git -C vendor/7zip apply ../../patch/7zip/Sha512.stdio.patch
        ,
    });
    patch.addFileInput(b.path("patch/7zip/Sha512.stdio.patch"));
    const tree = treeDigest(b, &.{"vendor/7zip"}, &.{"patch/7zip/Sha512.stdio.patch"});
    const sevenzz = productStep(b, "vendor/7zip/CPP/7zip/Bundles/Alone2", &patch.step, tree, &.{ "make", "-f", "../../cmpl_mac_arm64.mak", "DISABLE_RAR_COMPRESS=1", "CFLAGS_WARN_WALL=-Werror -Wall -Wextra -Wno-lifetime-safety-intra-tu-suggestions -Wno-lifetime-safety-cross-tu-suggestions" }, &.{.{ .source = "b/m_arm64/7zz", .name = "7zz" }});
    const lzma = productStep(b, "vendor/7zip/CPP/7zip/Bundles/LzmaCon", &patch.step, tree, &.{ "make", "-f", "makefile.gcc", "-j4" }, &.{.{ .source = "_o/lzma", .name = "lzma" }});
    return .{
        .sevenzz = b.addInstallFileWithDir(sevenzz.paths[0], .{ .custom = "benchmark/bin" }, "7zz"),
        .lzma = b.addInstallFileWithDir(lzma.paths[0], .{ .custom = "benchmark/bin" }, "lzma"),
    };
}

fn addMakePair(b: *std.Build, cwd: []const u8, tree: std.Build.LazyPath, cmd_arg: []const u8, cmd_src: []const u8, cmd_name: []const u8, lib_arg: []const u8, lib_src: []const u8, lib_name: []const u8) MakePair {
    const cmd = productStep(b, cwd, null, tree, &.{ "make", cmd_arg }, &.{.{ .source = relativeTo(cwd, cmd_src), .name = cmd_name }});
    const lib = productStep(b, cwd, &cmd.step.step, tree, &.{ "make", lib_arg }, &.{.{ .source = relativeTo(cwd, lib_src), .name = lib_name }});
    return .{
        .cmd = b.addInstallFileWithDir(cmd.paths[0], .{ .custom = "benchmark/bin" }, cmd_name),
        .lib = lib.paths[0],
    };
}

const MakePair = struct { cmd: *std.Build.Step.InstallFile, lib: std.Build.LazyPath };

fn addZstd(b: *std.Build) MakePair {
    const tree = treeDigest(b, &.{"vendor/zstd"}, &.{"patch/zstd/playTests.patch"});
    return addMakePair(b, "vendor/zstd", tree, "zstd-release", "vendor/zstd/programs/zstd", "zstd", "lib-release", "vendor/zstd/lib/libzstd.a", "libzstd.a");
}

fn addXz(b: *std.Build) struct { cmd: *std.Build.Step.InstallFile, lib: std.Build.LazyPath } {
    const tree = treeDigest(b, &.{"vendor/xz"}, &.{});
    const products = productStep(b, ".", null, tree, &.{ "sh", "-c", "cmake -S vendor/xz -B zig-out/benchmark/build/xz -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DXZ_TOOL_XZ=ON -DXZ_TOOL_XZDEC=OFF -DXZ_TOOL_LZMADEC=OFF -DXZ_TOOL_LZMAINFO=OFF -DXZ_NLS=OFF -DXZ_DOC=OFF -DXZ_DOXYGEN=OFF && cmake --build zig-out/benchmark/build/xz -j4" }, &.{
        .{ .source = "zig-out/benchmark/build/xz/xz", .name = "xz" },
        .{ .source = "zig-out/benchmark/build/xz/liblzma.a", .name = "liblzma.a" },
    });
    return .{
        .cmd = b.addInstallFileWithDir(products.paths[0], .{ .custom = "benchmark/bin" }, "xz"),
        .lib = products.paths[1],
    };
}

fn addBzip2(b: *std.Build) struct { cmd: *std.Build.Step.InstallFile, lib: std.Build.LazyPath, lib_install: *std.Build.Step.InstallFile } {
    const tree = treeDigest(b, &.{"vendor/bzip2"}, &.{});
    const products = productStep(b, ".", null, tree, &.{ "sh", "-c", "cmake -S vendor/bzip2 -B zig-out/benchmark/build/bzip2 -DCMAKE_BUILD_TYPE=Release -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF && cmake --build zig-out/benchmark/build/bzip2 -j4" }, &.{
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
    patch.addFileInput(b.path("patch/gzip/stdckdint.patch"));
    const tree = treeDigest(b, &.{"vendor/gzip"}, &.{"patch/gzip/stdckdint.patch"});
    const script =
        \\set -eu
        \\./bootstrap --skip-po
        \\./configure
        \\make -j4
        \\cp gzip "$1"
    ;
    return gnuTool(b, "vendor/gzip", script, dummy_dir, &patch.step, tree, "gzip");
}

fn addTar(b: *std.Build, dummy_dir: std.Build.LazyPath) *std.Build.Step.InstallFile {
    const check_bison = b.addSystemCommand(&.{ "sh", "-c", "if [ ! -x /opt/homebrew/opt/bison/bin/bison ]; then echo 'GNU tar build requires bison >= 2.4 (for example Homebrew bison); install it and retry' >&2; exit 1; fi" });
    const tree = treeDigest(b, &.{"vendor/tar"}, &.{});
    const script =
        \\set -eu
        \\export PATH="/opt/homebrew/opt/bison/bin:$PATH"
        \\export CXX="${CXX:-c++}"
        \\./bootstrap --skip-po
        \\./configure --disable-nls
        \\make -j4 LIBS=-liconv MAKEINFO=true
        \\cp src/tar "$1"
    ;
    return gnuTool(b, "vendor/tar", script, dummy_dir, &check_bison.step, tree, "tar");
}

fn addLibzip(b: *std.Build) struct { cmd: *std.Build.Step.InstallFile, lib: std.Build.LazyPath, configure: *std.Build.Step.Run, build: *std.Build.Step.Run } {
    const tree = treeDigest(b, &.{"vendor/libzip"}, &.{});
    const script = b.fmt("cmake -S vendor/libzip -B {s} -DCMAKE_BUILD_TYPE=Release -DBUILD_TOOLS=ON -DBUILD_SHARED_LIBS=OFF -DBUILD_DOC=OFF -DBUILD_EXAMPLES=OFF -DBUILD_REGRESS=OFF -DBUILD_OSSFUZZ=OFF && cmake --build {s} -j4", .{ libzip_build_dir, libzip_build_dir });
    const products = productStep(b, ".", null, tree, &.{ "sh", "-c", script }, &.{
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
    const tree = treeDigest(b, &.{"vendor/unrar"}, &.{});
    const lib = productStep(b, "vendor/unrar", null, tree, &.{ "sh", "-c", "make clean && make -j4 lib LINK=true LIB_OBJ='filestr.o scantree.o dll.o qopen.o recvol.o rs.o'" }, &.{.{ .source = "libunrar.a", .name = "libunrar.a" }});
    const cmd = productStep(b, "vendor/unrar", &lib.step.step, tree, &.{ "sh", "-c", "make clean && make -j4" }, &.{.{ .source = "unrar", .name = "unrar" }});
    return .{
        .cmd = b.addInstallFileWithDir(cmd.paths[0], .{ .custom = "benchmark/bin" }, "unrar"),
        .lib = lib.paths[0],
    };
}

fn addFastLzma2(b: *std.Build) struct { lib: std.Build.LazyPath, test_run: *std.Build.Step.Run } {
    const tree = treeDigest(b, &.{"vendor/fast-lzma2"}, &.{"patch/fast-lzma2/fuzzer.patch"});
    const products = productStep(b, "vendor/fast-lzma2", null, tree, &.{ "sh", "-c", "make -j4 $(ls *.c | sed 's/\\.c$/.o/') && ar rcs libfast-lzma2.a *.o" }, &.{.{ .source = "libfast-lzma2.a", .name = "libfast-lzma2.a" }});
    const make_test = b.addSystemCommand(&.{ "make", "-j4", "CFLAGS=-Wall -O1 -pthread -I.." });
    make_test.addFileArg2(products.paths[0], .{ .prefix = "LIB=" });
    make_test.setCwd(b.path("vendor/fast-lzma2/test"));
    make_test.step.dependOn(&products.step.step);
    return .{ .lib = products.paths[0], .test_run = make_test };
}

fn addWimlib(b: *std.Build, dummy_dir: std.Build.LazyPath) *std.Build.Step.InstallFile {
    const tree = treeDigest(b, &.{"vendor/wimlib"}, &.{});
    const script =
        \\set -eu
        \\export LIBTOOLIZE=glibtoolize
        \\autoreconf -i
        \\./configure --without-fuse --without-ntfs-3g --disable-shared
        \\make clean >/dev/null 2>&1 || true
        \\make -j4 wimlib-imagex
        \\cp wimlib-imagex "$1"
    ;
    return gnuTool(b, "vendor/wimlib", script, dummy_dir, null, tree, "wimlib-imagex");
}

fn addSquashfsTools(b: *std.Build) struct { mksquashfs: *std.Build.Step.InstallFile, unsquashfs: *std.Build.Step.InstallFile } {
    const apply_patch = b.addSystemCommand(&.{
        "sh",
        "-c",
        \\if git -C vendor/squashfs-tools apply --reverse --check ../../patch/squashfs-tools/mksquashfs.patch 2>/dev/null; then
        \\  exit 0
        \\fi
        \\git -C vendor/squashfs-tools checkout -- squashfs-tools/mksquashfs.c
        \\git -C vendor/squashfs-tools apply ../../patch/squashfs-tools/mksquashfs.patch
        ,
    });
    apply_patch.addFileInput(b.path("patch/squashfs-tools/mksquashfs.patch"));
    const tree = treeDigest(b, &.{"vendor/squashfs-tools"}, &.{"patch/squashfs-tools/mksquashfs.patch"});
    const products = productStep(b, "vendor/squashfs-tools/squashfs-tools", &apply_patch.step, tree, &.{
        "sh",
        "-c",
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
    const tree = treeDigest(b, &.{"vendor/dwarfs"}, &.{});
    const script = b.fmt("export PKG_CONFIG_PATH=/opt/homebrew/opt/libarchive/lib/pkgconfig:$PKG_CONFIG_PATH; cmake -S vendor/dwarfs -B zig-out/benchmark/build/dwarfs -DCMAKE_BUILD_TYPE=Release -DNIXPKGS_DWARFS_VERSION_OVERRIDE=v0.11.3 -ULIBCRYPTO* -Upkgcfg_lib_LIBCRYPTO* -DWITH_FUSE_DRIVER=OFF -DWITH_TESTS=OFF -DWITH_BENCHMARKS=OFF -DWITH_MAN_PAGES=OFF -DWITH_MAN_OPTION=OFF -DWITH_DESKTOP_INTEGRATION=OFF -DENABLE_STACKTRACE=OFF -DTRY_ENABLE_FLAC=OFF -DFETCHCONTENT_SOURCE_DIR_RANGE-V3=$PWD/.cache/range-v3 -DCMAKE_CXX_FLAGS=-I$PWD/.cache/date_include -D_LIBCPP_TEMPLATE_VIS= && cmake --build zig-out/benchmark/build/dwarfs -j4 --target mkdwarfs dwarfsck dwarfsextract", .{});
    const products = productStep(b, ".", null, tree, &.{ "sh", "-c", script }, &.{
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
    const tree = treeDigest(b, &.{"vendor/brotli"}, &.{});
    const products = productStep(b, ".", null, tree, &.{ "sh", "-c", "cmake -S vendor/brotli -B zig-out/benchmark/build/brotli -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DBROTLI_DISABLE_TESTS=ON && cmake --build zig-out/benchmark/build/brotli -j4" }, &.{
        .{ .source = "zig-out/benchmark/build/brotli/brotli", .name = "brotli" },
    });
    return b.addInstallFileWithDir(products.paths[0], .{ .custom = "benchmark/bin" }, "brotli");
}

fn addLz4(b: *std.Build) MakePair {
    const tree = treeDigest(b, &.{"vendor/lz4"}, &.{});
    return addMakePair(b, "vendor/lz4", tree, "lz4-release", "vendor/lz4/programs/lz4", "lz4", "lib-release", "vendor/lz4/lib/liblz4.a", "liblz4.a");
}

pub fn add(b: *std.Build) Refs {
    declareInputs(b);
    const seven = addSevenZz(b);
    const zstd = addZstd(b);
    const xz = addXz(b);
    const bzip2 = addBzip2(b);
    const dummy_dir = addTexinfoDummy(b);
    const gzip_cmd = addGzip(b, dummy_dir);
    const tar_cmd = addTar(b, dummy_dir);
    tar_cmd.step.dependOn(&gzip_cmd.step);
    const libzip = addLibzip(b);
    const unrar = addUnrar(b);
    const fast_lzma2 = addFastLzma2(b);
    const lz4 = addLz4(b);
    const brotli_cmd = addBrotli(b);
    const wimlib_cmd = addWimlib(b, dummy_dir);
    wimlib_cmd.step.dependOn(&tar_cmd.step);
    const squashfs_tools = addSquashfsTools(b);
    const dwarfs_tools = addDwarfsTools(b);
    const digest = digestFile(b, &.{ "vendor/zstd", "vendor/lz4" }, &.{"patch/zstd/playTests.patch"}, .zig);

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
        .digest = digest,
    };
}

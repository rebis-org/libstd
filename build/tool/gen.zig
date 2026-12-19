const std = @import("std");

const model = @import("../plan/library.zig");
const support = @import("support.zig");

const Os = enum { apple, windows, posix, bsd };

const Specs = [_]support.Spec{
    .{ .flag = "library", .field = "library", .required = true },
    .{ .flag = "os", .field = "os", .required = true },
    .{ .flag = "target", .field = "target", .required = true },
    .{ .flag = "revision", .field = "revision", .required = true },
    .{ .flag = "input", .field = "inputs", .arity = .many },
};

const Args = struct {
    library: []const u8 = "",
    os: []const u8 = "",
    target: []const u8 = "",
    revision: []const u8 = "",
    inputs: std.ArrayList([]const u8) = .empty,
};

const Artifact = struct { path: []const u8, bytes: []const u8 };

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const io = init.io;
    const parsed = try support.parseProcess(Args, &Specs, allocator, init.minimal.args, skip);
    const args = parsed.args;
    if (parsed.positionals.len == 0) return error.missing_output;
    const output = parsed.positionals[0];
    const os = try support.enumValue(Os, args.os);
    const library = model.byName(args.library) orelse return error.unknown_library;
    try std.Io.Dir.cwd().createDirPath(io, output);
    for (try artifacts(allocator, io, library, os, args)) |artifact| {
        try support.writeFile(io, try support.join(allocator, &.{ output, artifact.path }), artifact.bytes);
    }
}

fn artifacts(allocator: std.mem.Allocator, io: std.Io, library: model.Library, os: Os, args: Args) ![]const Artifact {
    const revision = args.revision;
    const target = args.target;
    return switch (library) {
        .libzip => try libzip(allocator, io, os, revision, target, args.inputs.items),
        .libarchive => try libarchive(allocator, os, revision, target),
        .openssl => try openssl(allocator, os, revision, target),
        else => error.unknown_generator_library,
    };
}

fn libzip(allocator: std.mem.Allocator, io: std.Io, os: Os, revision: []const u8, target: []const u8, inputs: []const []const u8) ![]const Artifact {
    var config: support.Text = .{};
    try config.add(allocator,
        \\/* Generated from the pinned libzip revision {s} for {s}. */
        \\#ifndef HAD_CONFIG_H
        \\#define HAD_CONFIG_H
        \\#include "zipconf.h"
        \\#define ENABLE_FDOPEN
        \\#define HAVE_STDBOOL_H
        \\#define HAVE_LIBZ
        \\#define PACKAGE "libzip"
        \\#define VERSION "1.12.1"
        \\
    , .{ revision, target });
    switch (os) {
        .apple, .posix, .bsd => try config.raw(allocator, zip_posix_config(os)),
        .windows => try config.raw(allocator, zip_windows),
    }
    try config.raw(allocator, "#endif\n");
    const artifacts_out = try allocator.alloc(Artifact, 3);
    artifacts_out[0] = .{ .path = "libzip/config.h", .bytes = config.done() };
    artifacts_out[1] = .{ .path = "libzip/zipconf.h", .bytes = zipconf_text };
    artifacts_out[2] = .{ .path = "libzip/zip_err_str.c", .bytes = try zipErrors(allocator, io, inputs) };
    return artifacts_out;
}

fn zip_posix_config(os: Os) []const u8 {
    const dirent = "#define HAVE_DIRENT_H\n";
    const rest =
        \\#define HAVE_FILENO
        \\#define HAVE_FSEEKO
        \\#define HAVE_FTELLO
        \\#define HAVE_LOCALTIME_R
        \\#define HAVE_MKSTEMP
        \\#define HAVE_SNPRINTF
        \\#define HAVE_STRCASECMP
        \\#define HAVE_STRDUP
        \\#define HAVE_STRINGS_H
        \\#define HAVE_STRTOLL
        \\#define HAVE_STRTOULL
        \\#define HAVE_UNISTD_H
        \\#define SIZEOF_OFF_T 8
        \\#define SIZEOF_SIZE_T 8
        \\
    ;
    return if (os == .apple)
        "#define HAVE_ARC4RANDOM\n" ++ dirent ++ rest
    else
        dirent ++ "#define HAVE_EXPLICIT_BZERO\n" ++ rest;
}

const zip_windows =
    \\#define HAVE__CLOSE
    \\#define HAVE__DUP
    \\#define HAVE__FDOPEN
    \\#define HAVE__FILENO
    \\#define HAVE__FSEEKI64
    \\#define HAVE__FTELLI64
    \\#define HAVE_FSEEKO
    \\#define HAVE_FTELLO
    \\#define HAVE__SETMODE
    \\#define HAVE__SNPRINTF
    \\#define HAVE__SNPRINTF_S
    \\#define HAVE__SNWPRINTF_S
    \\#define HAVE_SNPRINTF
    \\#define HAVE__STAT64
    \\#define HAVE__STRDUP
    \\#define HAVE__STRICMP
    \\#define HAVE__STRTOI64
    \\#define HAVE__STRTOUI64
    \\#define HAVE__UNLINK
    \\#define SIZEOF_OFF_T 4
    \\#define SIZEOF_SIZE_T 8
    \\
;

const zipconf_text =
    \\#ifndef _HAD_ZIPCONF_H
    \\#define _HAD_ZIPCONF_H
    \\#define LIBZIP_VERSION "1.12.1"
    \\#define LIBZIP_VERSION_MAJOR 1
    \\#define LIBZIP_VERSION_MINOR 12
    \\#define LIBZIP_VERSION_MICRO 1
    \\#include <stdint.h>
    \\typedef int8_t zip_int8_t;
    \\typedef uint8_t zip_uint8_t;
    \\typedef int16_t zip_int16_t;
    \\typedef uint16_t zip_uint16_t;
    \\typedef int32_t zip_int32_t;
    \\typedef uint32_t zip_uint32_t;
    \\typedef int64_t zip_int64_t;
    \\typedef uint64_t zip_uint64_t;
    \\#define ZIP_INT8_MAX 0x7f
    \\#define ZIP_INT8_MIN (-ZIP_INT8_MAX-1)
    \\#define ZIP_UINT8_MAX 0xff
    \\#define ZIP_INT16_MAX 0x7fff
    \\#define ZIP_INT16_MIN (-ZIP_INT16_MAX-1)
    \\#define ZIP_UINT16_MAX 0xffff
    \\#define ZIP_INT32_MAX 0x7fffffffL
    \\#define ZIP_INT32_MIN (-ZIP_INT32_MAX-1L)
    \\#define ZIP_UINT32_MAX 0xffffffffLU
    \\#define ZIP_INT64_MAX 0x7fffffffffffffffLL
    \\#define ZIP_INT64_MIN (-ZIP_INT64_MAX-1LL)
    \\#define ZIP_UINT64_MAX 0xffffffffffffffffULL
    \\#endif
    \\
;

fn parseZipErrorLine(line: []const u8, prefix: []const u8) ?struct { kind: []const u8, message: []const u8 } {
    const trimmed = std.mem.trim(u8, line, " \t\r");
    if (!std.mem.startsWith(u8, trimmed, prefix)) return null;
    const after = trimmed[prefix.len..];
    const comment_start = std.mem.findScalar(u8, after, '/') orelse return null;
    const comment_end = std.mem.findScalarPos(u8, after, comment_start + 1, '/') orelse return null;
    const comment = std.mem.trim(u8, after[comment_start + 1 .. comment_end], " \t*");
    var kind_end: usize = 0;
    while (kind_end < comment.len and comment[kind_end] != ' ') : (kind_end += 1) {}
    if (kind_end == comment.len) return null;
    const message = std.mem.trim(u8, comment[kind_end + 1 ..], " *");
    return .{ .kind = comment[0..kind_end], .message = message };
}

fn zipErrorTable(allocator: std.mem.Allocator, header: []const u8, prefix: []const u8, out: *support.Text) !void {
    var cursor = support.lines(header);
    while (cursor.next()) |line| {
        const entry = parseZipErrorLine(line, prefix) orelse continue;
        try out.add(allocator, "    {{ {s}, \"{s}\" }},\n", .{ entry.kind, entry.message });
    }
}

fn zipErrors(allocator: std.mem.Allocator, io: std.Io, inputs: []const []const u8) ![]const u8 {
    if (inputs.len != 2) return error.missing_zip_input;
    const zip_h = try support.readFile(io, allocator, inputs[0], 1 << 20);
    const zipint_h = try support.readFile(io, allocator, inputs[1], 1 << 20);
    var out: support.Text = .{};
    try out.add(allocator, "#include \"libzip/map.h\"\n", .{});
    try out.raw(allocator,
        \\/*
        \\  Generated from zip.h and zipint.h by build/tool/gen.zig.
        \\*/
        \\#include "zipint.h"
        \\#define L ZIP_ET_LIBZIP
        \\#define N ZIP_ET_NONE
        \\#define S ZIP_ET_SYS
        \\#define Z ZIP_ET_ZLIB
        \\#define E ZIP_DETAIL_ET_ENTRY
        \\#define G ZIP_DETAIL_ET_GLOBAL
        \\const struct _zip_err_info _zip_err_str[] = {
        \\
    );
    try zipErrorTable(allocator, zip_h, "#define ZIP_ER_", &out);
    try out.raw(allocator, "};\nconst int _zip_err_str_count = sizeof(_zip_err_str)/sizeof(_zip_err_str[0]);\nconst struct _zip_err_info _zip_err_details[] = {\n");
    try zipErrorTable(allocator, zipint_h, "#define ZIP_ER_DETAIL_", &out);
    try out.raw(allocator, "};\nconst int _zip_err_details_count = sizeof(_zip_err_details)/sizeof(_zip_err_details[0]);\n");
    return out.done();
}

fn libarchive(allocator: std.mem.Allocator, os: Os, revision: []const u8, target: []const u8) ![]const Artifact {
    var config: support.Text = .{};
    try config.add(allocator,
        \\/* Generated from the pinned libarchive revision {s} for {s}. */
        \\#ifndef STDK_VENDOR_LIBARCHIVE_CONFIG_H
        \\#define STDK_VENDOR_LIBARCHIVE_CONFIG_H
        \\
    , .{ revision, target });
    try config.raw(allocator, libarchive_common);
    if (os == .apple or os == .bsd) try config.raw(allocator, "#define HAVE_EFTYPE 1\n");
    if (std.mem.find(u8, target, "-openbsd") == null) try config.raw(allocator, "#define HAVE_LUTIMES 1\n");
    try config.raw(allocator, switch (os) {
        .apple => libarchive_apple,
        .posix => libarchive_posix,
        .bsd => libarchive_bsd,
        .windows => return error.unsupported_os,
    });
    try config.raw(allocator, "#endif\n");
    const artifacts_out = try allocator.alloc(Artifact, 1);
    artifacts_out[0] = .{ .path = "libarchive/stdk_vendor_libarchive_config.h", .bytes = config.done() };
    return artifacts_out;
}

fn openssl(allocator: std.mem.Allocator, os: Os, revision: []const u8, target: []const u8) ![]const Artifact {
    var configuration: support.Text = .{};
    try configuration.add(allocator, "/* Generated from the pinned OpenSSL revision {s} for {s}. */\n", .{ revision, target });
    try configuration.raw(allocator,
        \\#ifndef OPENSSL_CONFIGURATION_H
        \\#define OPENSSL_CONFIGURATION_H
        \\#pragma once
        \\#ifdef __cplusplus
        \\extern "C" {
        \\#endif
        \\#ifdef OPENSSL_ALGORITHM_DEFINES
        \\#error OPENSSL_ALGORITHM_DEFINES no longer supported
        \\#endif
        \\
    );
    try configuration.raw(allocator, switch (os) {
        .apple => "# define OPENSSL_SYS_MACOSX 1\n",
        .windows => "# define OPENSSL_SYS_WINDOWS 1\n",
        .posix, .bsd => "# define OPENSSL_SYS_UNIX 1\n",
    });
    try configuration.raw(allocator,
        \\# define OPENSSL_NO_ASM
        \\# define OPENSSL_CONFIGURED_API 40200
        \\# undef I386_ONLY
        \\# undef BN_LLONG
        \\#if defined(_WIN64)
        \\#  define SIXTY_FOUR_BIT
        \\#elif defined(__SIZEOF_POINTER__) && __SIZEOF_POINTER__ == 8
        \\#  define SIXTY_FOUR_BIT_LONG
        \\#else
        \\#  define THIRTY_TWO_BIT
        \\#endif
        \\# define RC4_INT unsigned int
        \\#undef OPENSSL_NO_COMP_ALG
        \\#ifdef __cplusplus
        \\}
        \\#endif
        \\#endif
    );
    const extension = switch (os) {
        .apple => ".dylib",
        .windows => ".dll",
        .posix, .bsd => ".so",
    };
    var dso_conf: support.Text = .{};
    try dso_conf.raw(allocator,
        \\#ifndef OSSL_CRYPTO_DSO_CONF_H
        \\#define OSSL_CRYPTO_DSO_CONF_H
        \\#pragma once
        \\# define DSO_NONE
        \\# define DSO_EXTENSION "
    );
    try dso_conf.raw(allocator, extension);
    try dso_conf.raw(allocator,
        \\"
        \\#endif
    );
    const artifacts_out = try allocator.alloc(Artifact, 5);
    artifacts_out[0] = .{ .path = "openssl/include/openssl/configuration.h", .bytes = configuration.done() };
    artifacts_out[1] = .{ .path = "openssl/include/openssl/opensslv.h", .bytes = opensslv_text };
    artifacts_out[2] = .{ .path = "openssl/include/openssl/crypto.h", .bytes = openssl_crypto_text };
    artifacts_out[3] = .{ .path = "openssl/include/openssl/evp.h", .bytes = openssl_evp_text };
    artifacts_out[4] = .{ .path = "openssl/include/crypto/dso_conf.h", .bytes = dso_conf.done() };
    return artifacts_out;
}

const libarchive_common =
    \\#define HAVE_INT16_T
    \\#define HAVE_INT32_T
    \\#define HAVE_INT64_T
    \\#define HAVE_INTMAX_T
    \\#define HAVE_UINT8_T
    \\#define HAVE_UINT16_T
    \\#define HAVE_UINT32_T
    \\#define HAVE_UINT64_T
    \\#define HAVE_UINTMAX_T
    \\#define SIZEOF_SHORT 2
    \\#define SIZEOF_INT 4
    \\#define SIZEOF_LONG 8
    \\#define SIZEOF_LONG_LONG 8
    \\#define SIZEOF_UNSIGNED_SHORT 2
    \\#define SIZEOF_UNSIGNED 4
    \\#define SIZEOF_UNSIGNED_LONG 8
    \\#define SIZEOF_UNSIGNED_LONG_LONG 8
    \\#define SIZEOF_WCHAR_T 4
    \\#define HAVE_DECL_INT32_MAX 1
    \\#define HAVE_DECL_INT32_MIN 1
    \\#define HAVE_DECL_INT64_MAX 1
    \\#define HAVE_DECL_INT64_MIN 1
    \\#define HAVE_DECL_INTMAX_MAX 1
    \\#define HAVE_DECL_INTMAX_MIN 1
    \\#define HAVE_DECL_SIZE_MAX 1
    \\#define HAVE_DECL_SSIZE_MAX 1
    \\#define HAVE_DECL_STRERROR_R 1
    \\#define HAVE_DECL_UINT32_MAX 1
    \\#define HAVE_DECL_UINT64_MAX 1
    \\#define HAVE_DECL_UINTMAX_MAX 1
    \\#define HAVE_INTTYPES_H 1
    \\#define HAVE_STDINT_H 1
    \\#define HAVE_STDARG_H 1
    \\#define HAVE_STDIO_H 1
    \\#define HAVE_STDLIB_H 1
    \\#define HAVE_STRING_H 1
    \\#define HAVE_STRINGS_H 1
    \\#define HAVE_ERRNO_H 1
    \\#define HAVE_LIMITS_H 1
    \\#define HAVE_CTYPE_H 1
    \\#define HAVE_UNISTD_H 1
    \\#define HAVE_FCNTL_H 1
    \\#define HAVE_TIME_H 1
    \\#define HAVE_SIGNAL_H 1
    \\#define HAVE_DIRENT_H 1
    \\#define HAVE_SYS_TYPES_H 1
    \\#define HAVE_SYS_STAT_H 1
    \\#define HAVE_SYS_TIME_H 1
    \\#define HAVE_SYS_PARAM_H 1
    \\#define HAVE_SYS_WAIT_H 1
    \\#define HAVE_SYS_SELECT_H 1
    \\#define HAVE_SYS_POLL_H 1
    \\#define HAVE_POLL_H 1
    \\#define HAVE_SYS_IOCTL_H 1
    \\#define HAVE_SYS_MOUNT_H 1
    \\#define HAVE_SYS_STATVFS_H 1
    \\#define HAVE_SYS_UTSNAME_H 1
    \\#define HAVE_SYS_CDEFS_H 1
    \\#define HAVE_PWD_H 1
    \\#define HAVE_GRP_H 1
    \\#define HAVE_REGEX_H 1
    \\#define HAVE_FNMATCH_H 1
    \\#define HAVE_LOCALE_H 1
    \\#define HAVE_LANGINFO_H 1
    \\#define HAVE_WCHAR_H 1
    \\#define HAVE_WCTYPE_H 1
    \\#define HAVE_PATHS_H 1
    \\#define HAVE_DLFCN_H 1
    \\#define HAVE_SPAWN_H 1
    \\#define HAVE_PTHREAD_H 1
    \\#define HAVE_GETTIMEOFDAY 1
    \\#define HAVE_MEMMOVE 1
    \\#define HAVE_STRCHR 1
    \\#define HAVE_STRRCHR 1
    \\#define HAVE_STRDUP 1
    \\#define HAVE_STRERROR 1
    \\#define HAVE_STRERROR_R 1
    \\#define HAVE_STRFTIME 1
    \\#define HAVE_STRNLEN 1
    \\#define HAVE_FSEEKO 1
    \\#define HAVE_MKDIR 1
    \\#define HAVE_MKFIFO 1
    \\#define HAVE_MKNOD 1
    \\#define HAVE_FCHDIR 1
    \\#define HAVE_FCHMOD 1
    \\#define HAVE_FCHOWN 1
    \\#define HAVE_FTRUNCATE 1
    \\#define HAVE_LINK 1
    \\#define HAVE_LSTAT 1
    \\#define HAVE_READLINK 1
    \\#define HAVE_SYMLINK 1
    \\#define HAVE_UNLINKAT 1
    \\#define HAVE_UTIMES 1
    \\#define HAVE_UTIMENSAT 1
    \\#define HAVE_FUTIMES 1
    \\#define HAVE_FUTIMENS 1
    \\#define HAVE_GETEUID 1
    \\#define HAVE_GETEGID 1
    \\#define HAVE_GETPID 1
    \\#define HAVE_GETPWNAM_R 1
    \\#define HAVE_GETPWUID_R 1
    \\#define HAVE_GETGRGID_R 1
    \\#define HAVE_GETGRNAM_R 1
    \\#define HAVE_GMTIME_R 1
    \\#define HAVE_LOCALTIME_R 1
    \\#define HAVE_CTIME_R 1
    \\#define HAVE_VPRINTF 1
    \\#define HAVE_FORK 1
    \\#define HAVE_VFORK 1
    \\#define HAVE_PIPE 1
    \\#define HAVE_POLL 1
    \\#define HAVE_SELECT 1
    \\#define HAVE_SETENV 1
    \\#define HAVE_UNSETENV 1
    \\#define HAVE_SIGACTION 1
    \\#define HAVE_WAITPID 1
    \\#define HAVE_FSTAT 1
    \\#define HAVE_FSTATAT 1
    \\#define HAVE_FSTATFS 1
    \\#define HAVE_STATVFS 1
    \\#define HAVE_SYSCONF 1
    \\#define HAVE_TIMEGM 1
    \\#define HAVE_TZSET 1
    \\#define HAVE_MBRTOWC 1
    \\#define HAVE_WCRTOMB 1
    \\#define HAVE_WCTOMB 1
    \\#define HAVE_WCSCMP 1
    \\#define HAVE_WCSCPY 1
    \\#define HAVE_WCSLEN 1
    \\#define HAVE_WMEMCMP 1
    \\#define HAVE_WMEMCPY 1
    \\#define HAVE_WMEMMOVE 1
    \\#define HAVE_WCHAR_T 1
    \\#define HAVE_OPENAT 1
    \\#define HAVE_DIRFD 1
    \\#define HAVE_FDOPENDIR 1
    \\#define HAVE_GETLINE 1
    \\#define HAVE_EILSEQ 1
    \\#define HAVE_SETLOCALE 1
    \\#define HAVE_STRUCT_STAT_ST_BLKSIZE 1
    \\#define HAVE_STRUCT_TM_TM_GMTOFF 1
    \\#define HAVE_LIBZ 1
    \\#define HAVE_ZLIB_H 1
    \\#define LIBARCHIVE_VERSION_NUMBER "3008011"
    \\#define LIBARCHIVE_VERSION_STRING "3.8.11"
    \\#define VERSION "3.8.11"
    \\#define SAFE_TO_DEFINE_EXTENSIONS 1
    \\
;

const libarchive_apple =
    \\#define HAVE_DECL_XATTR_NOFOLLOW 1
    \\#define HAVE_SYS_XATTR_H 1
    \\#define HAVE_COPYFILE_H 1
    \\#define HAVE_MEMBERSHIP_H 1
    \\#define HAVE_UTIME 1
    \\#define HAVE_UTIME_H 1
    \\#define HAVE_ARC4RANDOM_BUF 1
    \\#define HAVE_CHFLAGS 1
    \\#define HAVE_CHOWN 1
    \\#define HAVE_CHROOT 1
    \\#define HAVE_CLOSEFROM 1
    \\#define HAVE_D_MD_ORDER 1
    \\#define HAVE_FCHFLAGS 1
    \\#define HAVE_GETVFSBYNAME 1
    \\#define HAVE_LCHFLAGS 1
    \\#define HAVE_LCHMOD 1
    \\#define HAVE_LCHOWN 1
    \\#define HAVE_NL_LANGINFO 1
    \\#define HAVE_STRUCT_STATFS_F_IOSIZE 1
    \\#define HAVE_STRUCT_STAT_ST_BIRTHTIME 1
    \\#define HAVE_STRUCT_STAT_ST_FLAGS 1
    \\#define HAVE_STRUCT_STAT_ST_MTIMESPEC_TV_NSEC 1
    \\#define HAVE_STRUCT_VFSCONF 1
    \\#define HAVE_TCGETATTR 1
    \\#define HAVE_TCSETATTR 1
    \\
;

const libarchive_posix =
    \\#define _GNU_SOURCE 1
    \\#define HAVE_FCNTL 1
    \\#define HAVE_SYS_STATFS_H 1
    \\#define HAVE_SYS_VFS_H 1
    \\#define HAVE_SYS_SYSMACROS_H 1
    \\#define HAVE_STATFS 1
    \\#define HAVE_STRUCT_STATFS 1
    \\#define HAVE_STRUCT_STATFS_F_NAMEMAX 1
    \\#define HAVE_STRUCT_STAT_ST_MTIM_TV_NSEC 1
    \\
;

const libarchive_bsd =
    \\#define _GNU_SOURCE 1
    \\#define HAVE_FCNTL 1
    \\#define HAVE_SYS_STATVFS_H 1
    \\#define HAVE_STRUCT_STAT_ST_MTIM_TV_NSEC 1
    \\
;

const opensslv_text =
    \\#ifndef OPENSSL_OPENSSLV_H
    \\#define OPENSSL_OPENSSLV_H
    \\#pragma once
    \\#ifdef __cplusplus
    \\extern "C" {
    \\#endif
    \\# define OPENSSL_VERSION_MAJOR 4
    \\# define OPENSSL_VERSION_MINOR 2
    \\# define OPENSSL_VERSION_PATCH 0
    \\# define OPENSSL_VERSION_PRE_RELEASE "-dev"
    \\# define OPENSSL_VERSION_BUILD_METADATA ""
    \\# define OPENSSL_SHLIB_VERSION 4
    \\# define OPENSSL_VERSION_PREREQ(maj, min) \
    \\    ((OPENSSL_VERSION_MAJOR << 16) + OPENSSL_VERSION_MINOR >= ((maj) << 16) + (min))
    \\# define OPENSSL_VERSION_STR "4.2.0-dev"
    \\# define OPENSSL_FULL_VERSION_STR "4.2.0-dev"
    \\# define OPENSSL_RELEASE_DATE ""
    \\# define OPENSSL_VERSION_TEXT "OpenSSL 4.2.0-dev "
    \\# define OPENSSL_VERSION_NUMBER          \
    \\    ( (OPENSSL_VERSION_MAJOR<<28)        \
    \\      |(OPENSSL_VERSION_MINOR<<20)       \
    \\      |(OPENSSL_VERSION_PATCH<<4)        \
    \\      |0x0L )
    \\#ifdef __cplusplus
    \\}
    \\#endif
    \\#include <openssl/macros.h>
    \\#ifndef OPENSSL_NO_DEPRECATED_3_0
    \\#define HEADER_OPENSSLV_H
    \\#endif
    \\#endif
;

const openssl_crypto_text =
    \\#ifndef OPENSSL_CRYPTO_H
    \\#define OPENSSL_CRYPTO_H
    \\#pragma once
    \\#include <stddef.h>
    \\#include <openssl/macros.h>
    \\#include <openssl/opensslconf.h>
    \\#include <openssl/e_os2.h>
    \\#ifdef __cplusplus
    \\extern "C" {
    \\#endif
    \\void OPENSSL_cleanse(void *ptr, size_t len);
    \\ossl_noreturn void OPENSSL_die(const char *assertion, const char *file, int line);
    \\#ifdef __cplusplus
    \\}
    \\#endif
    \\#endif
;

const openssl_evp_text =
    \\#ifndef OPENSSL_EVP_H
    \\#define OPENSSL_EVP_H
    \\#pragma once
    \\#define EVP_CTRL_SSL3_MASTER_SECRET 0x1d
    \\#endif
;

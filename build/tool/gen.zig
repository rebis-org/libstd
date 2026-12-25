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
        .openssl => try openssl(allocator, os, revision, target),
        else => error.unknown_generator_library,
    };
}

fn libzip(allocator: std.mem.Allocator, io: std.Io, os: Os, revision: []const u8, target: []const u8, inputs: []const []const u8) ![]const Artifact {
    _ = os;
    _ = revision;
    _ = target;
    const artifacts_out = try allocator.alloc(Artifact, 1);
    artifacts_out[0] = .{ .path = "libzip/zip_err_str.c", .bytes = try zipErrors(allocator, io, inputs) };
    return artifacts_out;
}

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
        .apple => "#ifndef OPENSSL_SYS_MACOSX\n# define OPENSSL_SYS_MACOSX 1\n#endif\n",
        .windows => "",
        .posix, .bsd => "",
    });
    try configuration.raw(allocator,
        \\# define OPENSSL_NO_ASM
        \\# define OPENSSL_CONFIGURED_API 40100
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

const opensslv_text =
    \\#ifndef OPENSSL_OPENSSLV_H
    \\#define OPENSSL_OPENSSLV_H
    \\#pragma once
    \\#ifdef __cplusplus
    \\extern "C" {
    \\#endif
    \\# define OPENSSL_VERSION_MAJOR 4
    \\# define OPENSSL_VERSION_MINOR 1
    \\# define OPENSSL_VERSION_PATCH 1
    \\# define OPENSSL_VERSION_PRE_RELEASE ""
    \\# define OPENSSL_VERSION_BUILD_METADATA ""
    \\# define OPENSSL_SHLIB_VERSION 4
    \\# define OPENSSL_VERSION_PREREQ(maj, min) \
    \\    ((OPENSSL_VERSION_MAJOR << 16) + OPENSSL_VERSION_MINOR >= ((maj) << 16) + (min))
    \\# define OPENSSL_VERSION_STR "4.1.1"
    \\# define OPENSSL_FULL_VERSION_STR "4.1.1"
    \\# define OPENSSL_RELEASE_DATE ""
    \\# define OPENSSL_VERSION_TEXT "OpenSSL 4.1.1 "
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

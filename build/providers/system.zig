const std = @import("std");

pub const Integration = enum { zlib, bzip2, liblzma, zstd, lz4, libarchive, libzip, openssl };

pub const integrations = [_]Integration{ .zlib, .bzip2, .liblzma, .zstd, .lz4, .libarchive, .libzip, .openssl };

pub const Profile = enum {
    adler32,
    crc32,
    deflate,
    gzip,
    zlib,
    bzip2,
    lzma,
    lzma2,
    zstd,
    lz4,
    zip,
    sevenzip,
    sha1,
    sha256,
    hmac,
    pbkdf2,
    aes,
};

pub const Family = enum { apple, linux_gnu, linux_musl, android, windows, wasi, bsd, unknown };

pub const Descriptor = struct {
    headers: []const []const u8,
    library: []const u8,
    provision: []const u8,
    defines: []const []const u8 = &.{},
};

pub fn descriptor(integration: Integration) Descriptor {
    return switch (integration) {
        .zlib => .{
            .headers = &.{"zlib.h"},
            .library = "z",
            .provision = "provide the target SDK zlib.h and libz",
        },
        .bzip2 => .{
            .headers = &.{"bzlib.h"},
            .library = "bz2",
            .provision = "provide the target SDK bzlib.h and libbz2",
        },
        .liblzma => .{
            .headers = &.{"lzma.h"},
            .library = "lzma",
            .provision = "provide the target SDK lzma.h and liblzma (the first-party raw bridge covers an SDK that ships the library alone)",
        },
        .zstd => .{
            .headers = &.{"zstd.h"},
            .library = "zstd",
            .provision = "provide the target SDK zstd.h and libzstd",
            .defines = &.{"ZSTD_STATIC_LINKING_ONLY"},
        },
        .lz4 => .{
            .headers = &.{"lz4frame.h"},
            .library = "lz4",
            .provision = "provide the target SDK lz4frame.h and liblz4",
        },
        .libzip => .{
            .headers = &.{"zip.h"},
            .library = "zip",
            .provision = "provide the target libzip development package (zip.h, zipconf.h and libzip >= 1.0)",
        },
        .libarchive => .{
            .headers = &.{"archive.h"},
            .library = "archive",
            .provision = "provide the target libarchive development package (archive.h and libarchive with the 7z read and write formats)",
        },
        .openssl => .{
            .headers = &.{ "openssl/sha.h", "openssl/aes.h" },
            .library = "crypto",
            .provision = "provide the target libcrypto development package (openssl/sha.h, openssl/aes.h and libcrypto with the low-level digest and block symbols)",
        },
    };
}

pub const Bridge = struct {
    integration: Integration,
    family: Family,
    header: []const u8,
};

pub const bridges = [_]Bridge{
    .{ .integration = .liblzma, .family = .apple, .header = "system/liblzma.h" },
    .{ .integration = .libarchive, .family = .apple, .header = "system/libarchive.h" },
};

pub fn bridgeFor(integration: Integration, family: Family) ?[]const u8 {
    for (bridges) |bridge| {
        if (bridge.integration == integration and bridge.family == family) return bridge.header;
    }
    return null;
}

pub fn bridgeDir() []const u8 {
    return "build/providers/bridges";
}

pub const Row = struct {
    profile: Profile,
    family: Family,
    integration: Integration,
    symbols: []const []const u8,
};

const zlib_symbols = struct {
    const adler32 = &.{ "adler32", "zlibVersion" };
    const crc32 = &.{"crc32"};
    const deflate = &.{ "deflateInit2_", "deflate", "deflateEnd", "deflateTune" };
    const inflate = &.{ "inflateInit2_", "inflate", "inflateEnd" };
};
const bzip2_symbols = &.{
    "BZ2_bzCompressInit",   "BZ2_bzCompress",   "BZ2_bzCompressEnd",
    "BZ2_bzDecompressInit", "BZ2_bzDecompress", "BZ2_bzDecompressEnd",
    "BZ2_bzlibVersion",
};
const liblzma_symbols = &.{
    "lzma_raw_decoder", "lzma_raw_encoder", "lzma_code", "lzma_end", "lzma_lzma_preset", "lzma_version_string",
};
const zstd_symbols = &.{
    "ZSTD_createDCtx",              "ZSTD_freeDCtx",            "ZSTD_createCCtx",
    "ZSTD_freeCCtx",                "ZSTD_decompressStream",    "ZSTD_compressStream2",
    "ZSTD_isError",                 "ZSTD_getErrorName",        "ZSTD_getFrameContentSize",
    "ZSTD_findFrameCompressedSize", "ZSTD_getFrameHeader",      "ZSTD_CCtx_setParameter",
    "ZSTD_CCtx_setPledgedSrcSize",  "ZSTD_CCtx_loadDictionary", "ZSTD_DCtx_loadDictionary",
    "ZSTD_DCtx_setParameter",       "ZSTD_compressBound",       "ZSTD_CCtx_refPrefix",
};
const lz4_symbols = &.{
    "LZ4F_createDecompressionContext", "LZ4F_freeDecompressionContext", "LZ4F_decompress",
    "LZ4F_isError",                    "LZ4F_getErrorName",             "LZ4F_createCompressionContext",
    "LZ4F_freeCompressionContext",     "LZ4F_compressBegin",            "LZ4F_compressUpdate",
    "LZ4F_compressEnd",                "LZ4F_getFrameInfo",
};
const libzip_symbols = &.{
    "zip_open_from_source",    "zip_source_buffer_create",         "zip_source_function_create",
    "zip_source_buffer",       "zip_source_free",                  "zip_discard",
    "zip_close",               "zip_get_num_entries",              "zip_stat_init",
    "zip_stat_index",          "zip_fopen_index",                  "zip_fread",
    "zip_fclose",              "zip_file_get_error",               "zip_error_code_zip",
    "zip_error_init",          "zip_error_fini",                   "zip_set_archive_flag",
    "zip_set_archive_comment", "zip_dir_add",                      "zip_file_add",
    "zip_file_set_dostime",    "zip_file_set_external_attributes", "zip_set_file_compression",
    "zip_get_error",
};
const libarchive_symbols = &.{
    "archive_read_new",                 "archive_read_support_filter_all",
    "archive_read_support_format_7zip", "archive_read_open_memory",
    "archive_read_next_header",         "archive_read_data",
    "archive_read_close",               "archive_read_free",
    "archive_entry_pathname_utf8",      "archive_entry_size",
    "archive_entry_filetype",           "archive_entry_is_encrypted",
    "archive_errno",                    "archive_error_string",
    "archive_write_new",                "archive_write_set_format_7zip",
    "archive_write_set_options",        "archive_write_set_bytes_in_last_block",
    "archive_write_open",               "archive_write_header",
    "archive_write_data",               "archive_write_finish_entry",
    "archive_write_close",              "archive_write_free",
    "archive_entry_new",                "archive_entry_free",
    "archive_entry_set_pathname",       "archive_entry_set_filetype",
    "archive_entry_set_perm",           "archive_entry_set_size",
    "archive_version_number",
};
const openssl_sha1_symbols = &.{ "SHA1_Init", "SHA1_Update", "SHA1_Final" };
const openssl_sha256_symbols = &.{ "SHA256_Init", "SHA256_Update", "SHA256_Final" };
const openssl_aes_symbols = &.{
    "AES_set_encrypt_key", "AES_set_decrypt_key", "AES_encrypt", "AES_decrypt",
};
const openssl_hmac_symbols = &.{
    "SHA1_Init",   "SHA1_Update",   "SHA1_Final",
    "SHA256_Init", "SHA256_Update", "SHA256_Final",
};

pub const system_table = [_]Row{
    .{ .profile = .adler32, .family = .apple, .integration = .zlib, .symbols = zlib_symbols.adler32 },
    .{ .profile = .crc32, .family = .apple, .integration = .zlib, .symbols = zlib_symbols.crc32 },
    .{ .profile = .deflate, .family = .apple, .integration = .zlib, .symbols = zlib_symbols.deflate },
    .{ .profile = .gzip, .family = .apple, .integration = .zlib, .symbols = zlib_symbols.inflate },
    .{ .profile = .zlib, .family = .apple, .integration = .zlib, .symbols = zlib_symbols.inflate },
    .{ .profile = .bzip2, .family = .apple, .integration = .bzip2, .symbols = bzip2_symbols },
    .{ .profile = .lzma, .family = .apple, .integration = .liblzma, .symbols = liblzma_symbols },
    .{ .profile = .lzma2, .family = .apple, .integration = .liblzma, .symbols = liblzma_symbols },
    .{ .profile = .sevenzip, .family = .apple, .integration = .libarchive, .symbols = libarchive_symbols },
    .{ .profile = .adler32, .family = .linux_gnu, .integration = .zlib, .symbols = zlib_symbols.adler32 },
    .{ .profile = .crc32, .family = .linux_gnu, .integration = .zlib, .symbols = zlib_symbols.crc32 },
    .{ .profile = .deflate, .family = .linux_gnu, .integration = .zlib, .symbols = zlib_symbols.deflate },
    .{ .profile = .gzip, .family = .linux_gnu, .integration = .zlib, .symbols = zlib_symbols.inflate },
    .{ .profile = .zlib, .family = .linux_gnu, .integration = .zlib, .symbols = zlib_symbols.inflate },
    .{ .profile = .bzip2, .family = .linux_gnu, .integration = .bzip2, .symbols = bzip2_symbols },
    .{ .profile = .lzma, .family = .linux_gnu, .integration = .liblzma, .symbols = liblzma_symbols },
    .{ .profile = .lzma2, .family = .linux_gnu, .integration = .liblzma, .symbols = liblzma_symbols },
    .{ .profile = .zstd, .family = .linux_gnu, .integration = .zstd, .symbols = zstd_symbols },
    .{ .profile = .lz4, .family = .linux_gnu, .integration = .lz4, .symbols = lz4_symbols },
    .{ .profile = .zip, .family = .linux_gnu, .integration = .libzip, .symbols = libzip_symbols },
    .{ .profile = .sevenzip, .family = .linux_gnu, .integration = .libarchive, .symbols = libarchive_symbols },
    .{ .profile = .sha1, .family = .linux_gnu, .integration = .openssl, .symbols = openssl_sha1_symbols },
    .{ .profile = .sha256, .family = .linux_gnu, .integration = .openssl, .symbols = openssl_sha256_symbols },
    .{ .profile = .hmac, .family = .linux_gnu, .integration = .openssl, .symbols = openssl_hmac_symbols },
    .{ .profile = .pbkdf2, .family = .linux_gnu, .integration = .openssl, .symbols = openssl_hmac_symbols },
    .{ .profile = .aes, .family = .linux_gnu, .integration = .openssl, .symbols = openssl_aes_symbols },
};

pub const leaf_profiles = [_]Profile{ .deflate, .gzip, .zlib, .bzip2, .lzma, .lzma2, .zstd, .lz4 };
pub const grammar_profiles = [_]Profile{ .zip, .sevenzip };
pub const primitive_profiles = [_]Profile{ .sha1, .sha256, .hmac, .pbkdf2, .aes };

pub fn familyOf(target: std.Build.ResolvedTarget) Family {
    return switch (target.result.os.tag) {
        .macos, .ios, .maccatalyst, .tvos, .watchos, .visionos => .apple,
        .linux => switch (target.result.abi) {
            .gnu, .gnuabin32, .gnuabi64, .gnueabi, .gnueabihf => .linux_gnu,
            .musl, .muslabin32, .muslabi64, .musleabi, .musleabihf => .linux_musl,
            .android, .androideabi => .android,
            .ohos, .ohoseabi => .android,
            else => .unknown,
        },
        .windows => .windows,
        .wasi => .wasi,
        .freebsd, .openbsd, .netbsd, .dragonfly => .bsd,
        else => .unknown,
    };
}

pub fn familyName(family: Family) []const u8 {
    return @tagName(family);
}

pub fn familyReason(family: Family) ?[]const u8 {
    return switch (family) {
        .apple, .linux_gnu => null,
        .linux_musl => "the musl target has no provisioned system codec development input",
        .android => "the Android NDK serves zlib only and its link form is not verified for the system provider",
        .windows => "the Windows target ships no compatible system codec library",
        .wasi => "the WASI target has no system codec library",
        .bsd => "the BSD target has no provisioned system codec input",
        .unknown => "the target has no recorded system-library family",
    };
}

pub fn profileReason(profile: Profile, family: Family) ?[]const u8 {
    if (row(profile, family) != null) return null;
    if (familyReason(family)) |reason| return reason;
    return switch (family) {
        .apple => switch (profile) {
            .zstd => "the Apple target ships no system zstd library",
            .lz4 => "the Apple target ships no system lz4 library",
            .zip => "the Apple target ships no system libzip library",
            .sha1, .sha256, .hmac, .pbkdf2, .aes => "the Apple target ships no system libcrypto development contract (the LibreSSL command line is not a library contract)",
            else => "the Apple target has no system mapping for this profile",
        },
        .linux_gnu => switch (profile) {
            .zip => "the linux-gnu target lacks the libzip development package",
            .sevenzip => "the linux-gnu target lacks the libarchive development package",
            .sha1, .sha256, .hmac, .pbkdf2, .aes => "the linux-gnu target lacks the libcrypto development package",
            else => "the linux-gnu target has no system mapping for this profile",
        },
        else => "the target has no system mapping for this profile",
    };
}

pub fn row(profile: Profile, family: Family) ?Row {
    for (system_table) |candidate| {
        if (candidate.profile == profile and candidate.family == family) return candidate;
    }
    return null;
}

pub fn profileForCapability(comptime capability: []const u8) ?Profile {
    if (std.mem.eql(u8, capability, "adler32")) return .adler32;
    if (std.mem.eql(u8, capability, "crc32")) return .crc32;
    if (std.mem.eql(u8, capability, "sha1")) return .sha1;
    if (std.mem.eql(u8, capability, "sha256")) return .sha256;
    if (std.mem.eql(u8, capability, "hmac")) return .hmac;
    if (std.mem.eql(u8, capability, "pbkdf2")) return .pbkdf2;
    if (std.mem.eql(u8, capability, "aes")) return .aes;
    return null;
}

pub fn requiredSymbols(allocator: std.mem.Allocator, integration: Integration, family: Family) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    for (system_table) |candidate| {
        if (candidate.integration != integration or candidate.family != family) continue;
        for (candidate.symbols) |symbol| {
            var seen = false;
            for (list.items) |existing| {
                if (std.mem.eql(u8, existing, symbol)) {
                    seen = true;
                    break;
                }
            }
            if (!seen) try list.append(allocator, symbol);
        }
    }
    return list.toOwnedSlice(allocator);
}

pub const Search = struct {
    include_dirs: []const []const u8,
    library_dirs: []const []const u8,
};

pub fn searchPaths(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    family: Family,
    include_override: ?[]const u8,
    library_override: ?[]const u8,
) !Search {
    const allocator = b.allocator;
    var include_dirs: std.ArrayList([]const u8) = .empty;
    var library_dirs: std.ArrayList([]const u8) = .empty;
    if (include_override) |dir| {
        try include_dirs.append(allocator, dir);
    } else switch (family) {
        .apple => if (appleSdk(b, target)) |sdk| {
            try include_dirs.append(allocator, try allocator.print("{s}/usr/include", .{sdk}));
        },
        else => try include_dirs.append(allocator, "/usr/include"),
    }
    if (library_override) |dir| {
        try library_dirs.append(allocator, dir);
    } else switch (family) {
        .apple => if (appleSdk(b, target)) |sdk| {
            try library_dirs.append(allocator, try allocator.print("{s}/usr/lib", .{sdk}));
        },
        .linux_gnu, .linux_musl => {
            const multiarch = multiarchTriple(b, target);
            try library_dirs.append(allocator, "/usr/lib");
            try library_dirs.append(allocator, "/usr/lib64");
            try library_dirs.append(allocator, "/lib");
            try library_dirs.append(allocator, "/lib64");
            try library_dirs.append(allocator, try allocator.print("/usr/lib/{s}", .{multiarch}));
            try library_dirs.append(allocator, try allocator.print("/lib/{s}", .{multiarch}));
        },
        else => {},
    }
    return .{ .include_dirs = try include_dirs.toOwnedSlice(allocator), .library_dirs = try library_dirs.toOwnedSlice(allocator) };
}

fn multiarchTriple(b: *std.Build, target: std.Build.ResolvedTarget) []const u8 {
    const arch: []const u8 = switch (target.result.cpu.arch) {
        .x86 => "i386",
        .arm, .armeb, .thumb, .thumbeb => "arm",
        else => @tagName(target.result.cpu.arch),
    };
    return b.fmt("{s}-linux-{s}", .{ arch, @tagName(target.result.abi) });
}

fn appleSdk(b: *std.Build, target: std.Build.ResolvedTarget) ?[]const u8 {
    return std.zig.system.darwin.getSdk(b.allocator, b.graph.io, &target.result);
}

pub const Flags = std.EnumSet(Integration);

pub fn putOptions(options: *std.Build.Step.Options, set: Flags) void {
    inline for (integrations) |integration| {
        options.addOption(bool, "system_" ++ @tagName(integration), set.contains(integration));
    }
}

pub const Inputs = struct {
    integration: Integration,
    headers: []const []const u8,
    include_dirs: []const []const u8,
    library_dirs: []const []const u8,
    library: []const u8,
    symbols: []const []const u8,
    provision: []const u8,
    defines: []const []const u8 = &.{},
    bridge: bool = false,
};

pub const FullApi = struct {
    integration: Integration,
    headers: []const []const u8,
    owned_files: []const []const u8,
    include_dirs: []const []const u8,
    library: []const u8,
    revision: []const u8,
    symbols: std.Build.LazyPath,
};

const AppleFullApi = struct {
    integration: Integration,
    headers: []const []const u8,
    owned_files: []const []const u8,
};

const apple_full_api = [_]AppleFullApi{
    .{ .integration = .zlib, .headers = &.{"zlib.h"}, .owned_files = &.{ "zlib.h", "zconf.h" } },
    .{ .integration = .bzip2, .headers = &.{"bzlib.h"}, .owned_files = &.{"bzlib.h"} },
};

pub const ExcludedApi = struct {
    integration: Integration,
    library: []const u8,
    reason: []const u8,
};

pub const excluded_apple = [_]ExcludedApi{
    .{
        .integration = .liblzma,
        .library = "liblzma",
        .reason = "the Apple SDK ships liblzma without its public development header, so the system full API stays out of the surface.",
    },
    .{
        .integration = .libarchive,
        .library = "libarchive",
        .reason = "the Apple SDK ships libarchive without its public development header, so the system full API stays out of the surface.",
    },
};

pub const Exclusion = struct {
    integration: Integration,
    library: []const u8,
    reason: []const u8,
    functions: []const []const u8,
    revision: []const u8,
};

pub fn hostRow(b: *std.Build, target: std.Build.ResolvedTarget) bool {
    return target.result.os.tag == .macos and
        target.result.os.tag == b.graph.host.result.os.tag and
        target.result.cpu.arch == b.graph.host.result.cpu.arch;
}

pub fn fullApi(b: *std.Build, target: std.Build.ResolvedTarget, inputs: Inputs) ?FullApi {
    if (!hostRow(b, target)) return null;
    for (apple_full_api) |entry| {
        if (entry.integration != inputs.integration) continue;
        return .{
            .integration = inputs.integration,
            .headers = entry.headers,
            .owned_files = entry.owned_files,
            .include_dirs = inputs.include_dirs,
            .library = inputs.library,
            .revision = revisionText(b, target, inputs.library, inputs.library_dirs),
            .symbols = symbolManifest(b, target, inputs),
        };
    }
    return null;
}

pub fn exclusions(b: *std.Build, target: std.Build.ResolvedTarget) []const Exclusion {
    if (!hostRow(b, target)) return &.{};
    const search = searchPaths(b, target, .apple, null, null) catch Search{ .include_dirs = &.{}, .library_dirs = &.{} };
    var list: std.ArrayList(Exclusion) = .empty;
    for (excluded_apple) |entry| {
        const functions = requiredSymbols(b.allocator, entry.integration, .apple) catch @panic("the excluded system symbol list is out of memory.");
        const stub = descriptor(entry.integration).library;
        list.append(b.allocator, .{
            .integration = entry.integration,
            .library = entry.library,
            .reason = entry.reason,
            .functions = functions,
            .revision = revisionText(b, target, stub, search.library_dirs),
        }) catch @panic("the system exclusion list is out of memory.");
    }
    return list.toOwnedSlice(b.allocator) catch @panic("the system exclusion list is out of memory.");
}

var manifest_registry: ?std.StringHashMap(std.Build.LazyPath) = null;

pub fn symbolManifest(b: *std.Build, target: std.Build.ResolvedTarget, inputs: Inputs) std.Build.LazyPath {
    if (manifest_registry == null) manifest_registry = std.StringHashMap(std.Build.LazyPath).init(b.allocator);
    const key = b.fmt("{s}|{s}", .{ @tagName(inputs.integration), targetKey(b, target) });
    if (manifest_registry.?.get(key)) |path| return path;
    const run = b.addRunArtifact(checkTool(b));
    run.addArg("manifest");
    run.addArg("--integration");
    run.addArg(@tagName(inputs.integration));
    run.addArg("--library");
    run.addArg(inputs.library);
    run.addArg("--target");
    run.addArg(targetKey(b, target));
    for (inputs.library_dirs) |dir| {
        run.addArg("--library-dir");
        run.addArg(dir);
    }
    run.addArg("--output");
    const output = run.addOutputFileArg(b.fmt("{s}.symbols.txt", .{@tagName(inputs.integration)}));
    manifest_registry.?.put(key, output) catch @panic("the system manifest registry is out of memory.");
    return output;
}

fn revisionText(b: *std.Build, target: std.Build.ResolvedTarget, library: []const u8, library_dirs: []const []const u8) []const u8 {
    const product = sdkProduct(b, target) orelse "the target SDK";
    if (stubVersion(b, library, library_dirs)) |version| {
        return b.fmt("{s} / lib{s} {s}", .{ product, library, version });
    }
    return b.fmt("{s} / lib{s}", .{ product, library });
}

fn sdkProduct(b: *std.Build, target: std.Build.ResolvedTarget) ?[]const u8 {
    const sdk = std.zig.system.darwin.getSdk(b.allocator, b.graph.io, &target.result) orelse return null;
    const base = std.Io.Dir.path.basename(sdk);
    if (!std.mem.endsWith(u8, base, ".sdk")) return null;
    const body = base[0 .. base.len - ".sdk".len];
    if (std.mem.startsWith(u8, body, "MacOSX")) return b.fmt("macOS {s}", .{body["MacOSX".len..]});
    return b.fmt("{s}", .{body});
}

fn stubVersion(b: *std.Build, library: []const u8, library_dirs: []const []const u8) ?[]const u8 {
    var best: ?[]const u8 = null;
    var best_length: usize = 0;
    for (library_dirs) |dir| {
        var opened = std.Io.Dir.cwd().openDir(b.graph.io, dir, .{ .iterate = true }) catch continue;
        defer opened.close(b.graph.io);
        var iterator = opened.iterate();
        while (iterator.next(b.graph.io) catch null) |entry| {
            if (entry.kind != .file and entry.kind != .sym_link) continue;
            const prefix = b.fmt("lib{s}.", .{library});
            if (!std.mem.startsWith(u8, entry.name, prefix)) continue;
            if (!std.mem.endsWith(u8, entry.name, ".tbd")) continue;
            if (entry.name.len < best_length) continue;
            const path = b.fmt("{s}/{s}", .{ dir, entry.name });
            const data = std.Io.Dir.cwd().readFileAlloc(b.graph.io, path, b.allocator, .limited(1 << 20)) catch continue;
            const version = currentVersion(data) orelse continue;
            best = version;
            best_length = entry.name.len;
        }
    }
    return best;
}

fn currentVersion(data: []const u8) ?[]const u8 {
    const key = "current-version:";
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (!std.mem.startsWith(u8, line, key)) continue;
        const rest = std.mem.trim(u8, line[key.len..], " \t");
        if (rest.len != 0) return rest;
    }
    return null;
}

pub fn plan(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    set: std.EnumSet(Integration),
    include_override: ?[]const u8,
    library_override: ?[]const u8,
) ![]const Inputs {
    const family = familyOf(target);
    const search = try searchPaths(b, target, family, include_override, library_override);
    var list: std.ArrayList(Inputs) = .empty;
    for (integrations) |integration| {
        if (!set.contains(integration)) continue;
        const vendor = descriptor(integration);
        const symbols = try requiredSymbols(b.allocator, integration, family);
        const bridge = bridgeFor(integration, family);
        const headers: []const []const u8 = if (bridge) |header|
            try b.allocator.dupe([]const u8, &[_][]const u8{header})
        else
            vendor.headers;
        try list.append(b.allocator, .{
            .integration = integration,
            .headers = headers,
            .include_dirs = search.include_dirs,
            .library_dirs = search.library_dirs,
            .library = vendor.library,
            .symbols = symbols,
            .provision = vendor.provision,
            .defines = vendor.defines,
            .bridge = bridge != null,
        });
    }
    return list.toOwnedSlice(b.allocator);
}

pub fn named(plan_in: []const Inputs, integration: Integration) ?Inputs {
    for (plan_in) |inputs| {
        if (inputs.integration == integration) return inputs;
    }
    return null;
}

var module_registry: ?std.StringHashMap(*std.Build.Module) = null;
var check_registry: ?std.StringHashMap(*std.Build.Step.Run) = null;
var check_tool: ?*std.Build.Step.Compile = null;

pub fn checkTool(b: *std.Build) *std.Build.Step.Compile {
    if (check_tool) |existing| return existing;
    check_tool = b.addExecutable(.{
        .name = "providers_system_check",
        .root_module = b.createModule(.{
            .root_source_file = b.path("build/providers/check.zig"),
            .target = b.graph.host,
            .optimize = .debug,
        }),
    });
    return check_tool.?;
}

fn targetKey(b: *std.Build, target: std.Build.ResolvedTarget) []const u8 {
    return target.result.zigTriple(b.allocator) catch "the unknown target";
}

pub fn check(b: *std.Build, target: std.Build.ResolvedTarget, inputs: Inputs) *std.Build.Step.Run {
    if (check_registry == null) check_registry = std.StringHashMap(*std.Build.Step.Run).init(b.allocator);
    const key = b.fmt("{s}|{s}", .{ @tagName(inputs.integration), targetKey(b, target) });
    if (check_registry.?.get(key)) |run| return run;
    const run = b.addRunArtifact(checkTool(b));
    run.addArg("check");
    run.addArg("--integration");
    run.addArg(@tagName(inputs.integration));
    run.addArg("--target");
    run.addArg(targetKey(b, target));
    for (inputs.headers) |header| {
        run.addArg("--header");
        run.addArg(header);
    }
    if (inputs.bridge) run.addArg("--bridge");
    run.addArg("--library");
    run.addArg(inputs.library);
    run.addArg("--provision");
    run.addArg(inputs.provision);
    for (inputs.symbols) |symbol| {
        run.addArg("--symbol");
        run.addArg(symbol);
    }
    for (inputs.include_dirs) |dir| {
        run.addArg("--include");
        run.addArg(dir);
    }
    for (inputs.library_dirs) |dir| {
        run.addArg("--library-dir");
        run.addArg(dir);
    }
    check_registry.?.put(key, run) catch @panic("the check registry is out of memory.");
    return run;
}

pub fn addChecks(b: *std.Build, step: *std.Build.Step, target: std.Build.ResolvedTarget, plan_in: []const Inputs) void {
    for (plan_in) |inputs| step.dependOn(&check(b, target, inputs).step);
}

pub fn moduleFor(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    inputs: Inputs,
) *std.Build.Module {
    if (module_registry == null) module_registry = std.StringHashMap(*std.Build.Module).init(b.allocator);
    const key = b.fmt("{s}|{s}|{s}", .{ @tagName(inputs.integration), targetKey(b, target), @tagName(optimize) });
    if (module_registry.?.get(key)) |module| return module;
    const probe = check(b, target, inputs);
    const files = b.addWriteFiles();
    const wrapper_content = if (inputs.bridge) blk: {
        break :blk b.fmt("#include \"{s}\"\n", .{inputs.headers[0]});
    } else blk: {
        var content: std.ArrayList(u8) = .empty;
        for (inputs.defines) |define| content.appendSlice(b.allocator, b.fmt("#define {s}\n", .{define})) catch @panic("the system wrapper is out of memory.");
        for (inputs.headers) |header| content.appendSlice(b.allocator, b.fmt("#include <{s}>\n", .{header})) catch @panic("the system wrapper is out of memory.");
        break :blk content.toOwnedSlice(b.allocator) catch @panic("the system wrapper is out of memory.");
    };
    const wrapper = files.add(b.fmt("stdk_system_{s}.h", .{@tagName(inputs.integration)}), wrapper_content);
    const translated = b.addTranslateC(.{
        .root_source_file = wrapper,
        .target = target,
        .optimize = optimize,
    });
    translated.step.dependOn(&probe.step);
    if (inputs.bridge) translated.addSystemIncludePath(b.path(bridgeDir()));
    for (inputs.include_dirs) |dir| translated.addSystemIncludePath(b.graph.cwdRelativePath(dir));
    const module = translated.createModule();
    for (inputs.library_dirs) |dir| module.addLibraryPath(b.graph.cwdRelativePath(dir));
    module.linkSystemLibrary(inputs.library, .{ .use_pkg_config = .no, .preferred_link_mode = .dynamic });
    module_registry.?.put(key, module) catch @panic("the system module registry is out of memory.");
    return module;
}

pub fn importName(integration: Integration) []const u8 {
    return switch (integration) {
        .zlib => "system_zlib",
        .bzip2 => "system_bzip2",
        .liblzma => "system_liblzma",
        .zstd => "system_zstd",
        .lz4 => "system_lz4",
        .libarchive => "system_libarchive",
        .libzip => "system_libzip",
        .openssl => "system_openssl",
    };
}

pub fn attach(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    plan_in: []const Inputs,
) void {
    for (plan_in) |inputs| {
        module.addImport(importName(inputs.integration), moduleFor(b, target, optimize, inputs));
    }
}

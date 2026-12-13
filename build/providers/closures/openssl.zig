const schema = @import("../model.zig");

const sources = [_][]const u8{
    "crypto/sha/sha1dgst.c",
    "crypto/sha/sha256.c",
    "crypto/mem_clr.c",
};

const surface_headers = [_][]const u8{
    "openssl/evp.h",
    "openssl/bio.h",
    "openssl/err.h",
    "openssl/crypto.h",
    "openssl/x509.h",
    "openssl/pem.h",
    "openssl/ssl.h",
    "openssl/core.h",
    "openssl/core_dispatch.h",
    "openssl/core_names.h",
    "openssl/core_object.h",
    "openssl/params.h",
    "openssl/param_build.h",
    "openssl/provider.h",
};

const primitive_headers = [_][]const u8{ "openssl/sha.h", "openssl/aes.h" };

const bridge_headers = [_][]const u8{"openssl/crypto.h"} ++ primitive_headers;

const prebuilt_headers = surface_headers ++ primitive_headers;

const objects = @embedFile("../data/openssl/objects.txt");

pub const closure: schema.Closure = .{
    .library = .openssl,
    .path = "vendor/openssl",
    .revision = "2c112b259312115ff6a880cf6a3cf47acc7f8b8d",
    .groups = &.{
        .{ .sources = &sources },
        .{ .sources = &.{"crypto/aes/aes_core.c"}, .flags = &.{"-DOPENSSL_AES_CONST_TIME"} },
    },
    .include_roots = &.{ "include", "" },
    .defines = &.{
        "-U_FORTIFY_SOURCE",
        "-D_FORTIFY_SOURCE=0",
    },
    .configure = .{
        .inputs = &.{
            "include/openssl/configuration.h.in",
            "include/openssl/opensslv.h.in",
            "include/crypto/dso_conf.h.in",
        },
        .include = "openssl/include",
    },
    .bridge_headers = &bridge_headers,
    .foreign_headers = &surface_headers,
    .prebuilt = .{
        .target_aarch64 = "darwin64-arm64-cc",
        .target_x86_64 = "darwin64-x86_64-cc",
        .headers = &prebuilt_headers,
        .objects = objects,
    },
    .foreign_exceptions = &.{.{
        .kind = "capability",
        .name = "openssl",
        .reason = "the pinned Configure build fetches no implementation for these algorithms: MD2, MD4, MDC2, Whirlpool, RC2, RC4, Blowfish, CAST5, IDEA, DES and SEED; a runtime EVP fetch probe returns NULL for each and no legacy provider loads.",
    }},
};

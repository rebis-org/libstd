const schema = @import("../model.zig");

pub const closure: schema.Closure = .{
    .library = .lz4,
    .path = "vendor/lz4",
    .revision = "aa4647fad575d01a874aaaadcdbe8e6a40e072f5",
    .groups = &.{.{
        .sources = &.{ "lib/lz4.c", "lib/lz4frame.c", "lib/lz4hc.c", "lib/xxhash.c" },
    }},
    .include_roots = &.{ "", "lib" },
    .defines = &.{ "-DXXH_NAMESPACE=LZ4_", "-DLZ4LIB_VISIBILITY=", "-DLZ4FLIB_VISIBILITY=" },
    .bridge_headers = &.{ "lz4.h", "lz4frame.h", "lz4hc.h" },
    .foreign_headers = &.{ "lz4.h", "lz4hc.h", "lz4frame.h" },
    .foreign_exceptions = &.{.{
        .kind = "capability",
        .name = "lz4",
        .reason = "LZ4F_preferences_t has an anonymous member, so the functions that take it by value are not callable.",
    }},
};

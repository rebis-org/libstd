const envelope = @import("envelope.zig");
const versions = @import("version.zig");

pub const provider_count: u32 = envelope.provider.count;
pub const provider_offprem: u32 = envelope.provider.offprem;
pub const provider_onprem: u32 = envelope.provider.onprem;
pub const provider_system: u32 = envelope.provider.system;
pub const provider_vendor: u32 = envelope.provider.vendor;
pub const abi_version: u32 = versions.abi_version;
pub const descriptor_version: u32 = versions.descriptor_version;

pub const Library = enum(u32) {
    zlib = 1,
    zstd = 2,
    lz4 = 3,
    bzip2 = 4,
    fast_lzma2 = 5,
    liblzma = 6,
    libarchive = 7,
    libzip = 8,
    openssl = 9,
    sevenzip = 10,
    squashfs = 11,

    pub fn name(self: Library) []const u8 {
        return @tagName(self);
    }

    pub fn fromId(id: u32) ?Library {
        if (id < @backingInt(Library.zlib) or id > @backingInt(Library.squashfs)) return null;
        return @fromBackingInt(@intCast(id));
    }
};

pub const libraries = [_]Library{
    .zlib,       .zstd,   .lz4,     .bzip2,    .fast_lzma2, .liblzma,
    .libarchive, .libzip, .openssl, .sevenzip, .squashfs,
};

comptime {
    if (libraries.len != @typeInfo(Library).@"enum".field_values.len)
        @compileError("foreign libraries must cover every library enum value.");
    for (libraries, 0..) |library, index| {
        if (@backingInt(library) != index + 1) @compileError("foreign libraries must follow the library id order.");
    }
}

pub const call_tag_argument: u32 = 0x0001;

pub const value_scalar: u32 = 0;
pub const value_bytes: u32 = 1;
pub const value_string: u32 = 2;
pub const value_structure: u32 = 3;
pub const value_array: u32 = 4;
pub const value_handle: u32 = 5;
pub const value_callback: u32 = 6;
pub const value_buffer: u32 = 7;
pub const value_kind_count: u32 = 8;

pub const query_libraries: u32 = 0;
pub const query_functions: u32 = 1;
pub const query_layouts: u32 = 2;
pub const query_enums: u32 = 3;
pub const query_constants: u32 = 4;
pub const query_unsupported: u32 = 5;
pub const query_kind_count: u32 = 6;

pub const VersionInfo = extern struct {
    structure_size: u32,
    abi_version: u32,
    descriptor_version: u32,
    provider_mask: u32,
    library_count: u32,
    reserved: u32,
};

pub const QueryRequest = extern struct {
    structure_size: u32,
    abi_version: u32,
    provider: u32,
    library: u32,
    kind: u32,
    reserved: u32,
    output: ?[*]u8,
    output_capacity: u64,
    output_length: ?*u64,
    output_required: ?*u64,
    diagnostic: ?[*]u8,
    diagnostic_capacity: u64,
    diagnostic_length: ?*u64,
    reserved_tail: u64,
};

pub const Callback = *const fn (
    context: ?*anyopaque,
    token: u64,
    arguments: ?[*]const u8,
    arguments_length: u64,
    result: ?[*]u8,
    result_capacity: u64,
    result_length: ?*u64,
    diagnostic: ?[*]u8,
    diagnostic_capacity: u64,
    diagnostic_length: ?*u64,
) callconv(.c) u32;

pub const CallRequest = extern struct {
    structure_size: u32,
    abi_version: u32,
    provider: u32,
    library: u32,
    function: u32,
    flags: u32,
    arguments: ?[*]const u8,
    arguments_length: u64,
    output: ?[*]u8,
    output_capacity: u64,
    output_length: ?*u64,
    output_required: ?*u64,
    diagnostic: ?[*]u8,
    diagnostic_capacity: u64,
    diagnostic_length: ?*u64,
    workspace: ?[*]u8,
    workspace_capacity: u64,
    callback: ?Callback,
    callback_context: ?*anyopaque,
};

comptime {
    if (@sizeOf(usize) == 8) {
        if (@sizeOf(VersionInfo) != 24) @compileError("stdk_foreign_version layout drifted: the ABI fixes 24 bytes.");
        if (@sizeOf(QueryRequest) != 88) @compileError("stdk_foreign_query layout drifted: the ABI fixes 88 bytes.");
        if (@sizeOf(CallRequest) != 128) @compileError("stdk_foreign_call layout drifted: the ABI fixes 128 bytes.");
        if (@offsetOf(QueryRequest, "output") != 24) @compileError("stdk_foreign_query output drifted: the ABI fixes offset 24.");
        if (@offsetOf(QueryRequest, "diagnostic") != 56) @compileError("stdk_foreign_query diagnostic drifted: the ABI fixes offset 56.");
        if (@offsetOf(CallRequest, "arguments") != 24) @compileError("stdk_foreign_call arguments drifted: the ABI fixes offset 24.");
        if (@offsetOf(CallRequest, "diagnostic") != 72) @compileError("stdk_foreign_call diagnostic drifted: the ABI fixes offset 72.");
        if (@offsetOf(CallRequest, "workspace") != 96) @compileError("stdk_foreign_call workspace drifted: the ABI fixes offset 96.");
        if (@offsetOf(CallRequest, "callback") != 112) @compileError("stdk_foreign_call callback drifted: the ABI fixes offset 112.");
        if (@offsetOf(CallRequest, "callback_context") != 120) @compileError("stdk_foreign_call callback_context drifted: the ABI fixes offset 120.");
    }
}

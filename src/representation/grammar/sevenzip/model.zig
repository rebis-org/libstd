const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const Coder = enum {
    copy,
    deflate,
    bzip2,
    lzma,
    lzma2,
    delta,
    x86,
    ppc,
    ia64,
    arm,
    armt,
    sparc,
    arm64,
    riscv,
    ppmd,
    bcj2,
};

pub const Seal = struct {
    password: []const u8,
    iv: [16]u8 = @splat(0),
    iv_set: bool = false,
    num_cycles_power: u8 = 0,
    salt: [16]u8 = @splat(0),
    salt_length: u8 = 0,
    kdf_rounds_limit: u64 = 1 << 24,
    password_lifetime: u64 = 0,
};

pub const Entry = struct {
    name: []const u8,
    data: []const u8,
    coder: Coder = .copy,
    filters: []const Coder = &.{},
    seal: ?Seal = null,
};

pub const Sealed = struct {
    iv: [16]u8,
    salt: [16]u8,
    salt_length: u8,
    num_cycles_power: u8,
};

pub const PackedEntry = struct {
    coder: Coder,
    filters: []const Coder = &.{},
    data: []const u8,
    coded_size: usize = 0,
    crc: u32,
    unpack_size: usize,
    solid_continuation: bool = false,
    sealed: ?Sealed = null,
};

pub const Info = struct {
    name: []const u8,
    size: u64,
    is_directory: bool,
    crc: ?u32,
    coder: Coder,
    encrypted: bool,
    typeflag: u8 = '0',
    modification_time: u64 = 0,
};

pub const Options = struct {
    password: ?[]const u8 = null,
    kdf_rounds_limit: u64 = 1 << 24,
    password_lifetime: u64 = 0,
    failure_cause: *crypto.FailureCause,
    provider: crypto.Provider = crypto.default_provider,
};

pub const HeaderOptions = struct {
    compress: bool = false,
    encrypt: bool = false,
    password: []const u8 = &.{},
    num_cycles_power: u8 = 0,
    kdf_rounds_limit: u64 = 1 << 24,
    password_lifetime: u64 = 0,
    failure_cause: ?*crypto.FailureCause = null,
};

pub const VolumeLayout = struct {
    total_len: usize,
    volumes: u64,
};

pub const signature = [6]u8{ '7', 'z', 0xBC, 0xAF, 0x27, 0x1C };
pub const version = [2]u8{ 0, 4 };
pub const start_header_size = 32;

pub fn isDirectory(entry: Entry) bool {
    return entry.name.len != 0 and entry.name[entry.name.len - 1] == '/';
}

pub fn isEmpty(entry: Entry) bool {
    return entry.data.len == 0 or isDirectory(entry);
}

pub fn validateWriteEntry(entry: Entry) Exception!void {
    if (isDirectory(entry) and entry.data.len != 0) return error.CallException;
}

pub fn validateWriteEntries(entries: []const Entry) Exception!void {
    for (entries) |entry| try validateWriteEntry(entry);
}

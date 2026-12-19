pub const Implementation = enum { onprem, offprem, mergeable, vendor, system };

pub const capabilities = .{ "sha256", "sha1", "hmac", "pbkdf2", "adler32", "xxh32", "xxh64", "aes", "crc32", "crc64xz", "bzip2crc32" };

pub const KernelIsa = enum { detected, extended };

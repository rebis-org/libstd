const crypto = @import("substrate").primitive.crypto;

pub const Options = struct {
    password: ?[]const u8 = null,
    kdf_rounds_limit: u64 = 1 << 24,
    password_lifetime: u64 = 0,
    failure_cause: *crypto.FailureCause,
    provider: crypto.Provider = crypto.default_provider,
};

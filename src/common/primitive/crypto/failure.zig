pub const FailureCause = enum {
    none,
    wrong_password,
    kdf_limit,
    password_lifetime,
    unsupported_algorithm,
};

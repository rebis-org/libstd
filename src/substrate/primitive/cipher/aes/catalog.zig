const options = @import("options");
const seam = @import("seam");

const offprem = @import("offprem.zig");
const onprem = @import("onprem.zig");

pub const suite_offprem = offprem.Suite;

const vendor = if (seam.isExternal(options.aes_impl)) @import("vendor.zig") else struct {};

pub const suite_onprem = struct {
    pub const Enc128 = onprem.AesEncryptCtx(onprem.Aes128);
    pub const Dec128 = onprem.AesDecryptCtx(onprem.Aes128);
    pub const Enc192 = onprem.Aes192Enc;
    pub const Dec192 = onprem.Aes192Dec;
    pub const Enc256 = onprem.AesEncryptCtx(onprem.Aes256);
    pub const Dec256 = onprem.AesDecryptCtx(onprem.Aes256);
};

pub const suite_vendor = if (seam.isExternal(options.aes_impl)) struct {
    pub const Enc128 = vendor.Enc128;
    pub const Dec128 = vendor.Dec128;
    pub const Enc192 = vendor.Enc192;
    pub const Dec192 = vendor.Dec192;
    pub const Enc256 = vendor.Enc256;
    pub const Dec256 = vendor.Dec256;
} else struct {};

pub const suite_system: ?type = if (seam.isSystem(options.aes_impl, options.system_openssl))
    @import("system.zig").Suite
else
    null;

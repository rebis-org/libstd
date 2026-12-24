const std = @import("std");

const c = @import("vendor_c_lz4");

const foreign = @import("foreign.zig");
const options = @import("options.zig");

const bridge_c = c;
pub const Options = options.Options;

const Api = foreign.Parts(struct {
    pub const c = bridge_c;
    pub const prefix = "stdk_vendor_lz4_";
});

pub const decodedSize = Api.decodedSize;
pub const requiredSize = Api.requiredSize;
pub const encode = Api.encode;
pub const decode = Api.decode;
pub const decodeInPlace = Api.decodeInPlace;
pub const encodedSizeBound = Api.encodedSizeBound;
pub const decodeWorkspaceSize = Api.decodeWorkspaceSize;
pub const encodeWorkspaceSize = Api.encodeWorkspaceSize;
pub const decodeToWriter = Api.decodeToWriter;
pub const frameContentSize = Api.frameContentSize;

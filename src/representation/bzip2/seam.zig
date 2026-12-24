const seam = @import("../seam.zig");
const onprem = @import("onprem.zig");

pub const onprem_codec = onprem;
pub const Provider = seam.Provider;

fn servedPredicate(r: seam.Record, provider: Provider) bool {
    return switch (r.implementation) {
        .system => provider == .system and r.system_linked,
        .vendor => provider == .vendor,
        .mergeable => provider == .onprem or provider == .offprem or provider == .vendor or (provider == .system and r.system_linked),
        .onprem, .offprem => provider == .onprem or provider == .offprem,
    };
}

pub const record = seam.recordWith("bzip2", .leaf, servedPredicate);
pub const default_provider: Provider = record.defaultProvider();

pub fn served(provider: Provider) bool {
    return record.served(provider);
}

pub const vendor_codec = if (record.vendor_linked) @import("vendor.zig").Parts else struct {};
pub const system_codec = if (record.system_linked) @import("system.zig").Parts else struct {};

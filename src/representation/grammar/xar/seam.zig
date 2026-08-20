const build_options = @import("options");
const seam = @import("seam");

const exception_prim = @import("../../../common/primitive/exception.zig");
const onprem = @import("onprem.zig");

const impl = build_options.grammar_impl;
pub const Provider = seam.Provider;
pub const Exception = exception_prim.Exception;
pub const Entry = onprem.Entry;
pub const EntryInfo = onprem.EntryInfo;
pub const scratch_size = onprem.scratch_size;

pub const default_provider: Provider = seam.defaultProvider(impl);

fn selectedProvider(provider: Provider) Provider {
    return switch (impl) {
        .onprem, .offprem, .mergeable => if (provider == .offprem) .onprem else provider,
        else => provider,
    };
}

pub fn inspectCount(provider: Provider, archive: []const u8, scratch: []u8) Exception!u64 {
    return seam.dispatchOnprem(impl, selectedProvider(provider), onprem.inspectCount, .{ archive, scratch });
}

pub fn inspectOrdinal(provider: Provider, archive: []const u8, ordinal: u64, scratch: []u8) Exception!EntryInfo {
    return seam.dispatchOnprem(impl, selectedProvider(provider), onprem.inspectOrdinal, .{ archive, ordinal, scratch });
}

pub fn decodeOrdinal(provider: Provider, archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    return seam.dispatchOnprem(impl, selectedProvider(provider), onprem.decodeOrdinal, .{ archive, ordinal, output, scratch });
}

pub fn archiveSize(provider: Provider, entries: []const Entry, scratch: []u8) Exception!u64 {
    return seam.dispatchOnprem(impl, selectedProvider(provider), onprem.archiveSize, .{ entries, scratch });
}

pub fn encode(provider: Provider, entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    return seam.dispatchOnprem(impl, selectedProvider(provider), onprem.encode, .{ entries, output, scratch });
}

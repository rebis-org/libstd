const build_options = @import("options");
const seam = @import("seam");

const exception_prim = @import("../../../common/primitive/exception.zig");
const onprem = @import("onprem.zig");

const impl = build_options.grammar_impl;
pub const Provider = seam.Provider;
pub const Exception = exception_prim.Exception;
pub const Entry = onprem.Entry;
pub const EntryInfo = onprem.EntryInfo;
pub const ManifestSink = onprem.ManifestSink;
pub const dictionary_cap = onprem.dictionary_cap;
pub const scratch_size = onprem.scratch_size;
pub const window_capacity = onprem.window_capacity;

pub const default_provider: Provider = seam.defaultProvider(impl);

fn dispatch(comptime Result: type, comptime verb: anytype, provider: Provider, args: anytype) Result {
    const selected: Provider = switch (impl) {
        .onprem, .offprem, .mergeable => if (provider == .offprem) .onprem else provider,
        else => provider,
    };
    return seam.dispatchOnpremAs(Result, impl, selected, verb, args);
}

pub fn inspectCount(provider: Provider, archive: []const u8, scratch: []u8) Exception!u64 {
    return dispatch(Exception!u64, onprem.Slice.inspectCount, provider, .{ archive, scratch });
}

pub fn inspectOrdinal(provider: Provider, archive: []const u8, ordinal: u64, scratch: []u8) Exception!EntryInfo {
    return dispatch(Exception!onprem.EntryInfo, onprem.Slice.inspectOrdinal, provider, .{ archive, ordinal, scratch });
}

pub fn decodeOrdinal(provider: Provider, archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    return dispatch(Exception!usize, onprem.Slice.decodeOrdinal, provider, .{ archive, ordinal, output, scratch });
}

pub fn inspectAll(provider: Provider, archive: []const u8, scratch: []u8, sink: onprem.ManifestSink) Exception!u64 {
    return dispatch(Exception!u64, onprem.Slice.inspectAll, provider, .{ archive, scratch, sink });
}

pub fn inspectCountView(comptime Forward: type, provider: Provider, forward: *Forward, scratch: []u8) Exception!u64 {
    return dispatch(Exception!u64, onprem.View(Forward).inspectCount, provider, .{ forward, scratch });
}

pub fn inspectOrdinalView(comptime Forward: type, provider: Provider, forward: *Forward, ordinal: u64, scratch: []u8) Exception!onprem.EntryInfo {
    return dispatch(Exception!onprem.EntryInfo, onprem.View(Forward).inspectOrdinal, provider, .{ forward, ordinal, scratch });
}

pub fn decodeOrdinalView(comptime Forward: type, provider: Provider, forward: *Forward, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    return dispatch(Exception!usize, onprem.View(Forward).decodeOrdinal, provider, .{ forward, ordinal, output, scratch });
}

pub fn inspectAllView(comptime Forward: type, provider: Provider, forward: *Forward, scratch: []u8, sink: onprem.ManifestSink) Exception!u64 {
    return dispatch(Exception!u64, onprem.View(Forward).inspectAll, provider, .{ forward, scratch, sink });
}

pub fn archiveSize(provider: Provider, entries: []const Entry, scratch: []u8) Exception!u64 {
    return dispatch(Exception!u64, onprem.archiveSize, provider, .{ entries, scratch });
}

pub fn encode(provider: Provider, entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    return dispatch(Exception!usize, onprem.encode, provider, .{ entries, output, scratch });
}

pub fn writeScratchSize(_: Provider, _: []const Entry) usize {
    return onprem.writer_scratch_size;
}

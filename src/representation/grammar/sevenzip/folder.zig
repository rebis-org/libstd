const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const model = @import("model.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Coder = model.Coder;
const Entry = model.Entry;
const PackedEntry = model.PackedEntry;
const Sealed = model.Sealed;

pub const Plan = struct {
    coder: Coder,
    filters: []const Coder,
    sealed: ?Sealed,
    first: usize,
    count: usize,
    unpack_size: usize,
};

pub fn nonEmptyCount(entries: []const Entry) usize {
    var count: usize = 0;
    for (entries) |entry| {
        if (!model.isEmpty(entry)) count += 1;
    }
    return count;
}

pub fn plans(entries: []const Entry, packed_entries: []const PackedEntry, workspace: *Workspace) Exception![]const Plan {
    if (packed_entries.len != nonEmptyCount(entries)) return error.DataException;
    const result = try workspace.take(Plan, packed_entries.len);
    var plan_count: usize = 0;
    var packed_index: usize = 0;
    for (entries) |entry| {
        if (model.isEmpty(entry)) continue;
        const packed_entry = packed_entries[packed_index];
        if (packed_entry.solid_continuation) {
            if (plan_count == 0) return error.DataException;
        } else {
            if (plan_count >= result.len) return error.DataException;
            result[plan_count] = .{
                .coder = packed_entry.coder,
                .filters = packed_entry.filters,
                .sealed = packed_entry.sealed,
                .first = packed_index,
                .count = 0,
                .unpack_size = 0,
            };
            plan_count += 1;
        }
        const current = &result[plan_count - 1];
        current.count += 1;
        current.unpack_size = try bounds.addUsize(current.unpack_size, entry.data.len);
        packed_index += 1;
    }
    if (packed_index != packed_entries.len) return error.DataException;
    return result[0..plan_count];
}

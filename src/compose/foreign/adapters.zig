const std = @import("std");

const adapter = @import("adapter");
const generated = @import("foreign_adapters");

pub fn find(provider: []const u8, library_id: u32, function_id: u32) ?*const adapter.Entry {
    for (generated.tables) |*table| {
        if (!std.mem.eql(u8, table.provider, provider)) continue;
        if (table.library_id != library_id) continue;
        for (table.entries) |*entry| {
            if (entry.id == function_id) return entry;
        }
        return null;
    }
    return null;
}

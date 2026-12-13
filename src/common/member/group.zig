const std = @import("std");

const exception_prim = @import("../primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const GroupSlot = struct {
    used: bool = false,
    ino: u64 = 0,
    count: u32 = 0,
};

pub fn Collapse(comptime Inner: type) type {
    return struct {
        const Self = @This();

        const NextReturn = @typeInfo(@TypeOf(Inner.next)).@"fn".return_type.?;
        const InnerInfo = @typeInfo(@typeInfo(NextReturn).error_union.payload).optional.child;

        pub const EntryInfo = struct {
            entry: InnerInfo,
            collapsed: bool,
            link_ordinal: u32,
        };

        pub const scratch_size: usize = Inner.scratch_size;

        inner: Inner,
        slots: []GroupSlot,
        mask: usize,

        pub fn open(source: anytype, scratch: []u8, group_table: []GroupSlot) Exception!Self {
            if (group_table.len == 0 or (group_table.len & (group_table.len - 1)) != 0) {
                return error.CapacityException;
            }
            for (group_table) |*slot| slot.* = .{};
            return .{
                .inner = try Inner.open(source, scratch),
                .slots = group_table,
                .mask = group_table.len - 1,
            };
        }

        pub fn next(self: *Self) Exception!?EntryInfo {
            const raw = (try self.inner.next()) orelse return null;
            const ordinal = try self.bumpGroup(raw.ino);
            if (ordinal > 0) {
                _ = try self.inner.skipData();
            }
            return .{ .entry = raw, .collapsed = ordinal > 0, .link_ordinal = ordinal };
        }

        pub fn readData(self: *Self, writer: *std.Io.Writer) Exception!usize {
            return self.inner.readData(writer);
        }

        pub fn skipData(self: *Self) Exception!usize {
            return self.inner.skipData();
        }

        fn bumpGroup(self: *Self, ino: u64) Exception!u32 {
            const home = @as(usize, @truncate(ino)) & self.mask;
            var i: usize = 0;
            while (i < self.slots.len) : (i += 1) {
                const slot = &self.slots[(home + i) & self.mask];
                if (!slot.used) {
                    slot.* = .{ .used = true, .ino = ino, .count = 1 };
                    return 0;
                }
                if (slot.ino == ino) {
                    const count = std.math.add(u32, slot.count, 1) catch return error.CapacityException;
                    slot.count = count;
                    return count - 1;
                }
            }
            return error.CapacityException;
        }
    };
}

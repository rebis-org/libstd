const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const cpio = @import("onprem.zig");

const Exception = exception_prim.Exception;

pub const EntryInfo = struct {
    record: cpio.Record,
    link_ordinal: ?u64 = null,
};

pub const Sink = struct {
    ctx: *anyopaque,
    fill: *const fn (*anyopaque, EntryInfo) Exception!void,
};

pub fn Walker(comptime Chain: type, comptime member_name: []const u8) type {
    return struct {
        pub const Link = struct {
            ino: u32,
            device: u64,
            ordinal_plus_one: u64,
        };

        pub const Cursor = struct {
            inner: Chain.InnerCursor,
            pending: ?cpio.Record = null,
            links: []Link = &.{},

            pub fn init(base: anytype, scratch: []u8) Exception!Cursor {
                return initWithLinksContext(base, scratch, &.{}, null);
            }

            pub fn initWithLinks(base: anytype, scratch: []u8, links: []Link) Exception!Cursor {
                return initWithLinksContext(base, scratch, links, null);
            }

            pub fn initWithLinksContext(
                base: anytype,
                scratch: []u8,
                links: []Link,
                context: ?*const anyopaque,
            ) Exception!Cursor {
                if (links.len != 0 and !std.math.isPowerOfTwo(links.len)) return error.CallException;
                for (links) |*entry| entry.* = .{ .ino = 0, .device = 0, .ordinal_plus_one = 0 };
                const inner = if (context) |carried|
                    try Chain.openWith(base, member_name, scratch, carried)
                else
                    try Chain.open(base, member_name, scratch);
                return .{ .inner = inner, .links = links };
            }

            pub fn next(self: *Cursor) Exception!?EntryInfo {
                const record = (try self.inner.next()) orelse return null;
                if (self.links.len != 0 and isLinkName(record)) {
                    if (self.findLink(record)) |owner| {
                        _ = try self.inner.skipData();
                        return .{ .record = record, .link_ordinal = owner };
                    }
                    try self.insertLink(record);
                }
                self.pending = record;
                return .{ .record = record };
            }

            pub fn readData(self: *Cursor, destination: []u8) Exception!void {
                const record = self.pending orelse return error.CallException;
                if (destination.len < record.size) return error.CapacityException;
                const size: usize = std.math.cast(usize, record.size) orelse return error.ResourceException;
                var sink = std.Io.Writer.fixed(destination[0..size]);
                _ = try self.inner.readData(&sink);
                self.pending = null;
            }

            pub fn skipData(self: *Cursor) Exception!void {
                self.pending = null;
                _ = try self.inner.skipData();
            }

            pub fn deinit(self: *Cursor) void {
                if (comptime @hasDecl(@TypeOf(self.inner.source.*), "destroy")) self.inner.source.destroy();
            }

            pub fn decodedChunks(self: *Cursor) u64 {
                return self.inner.source.decodedChunks();
            }

            pub fn decodedBytes(self: *Cursor) u64 {
                return self.inner.source.decodedBytes();
            }

            fn slot(self: *Cursor, record: cpio.Record) usize {
                const mixed = (@as(u64, record.ino) << 32) ^ record.device;
                return @as(usize, @truncate(mixed *% 0x9E37_79B1_85EB_CA87)) & (self.links.len - 1);
            }

            fn findLink(self: *Cursor, record: cpio.Record) ?u64 {
                var index = self.slot(record);
                var probes: usize = 0;
                while (probes < self.links.len) : (probes += 1) {
                    const entry = self.links[index];
                    if (entry.ordinal_plus_one == 0) return null;
                    if (entry.ino == record.ino and entry.device == record.device) {
                        return entry.ordinal_plus_one - 1;
                    }
                    index = (index + 1) & (self.links.len - 1);
                }
                return null;
            }

            fn insertLink(self: *Cursor, record: cpio.Record) Exception!void {
                const owned = try bounds.addU64(record.ordinal, 1);
                var index = self.slot(record);
                var probes: usize = 0;
                while (probes < self.links.len) : (probes += 1) {
                    if (self.links[index].ordinal_plus_one == 0) {
                        self.links[index] = .{ .ino = record.ino, .device = record.device, .ordinal_plus_one = owned };
                        return;
                    }
                    index = (index + 1) & (self.links.len - 1);
                }
                return error.ResourceException;
            }
        };

        fn isLinkName(record: cpio.Record) bool {
            return record.nlink > 1 and record.mode & 0o170000 != 0o040000;
        }

        pub fn inspectCount(base: anytype, scratch: []u8) Exception!u64 {
            var cursor = try Cursor.init(base, scratch);
            defer cursor.deinit();
            var count: u64 = 0;
            while (try cursor.next() != null) count = try bounds.addU64(count, 1);
            return count;
        }

        pub fn inspectAll(base: anytype, scratch: []u8, sink: Sink) Exception!u64 {
            var cursor = try Cursor.init(base, scratch);
            defer cursor.deinit();
            var count: u64 = 0;
            while (try cursor.next()) |info| {
                try sink.fill(sink.ctx, info);
                count = try bounds.addU64(count, 1);
            }
            return count;
        }

        pub fn inspectOrdinal(base: anytype, ordinal: u64, scratch: []u8) Exception!EntryInfo {
            var cursor = try Cursor.init(base, scratch);
            defer cursor.deinit();
            while (try cursor.next()) |info| {
                if (info.record.ordinal == ordinal) return info;
            }
            return error.DataException;
        }

        pub fn decodeOrdinal(base: anytype, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
            return decodeOrdinalContext(base, ordinal, output, scratch, null);
        }

        pub fn decodeOrdinalContext(
            base: anytype,
            ordinal: u64,
            output: []u8,
            scratch: []u8,
            context: ?*const anyopaque,
        ) Exception!usize {
            var cursor = try Cursor.initWithLinksContext(base, scratch, &.{}, context);
            defer cursor.deinit();
            while (try cursor.next()) |info| {
                if (info.record.ordinal != ordinal) continue;
                const size = std.math.cast(usize, info.record.size) orelse return error.ResourceException;
                if (output.len < size) return error.CapacityException;
                try cursor.readData(output[0..size]);
                return size;
            }
            return error.DataException;
        }
    };
}

const SliceChain = struct {
    pub const InnerCursor = cpio.Inner(cpio.Slice);

    pub fn open(base: *cpio.Slice, name: []const u8, scratch: []u8) Exception!InnerCursor {
        _ = name;
        return InnerCursor.open(base, scratch);
    }

    pub fn openWith(base: *cpio.Slice, name: []const u8, scratch: []u8, context: *const anyopaque) Exception!InnerCursor {
        _ = context;
        return open(base, name, scratch);
    }
};

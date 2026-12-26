const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;

const tree = @import("tree.zig");

const Exception = exception_prim.Exception;

pub const Kind = enum { dir, file };

pub fn Guard(comptime max_dir_depth: u32) type {
    return struct {
        const Self = @This();
        const cap: usize = @intCast(max_dir_depth);

        depth: usize = 0,
        visits: u64 = 0,
        budget: u64 = 0,
        ordinal: u64 = 0,
        identities: [cap + 1]u64 = undefined,

        pub fn init(budget: u64) Self {
            return .{ .budget = budget };
        }

        pub fn start(self: *Self, identity: u64, budget: u64) void {
            self.depth = 1;
            self.visits = 0;
            self.budget = budget;
            self.identities[0] = identity;
        }

        pub fn enter(self: *Self, identity: u64) Exception!void {
            if (self.depth > cap) return error.DataException;
            for (self.identities[0..self.depth]) |ancestor| {
                if (ancestor == identity) return error.DataException;
            }
            self.identities[self.depth] = identity;
            self.depth += 1;
        }

        pub fn leave(self: *Self) void {
            std.debug.assert(self.depth > 0);
            self.depth -= 1;
        }

        pub fn visit(self: *Self) Exception!void {
            self.visits = std.math.add(u64, self.visits, 1) catch return error.DataException;
            if (self.visits > self.budget) return error.DataException;
        }

        pub fn accept(self: *Self, target: ?u64) bool {
            if (target) |wanted| {
                if (self.ordinal == wanted) return true;
            }
            self.ordinal += 1;
            return false;
        }
    };
}

pub fn Path(comptime max_dir_depth: u32) type {
    return struct {
        const Self = @This();
        const cap: usize = @intCast(max_dir_depth);

        path_len: usize = 0,
        spans: [cap]usize = undefined,
        path: []u8 = &.{},

        pub fn push(self: *Self, name: []const u8, depth: usize) Exception!void {
            if (self.path.len == 0) return;
            if (!tree.componentSafe(name)) return error.DataException;
            if (depth >= cap) return error.DataException;
            self.spans[depth] = self.path_len;
            const extra = if (self.path_len == 0) name.len else name.len + 1;
            if (self.path_len + extra > self.path.len) return error.DataException;
            if (self.path_len != 0) {
                self.path[self.path_len] = '/';
                self.path_len += 1;
            }
            @memcpy(self.path[self.path_len..][0..name.len], name);
            self.path_len += name.len;
        }

        pub fn pop(self: *Self, depth: usize) void {
            if (self.path.len == 0) return;
            self.path_len = self.spans[depth];
        }

        pub fn joined(self: *Self, name: []const u8) Exception![]const u8 {
            if (self.path.len == 0) return name;
            if (!tree.componentSafe(name)) return error.DataException;
            const extra = if (self.path_len == 0) name.len else name.len + 1;
            if (self.path_len + extra > self.path.len) return error.DataException;
            var end = self.path_len;
            if (end != 0) {
                self.path[end] = '/';
                end += 1;
            }
            @memcpy(self.path[end..][0..name.len], name);
            return self.path[0 .. end + name.len];
        }
    };
}

pub fn Walker(comptime Ops: type) type {
    return struct {
        const Self = @This();
        const Cursor = Ops.Cursor;
        const Entry = Ops.Entry;
        pub const max_depth: usize = @intCast(Ops.max_depth);
        const GuardType = Guard(Ops.max_depth);
        const PathType = Path(Ops.max_depth);

        pub const Frame = struct { cursor: Cursor, identity: u64 };
        pub const Located = struct { ordinal: u64, name: []const u8, entry: Entry };

        ops: *Ops,
        frames: []Frame,
        guard: GuardType = .{},
        path: PathType,
        budget: u64,
        started: bool = false,
        include_dirs: bool = false,

        pub fn init(ops: *Ops, frames: []Frame, path_buf: []u8, budget: u64) Exception!Self {
            if (frames.len < max_depth + 1) return error.CapacityException;
            return .{
                .ops = ops,
                .frames = frames,
                .path = .{ .path = path_buf },
                .budget = budget,
            };
        }

        pub fn count(self: *Self) Exception!u64 {
            while (try self.step(null)) |_| {}
            return self.guard.ordinal;
        }

        pub fn locate(self: *Self, target: u64) Exception!Located {
            return (try self.step(target)) orelse error.DataException;
        }

        fn step(self: *Self, target: ?u64) Exception!?Located {
            if (!self.started) {
                const opened = try self.ops.openRoot();
                self.guard.start(opened.identity, self.budget);
                self.frames[0] = .{ .cursor = opened.cursor, .identity = opened.identity };
                self.started = true;
            }
            while (self.guard.depth > 0) {
                const frame_index = self.guard.depth - 1;
                const maybe = try self.ops.nextEntry(&self.frames[frame_index].cursor);
                if (maybe == null) {
                    self.guard.leave();
                    if (frame_index > 0) self.path.pop(frame_index - 1);
                    continue;
                }
                const entry = maybe.?;
                try self.guard.visit();
                switch (entry.kind) {
                    .dir => {
                        const full_name = if (self.include_dirs) try self.path.joined(entry.name) else &.{};
                        const opened = try self.ops.openDir(entry, frame_index + 1);
                        try self.guard.enter(opened.identity);
                        try self.path.push(entry.name, frame_index);
                        self.frames[frame_index + 1] = .{ .cursor = opened.cursor, .identity = opened.identity };
                        if (self.include_dirs and self.guard.accept(target)) {
                            return .{
                                .ordinal = self.guard.ordinal,
                                .name = full_name,
                                .entry = entry,
                            };
                        }
                    },
                    .file => {
                        if (!self.guard.accept(target)) continue;
                        return .{
                            .ordinal = self.guard.ordinal,
                            .name = try self.path.joined(entry.name),
                            .entry = entry,
                        };
                    },
                }
            }
            return null;
        }
    };
}

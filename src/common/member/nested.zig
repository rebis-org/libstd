const std = @import("std");

const exception_prim = @import("../primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const Info = struct {
    name: []const u8,
    data_size: u64,
};

pub const NameScratch = struct {
    buffer: []u8,

    pub fn init(buffer: []u8) NameScratch {
        return .{ .buffer = buffer };
    }

    pub fn take(self: *NameScratch, source: anytype, len: usize) Exception![]const u8 {
        if (len > self.buffer.len) return error.CapacityException;
        const got = try source.take(self.buffer[0..len]);
        if (got < len) return error.DataException;
        return self.buffer[0..got];
    }
};

pub fn MemberRange(comptime Encoding: type) type {
    return struct {
        offset: u64,
        length: u64,
        encoding: Encoding,
    };
}

pub fn Nested(comptime Outer: type, comptime Transform: anytype, comptime Inner: anytype) type {
    return struct {
        const MemberReturn = @typeInfo(@TypeOf(Outer.member)).@"fn".return_type.?;
        pub const LocatedSource = @typeInfo(MemberReturn).error_union.payload;
        pub const TransformState = Transform(LocatedSource);
        pub const TransformedSource = @typeInfo(@typeInfo(@TypeOf(TransformState.reader)).@"fn".return_type.?).pointer.child;
        pub const InnerCursor = Inner(TransformedSource);

        const outer_alignment: usize = if (@hasDecl(Outer, "scratch_alignment")) Outer.scratch_alignment else 1;
        const transform_alignment: usize = @alignOf(TransformState);
        const inner_alignment: usize = if (@hasDecl(InnerCursor, "scratch_alignment")) InnerCursor.scratch_alignment else 1;

        pub const scratch_alignment: usize = @max(outer_alignment, transform_alignment, inner_alignment);

        pub const transform_offset: usize = std.mem.alignForward(usize, Outer.scratch_size, transform_alignment);
        pub const inner_offset: usize = std.mem.alignForward(usize, transform_offset + TransformState.scratch_size, inner_alignment);

        pub const scratch_size: usize = inner_offset + InnerCursor.scratch_size;

        pub fn scratchSize() usize {
            return scratch_size;
        }

        pub fn open(base: anytype, name: []const u8, scratch: []align(scratch_alignment) u8) Exception!InnerCursor {
            return openWithin(base, name, scratch, null);
        }

        pub fn openWith(
            base: anytype,
            name: []const u8,
            scratch: []align(scratch_alignment) u8,
            context: *const anyopaque,
        ) Exception!InnerCursor {
            return openWithin(base, name, scratch, context);
        }

        fn openWithin(
            base: anytype,
            name: []const u8,
            scratch: []align(scratch_alignment) u8,
            context: ?*const anyopaque,
        ) Exception!InnerCursor {
            if (scratch.len < scratch_size) return error.CapacityException;
            const outer_scratch = scratch[0..Outer.scratch_size];
            const ts_scratch = scratch[transform_offset..][0..TransformState.scratch_size];
            const is_scratch = scratch[inner_offset..][0..InnerCursor.scratch_size];

            var outer = try Outer.init(base, outer_scratch);
            const located = try outer.member(name);
            const ts = try instantiate(located, ts_scratch, context);
            return InnerCursor.open(ts.reader(), is_scratch);
        }

        fn instantiate(located: LocatedSource, ts_scratch: []u8, context: ?*const anyopaque) Exception!*TransformState {
            if (@hasDecl(TransformState, "wrapWith")) {
                if (context) |carried| return TransformState.wrapWith(located, ts_scratch, carried);
            }
            return TransformState.wrap(located, ts_scratch);
        }
    };
}

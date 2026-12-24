const std = @import("std");

pub const SpanGuardAllocator = struct {
    backing: std.mem.Allocator,
    span: []const u8,

    fn isSpan(self: *SpanGuardAllocator, memory: []const u8) bool {
        return memory.ptr == self.span.ptr and memory.len == self.span.len;
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *SpanGuardAllocator = @ptrCast(@alignCast(ctx));
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *SpanGuardAllocator = @ptrCast(@alignCast(ctx));
        if (self.isSpan(memory)) return false;
        return self.backing.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *SpanGuardAllocator = @ptrCast(@alignCast(ctx));
        if (self.isSpan(memory)) return null;
        return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *SpanGuardAllocator = @ptrCast(@alignCast(ctx));
        if (self.isSpan(memory)) return;
        self.backing.rawFree(memory, alignment, ret_addr);
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    pub fn allocator(self: *SpanGuardAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

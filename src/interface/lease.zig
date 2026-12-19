const std = @import("std");

const span_module = @import("span.zig");

const ConstSpan = span_module.ConstSpan;
const Exception = span_module.Exception;
const Span = span_module.Span;

pub const Lease = struct {
    token: u64,
};

pub const Registry = struct {
    pub const Slot = struct {
        span: Span,
        token: u64,
        live: bool,
    };

    slots: []Slot,
    used: usize = 0,
    next_token: u64 = 1,

    pub fn init(storage: []Slot) Registry {
        @memset(std.mem.sliceAsBytes(storage), 0);
        return .{ .slots = storage };
    }

    pub fn lease(self: *Registry, memory: Span) Exception!Lease {
        if (memory.len == 0) return error.CallException;
        for (self.slots[0..self.used]) |slot| {
            if (!slot.live) continue;
            if (span_module.hasOverlap(@intFromPtr(memory.ptr), memory.len, @intFromPtr(slot.span.ptr), slot.span.len)) return error.CallException;
        }
        var index: usize = 0;
        while (index < self.used) : (index += 1) {
            if (!self.slots[index].live) break;
        }
        if (index == self.used) {
            if (self.used == self.slots.len) return error.ResourceException;
            self.used += 1;
        }
        var token = self.next_token;
        self.next_token +%= 1;
        while (self.findSlotIndex(.{ .token = token }) != null) {
            token = self.next_token;
            self.next_token +%= 1;
        }
        self.slots[index] = .{ .span = memory, .token = token, .live = true };
        return .{ .token = token };
    }

    pub fn revoke(self: *Registry, leased: Lease) void {
        if (self.findSlotIndex(leased)) |index| self.slots[index].live = false;
    }

    pub fn span(self: *const Registry, leased: Lease, offset: usize, length: usize) Span {
        const slot = self.slots[self.findSlotIndex(leased) orelse span_module.trap(.lease_violation, "lease token is unknown.")];
        if (!slot.live) span_module.trap(.lease_violation, "lease was revoked.");
        return slot.span.sub(offset, length);
    }

    pub fn constSpan(self: *const Registry, leased: Lease, offset: usize, length: usize) ConstSpan {
        return self.span(leased, offset, length).asConst();
    }

    fn findSlotIndex(self: *const Registry, leased: Lease) ?usize {
        for (self.slots[0..self.used], 0..) |slot, index| {
            if (slot.token == leased.token) return index;
        }
        return null;
    }
};

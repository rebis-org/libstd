const std = @import("std");

pub fn update(offset: u32, held: *[3]u32) void {
    held[2] = held[1];
    held[1] = held[0];
    held[0] = offset;
}

pub fn apply(value: u32, literal_length: u32, held: *[3]u32) u32 {
    if (value > 3) {
        const offset = value - 3;
        update(offset, held);
        return offset;
    }
    if (literal_length == 0) {
        if (value == 3) {
            const offset = held[0] - 1;
            update(offset, held);
            return offset;
        }
        return resolveRepeat(value, held);
    }
    return resolveRepeat(value - 1, held);
}

fn resolveRepeat(index: u32, held: *[3]u32) u32 {
    if (index == 1) std.mem.swap(u32, &held[0], &held[1]);
    if (index == 2) {
        std.mem.swap(u32, &held[0], &held[2]);
        std.mem.swap(u32, &held[1], &held[2]);
    }
    return held[0];
}

pub fn resolve(offset: u32, literal_length: u32, held: *[3]u32) u32 {
    const no_literals = literal_length == 0;
    const value: u32 = if (!no_literals and offset == held[0])
        1
    else if (offset == held[1])
        @as(u32, 2) - @intFromBool(no_literals)
    else if (offset == held[2])
        @as(u32, 3) - @intFromBool(no_literals)
    else if (no_literals and offset == held[0] -% 1)
        3
    else
        offset + 3;
    switch (value) {
        1 => {
            if (no_literals) std.mem.swap(u32, &held[0], &held[1]);
        },
        2 => {
            if (no_literals) {
                std.mem.swap(u32, &held[0], &held[2]);
                std.mem.swap(u32, &held[1], &held[2]);
            } else std.mem.swap(u32, &held[0], &held[1]);
        },
        3 => {
            if (no_literals) {
                update(offset, held);
            } else {
                std.mem.swap(u32, &held[0], &held[2]);
                std.mem.swap(u32, &held[1], &held[2]);
            }
        },
        else => update(offset, held),
    }
    return value;
}

const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;

const alignment_slack = @alignOf(u32) - 1;

pub const Decode = struct {
    bwt: []u8,
    fwd: []u32,
};

pub const Encode = struct {
    text: []u16,
    sa: []u32,
    types: []u8,
    pname: []u32,
    hist: []u32,
    bptr: []u32,
    last: []u8,
    mtfv: []u16,
};

fn Carved(comptime Arena: type, comptime T: type) type {
    return if (Arena == *io.Workspace) T else void;
}

fn markUsed(values: anytype) void {
    inline for (values) |value| _ = value;
}

pub fn carveRle(arena: anytype, max_block: u32) Exception!Carved(@TypeOf(arena), []u8) {
    const buffer = try arena.take(u8, spec.rleCapacity(max_block));
    if (comptime @TypeOf(arena) == *io.Workspace) {
        return buffer;
    } else {
        markUsed(.{buffer});
        return;
    }
}

pub fn carveDecode(arena: anytype, max_block: u32) Exception!Carved(@TypeOf(arena), Decode) {
    const bwt = try arena.take(u8, max_block);
    const fwd = try arena.take(u32, max_block);
    if (comptime @TypeOf(arena) == *io.Workspace) {
        return .{ .bwt = bwt, .fwd = fwd };
    } else {
        markUsed(.{ bwt, fwd });
        return;
    }
}

pub fn carveEncode(arena: anytype, block: usize) Exception!Carved(@TypeOf(arena), Encode) {
    const doubled = 2 * block + 1;
    const text = try arena.take(u16, doubled);
    const sa = try arena.take(u32, doubled);
    const types = try arena.take(u8, 2 * doubled);
    const pname = try arena.take(u32, doubled / 2 + 1);
    const bucket = @max(doubled / 2 + 2, spec.max_alpha_size);
    const hist = try arena.take(u32, bucket);
    const bptr = try arena.take(u32, bucket);
    const last = try arena.take(u8, block);
    const mtfv = try arena.take(u16, block + 1);
    if (comptime @TypeOf(arena) == *io.Workspace) {
        return .{
            .text = text,
            .sa = sa,
            .types = types,
            .pname = pname,
            .hist = hist,
            .bptr = bptr,
            .last = last,
            .mtfv = mtfv,
        };
    } else {
        markUsed(.{ text, sa, types, pname, hist, bptr, last, mtfv });
        return;
    }
}

pub fn decodeSize(max_block: u32) usize {
    var plan = io.WorkspacePlan.init(null);
    carveDecode(&plan, max_block) catch return 0;
    return plan.required() + alignment_slack;
}

pub fn encodeSize(max_block: u32) usize {
    var plan = io.WorkspacePlan.init(null);
    carveRle(&plan, max_block) catch return 0;
    carveEncode(&plan, max_block) catch return 0;
    return plan.required() + alignment_slack;
}

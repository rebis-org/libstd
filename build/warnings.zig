const std = @import("std");

pub const c = [_][]const u8{
    "-Wall",
    "-Wextra",
    "-Wpedantic",
    "-Wconversion",
    "-Wsign-conversion",
    "-Wshadow",
    "-Wstrict-prototypes",
    "-Wmissing-prototypes",
    "-Wcast-qual",
    "-Wcast-align",
    "-Wundef",
    "-Wwrite-strings",
    "-Wswitch-enum",
    "-Wimplicit-fallthrough",
    "-Wformat=2",
    "-Wnull-dereference",
    "-Wdouble-promotion",
    "-Wfloat-equal",
    "-Wbad-function-cast",
    "-Wredundant-decls",
    "-Wvla",
    "-Wpointer-arith",
};

const c_only = [_][]const u8{ "-Wstrict-prototypes", "-Wmissing-prototypes", "-Wwrite-strings", "-Wbad-function-cast" };

pub const cxx = blk: {
    var kept: [c.len][]const u8 = undefined;
    var n: usize = 0;
    outer: for (c) |flag| {
        for (c_only) |skip| {
            if (std.mem.eql(u8, flag, skip)) continue :outer;
        }
        kept[n] = flag;
        n += 1;
    }
    break :blk kept[0..n].*;
};

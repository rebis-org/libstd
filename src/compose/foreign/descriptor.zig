const std = @import("std");

pub const Availability = struct {
    available: bool,
    reason: []const u8 = "",
};

pub const Parameter = struct {
    name: []const u8,
    type_name: []const u8,
};

pub const Function = struct {
    id: u32,
    name: []const u8,
    return_type: []const u8,
    parameters: []const Parameter,
    variadic: bool = false,
    availability: Availability,
};

pub const Field = struct {
    name: []const u8,
    type_name: []const u8,
    offset: u32,
    size: u32,
    bit_offset: u8 = 0,
    bit_width: u8 = 0,
};

pub const Layout = struct {
    id: u32,
    name: []const u8,
    size: u32,
    alignment: u32,
    fields: []const Field,
    availability: Availability,
};

pub const EnumMember = struct {
    name: []const u8,
    value: i64,
};

pub const Enumeration = struct {
    id: u32,
    name: []const u8,
    members: []const EnumMember,
};

pub const Constant = struct {
    id: u32,
    name: []const u8,
    value: i64,
};

pub const UnsupportedKind = enum { function, layout, enumeration, constant, declaration, capability };

pub const Unsupported = struct {
    kind: UnsupportedKind,
    name: []const u8,
    reason: []const u8,
};

pub const Sections = struct {
    summary: []const u8 = "",
    functions: []const u8 = "",
    layouts: []const u8 = "",
    enumerations: []const u8 = "",
    constants: []const u8 = "",
    unsupported: []const u8 = "",
};

pub const Library = struct {
    id: u32,
    name: []const u8,
    provider: []const u8,
    target: []const u8,
    source: []const u8,
    revision: []const u8,
    functions: []const Function = &.{},
    layouts: []const Layout = &.{},
    enumerations: []const Enumeration = &.{},
    constants: []const Constant = &.{},
    unsupported: []const Unsupported = &.{},
    sections: Sections = .{},
};

pub const Table = struct {
    libraries: []const Library = &.{},
};

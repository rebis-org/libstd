const std = @import("std");

const kernel_catalog = @import("../kernel/catalog.zig");
const abi = @import("../kernel/envelope.zig");
const node_graph = @import("../kernel/node.zig");
const kernel_resource = @import("../kernel/resource.zig");
const vocabulary = @import("../kernel/vocabulary.zig");

const Node = abi.Node;
const Exception = vocabulary.Exception;

pub fn node(request: ?*Node, comptime component: []const u8, comptime name: []const u8) ?*Node {
    const param = comptime kernel_catalog.parameter(component, name);
    return node_graph.findSelector(request, param.family, param.ordinal);
}

pub fn cast(request: ?*Node, comptime component: []const u8, comptime name: []const u8, comptime T: type) Exception!?T {
    const present = node(request, component, name) orelse return null;
    return std.math.cast(T, present.value_low) orelse error.CallException;
}

pub fn boolean(request: ?*Node, comptime component: []const u8, comptime name: []const u8) bool {
    const present = node(request, component, name) orelse return false;
    return present.value_low != 0;
}

pub fn bytes(request: ?*Node, comptime component: []const u8, comptime name: []const u8) Exception!?[]const u8 {
    const present = node(request, component, name) orelse return null;
    return try kernel_resource.checkedConstBytes(present.bytes, present.byte_length);
}

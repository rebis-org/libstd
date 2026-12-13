const std = @import("std");

pub const Id = extern struct {
    low: u64 align(8),
    high: u64 align(8),

    pub fn eql(self: Id, other: Id) bool {
        return self.low == other.low and self.high == other.high;
    }

    pub fn isZero(self: Id) bool {
        return self.low == 0 and self.high == 0;
    }

    pub fn lessThan(self: Id, other: Id) bool {
        return self.high < other.high or (self.high == other.high and self.low < other.low);
    }
};

pub const Provider = enum(u32) { onprem, offprem, vendor, system };

pub const provider = struct {
    pub const onprem: u32 = @backingInt(Provider.onprem);
    pub const offprem: u32 = @backingInt(Provider.offprem);
    pub const vendor: u32 = @backingInt(Provider.vendor);
    pub const system: u32 = @backingInt(Provider.system);
    pub const count: u32 = @typeInfo(Provider).@"enum".field_values.len;
};

const StatusTag = enum(u32) {
    ok,
    invalid_call,
    unsupported,
    insufficient_capacity,
    invalid_data,
    integrity_failure,
    io_failure,
    resource_limit,
    internal_failure,
    cancelled,
};

const StatusRow = struct { tag: StatusTag, name: []const u8 };

const status_rows = [_]StatusRow{
    .{ .tag = .ok, .name = "OK" },
    .{ .tag = .invalid_call, .name = "INVALID_CALL" },
    .{ .tag = .unsupported, .name = "UNSUPPORTED" },
    .{ .tag = .insufficient_capacity, .name = "INSUFFICIENT_CAPACITY" },
    .{ .tag = .invalid_data, .name = "INVALID_DATA" },
    .{ .tag = .integrity_failure, .name = "INTEGRITY_FAILURE" },
    .{ .tag = .io_failure, .name = "IO_FAILURE" },
    .{ .tag = .resource_limit, .name = "RESOURCE_LIMIT" },
    .{ .tag = .internal_failure, .name = "INTERNAL_FAILURE" },
    .{ .tag = .cancelled, .name = "CANCELLED" },
};

pub const Status = struct {
    pub const ok: u32 = @backingInt(StatusTag.ok);
    pub const invalid_call: u32 = @backingInt(StatusTag.invalid_call);
    pub const unsupported: u32 = @backingInt(StatusTag.unsupported);
    pub const insufficient_capacity: u32 = @backingInt(StatusTag.insufficient_capacity);
    pub const invalid_data: u32 = @backingInt(StatusTag.invalid_data);
    pub const integrity_failure: u32 = @backingInt(StatusTag.integrity_failure);
    pub const io_failure: u32 = @backingInt(StatusTag.io_failure);
    pub const resource_limit: u32 = @backingInt(StatusTag.resource_limit);
    pub const internal_failure: u32 = @backingInt(StatusTag.internal_failure);
    pub const cancelled: u32 = @backingInt(StatusTag.cancelled);

    pub const Definition = struct { name: []const u8, value: u32 };

    pub const definitions = blk: {
        var rows: [status_rows.len]Definition = undefined;
        for (status_rows, 0..) |row, index| {
            rows[index] = .{ .name = row.name, .value = @backingInt(row.tag) };
        }
        break :blk rows;
    };

    pub fn isOk(value: u32) bool {
        return value == ok;
    }
};

pub const node_flag_optional: u32 = 1;
pub const node_flag_callback_resource: u32 = 2;

const node_known_flags = node_flag_optional | node_flag_callback_resource;

fn isValidFrame(structure_size: u32, expected: usize, flags: u32, known_flags: u32, reserved: []const u64) bool {
    return structure_size >= expected and flags & ~known_flags == 0 and std.mem.allEqual(u64, reserved, 0);
}

pub const Node = extern struct {
    structure_size: u32,
    flags: u32,
    id: Id,
    value_low: u64,
    value_high: u64,
    bytes: ?[*]u8,
    byte_capacity: u64,
    byte_length: u64,
    child: ?*Node,
    next: ?*Node,
    reserved: [2]u64,

    pub fn init() Node {
        var self = std.mem.zeroes(Node);
        self.structure_size = @sizeOf(Node);
        return self;
    }

    pub fn initWith(id: Id) Node {
        var self = init();
        self.id = id;
        return self;
    }

    pub fn isValid(self: *const Node) bool {
        return isValidFrame(self.structure_size, @sizeOf(Node), self.flags, node_known_flags, &self.reserved);
    }
};

pub const Callback = *const fn (call: *Call) callconv(.c) u32;

pub const Call = extern struct {
    structure_size: u32,
    flags: u32,
    operation: Id,
    request: ?*Node,
    response: ?*Node,
    diagnostic: ?*Node,
    workspace: ?[*]u8,
    workspace_capacity: u64,
    callback: ?Callback,
    callback_context: ?*anyopaque,
    reserved: [4]u64,

    pub fn init() Call {
        var self = std.mem.zeroes(Call);
        self.structure_size = @sizeOf(Call);
        return self;
    }

    pub fn isValid(self: *const Call) bool {
        return isValidFrame(self.structure_size, @sizeOf(Call), self.flags, 0, &self.reserved);
    }
};

comptime {
    if (@sizeOf(Id) != 16 or @alignOf(Id) != 8) @compileError("stdk_id layout drifted: the ABI fixes 16 bytes at 8-byte alignment.");
    if (@offsetOf(Call, "operation") != 8) @compileError("stdk_call layout drifted: the ABI fixes the operation id at offset 8.");
    if (@offsetOf(Node, "id") != 8) @compileError("stdk_node layout drifted: the ABI fixes the id at offset 8.");
}

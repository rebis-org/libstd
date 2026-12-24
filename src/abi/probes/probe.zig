const std = @import("std");

const template = @import("../template.zig");
const types = @import("../types.zig");

pub const section: []const u8 = render();

const Key = struct { record: []const u8, field: []const u8 };

const text_fields = [_]Key{
    .{ .record = "stdk_fault", .field = "detail" },
    .{ .record = "stdk_metadata", .field = "name" },
    .{ .record = "stdk_metadata", .field = "link" },
};

fn render() []const u8 {
    comptime {
        @setEvalBranchQuota(1_000_000);
        for (text_fields) |key| {
            const T = recordOf(key.record);
            if (!@hasField(T, key.field)) @compileError("the probe text override names no field: " ++ key.record ++ "." ++ key.field);
            const inner = switch (@typeInfo(@FieldType(T, key.field))) {
                .optional => |optional| optional.child,
                else => @FieldType(T, key.field),
            };
            const child = switch (@typeInfo(inner)) {
                .pointer => |pointer| pointer.child,
                else => @compileError("the probe text override names a field that is not a byte pointer: " ++ key.record ++ "." ++ key.field),
            };
            if (child != u8) @compileError("the probe text override names a field that is not a byte pointer: " ++ key.record ++ "." ++ key.field);
        }
        var body: []const u8 = "";
        for (types.public_types) |entry| {
            body = body ++ std.fmt.comptimePrint("\t{s} probe_{s} = STDK_PROBE_EMPTY;\n", .{ entry.c_name, entry.c_name });
            const info = @typeInfo(entry.T).@"struct";
            for (info.field_names, info.field_types) |field_name, field_type| {
                body = body ++ std.fmt.comptimePrint("\t{{ {s} = &probe_{s}.{s}; (void)ref; }}\n", .{
                    spell(field_type, "*ref", .{ .record = entry.c_name, .field = field_name }),
                    entry.c_name,
                    field_name,
                });
            }
        }
        return template.substitute(@embedFile("probe.in"), &.{
            .{ .marker = "@STDK_ABI_PROBE_FIELDS@", .value = body },
        });
    }
}

fn recordOf(comptime c_name: []const u8) type {
    for (types.public_types) |entry| {
        if (std.mem.eql(u8, entry.c_name, c_name)) return entry.T;
    }
    @compileError("the probe names no public record: " ++ c_name);
}

fn spell(comptime T: type, comptime name: []const u8, comptime key: Key) []const u8 {
    return switch (@typeInfo(T)) {
        .optional => |optional| switch (@typeInfo(optional.child)) {
            .pointer => spell(optional.child, name, key),
            else => @compileError("the probe cannot spell an optional " ++ @typeName(optional.child)),
        },
        .pointer => |pointer| blk: {
            if (pointer.size == .slice or pointer.size == .c) @compileError("the probe cannot spell a " ++ @tagName(pointer.size) ++ " pointer");
            switch (@typeInfo(pointer.child)) {
                .@"fn" => |function| {
                    if (function.is_generic or function.attrs.varargs) @compileError("the probe cannot spell a generic or variadic function pointer");
                    var parameters: []const u8 = "";
                    for (function.param_types, 0..) |parameter, index| {
                        if (index != 0) parameters = parameters ++ ", ";
                        parameters = parameters ++ spell(parameter orelse @compileError("the probe cannot spell an inferred parameter"), "", key);
                    }
                    break :blk spell(function.return_type.?, "", key) ++ " (*" ++ name ++ ")(" ++ parameters ++ ")";
                },
                else => {
                    const bare = if (pointer.child == anyopaque) "void" else baseName(pointer.child, key);
                    const qualified = if (pointer.attrs.@"const") "const " ++ bare else bare;
                    break :blk if (name.len == 0) qualified ++ " *" else qualified ++ " *" ++ name;
                },
            }
        },
        .array => |array| blk: {
            if (array.child != u8) @compileError("the probe cannot spell an array of " ++ @typeName(array.child));
            if (name.len == 0) @compileError("the probe cannot spell an unnamed array");
            break :blk "char (" ++ name ++ ")[" ++ std.fmt.comptimePrint("{d}", .{array.len}) ++ "]";
        },
        else => baseName(T, key) ++ (if (name.len == 0) "" else " " ++ name),
    };
}

fn baseName(comptime T: type, comptime key: Key) []const u8 {
    for (types.public_types) |entry| {
        if (entry.T == T) return entry.c_name;
    }
    if (T == void or T == anyopaque) return "void";
    if (T == u8) {
        for (text_fields) |text| {
            if (std.mem.eql(u8, text.record, key.record) and std.mem.eql(u8, text.field, key.field)) return "char";
        }
        return "uint8_t";
    }
    if (T == u32) return "uint32_t";
    if (T == u64) return "uint64_t";
    if (T == i64) return "int64_t";
    @compileError("the probe cannot spell " ++ @typeName(T));
}

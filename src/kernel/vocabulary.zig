const std = @import("std");

const contract = @import("interface").contract;

const exception = @import("../common/primitive/exception.zig");
const envelope = @import("envelope.zig");

pub const CommitMode = contract.CommitMode;
pub const SizingMode = contract.SizingMode;
pub const Exception = exception.Exception;
const Id = envelope.Id;
pub const eql = Id.eql;
pub const isZero = Id.isZero;
const Status = envelope.Status;

pub const DescriptorKind = enum(u32) {
    command,
    parameter,
    profile,
    resource,
    diagnostic,
};

pub const Representation = enum(u32) {
    none,
    scalar_words,
    bytes,
    node_chain,
};

pub const Cardinality = enum(u8) { singleton, repeated };

pub const Direction = enum(u32) {
    none,
    in,
    out,
    in_out,
};

pub const ResourceCapability = enum(u32) {
    none,
    read,
    write,
    size,
    replay,
    seek,
    range,
};

pub const parameter_family_protocol: u16 = 0;

pub const protocol_parameter_max: u32 = protocol_parameter.provider;

pub const protocol_parameter = struct {
    pub const workspace_hint: u32 = 1;
    pub const resource_limit: u32 = 2;
    pub const resource_capabilities: u32 = 3;
    pub const sizing_mode: u32 = 4;
    pub const commit_mode: u32 = 5;
    pub const provider: u32 = 6;
    pub const provider_onprem: u32 = envelope.provider.onprem;
    pub const provider_offprem: u32 = envelope.provider.offprem;
    pub const provider_vendor: u32 = envelope.provider.vendor;
    pub const provider_system: u32 = envelope.provider.system;
};

pub const command_mask_query: u32 = 1 << 0;
pub const command_mask_read: u32 = 1 << 1;
pub const command_mask_write: u32 = 1 << 2;
pub const resource_capability_bit_read: u32 = 1 << 0;
pub const resource_capability_bit_write: u32 = 1 << 1;
pub const resource_capability_bit_size: u32 = 1 << 2;
pub const resource_capability_bit_replay: u32 = 1 << 3;
pub const resource_capability_bit_seek: u32 = 1 << 4;
pub const resource_capability_bit_range: u32 = 1 << 5;
pub const parameter_rep_shift: u6 = 0;
pub const parameter_card_shift: u6 = 2;
pub const parameter_dir_shift: u6 = 4;
pub const parameter_attr_reserved_mask: u8 = 0xC0;
pub const parameter_flag_command_mask: u8 = 0x07;
pub const parameter_flag_reserved_mask: u8 = 0xF8;

pub const Selector = struct {
    family: u16,
    ordinal: u32,
    attributes: u8,
    flags: u8,
};

pub fn selectorOf(selector_bits: u64) Selector {
    return .{
        .family = @truncate(selector_bits >> 48),
        .ordinal = @truncate(selector_bits >> 16),
        .attributes = @truncate(selector_bits >> 8),
        .flags = @truncate(selector_bits),
    };
}

pub fn isSelectorValid(selector_value: Selector) bool {
    if (selector_value.attributes & parameter_attr_reserved_mask != 0) return false;
    if (selector_value.flags & parameter_flag_reserved_mask != 0) return false;
    return fieldOf(selector_value.attributes, parameter_card_shift) <= 1;
}

fn fieldOf(attributes: u8, comptime shift: u6) u2 {
    return @truncate(attributes >> shift);
}

fn attributeOf(selector_value: Selector, comptime shift: u6, comptime T: type) T {
    return @fromBackingInt(@intCast(fieldOf(selector_value.attributes, shift)));
}

pub fn representationOf(selector_value: Selector) Representation {
    return attributeOf(selector_value, parameter_rep_shift, Representation);
}

pub fn cardinalityOf(selector_value: Selector) Cardinality {
    return attributeOf(selector_value, parameter_card_shift, Cardinality);
}

pub fn directionOf(selector_value: Selector) Direction {
    return attributeOf(selector_value, parameter_dir_shift, Direction);
}

pub fn commandMaskForId(id: Id) u32 {
    if (id.eql(ids.query)) return command_mask_query;
    if (id.eql(ids.read)) return command_mask_read;
    if (id.eql(ids.write)) return command_mask_write;
    return 0;
}

pub const ErrorMap = struct {
    exception: Exception,
    status: u32,
    diagnostic: Id,
};

pub const error_map = [_]ErrorMap{
    .{ .exception = error.CallException, .status = Status.invalid_call, .diagnostic = ids.invalid_call },
    .{ .exception = error.UnsupportedException, .status = Status.unsupported, .diagnostic = ids.unsupported },
    .{ .exception = error.InternalException, .status = Status.internal_failure, .diagnostic = ids.internal_failure },
    .{ .exception = error.ResourceException, .status = Status.resource_limit, .diagnostic = ids.diagnostic_resource_limit },
    .{ .exception = error.CapacityException, .status = Status.insufficient_capacity, .diagnostic = ids.insufficient_capacity },
    .{ .exception = error.DataException, .status = Status.invalid_data, .diagnostic = ids.invalid_data },
    .{ .exception = error.IntegrityException, .status = Status.integrity_failure, .diagnostic = ids.integrity_failure },
    .{ .exception = error.IoException, .status = Status.io_failure, .diagnostic = ids.io_failure },
};

comptime {
    for (@typeInfo(Exception).error_set.error_names.?) |name| {
        var covered = false;
        for (error_map) |entry| {
            if (std.mem.eql(u8, @errorName(entry.exception), name)) covered = true;
        }
        if (!covered) @compileError("the error map has no row for " ++ name ++ ".");
    }
    for (error_map, 0..) |entry, index| {
        for (error_map[index + 1 ..]) |other| {
            if (entry.exception == other.exception) @compileError("the error map has duplicate rows.");
        }
    }
}

const fallback_error = for (&error_map) |*entry| {
    if (entry.status == Status.internal_failure) break entry;
} else @compileError("the error map has no internal-failure row.");

pub fn failureOf(failure: Exception) *const ErrorMap {
    inline for (&error_map) |*entry| if (failure == entry.exception) return entry;
    return fallback_error;
}

pub fn statusFor(failure: Exception) u32 {
    return failureOf(failure).status;
}

pub fn diagnosticFor(failure: Exception) Id {
    return failureOf(failure).diagnostic;
}

pub fn releasedId(comptime low_suffix: u16) Id {
    const category: u64 = low_suffix >> 8;
    const ordinal: u64 = low_suffix & 0xff;
    return .{
        .low = 0x6e6b_82f0_8d91_0000 | category << 8 | ordinal,
        .high = 0xa7a3_5105_3d6d_0000 | category << 12 | ordinal,
    };
}

pub const ids = struct {
    pub const query = releasedId(0x0101);
    pub const read = releasedId(0x0102);
    pub const write = releasedId(0x0103);
    pub const diagnostic_required_capacity = releasedId(0x0200);
    pub const diagnostic_available_capacity = releasedId(0x0201);
    pub const diagnostic_downstream_status = releasedId(0x0202);
    pub const diagnostic_subject = releasedId(0x0203);
    pub const source = releasedId(0x0210);
    pub const sink = releasedId(0x0211);
    pub const profile = releasedId(0x0212);
    pub const target_command = releasedId(0x0218);
    pub const size_bound = releasedId(0x0219);
    pub const parameter = releasedId(0x0240);
    pub const crypto_profile = releasedId(0x0236);
    pub const resource_read = releasedId(0x0301);
    pub const resource_write = releasedId(0x0302);
    pub const resource_size = releasedId(0x0303);
    pub const resource_replay = releasedId(0x0304);
    pub const resource_seek = releasedId(0x0305);
    pub const resource_range = releasedId(0x0306);
    pub const test_echo = releasedId(0x0401);
    pub const test_read = releasedId(0x0402);
    pub const crypto = releasedId(0x0410);
    pub const callback_size = releasedId(0x0a01);
    pub const callback_read = releasedId(0x0a02);
    pub const callback_write = releasedId(0x0a03);
    pub const callback_rewind = releasedId(0x0a04);
    pub const callback_seek = releasedId(0x0a05);
    pub const invalid_call = releasedId(0x0501);
    pub const unsupported = releasedId(0x0502);
    pub const internal_failure = releasedId(0x0503);
    pub const diagnostic_resource_limit = releasedId(0x0504);
    pub const insufficient_capacity = releasedId(0x0505);
    pub const invalid_data = releasedId(0x0506);
    pub const integrity_failure = releasedId(0x0507);
    pub const io_failure = releasedId(0x0508);
    pub const crypto_wrong_password = releasedId(0x0509);
    pub const crypto_kdf_limit = releasedId(0x050a);
    pub const crypto_password_lifetime = releasedId(0x050b);
    pub const crypto_unsupported_algorithm = releasedId(0x050c);
    pub const workspace_required_capacity = releasedId(0x050d);
    pub const workspace_available_capacity = releasedId(0x050e);
};

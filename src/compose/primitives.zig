const std = @import("std");

const generated_components = @import("components");

const checksum = @import("../common/primitive/checksum.zig");
const crypto = @import("../common/primitive/crypto.zig");
const abi = @import("../kernel/envelope.zig");
const kernel_resource = @import("../kernel/resource.zig");
const vocabulary = @import("../kernel/vocabulary.zig");
const invocation_mod = @import("invocation.zig");
const plan_mod = @import("plan.zig");
const resource = @import("resource.zig");
const selectors = @import("selectors.zig");

const Resource = kernel_resource.Resource;
const Exception = vocabulary.Exception;

fn feedHasher(source: *Resource, hasher: anytype, limit: u64) Exception!void {
    var buffer: [4096]u8 = undefined;
    var total: u64 = 0;
    while (true) {
        const bytes_read = try source.read(&buffer);
        if (bytes_read == 0) break;
        total = std.math.add(u64, total, bytes_read) catch return error.ResourceException;
        if (total > limit) return error.ResourceException;
        hasher.update(buffer[0..bytes_read]);
    }
}

fn publishDigest(invocation: *invocation_mod.Invocation, sink: *Resource, bytes: []const u8) Exception!void {
    try resource.requireSink(sink, invocation.call, bytes.len);
    try resource.commitBytesToSink(sink, invocation.call, bytes);
    invocation.response.byte_length = bytes.len;
}

fn requireWriteDirection(plan: *const plan_mod.ExecutionPlan) Exception!void {
    if (plan.command_mask != vocabulary.command_mask_write) return error.UnsupportedException;
}

fn valueDigest(comptime Facade: type, comptime Value: type, invocation: *invocation_mod.Invocation, args: anytype) Exception!void {
    const plan = &invocation.plan;
    try requireWriteDirection(plan);
    const sink = invocation.sink orelse {
        invocation.response.byte_length = @sizeOf(Value);
        return;
    };
    var hasher = Facade.bind(plan.provider, args);
    try feedHasher(invocation.source, &hasher, plan.limits.decoded_bytes);
    const value = hasher.final({});
    var encoded: [@sizeOf(Value)]u8 = undefined;
    std.mem.writeInt(Value, &encoded, value, .big);
    try publishDigest(invocation, sink, &encoded);
}

fn byteDigest(comptime Facade: type, comptime output_length: usize, invocation: *invocation_mod.Invocation, args: anytype) Exception!void {
    const plan = &invocation.plan;
    try requireWriteDirection(plan);
    const sink = invocation.sink orelse {
        invocation.response.byte_length = output_length;
        return;
    };
    var hasher = Facade.bind(plan.provider, args);
    try feedHasher(invocation.source, &hasher, plan.limits.decoded_bytes);
    const digest = hasher.finalResult();
    if (digest.len != output_length) return error.InternalException;
    try publishDigest(invocation, sink, &digest);
}

pub fn crc32Hook(invocation: *invocation_mod.Invocation) Exception!void {
    return valueDigest(checksum.Crc32, u32, invocation, {});
}

pub fn adler32Hook(invocation: *invocation_mod.Invocation) Exception!void {
    return valueDigest(checksum.Adler32, u32, invocation, {});
}

pub fn xxh32Hook(invocation: *invocation_mod.Invocation) Exception!void {
    const seed = try selectors.cast(invocation.call.request, "xxh32", "seed", u32) orelse 0;
    return valueDigest(checksum.XxHash32, u32, invocation, seed);
}

pub fn xxh64Hook(invocation: *invocation_mod.Invocation) Exception!void {
    const seed_node = selectors.node(invocation.call.request, "xxh64", "seed");
    const seed: u64 = if (seed_node) |node| node.value_low else 0;
    return valueDigest(checksum.XxHash64, u64, invocation, seed);
}

pub fn sha1Hook(invocation: *invocation_mod.Invocation) Exception!void {
    return byteDigest(crypto.Sha1, crypto.Sha1.digest_length, invocation, crypto.Sha1.Options{});
}

pub fn sha256Hook(invocation: *invocation_mod.Invocation) Exception!void {
    return byteDigest(crypto.Sha256, crypto.Sha256.digest_length, invocation, crypto.Sha256.Options{});
}

pub fn hmac_sha1Hook(invocation: *invocation_mod.Invocation) Exception!void {
    const key = (try selectors.bytes(invocation.call.request, "hmac_sha1", "key")) orelse return error.CallException;
    return byteDigest(crypto.HmacSha1, crypto.hmac_sha1_length, invocation, key);
}

pub fn hmac_sha256Hook(invocation: *invocation_mod.Invocation) Exception!void {
    const key = (try selectors.bytes(invocation.call.request, "hmac_sha256", "key")) orelse return error.CallException;
    return byteDigest(crypto.HmacSha256, crypto.hmac_sha256_length, invocation, key);
}

const max_derived_length: usize = 4096;

pub fn pbkdf2Hook(invocation: *invocation_mod.Invocation) Exception!void {
    const plan = &invocation.plan;
    try requireWriteDirection(plan);
    const salt = (try selectors.bytes(invocation.call.request, "pbkdf2", "salt")) orelse return error.CallException;
    const rounds = (try selectors.cast(invocation.call.request, "pbkdf2", "rounds", u32)) orelse return error.CallException;
    const dk_len = (try selectors.cast(invocation.call.request, "pbkdf2", "dk_len", u32)) orelse return error.CallException;
    if (rounds == 0 or dk_len == 0) return error.CallException;
    if (dk_len > max_derived_length) return error.ResourceException;
    const sink = invocation.sink orelse {
        invocation.response.byte_length = dk_len;
        return;
    };
    var workspace = try kernel_resource.Workspace.initTracked(invocation.call.workspace, invocation.call.workspace_capacity, &plan.workspace_required);
    const password = try resource.materializeSource(.replay, invocation.source, &workspace, plan.limits.decoded_bytes);
    try resource.requireSink(sink, invocation.call, dk_len);
    var derived: [max_derived_length]u8 = undefined;
    try crypto.pbkdf2HmacSha1(plan.provider, derived[0..dk_len], password, salt, rounds);
    try resource.commitBytesToSink(sink, invocation.call, derived[0..dk_len]);
    invocation.response.byte_length = dk_len;
}

pub fn hookFor(tag: generated_components.ProfileTag) ?*const fn (*invocation_mod.Invocation) Exception!void {
    return switch (tag) {
        .crc32 => crc32Hook,
        .adler32 => adler32Hook,
        .xxh32 => xxh32Hook,
        .xxh64 => xxh64Hook,
        .sha1 => sha1Hook,
        .sha256 => sha256Hook,
        .hmac_sha1 => hmac_sha1Hook,
        .hmac_sha256 => hmac_sha256Hook,
        .pbkdf2 => pbkdf2Hook,
        .aes => aesHook,
        else => null,
    };
}

pub fn aesHook(invocation: *invocation_mod.Invocation) Exception!void {
    const plan = &invocation.plan;
    const key = (try selectors.bytes(invocation.call.request, "aes", "key")) orelse return error.CallException;
    if (key.len != 16 and key.len != 32) return error.CallException;
    const decrypting = plan.command_mask == vocabulary.command_mask_read;
    const limit = if (decrypting) plan.limits.encoded_bytes else plan.limits.decoded_bytes;
    const sink = invocation.sink orelse {
        invocation.response.byte_length = try resource.measureSource(invocation.source, limit);
        return;
    };
    var workspace = try kernel_resource.Workspace.initTracked(invocation.call.workspace, invocation.call.workspace_capacity, &plan.workspace_required);
    const input = try resource.materializeSource(.replay, invocation.source, &workspace, limit);
    if (input.len % crypto.block_length != 0) return error.CallException;
    try resource.checkSourceSinkOverlap(invocation.source, sink);
    try resource.requireSink(sink, invocation.call, input.len);
    var offset: usize = 0;
    while (offset < input.len) : (offset += crypto.block_length) {
        const block = input[offset..][0..crypto.block_length].*;
        const transformed = if (decrypting)
            try crypto.aesDecryptBlock(plan.provider, key, block)
        else
            try crypto.aesEncryptBlock(plan.provider, key, block);
        try resource.commitBytesToSink(sink, invocation.call, &transformed);
    }
    invocation.response.byte_length = input.len;
}

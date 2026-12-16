const std = @import("std");

const kernels = @import("../../../common/kernels.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;

const min_match = 4;
const match_finder_guard = 12;
const last_literals = 5;
const min_length = match_finder_guard + 1;
const lit_len_mask = 15;
const match_len_mask = 15;
const skip_trigger = 6;
const distance_max: u32 = 65535;
const hash_log = 12;
const hash_size = 1 << hash_log;
const hash_prime: u32 = 2654435761;
const hc_hash_log = 16;
const hc_hash_size = 1 << hc_hash_log;
const hc_mask = hc_hash_size - 1;

pub fn encodeWorkspaceSize() usize {
    return (hash_size + 2 * hc_hash_size) * @sizeOf(u32) + spec.blockCompressBound(spec.block_size_max) + @alignOf(u32) - 1;
}

pub const Workspace = struct {
    hash_table: []u32,
    hc_head: []u32,
    hc_chain: []u32,
    block_buffer: []u8,
};

pub fn workspace(scratch: []u8) Workspace {
    std.debug.assert(scratch.len >= encodeWorkspaceSize());
    const base = @intFromPtr(scratch.ptr);
    const offset = std.mem.alignForward(usize, base, @alignOf(u32)) - base;
    const aligned = scratch[offset..];
    const hash_bytes = hash_size * @sizeOf(u32);
    const hc_bytes = hc_hash_size * @sizeOf(u32);
    return .{
        .hash_table = @alignCast(std.mem.bytesAsSlice(u32, aligned[0..hash_bytes])),
        .hc_head = @alignCast(std.mem.bytesAsSlice(u32, aligned[hash_bytes..][0..hc_bytes])),
        .hc_chain = @alignCast(std.mem.bytesAsSlice(u32, aligned[hash_bytes + hc_bytes ..][0..hc_bytes])),
        .block_buffer = aligned[hash_bytes + 2 * hc_bytes ..],
    };
}

fn readLengthExtension(input: []const u8, ip: *usize, initial: usize) error{DataException}!usize {
    var length = initial;
    while (true) {
        if (ip.* >= input.len) return error.DataException;
        const value = input[ip.*];
        ip.* += 1;
        length = std.math.add(usize, length, value) catch return error.DataException;
        if (value != 255) return length;
    }
}

fn writeLengthExtension(output: []u8, op: *usize, length: usize) void {
    var rest = length;
    while (rest >= 255) : (rest -= 255) {
        output[op.*] = 255;
        op.* += 1;
    }
    output[op.*] = @intCast(rest);
    op.* += 1;
}

fn hash4(value: u32) usize {
    return (value *% hash_prime) >> @intCast(32 - hash_log);
}

pub fn compressBlock(input: []const u8, output: []u8, hash_table: []u32, acceleration: u32) usize {
    @memset(hash_table, 0);
    var op: usize = 0;
    const input_len = input.len;
    if (input_len == 0) {
        output[0] = 0;
        return 1;
    }
    if (input_len < min_length) {
        op = emitLastLiterals(input, output, 0);
        return op;
    }
    var ip: usize = 1;
    var anchor: usize = 0;
    const search_stop = input_len - match_finder_guard + 1;
    const match_limit = input_len - last_literals;
    var token_pos: usize = 0;
    hash_table[hash4(std.mem.readInt(u32, input[0..4], .little))] = 1;
    var forward_hash = hash4(std.mem.readInt(u32, input[1..][0..4], .little));
    outer: while (true) {
        var match: usize = 0;
        var match_index: usize = 0;
        {
            var forward_ip = ip;
            var step: usize = 1;
            var search_match_nb = acceleration << skip_trigger;
            while (true) {
                const hash_slot = forward_hash;
                ip = forward_ip;
                forward_ip += step;
                step = search_match_nb >> skip_trigger;
                search_match_nb += 1;
                if (forward_ip > search_stop) break :outer;
                forward_hash = hash4(std.mem.readInt(u32, input[forward_ip..][0..4], .little));
                match_index = hash_table[hash_slot];
                hash_table[hash_slot] = @intCast(ip + 1);
                if (match_index == 0) continue;
                match_index -= 1;
                if (match_index >= ip) continue;
                if (match_index + distance_max < ip) continue;
                match = match_index;
                if (std.mem.readInt(u32, input[match..][0..4], .little) == std.mem.readInt(u32, input[ip..][0..4], .little)) break;
            }
        }
        while (ip > anchor and match > 0 and input[ip - 1] == input[match - 1]) {
            ip -= 1;
            match -= 1;
        }
        token_pos = op;
        op += 1;
        {
            const lit_len = ip - anchor;
            if (lit_len >= lit_len_mask) {
                output[token_pos] = lit_len_mask << 4;
                writeLengthExtension(output, &op, lit_len - lit_len_mask);
            } else {
                output[token_pos] = @as(u8, @intCast(lit_len)) << 4;
            }
            @memcpy(output[op .. op + lit_len], input[anchor .. anchor + lit_len]);
            op += lit_len;
        }
        while (true) {
            std.mem.writeInt(u16, output[op..][0..2], @intCast(ip - match), .little);
            op += 2;
            const match_len = kernels.matchLen8(input, match + min_match, ip + min_match, match_limit - ip - min_match);
            ip += match_len + min_match;
            if (match_len >= match_len_mask) {
                output[token_pos] += match_len_mask;
                writeLengthExtension(output, &op, match_len - match_len_mask);
            } else {
                output[token_pos] += @as(u8, @intCast(match_len));
            }
            anchor = ip;
            if (ip >= search_stop) break :outer;
            hash_table[hash4(std.mem.readInt(u32, input[ip - 2 ..][0..4], .little))] = @intCast(ip - 1);
            const hash_slot = hash4(std.mem.readInt(u32, input[ip..][0..4], .little));
            match_index = hash_table[hash_slot];
            hash_table[hash_slot] = @intCast(ip + 1);
            if (match_index != 0) {
                match_index -= 1;
                if (match_index < ip and match_index + distance_max >= ip and std.mem.readInt(u32, input[match_index..][0..4], .little) == std.mem.readInt(u32, input[ip..][0..4], .little)) {
                    match = match_index;
                    token_pos = op;
                    op += 1;
                    output[token_pos] = 0;
                    continue;
                }
            }
            break;
        }
    }
    return emitLastLiterals(input[anchor..], output, op);
}

pub fn compressBlockHc(input: []const u8, output: []u8, head: []u32, chain: []u32, search_depth: u32) usize {
    @memset(head, 0);
    const input_len = input.len;
    if (input_len < min_length) return emitLastLiterals(input, output, 0);
    var op: usize = 0;
    var anchor: usize = 0;
    var ip: usize = 0;
    const search_stop = input_len - match_finder_guard;
    const match_limit = input_len - last_literals;
    var attempts = search_depth;

    while (true) {
        var best = hcSearch(input, head, chain, ip, &attempts, match_limit);
        if (best.match_len == 0) {
            ip += 1;
            if (ip > search_stop) break;
            attempts = search_depth;
            continue;
        }
        if (best.match_len < match_limit - ip and ip + 1 <= search_stop) {
            var probe_attempts = search_depth;
            const probe = hcSearch(input, head, chain, ip + 1, &probe_attempts, match_limit);
            if (probe.match_len > best.match_len) {
                ip += 1;
                best = probe;
            }
        }
        op = emitSequence(input, output, op, anchor, ip, best.match_index, best.match_len);
        ip += best.match_len;
        anchor = ip;
        if (ip > search_stop) break;
        attempts = search_depth;
    }
    return emitLastLiterals(input[anchor..], output, op);
}

const HcMatch = struct { match_index: usize, match_len: usize };

fn hcSearch(input: []const u8, head: []u32, chain: []u32, ip: usize, attempts: *u32, match_limit: usize) HcMatch {
    const hash_slot = hash4(std.mem.readInt(u32, input[ip..][0..4], .little));
    var candidate = head[hash_slot];
    chain[ip & hc_mask] = candidate;
    head[hash_slot] = @intCast(ip + 1);
    const needle = std.mem.readInt(u32, input[ip..][0..4], .little);
    var best: HcMatch = .{ .match_index = 0, .match_len = 0 };
    while (candidate != 0 and attempts.* > 0) : (attempts.* -= 1) {
        const index = candidate - 1;
        candidate = chain[index & hc_mask];
        if (index + distance_max < ip) break;
        if (std.mem.readInt(u32, input[index..][0..4], .little) != needle) continue;
        const extra = kernels.matchLen8(input, index + min_match, ip + min_match, match_limit - ip - min_match);
        if (min_match + extra > best.match_len) {
            best = .{ .match_index = index, .match_len = min_match + extra };
            if (ip + best.match_len >= match_limit) break;
        }
    }
    return best;
}

fn emitSequence(input: []const u8, output: []u8, op_start: usize, anchor: usize, ip: usize, match_index: usize, match_len: usize) usize {
    var op = op_start;
    const token_pos = op;
    op += 1;
    const lit_len = ip - anchor;
    if (lit_len >= lit_len_mask) {
        output[token_pos] = lit_len_mask << 4;
        writeLengthExtension(output, &op, lit_len - lit_len_mask);
    } else {
        output[token_pos] = @as(u8, @intCast(lit_len)) << 4;
    }
    if (lit_len <= 64) {
        kernels.copyShort16(output[op .. op + lit_len], input[anchor..ip]);
    } else {
        @memcpy(output[op .. op + lit_len], input[anchor..ip]);
    }
    op += lit_len;
    std.mem.writeInt(u16, output[op..][0..2], @intCast(ip - match_index), .little);
    op += 2;
    const encoded_match_len = match_len - min_match;
    if (encoded_match_len >= match_len_mask) {
        output[token_pos] += match_len_mask;
        writeLengthExtension(output, &op, encoded_match_len - match_len_mask);
    } else {
        output[token_pos] += @as(u8, @intCast(encoded_match_len));
    }
    return op;
}

fn emitLastLiterals(literals: []const u8, output: []u8, op_start: usize) usize {
    var op = op_start;
    const lit_len = literals.len;
    if (lit_len >= lit_len_mask) {
        output[op] = lit_len_mask << 4;
        op += 1;
        writeLengthExtension(output, &op, lit_len - lit_len_mask);
    } else {
        output[op] = @as(u8, @intCast(lit_len)) << 4;
        op += 1;
    }
    if (lit_len <= 64) {
        kernels.copyShort16(output[op .. op + lit_len], literals);
    } else {
        @memcpy(output[op .. op + lit_len], literals);
    }
    return op + lit_len;
}

pub fn decompressBlock(input: []const u8, output: []u8, prefix: []const u8) error{ DataException, OutputTooSmall }!usize {
    var ip: usize = 0;
    var op: usize = 0;
    var had_match = false;
    while (true) {
        if (ip >= input.len) return error.DataException;
        const token = input[ip];
        ip += 1;
        var lit_len: usize = token >> 4;
        if (lit_len == lit_len_mask) lit_len = try readLengthExtension(input, &ip, lit_len);
        if (input.len - ip < lit_len) return error.DataException;
        if (output.len - op < lit_len) return error.OutputTooSmall;
        if (lit_len <= 16 and input.len - ip >= 16 and output.len - op >= 16) {
            output[op..][0..16].* = input[ip..][0..16].*;
        } else if (lit_len <= 64) {
            kernels.copyShort16(output[op .. op + lit_len], input[ip .. ip + lit_len]);
        } else {
            @memcpy(output[op .. op + lit_len], input[ip .. ip + lit_len]);
        }
        op += lit_len;
        ip += lit_len;
        if (input.len - ip < 2 + 1 + last_literals) {
            if (ip != input.len) return error.DataException;
            if (had_match and lit_len < last_literals) return error.DataException;
            break;
        }
        had_match = true;
        const offset = std.mem.readInt(u16, input[ip..][0..2], .little);
        ip += 2;
        if (offset == 0) return error.DataException;
        var match_len: usize = (token & 0x0f) + min_match;
        if ((token & 0x0f) == match_len_mask) match_len = try readLengthExtension(input, &ip, match_len);
        if (output.len - op < match_len) return error.OutputTooSmall;
        if (offset <= op) {
            kernels.copyMatch(output, op, offset, std.math.cast(u32, match_len) orelse return error.DataException);
        } else {
            const reach = offset - op;
            if (reach > prefix.len) return error.DataException;
            var src_pos: usize = prefix.len - reach;
            var remaining = match_len;
            var dst = op;
            while (remaining > 0) {
                if (src_pos < prefix.len) {
                    const n = @min(remaining, prefix.len - src_pos);
                    @memcpy(output[dst..][0..n], prefix[src_pos..][0..n]);
                    dst += n;
                    src_pos += n;
                    remaining -= n;
                } else {
                    const rel = src_pos - prefix.len;
                    const n = @min(remaining, dst - rel);
                    @memcpy(output[dst..][0..n], output[rel..][0..n]);
                    dst += n;
                    src_pos += n;
                    remaining -= n;
                }
            }
        }
        op += match_len;
    }
    return op;
}

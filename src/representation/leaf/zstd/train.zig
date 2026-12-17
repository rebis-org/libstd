const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const dictionary_mod = @import("dictionary.zig");
const encode = @import("encode.zig");
const errors = @import("errors.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");
const workspace = @import("workspace.zig");

const Options = options_mod.Options;

const train_d: usize = 8;
const train_k: usize = 50;
const train_f: usize = 17;
const train_buckets = 1 << train_f;
const train_split_numerator: usize = 3;
const train_split_denominator: usize = 4;

pub fn workspaceSize() usize {
    return 2 * train_buckets * @sizeOf(u32) + @alignOf(u32) - 1;
}

fn alignedScratch(scratch: []u8, alignment: usize) ?[]u8 {
    const base = @intFromPtr(scratch.ptr);
    const offset = std.mem.alignForward(usize, base, alignment) - base;
    if (scratch.len < offset) return null;
    return scratch[offset..];
}

fn hashD(provider: checksum.Provider, bytes: []const u8, f: usize) u32 {
    var hasher = checksum.XxHash64.bind(provider, 0);
    hasher.update(bytes);
    return @truncate(hasher.final({}) >> @as(u6, @intCast(64 - f)));
}

fn totalSampleLen(samples: []const []const u8) usize {
    var total: usize = 0;
    for (samples) |sample| total +|= sample.len;
    return total;
}

fn contentParams(samples: []const []const u8, max_size: usize, output: []u8, scratch: []u8, provider: checksum.Provider, d: usize, f: usize, k: usize, train_count: usize) errors.TrainError!usize {
    if (samples.len == 0) return error.CallException;
    if (max_size < spec.dictionary_header_size + 8) return error.CallException;
    if (d == 0 or d > 32 or f == 0 or f > 24 or k < d or k > 4096) return error.CallException;
    var total: usize = 0;
    for (samples) |sample| total = std.math.add(usize, total, sample.len) catch return error.ResourceException;
    if (total == 0) return error.CallException;
    if (output.len < @min(total, max_size - spec.dictionary_header_size) + spec.dictionary_header_size) return error.CapacityException;
    const buckets: usize = @as(usize, 1) << @intCast(f);
    const aligned = alignedScratch(scratch, @alignOf(u32)) orelse return error.CapacityException;
    if (aligned.len < 2 * buckets * @sizeOf(u32)) return error.CapacityException;
    const content_cap = @min(total, max_size - spec.dictionary_header_size);

    const freqs: []u32 = @alignCast(std.mem.bytesAsSlice(u32, aligned[0 .. buckets * @sizeOf(u32)]));
    const seg_freqs: []u32 = @alignCast(std.mem.bytesAsSlice(u32, aligned[buckets * @sizeOf(u32) ..][0 .. buckets * @sizeOf(u32)]));
    @memset(freqs, 0);
    for (samples[0..train_count]) |sample| {
        if (sample.len < d) continue;
        for (0..sample.len - d + 1) |pos| {
            freqs[hashD(provider, sample[pos..][0..d], f)] +|= 1;
        }
    }

    @memset(seg_freqs, 0);
    var content_len: usize = 0;
    const dmers_in_k = k - d + 1;
    while (content_len + k <= content_cap) {
        var best_score: u64 = 0;
        var best_sample: []const u8 = &.{};
        var best_begin: usize = 0;
        for (samples[train_count..]) |sample| {
            if (sample.len < k) continue;
            var begin: usize = 0;
            var end: usize = 0;
            var score: u64 = 0;
            while (end < sample.len - d + 1) {
                const index = hashD(provider, sample[end..][0..d], f);
                end += 1;
                if (seg_freqs[index] == 0) score += freqs[index];
                seg_freqs[index] += 1;
                if (end - begin == dmers_in_k + 1) {
                    const leaving = hashD(provider, sample[begin..][0..d], f);
                    begin += 1;
                    seg_freqs[leaving] -= 1;
                    if (seg_freqs[leaving] == 0) score -= freqs[leaving];
                }
                if (score > best_score) {
                    best_score = score;
                    best_sample = sample;
                    best_begin = begin;
                }
            }
            while (begin < end) : (begin += 1) {
                const leaving = hashD(provider, sample[begin..][0..d], f);
                seg_freqs[leaving] -= 1;
            }
        }
        if (best_score == 0) break;
        @memcpy(output[spec.dictionary_header_size + content_len ..][0..k], best_sample[best_begin..][0..k]);
        for (best_begin..best_begin + dmers_in_k) |pos| {
            freqs[hashD(provider, best_sample[pos..][0..d], f)] = 0;
        }
        content_len += k;
    }

    if (content_len == 0) {
        for (samples) |sample| {
            if (content_len == content_cap) break;
            const take = @min(sample.len, content_cap - content_len);
            @memcpy(output[spec.dictionary_header_size + content_len ..][0..take], sample[0..take]);
            content_len += take;
        }
    }
    return content_len;
}

pub fn dictionary(samples: []const []const u8, max_size: usize, output: []u8, scratch: []u8, provider: checksum.Provider) errors.TrainError!usize {
    if (samples.len == 0) return error.CallException;
    if (max_size < spec.dictionary_header_size + 8) return error.CallException;
    if (output.len < @min(totalSampleLen(samples), max_size - spec.dictionary_header_size) + spec.dictionary_header_size) return error.CapacityException;
    if (scratch.len < workspaceSize()) return error.CapacityException;
    const train_count = @max(1, @as(usize, @intCast((@as(u128, samples.len) * train_split_numerator) / train_split_denominator)));
    const content_len = try contentParams(samples, max_size, output, scratch, provider, train_d, train_f, train_k, train_count);
    return dictionary_mod.writeHeader(samples, output, content_len, provider);
}

pub fn fastOptions(dictionary_bytes: []const u8) Options {
    return .{
        .window_size = spec.window_size_min,
        .hash_bits = 10,
        .max_chain = 4,
        .nice_len = 16,
        .search_window = 1024,
        .double_hash = false,
        .entropy = 1,
        .dictionary = dictionary_bytes,
        .provider = checksum.default_provider,
    };
}

pub const Score = struct {
    history: []u8,
    workspace: []u32,
    out: []u8,
};

fn searchMaxF(options: options_mod.SearchOptions) usize {
    var f_max: usize = 1;
    for (options.f_values) |f| f_max = @max(f_max, @min(f, 24));
    return f_max;
}

pub const SearchLayout = struct {
    freq: []u8,
    candidate: []u8,
    score: Score,

    pub fn total(max_dict: usize, max_sample: usize, options: options_mod.SearchOptions) usize {
        const f_max = searchMaxF(options);
        const buckets = @as(usize, 1) << @intCast(f_max);
        const fast = fastOptions(&.{});
        const frame_cap = @min(spec.window_size_min, spec.encoder_frame_size_max);
        var size: usize = 0;
        size += std.mem.alignForward(usize, 2 * buckets * @sizeOf(u32), 16);
        size += std.mem.alignForward(usize, max_dict, 16);
        size += std.mem.alignForward(usize, spec.window_size_min + spec.block_size_max + max_dict, 16);
        size += std.mem.alignForward(usize, workspace.needed(max_dict -| spec.dictionary_header_size, frame_cap, fast) * @sizeOf(u32), 16);
        size += std.mem.alignForward(usize, encode.bound(max_sample, fast), 16);
        return size + 256;
    }

    pub fn carve(scratch: []u8, max_dict: usize, max_sample: usize, options: options_mod.SearchOptions) SearchLayout {
        _ = max_sample;
        const f_max = searchMaxF(options);
        const buckets = @as(usize, 1) << @intCast(f_max);
        const base_offset = std.mem.alignForward(usize, @intFromPtr(scratch.ptr), 16) - @intFromPtr(scratch.ptr);
        const aligned = scratch[base_offset..];
        var offset: usize = 0;
        const freq = aligned[offset..][0 .. 2 * buckets * @sizeOf(u32)];
        offset += std.mem.alignForward(usize, 2 * buckets * @sizeOf(u32), 16);
        const candidate = aligned[offset..][0..max_dict];
        offset += std.mem.alignForward(usize, max_dict, 16);
        const history = aligned[offset..][0 .. spec.window_size_min + spec.block_size_max + max_dict];
        offset += std.mem.alignForward(usize, spec.window_size_min + spec.block_size_max + max_dict, 16);
        const fast = fastOptions(&.{});
        const frame_cap = @min(spec.window_size_min, spec.encoder_frame_size_max);
        const count = workspace.needed(max_dict -| spec.dictionary_header_size, frame_cap, fast);
        const encode_workspace: []u32 = @alignCast(std.mem.bytesAsSlice(u32, aligned[offset..][0 .. count * @sizeOf(u32)]));
        offset += std.mem.alignForward(usize, count * @sizeOf(u32), 16);
        return .{
            .freq = freq,
            .candidate = candidate,
            .score = .{ .history = history, .workspace = encode_workspace, .out = aligned[offset..] },
        };
    }
};

pub fn searchWorkspaceSize(max_dict: usize, max_sample: usize, options: options_mod.SearchOptions) usize {
    return SearchLayout.total(max_dict, max_sample, options);
}

fn validateSearchOptions(options: options_mod.SearchOptions) errors.TrainError!void {
    if (options.denominator < 2) return error.CallException;
    if (options.d_values.len == 0 or options.f_values.len == 0 or options.k_values.len == 0) return error.CallException;
    for (options.d_values) |d| if (d == 0 or d > 32) return error.CallException;
    for (options.f_values) |f| if (f == 0 or f > 24) return error.CallException;
    for (options.k_values) |k| if (k == 0 or k > 4096) return error.CallException;
}

pub fn searchDictionary(samples: []const []const u8, max_size: usize, output: []u8, scratch: []u8, provider: checksum.Provider, options: options_mod.SearchOptions) errors.TrainError!usize {
    if (samples.len < 2) return error.CallException;
    try validateSearchOptions(options);
    if (max_size < spec.dictionary_header_size + 8) return error.CallException;
    var max_sample: usize = 0;
    for (samples) |sample| max_sample = @max(max_sample, sample.len);
    if (scratch.len < searchWorkspaceSize(max_size, max_sample, options)) return error.CapacityException;
    if (output.len < @min(totalSampleLen(samples), max_size - spec.dictionary_header_size) + spec.dictionary_header_size) return error.CapacityException;

    const layout = SearchLayout.carve(scratch, max_size, max_sample, options);
    const train_count = @max(1, @as(usize, @intCast((@as(u128, samples.len) * (options.denominator - 1)) / options.denominator)));
    const validate = samples[train_count..];
    const score_samples = if (validate.len == 0) samples else validate;

    var best_score: u64 = std.math.maxInt(u64);
    var best_content: usize = 0;
    var have_candidate = false;
    const dictionary_id = dictionary_mod.idFor(samples, provider);
    for (options.d_values) |d| {
        for (options.f_values) |f| {
            for (options.k_values) |k| {
                if (k < d) continue;
                const content_len = try contentParams(samples, max_size, layout.candidate, layout.freq, provider, d, f, k, train_count);
                const dict_len = dictionary_mod.writeHeaderWithId(layout.candidate, content_len, dictionary_id);
                const score_options = fastOptions(layout.candidate[0..dict_len]);
                var score: u64 = 0;
                for (score_samples) |sample| {
                    var source = std.Io.Reader.fixed(sample);
                    var counted = std.Io.Writer.fixed(layout.score.out[0..encode.bound(sample.len, score_options)]);
                    const written = encode.stream(&source, &counted, layout.score.history, layout.score.workspace, score_options) catch return error.ResourceException;
                    score = std.math.add(u64, score, written) catch return error.ResourceException;
                }
                if (!have_candidate or score < best_score) {
                    have_candidate = true;
                    best_score = score;
                    best_content = content_len;
                    @memcpy(output[0..dict_len], layout.candidate[0..dict_len]);
                }
            }
        }
    }
    if (!have_candidate) return error.CallException;
    return spec.dictionary_header_size + best_content;
}

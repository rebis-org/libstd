const std = @import("std");

const dictionary = @import("dictionary.zig");
const errors = @import("errors.zig");

const data = dictionary.data;
const doffset = dictionary.doffset;
const max_word_length = dictionary.max_word_length;
const min_word_length = dictionary.min_word_length;
const ndbits = dictionary.ndbits;
const prefix_suffix = dictionary.prefix_suffix;
const prefix_suffix_map = dictionary.prefix_suffix_map;
const transform_count = dictionary.transform_count;
const transforms = dictionary.transforms;
const DecodeError = errors.DecodeError;

fn poolString(offset: usize) []const u8 {
    const start: usize = prefix_suffix_map[offset];
    const len: usize = prefix_suffix[start];
    return prefix_suffix[start + 1 ..][0..len];
}

fn ferment(word: []u8, pos: usize) usize {
    if (word[pos] < 192) {
        if (word[pos] >= 97 and word[pos] <= 122) word[pos] ^= 32;
        return 1;
    }
    if (word[pos] < 224) {
        if (pos + 1 < word.len) word[pos + 1] ^= 32;
        return 2;
    }
    if (pos + 2 < word.len) word[pos + 2] ^= 5;
    return 3;
}

fn fermentFirst(word: []u8) void {
    if (word.len > 0) _ = ferment(word, 0);
}

fn fermentAll(word: []u8) void {
    var i: usize = 0;
    while (i < word.len) i += ferment(word, i);
}

pub const max_transformed_len = 64;

pub fn renderWord(out: []u8, copy_len: usize, word_id: u64) DecodeError![]const u8 {
    if (copy_len < min_word_length or copy_len > max_word_length) return error.DataException;
    const nd: u6 = @intCast(ndbits[copy_len]);
    const nwords: u64 = @as(u64, 1) << nd;
    const index = word_id % nwords;
    const transform_id = word_id / nwords;
    if (transform_id >= transform_count) return error.DataException;
    const base: usize = doffset[copy_len] + @as(usize, @intCast(index)) * copy_len;
    const word = data[base..][0..copy_len];
    const record: usize = @intCast(transform_id * 3);
    const prefix = poolString(transforms[record]);
    const op = transforms[record + 1];
    const suffix = poolString(transforms[record + 2]);

    @memcpy(out[0..prefix.len], prefix);
    var total = prefix.len;
    var word_part = word;
    switch (op) {
        0 => {},
        1 => {
            @memcpy(out[total..][0..word.len], word);
            const mutable = out[total..][0..word.len];
            fermentFirst(mutable);
            word_part = mutable;
        },
        2 => {
            @memcpy(out[total..][0..word.len], word);
            const mutable = out[total..][0..word.len];
            fermentAll(mutable);
            word_part = mutable;
        },
        3...11 => {
            const k: usize = op - 2;
            word_part = if (word.len < k) word[0..0] else word[k..];
        },
        12...20 => {
            const k: usize = op - 11;
            word_part = if (word.len < k) word[0..0] else word[0 .. word.len - k];
        },
        else => return error.DataException,
    }
    if (op != 1 and op != 2) @memcpy(out[total..][0..word_part.len], word_part);
    total += word_part.len;
    @memcpy(out[total..][0..suffix.len], suffix);
    total += suffix.len;
    return out[0..total];
}

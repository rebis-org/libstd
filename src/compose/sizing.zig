const zstd = @import("../representation/leaf/zstd/onprem.zig");

pub fn encodeHistoryLen(input_len: usize, dict_len: usize, options: zstd.Options) usize {
    return zstd.encodePlanForDictionaryLen(dict_len, input_len, options).history_len;
}

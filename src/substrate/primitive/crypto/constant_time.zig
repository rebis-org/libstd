pub fn eql(first: []const u8, second: []const u8) bool {
    var accumulator: usize = first.len ^ second.len;
    const common = @min(first.len, second.len);
    for (first[0..common], second[0..common]) |l, r| accumulator |= l ^ r;
    for (first[common..]) |l| accumulator |= l;
    for (second[common..]) |r| accumulator |= r;
    return accumulator == 0;
}

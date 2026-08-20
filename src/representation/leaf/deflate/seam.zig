const std = @import("std");

const build_options = @import("options");
const seam = @import("seam");

const offprem = @import("offprem.zig");
const onprem = @import("onprem.zig");
const Exception = @import("../../../common/primitive/exception.zig").Exception;

pub const Provider = seam.Provider;
pub const default_options = onprem.default_options;
pub const deflate64_history_size = onprem.deflate64_history_size;
pub const history_size = onprem.history_size;

const Mode = @TypeOf(build_options.leaf_impl);
const impl: Mode = if (build_options.leaf_system) .system else build_options.leaf_impl;
const vendor = if (impl == .vendor or impl == .mergeable) @import("vendor.zig") else struct {};
const system_linked = build_options.system_zlib and (impl == .system or impl == .mergeable);
const system = if (system_linked) @import("system.zig") else struct {};

pub const default_provider: Provider = switch (impl) {
    .onprem, .mergeable => .onprem,
    .offprem => .offprem,
    .vendor => .vendor,
    .system => .system,
};

pub fn decodeServed(provider: Provider) bool {
    return switch (impl) {
        .onprem => provider == .onprem,
        .offprem => provider == .offprem,
        .mergeable => provider == .onprem or provider == .offprem or provider == .vendor or
            (system_linked and provider == .system),
        .vendor => provider == .vendor,
        .system => system_linked and provider == .system,
    };
}

pub fn encodeServed(provider: Provider) bool {
    return switch (impl) {
        .onprem, .offprem => provider == .onprem or provider == .offprem,
        .mergeable => provider == .onprem or provider == .offprem or provider == .vendor or
            (system_linked and provider == .system),
        .vendor => provider == .vendor,
        .system => system_linked and provider == .system,
    };
}

pub fn encodeWorkspaceSize(provider: Provider, options: onprem.Options) usize {
    _ = provider;
    return onprem.history_size + @as(usize, if (options.optimal) onprem.optimal_workspace_size else 0);
}

pub const Decode = switch (impl) {
    .onprem => onprem.Decompress,
    .offprem => offprem.Decompress,
    .vendor => vendor.Decompress,
    .mergeable => MergeableDecode,
    .system => if (system_linked) system.Decompress else UnavailableDecode,
};

pub const Compress = switch (impl) {
    .onprem, .offprem => onprem.Compress,
    .vendor => vendor.Compress,
    .mergeable => MergeableCompress,
    .system => if (system_linked) system.Compress else UnavailableCompress,
};

pub fn initCompress(provider: Provider, downstream: *std.Io.Writer, history: []u8, options: onprem.Options) Exception!Compress {
    return switch (impl) {
        .onprem, .offprem => blk: {
            if (provider != .onprem and provider != .offprem) return error.UnsupportedException;
            break :blk onprem.Compress.init(downstream, history, options);
        },
        .vendor => blk: {
            try seam.requireServed(provider, .vendor);
            break :blk vendor.Compress.init(downstream, history, options);
        },
        .mergeable => MergeableCompress.init(provider, downstream, history, options),
        .system => blk: {
            if (comptime !system_linked) return error.UnsupportedException;
            try seam.requireServed(provider, .system);
            break :blk system.Compress.init(downstream, history, options);
        },
    };
}

pub fn initDecodeEmptyInPlace(decode: *Decode, provider: Provider, history: []u8) error{ CapacityException, UnsupportedException }!void {
    try decode.initEmptyInPlace(provider, history);
}

pub fn deinitDecode(decode: *Decode) void {
    decode.deinit();
}

pub fn decodeFailureHint(decode: *const Decode) ?Exception {
    return decode.failureHint();
}

pub fn decodeSliceConsumed(provider: Provider, input: []const u8, output: *std.Io.Writer, history: []u8) Exception!usize {
    if (!decodeServed(provider)) return error.UnsupportedException;
    var inflater: Decode = undefined;
    try inflater.initSliceBoundInPlace(provider, input, history);
    defer inflater.deinit();
    _ = inflater.readerPtr().streamRemaining(output) catch |err| {
        return switch (err) {
            error.WriteFailed => error.IoException,
            else => inflater.failureHint() orelse error.DataException,
        };
    };
    return (inflater.inputBitsConsumed() + 7) / 8;
}

pub fn isDecodeBound(decode: *const Decode) bool {
    return decode.isBound();
}

pub fn isCompressBound(compressor: *const Compress) bool {
    return compressor.isBound();
}

pub fn compressFailureHint(compressor: *const Compress) ?Exception {
    return compressor.failureHint();
}

const UnavailableDecode = struct {
    pub fn initBound(provider: Provider, input: *std.Io.Reader, history: []u8) error{ UnsupportedException, CapacityException, ResourceException }!@This() {
        _ = provider;
        _ = input;
        _ = history;
        return error.UnsupportedException;
    }

    pub fn initSliceBoundInPlace(self: *@This(), provider: Provider, data: []const u8, history: []u8) error{ UnsupportedException, CapacityException, ResourceException }!void {
        _ = self;
        _ = provider;
        _ = data;
        _ = history;
        return error.UnsupportedException;
    }

    pub fn inputBitsConsumed(self: *const @This()) usize {
        return trapUnavailable(self);
    }

    pub fn setFramePos(self: *@This(), pos: usize) void {
        _ = pos;
        trapUnavailable(self);
    }

    pub fn streamPosition(self: *const @This()) usize {
        return trapUnavailable(self);
    }

    pub fn restage(self: *@This(), data: []const u8, pos: usize) void {
        _ = data;
        _ = pos;
        trapUnavailable(self);
    }

    pub fn atEnd(self: *const @This()) bool {
        return trapUnavailable(self);
    }

    pub fn clearFailure(self: *@This()) void {
        trapUnavailable(self);
    }

    pub fn isFailed(self: *const @This()) bool {
        return trapUnavailable(self);
    }

    pub fn readerPtr(self: *@This()) *std.Io.Reader {
        return trapUnavailable(self);
    }

    pub fn streamTo(self: *@This(), writer: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        _ = writer;
        _ = limit;
        return trapUnavailable(self);
    }

    pub fn initEmptyInPlace(self: *@This(), provider: Provider, history: []u8) error{ UnsupportedException, CapacityException }!void {
        _ = self;
        _ = provider;
        _ = history;
        return error.UnsupportedException;
    }

    pub fn deinit(self: *@This()) void {
        _ = self;
    }

    pub fn isBound(self: *const @This()) bool {
        _ = self;
        return false;
    }

    pub fn failureHint(self: *const @This()) ?Exception {
        _ = self;
        return null;
    }

    fn trapUnavailable(self: *const @This()) noreturn {
        _ = self;
        @panic("the system deflate implementation has no decoder.");
    }
};

const UnavailableCompress = struct {
    writer: std.Io.Writer,

    pub fn init(downstream: *std.Io.Writer, history: []u8, options: onprem.Options) error{ CallException, CapacityException, UnsupportedException }!@This() {
        _ = downstream;
        _ = history;
        _ = options;
        return error.UnsupportedException;
    }

    pub fn deinit(self: *@This()) void {
        _ = self;
    }

    pub fn isBound(self: *const @This()) bool {
        _ = self;
        return false;
    }

    pub fn failureHint(self: *const @This()) ?Exception {
        _ = self;
        return null;
    }

    pub fn finish(self: *@This()) std.Io.Writer.Error!void {
        _ = self;
        return error.WriteFailed;
    }
};

fn MergeableDecodeType(comptime System: ?type) type {
    const State = if (System) |Implementation| union(enum) {
        onprem: onprem.Decompress,
        offprem: offprem.Decompress,
        vendor: vendor.Decompress,
        system: Implementation,
    } else union(enum) {
        onprem: onprem.Decompress,
        offprem: offprem.Decompress,
        vendor: vendor.Decompress,
    };
    return struct {
        state: State,

        pub fn initBound(provider: Provider, input: *std.Io.Reader, history: []u8) error{ UnsupportedException, CapacityException, ResourceException }!@This() {
            return switch (provider) {
                .onprem => .{ .state = .{ .onprem = try onprem.Decompress.initBound(.onprem, input, history) } },
                .offprem => .{ .state = .{ .offprem = try offprem.Decompress.initBound(.offprem, input, history) } },
                .vendor => .{ .state = .{ .vendor = try vendor.Decompress.initBound(.vendor, input, history) } },
                .system => if (System) |Implementation| .{ .state = .{ .system = try Implementation.initBound(.system, input, history) } } else error.UnsupportedException,
            };
        }

        pub fn initSliceBoundInPlace(self: *@This(), provider: Provider, data: []const u8, history: []u8) error{ UnsupportedException, CapacityException, ResourceException }!void {
            switch (provider) {
                .onprem => {
                    self.* = .{ .state = .{ .onprem = undefined } };
                    try self.state.onprem.initSliceBoundInPlace(.onprem, data, history);
                },
                .offprem => {
                    self.* = .{ .state = .{ .offprem = undefined } };
                    try self.state.offprem.initSliceBoundInPlace(provider, data, history);
                },
                .vendor => {
                    self.* = .{ .state = .{ .vendor = undefined } };
                    try self.state.vendor.initSliceBoundInPlace(.vendor, data, history);
                },
                .system => {
                    if (comptime System == null) return error.UnsupportedException;
                    self.* = .{ .state = .{ .system = undefined } };
                    try self.state.system.initSliceBoundInPlace(.system, data, history);
                },
            }
        }

        pub fn inputBitsConsumed(self: *const @This()) usize {
            return switch (self.state) {
                inline else => |*inner| inner.inputBitsConsumed(),
            };
        }

        pub fn setFramePos(self: *@This(), pos: usize) void {
            switch (self.state) {
                inline else => |*inner| inner.setFramePos(pos),
            }
        }

        pub fn streamPosition(self: *const @This()) usize {
            return switch (self.state) {
                inline else => |*inner| inner.streamPosition(),
            };
        }

        pub fn restage(self: *@This(), data: []const u8, pos: usize) void {
            switch (self.state) {
                inline else => |*inner| inner.restage(data, pos),
            }
        }

        pub fn atEnd(self: *const @This()) bool {
            return switch (self.state) {
                inline else => |*inner| inner.atEnd(),
            };
        }

        pub fn clearFailure(self: *@This()) void {
            switch (self.state) {
                inline else => |*inner| inner.clearFailure(),
            }
        }

        pub fn isFailed(self: *const @This()) bool {
            return switch (self.state) {
                inline else => |*inner| inner.isFailed(),
            };
        }

        pub fn readerPtr(self: *@This()) *std.Io.Reader {
            return switch (self.state) {
                inline else => |*inner| inner.readerPtr(),
            };
        }

        pub fn streamTo(self: *@This(), writer: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            return switch (self.state) {
                inline else => |*inner| inner.streamTo(writer, limit),
            };
        }

        pub fn initEmptyInPlace(self: *@This(), provider: Provider, history: []u8) error{ UnsupportedException, CapacityException }!void {
            switch (provider) {
                .onprem => {
                    self.* = .{ .state = .{ .onprem = undefined } };
                    try self.state.onprem.initEmptyInPlace(.onprem, history);
                },
                .offprem => {
                    self.* = .{ .state = .{ .offprem = undefined } };
                    try self.state.offprem.initEmptyInPlace(.offprem, history);
                },
                .vendor => {
                    self.* = .{ .state = .{ .vendor = undefined } };
                    try self.state.vendor.initEmptyInPlace(.vendor, history);
                },
                .system => {
                    if (comptime System == null) return error.UnsupportedException;
                    self.* = .{ .state = .{ .system = undefined } };
                    try self.state.system.initEmptyInPlace(.system, history);
                },
            }
        }

        pub fn deinit(self: *@This()) void {
            switch (self.state) {
                inline else => |*inner| inner.deinit(),
            }
        }

        pub fn isBound(self: *const @This()) bool {
            return switch (self.state) {
                inline else => |*inner| inner.isBound(),
            };
        }

        pub fn failureHint(self: *const @This()) ?Exception {
            return switch (self.state) {
                inline else => |*inner| inner.failureHint(),
            };
        }
    };
}

const MergeableDecode = MergeableDecodeType(if (system_linked) system.Decompress else null);

fn MergeableCompressType(comptime System: ?type) type {
    const State = if (System) |Implementation| union(enum) {
        onprem: onprem.Compress,
        vendor: vendor.Compress,
        system: Implementation,
    } else union(enum) {
        onprem: onprem.Compress,
        vendor: vendor.Compress,
    };
    return struct {
        state: State,
        writer: std.Io.Writer,

        pub fn init(provider: Provider, downstream: *std.Io.Writer, history: []u8, options: onprem.Options) Exception!@This() {
            var self: @This() = undefined;
            switch (provider) {
                .onprem, .offprem => {
                    self.state = .{ .onprem = try onprem.Compress.init(downstream, history, options) };
                },
                .vendor => {
                    self.state = .{ .vendor = try vendor.Compress.init(downstream, history, options) };
                },
                .system => if (System) |Implementation| {
                    self.state = .{ .system = try Implementation.init(downstream, history, options) };
                } else return error.UnsupportedException,
            }
            self.writer = .{ .buffer = &.{}, .vtable = &.{ .drain = drain, .flush = flush, .rebase = rebase } };
            return self;
        }

        pub fn deinit(self: *@This()) void {
            switch (self.state) {
                inline else => |*implementation| implementation.deinit(),
            }
        }

        pub fn isBound(self: *const @This()) bool {
            return switch (self.state) {
                inline else => |*implementation| implementation.isBound(),
            };
        }

        pub fn failureHint(self: *const @This()) ?Exception {
            return switch (self.state) {
                inline else => |*implementation| implementation.failureHint(),
            };
        }

        pub fn finish(self: *@This()) std.Io.Writer.Error!void {
            switch (self.state) {
                inline else => |*implementation| try implementation.finish(),
            }
        }

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
            return switch (self.state) {
                inline else => |*implementation| implementation.writer.vtable.drain(&implementation.writer, data, splat),
            };
        }

        fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
            const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
            switch (self.state) {
                inline else => |*implementation| try implementation.writer.vtable.flush(&implementation.writer),
            }
        }

        fn rebase(w: *std.Io.Writer, preserve: usize, capacity: usize) std.Io.Writer.Error!void {
            const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
            switch (self.state) {
                inline else => |*implementation| try implementation.writer.vtable.rebase(&implementation.writer, preserve, capacity),
            }
        }
    };
}

const MergeableCompress = MergeableCompressType(if (system_linked) system.Compress else null);

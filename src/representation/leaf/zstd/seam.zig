const std = @import("std");

const build_options = @import("options");
const seam = @import("seam");

const errors = @import("errors.zig");
const offprem = @import("offprem.zig");
const onprem = @import("onprem.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");

pub const Provider = seam.Provider;
pub const DecodeError = errors.DecodeError;
pub const EncodeError = errors.EncodeError;
pub const EncodePlan = onprem.EncodePlan;
pub const Options = options_mod.Options;
pub const block_size_max = spec.block_size_max;
pub const encoder_frame_size_max = spec.encoder_frame_size_max;
pub const window_size_max = spec.window_size_max;
pub const window_size_min = spec.window_size_min;

const Mode = @TypeOf(build_options.leaf_impl);
const impl: Mode = if (build_options.leaf_system) .system else build_options.leaf_impl;

const vendor = if (impl == .vendor or impl == .mergeable) @import("vendor.zig").Adapter else Unavailable;
const system_linked = build_options.system_zstd and (impl == .system or impl == .mergeable);
const system = if (system_linked) @import("system.zig").Adapter else Unavailable;
pub const default_provider: Provider = seam.defaultProvider(impl);

pub fn encodeServed(provider: Provider) bool {
    return seam.fixedServed(impl, provider, system_linked);
}

const Unavailable = struct {
    pub fn decodeStream(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) DecodeError!usize {
        _ = .{ input, output, history, options };
        return error.UnsupportedException;
    }

    pub fn decodeInPlace(input: *std.Io.Reader, output: []u8, options: Options) DecodeError!usize {
        _ = .{ input, output, options };
        return error.UnsupportedException;
    }

    pub fn decodedSize(input: []const u8, history: []u8, options: Options) DecodeError!usize {
        _ = .{ input, history, options };
        return error.UnsupportedException;
    }

    pub fn frameContentSize(input: []const u8, max_window: u32) DecodeError!usize {
        _ = .{ input, max_window };
        return error.UnsupportedException;
    }

    pub fn frameWindowSize(input: []const u8, window_limit: u32) DecodeError!usize {
        _ = .{ input, window_limit };
        return error.UnsupportedException;
    }

    pub fn encodeStream(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, workspace: []u32, options: Options) EncodeError!usize {
        _ = .{ input, output, history, workspace, options };
        return error.UnsupportedException;
    }

    pub fn encodeFrame(output: *std.Io.Writer, content: []const u8, workspace: []u32, options: Options, content_start: usize) EncodeError!usize {
        _ = .{ output, content, workspace, options, content_start };
        return error.UnsupportedException;
    }

    pub fn encodedSizeBound(input_len: usize, options: Options) usize {
        _ = .{ input_len, options };
        return 0;
    }

    pub fn encoderWorkspaceU32Count(dictionary_len: usize, frame_budget: usize, options: Options) usize {
        _ = .{ dictionary_len, frame_budget, options };
        return 0;
    }
};

fn forward(comptime Implementation: type, comptime name: []const u8, args: anytype) @typeInfo(@TypeOf(@field(Implementation, name))).@"fn".return_type.? {
    return @call(.auto, @field(Implementation, name), args);
}

fn emptyPlan() EncodePlan {
    return .{ .dictionary_content_len = 0, .frame_cap = 0, .history_len = 0, .workspace_u32_count = 0 };
}

pub fn decodeStream(provider: Provider, input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) DecodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, forward, .{ "decodeStream", .{ input, output, history, options } });
}

pub fn decodeInPlace(provider: Provider, input: *std.Io.Reader, output: []u8, options: Options) DecodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, forward, .{ "decodeInPlace", .{ input, output, options } });
}

pub fn decodedSize(provider: Provider, input: []const u8, history: []u8, options: Options) DecodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, forward, .{ "decodedSize", .{ input, history, options } });
}

pub fn frameContentSize(provider: Provider, input: []const u8, max_window: u32) DecodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, forward, .{ "frameContentSize", .{ input, max_window } });
}

pub fn frameWindowSize(provider: Provider, input: []const u8, window_limit: u32) DecodeError!u32 {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, forward, .{ "frameWindowSize", .{ input, window_limit } });
}

pub fn encodeStream(provider: Provider, input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, workspace: []u32, options: Options) EncodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, forward, .{ "encodeStream", .{ input, output, history, workspace, options } });
}

pub fn encodeFrame(provider: Provider, output: *std.Io.Writer, content: []const u8, workspace: []u32, options: Options, content_start: usize) EncodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, forward, .{ "encodeFrame", .{ output, content, workspace, options, content_start } });
}

pub fn encodedSizeBound(provider: Provider, input_len: usize, options: Options) usize {
    return seam.serve(impl, provider, onprem, offprem, vendor, system, forward, .{ "encodedSizeBound", .{ input_len, options } });
}

pub fn encoderWorkspaceU32Count(provider: Provider, dictionary_len: usize, frame_budget: usize, options: Options) usize {
    return seam.serve(impl, provider, onprem, offprem, vendor, system, forward, .{ "encoderWorkspaceU32Count", .{ dictionary_len, frame_budget, options } });
}

pub fn decodeHistorySize(provider: Provider, options: Options) usize {
    const needed = @as(usize, options.window_size) + spec.block_size_max + (if (options.dictionary) |dict| dict.len else 0);
    if (comptime impl == .mergeable) {
        return switch (provider) {
            .onprem, .offprem => needed,
            .vendor, .system => 0,
        };
    }
    if (!seam.fixedServed(impl, provider, system_linked)) return 0;
    return if (comptime impl == .onprem or impl == .offprem) needed else 0;
}

pub fn encodePlan(provider: Provider, dictionary_bytes: []const u8, input_len: usize, options: Options) EncodeError!EncodePlan {
    if (comptime impl == .mergeable) {
        return switch (provider) {
            .onprem, .offprem => onprem.encodePlan(dictionary_bytes, input_len, options),
            .vendor, .system => emptyPlan(),
        };
    }
    if (!seam.fixedServed(impl, provider, system_linked)) return error.UnsupportedException;
    return if (comptime impl == .onprem or impl == .offprem) onprem.encodePlan(dictionary_bytes, input_len, options) else emptyPlan();
}

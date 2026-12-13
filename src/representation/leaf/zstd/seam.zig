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

const Dispatch = struct {
    fn decodeStream(comptime I: type, input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) DecodeError!usize {
        return I.decodeStream(input, output, history, options);
    }

    fn decodeInPlace(comptime I: type, input: *std.Io.Reader, output: []u8, options: Options) DecodeError!usize {
        return I.decodeInPlace(input, output, options);
    }

    fn decodedSize(comptime I: type, input: []const u8, history: []u8, options: Options) DecodeError!usize {
        return I.decodedSize(input, history, options);
    }

    fn frameContentSize(comptime I: type, input: []const u8, max_window: u32) DecodeError!usize {
        return I.frameContentSize(input, max_window);
    }

    fn encodeStream(comptime I: type, input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, workspace: []u32, options: Options) EncodeError!usize {
        return I.encodeStream(input, output, history, workspace, options);
    }

    fn encodeFrame(comptime I: type, output: *std.Io.Writer, content: []const u8, workspace: []u32, options: Options, content_start: usize) EncodeError!usize {
        return I.encodeFrame(output, content, workspace, options, content_start);
    }

    fn encodedSizeBound(comptime I: type, input_len: usize, options: Options) usize {
        return I.encodedSizeBound(input_len, options);
    }

    fn encoderWorkspaceU32Count(comptime I: type, dictionary_len: usize, frame_budget: usize, options: Options) usize {
        return I.encoderWorkspaceU32Count(dictionary_len, frame_budget, options);
    }
};

pub fn decodeStream(provider: Provider, input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) DecodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.decodeStream, .{ input, output, history, options });
}

pub fn decodeInPlace(provider: Provider, input: *std.Io.Reader, output: []u8, options: Options) DecodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.decodeInPlace, .{ input, output, options });
}

pub fn decodedSize(provider: Provider, input: []const u8, history: []u8, options: Options) DecodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.decodedSize, .{ input, history, options });
}

pub fn frameContentSize(provider: Provider, input: []const u8, max_window: u32) DecodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.frameContentSize, .{ input, max_window });
}

pub fn encodeStream(provider: Provider, input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, workspace: []u32, options: Options) EncodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.encodeStream, .{ input, output, history, workspace, options });
}

pub fn encodeFrame(provider: Provider, output: *std.Io.Writer, content: []const u8, workspace: []u32, options: Options, content_start: usize) EncodeError!usize {
    return seam.serveFixed(impl, provider, system_linked, onprem, offprem, vendor, system, Dispatch.encodeFrame, .{ output, content, workspace, options, content_start });
}

pub fn encodedSizeBound(provider: Provider, input_len: usize, options: Options) usize {
    return seam.serve(impl, provider, onprem, offprem, vendor, system, Dispatch.encodedSizeBound, .{ input_len, options });
}

pub fn encoderWorkspaceU32Count(provider: Provider, dictionary_len: usize, frame_budget: usize, options: Options) usize {
    return seam.serve(impl, provider, onprem, offprem, vendor, system, Dispatch.encoderWorkspaceU32Count, .{ dictionary_len, frame_budget, options });
}

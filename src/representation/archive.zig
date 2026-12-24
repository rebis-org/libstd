const std = @import("std");

const seam = @import("seam");
const exception_prim = @import("substrate").primitive.exception;

const entry = @import("entry.zig");

const Exception = exception_prim.Exception;

pub const SourceSizing = enum { budget, require_size, size_or_budget, replay };

pub const Capabilities = struct {
    credential_component: ?[]const u8 = null,
    materialization: SourceSizing = .size_or_budget,
    manifest: bool = false,
    init_view: bool = false,
    volume: bool = false,
    encode_sized: bool = false,
};

fn scratchSize(comptime S: type, provider: seam.Provider) usize {
    if (@hasDecl(S, "scratchSize")) return S.scratchSize(provider);
    return S.scratch_size;
}

fn writeScratchSize(comptime S: type, provider: seam.Provider, entries: []const entry.Manifest) usize {
    if (@hasDecl(S, "writeScratchSize")) return S.writeScratchSize(provider, entries);
    return scratchSize(S, provider);
}

pub fn Seam(comptime S: type, comptime Run: type, comptime sizing: anytype) type {
    return struct {
        pub const Entry = entry.Manifest;
        pub const capabilities: Capabilities = .{ .encode_sized = @hasDecl(S, "encodeSized") };

        pub fn fromManifest(manifest: entry.Manifest, running: *Run) Exception!entry.Manifest {
            _ = running;
            return manifest;
        }

        pub const Read = struct {
            run: *Run,
            archive: []const u8,
            scratch: []u8,

            pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
                _ = tail;
                return .{
                    .run = running,
                    .archive = archive,
                    .scratch = try running.core.workspace_state.take(u8, scratchSize(S, running.provider())),
                };
            }

            pub fn count(self: *Read) Exception!u64 {
                return S.inspectCount(self.run.provider(), self.archive, self.scratch);
            }

            pub fn locate(self: *Read, ordinal: u64) Exception!entry.Info {
                return S.inspectOrdinal(self.run.provider(), self.archive, ordinal, self.scratch);
            }

            pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
                return S.decodeOrdinal(self.run.provider(), self.archive, ordinal, output, self.scratch);
            }
        };

        pub const Write = struct {
            run: *Run,
            entries: []const entry.Manifest,
            scratch: []u8,

            pub fn init(running: *Run, entries: []const entry.Manifest) Exception!Write {
                return .{
                    .run = running,
                    .entries = entries,
                    .scratch = try running.core.workspace_state.take(u8, writeScratchSize(S, running.provider(), entries)),
                };
            }

            pub fn size(self: *Write) Exception!u64 {
                return sizing(self.run.provider(), self.entries, self.scratch);
            }

            pub fn encode(self: *Write, output: []u8) Exception!usize {
                return S.encode(self.run.provider(), self.entries, output, self.scratch);
            }

            pub fn encodeSized(self: *Write, output: []u8, planned: u64) Exception!usize {
                if (@hasDecl(S, "encodeSized")) return S.encodeSized(self.run.provider(), self.entries, output, planned, self.scratch);
                return self.encode(output);
            }
        };
    };
}

pub fn Onprem(comptime S: type, comptime Run: type, comptime sizing: anytype) type {
    return struct {
        pub const Entry = entry.Manifest;
        pub const capabilities: Capabilities = .{};

        pub fn fromManifest(manifest: entry.Manifest, running: *Run) Exception!entry.Manifest {
            _ = running;
            return manifest;
        }

        pub const Read = struct {
            run: *Run,
            archive: []const u8,
            scratch: []u8,

            pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
                _ = tail;
                return .{
                    .run = running,
                    .archive = archive,
                    .scratch = try running.core.workspace_state.take(u8, S.scratch_size),
                };
            }

            pub fn count(self: *Read) Exception!u64 {
                return S.inspectCount(self.archive, self.scratch);
            }

            pub fn locate(self: *Read, ordinal: u64) Exception!entry.Info {
                return S.inspectOrdinal(self.archive, ordinal, self.scratch);
            }

            pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
                return S.decodeOrdinal(self.archive, ordinal, output, self.scratch);
            }
        };

        pub const Write = struct {
            run: *Run,
            entries: []const entry.Manifest,
            scratch: []u8,

            pub fn init(running: *Run, entries: []const entry.Manifest) Exception!Write {
                return .{
                    .run = running,
                    .entries = entries,
                    .scratch = try running.core.workspace_state.take(u8, S.scratch_size),
                };
            }

            pub fn size(self: *Write) Exception!u64 {
                return sizing(self.entries, self.scratch);
            }

            pub fn encode(self: *Write, output: []u8) Exception!usize {
                return S.encode(self.entries, output, self.scratch);
            }
        };
    };
}

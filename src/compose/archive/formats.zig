const std = @import("std");

const seam = @import("seam");

const bounds = @import("../../common/primitive/bounds.zig");
const abi = @import("../../kernel/envelope.zig");
const vocabulary = @import("../../kernel/vocabulary.zig");
const age_archive = @import("../../representation/grammar/age/onprem.zig");
const cpio_archive = @import("../../representation/grammar/cpio/onprem.zig");
const pkg_archive = @import("../../representation/grammar/pkg/onprem.zig");
const rar_archive = @import("../../representation/grammar/rar/onprem.zig");
const rar_recovery = @import("../../representation/grammar/rar/recovery.zig");
const rar_writer = @import("../../representation/grammar/rar/writer.zig");
const sevenzip_archive = @import("../../representation/grammar/sevenzip/onprem.zig");
const sevenzip_seam = @import("../../representation/grammar/sevenzip/seam.zig");
const tar_archive = @import("../../representation/grammar/tar/onprem.zig");
const tar_seam = @import("../../representation/grammar/tar/seam.zig");
const wim_archive = @import("../../representation/grammar/wim/onprem.zig");
const xar_archive = @import("../../representation/grammar/xar/onprem.zig");
const xip_archive = @import("../../representation/grammar/xip/onprem.zig");
const zip_archive = @import("../../representation/grammar/zip/onprem.zig");
const zip_seam = @import("../../representation/grammar/zip/seam.zig");
const apfs_archive = @import("../../representation/volume/apfs/onprem.zig");
const dwarfs_archive = @import("../../representation/volume/dwarfs/onprem.zig");
const iso_archive = @import("../../representation/volume/iso/onprem.zig");
const squashfs_seam = @import("../../representation/volume/squashfs/seam.zig");
const diagnostic = @import("../diagnostic.zig");
const execution = @import("../plan.zig");
const request = @import("request.zig");
const response = @import("response.zig");
const run = @import("run.zig");
const volumes = @import("volumes.zig");
const window = @import("window.zig");

const Provider = seam.Provider;
const Node = abi.Node;
const Exception = vocabulary.Exception;
const Info = response.Info;
const Run = run.Run;

fn seamScratchSize(comptime S: type, provider: Provider) usize {
    if (@hasDecl(S, "scratchSize")) return S.scratchSize(provider);
    return S.scratch_size;
}

fn seamWriteScratchSize(comptime S: type, provider: Provider, entries: []const S.Entry) usize {
    if (@hasDecl(S, "writeScratchSize")) return S.writeScratchSize(provider, entries);
    return seamScratchSize(S, provider);
}

fn fillPlain(entry: anytype, node: *Node) Exception!void {
    entry.* = .{
        .name = try request.bytes(node.child, "entry_name"),
        .data = try request.bytes(node.child, "entry_data"),
    };
}

fn fillOwned(entry: anytype, node: *Node) Exception!void {
    entry.* = .{
        .name = try request.bytes(node.child, "entry_name"),
        .data = try request.bytes(node.child, "entry_data"),
        .link_name = try request.bytes(node.child, "entry_link_name"),
        .uid = if (request.find(node.child, "entry_uid")) |field| try request.narrow(u32, field.value_low) else 0,
        .modification_time = request.scalar(node.child, "entry_mtime"),
        .typeflag = if (request.find(node.child, "entry_typeflag")) |field| try request.narrow(u8, field.value_low) else '0',
        .mode = if (request.find(node.child, "entry_mode")) |field| try request.narrow(u32, field.value_low) else 0o644,
    };
}

fn infoFromTar(raw: tar_archive.EntryInfo) Info {
    return .{
        .size = raw.size,
        .name = raw.name,
        .mtime = raw.modification_time,
        .uid = raw.uid,
        .typeflag = raw.typeflag,
        .link_name = raw.link_name,
    };
}

fn infoFromZip(raw: zip_archive.Info) Info {
    return .{
        .size = raw.uncompressed_size,
        .name = raw.name,
        .typeflag = raw.typeflag,
        .encrypted = raw.encrypted,
    };
}

fn infoFromSevenZip(raw: sevenzip_archive.Info) Info {
    return .{
        .size = raw.size,
        .name = raw.name,
        .mtime = raw.modification_time,
        .typeflag = raw.typeflag,
        .encrypted = raw.encrypted,
    };
}

fn infoFromWim(raw: wim_archive.EntryInfo) Info {
    return .{ .size = raw.size, .name = raw.name };
}

fn infoFromSquashfs(raw: squashfs_seam.EntryInfo) Info {
    return .{ .size = raw.size, .name = raw.name };
}

fn infoFromApfs(raw: apfs_archive.EntryInfo) Info {
    return .{ .size = raw.size, .name = raw.name };
}

fn infoFromDwarfs(raw: dwarfs_archive.EntryInfo) Info {
    return .{ .size = raw.size, .name = raw.name };
}

fn infoFromIso(raw: iso_archive.EntryInfo) Info {
    return .{ .size = raw.size };
}

fn infoFromAge(raw: age_archive.EntryInfo) Info {
    return .{ .size = raw.size };
}

fn infoFromXar(raw: xar_archive.EntryInfo) Info {
    return .{
        .size = raw.size,
        .name = raw.name,
        .mtime = raw.modification_time,
        .uid = raw.uid,
        .typeflag = raw.typeflag,
        .link_name = raw.link_name,
    };
}

fn infoFromRar(raw: rar_archive.RarInfo) Info {
    return .{
        .size = raw.size,
        .name = raw.name,
        .mtime = raw.mtime,
        .encrypted = raw.encrypted,
    };
}

fn infoFromCpio(raw: cpio_archive.Record) Info {
    return .{
        .size = raw.size,
        .name = raw.name,
        .mtime = raw.modification_time,
        .uid = raw.uid,
    };
}

fn infoFromChained(raw: xip_archive.EntryInfo) Info {
    return infoFromCpio(raw.record);
}

const ManifestWalk = struct {
    call: *abi.Call,
    groups: ?*abi.Node,
    filled: u64 = 0,
    short: bool = false,
};

fn manifestEntry(ptr: *anyopaque, info: xip_archive.EntryInfo) Exception!void {
    const walk: *ManifestWalk = @ptrCast(@alignCast(ptr));
    if (walk.short) return;
    const group = walk.groups orelse {
        walk.short = true;
        return;
    };
    walk.groups = group.next;
    try response.publishGroupInfo(walk.call, group, infoFromChained(info));
    walk.filled += 1;
}

fn finishManifest(walk: *ManifestWalk, call: *abi.Call, total: u64) Exception!u64 {
    if (walk.short) {
        diagnostic.capacity(call, total, walk.filled);
        return error.CapacityException;
    }
    return total;
}

fn requireInternalProvider(running: *Run) Exception!void {
    return switch (running.provider()) {
        .onprem, .offprem => {},
        .vendor, .system => return error.UnsupportedException,
    };
}

fn sizeEntries(comptime S: type) fn ([]const S.Entry, []u8) Exception!u64 {
    return struct {
        fn size(entries: []const S.Entry, scratch: []u8) Exception!u64 {
            _ = scratch;
            return S.archiveSize(entries);
        }
    }.size;
}

pub fn Seam(comptime S: type, comptime sizing: anytype, comptime project: fn (S.EntryInfo) Info) type {
    return struct {
        pub const Entry = S.Entry;
        pub const capabilities: run.Capabilities = .{ .encode_sized = @hasDecl(S, "encodeSized") };

        pub const Read = struct {
            run: *Run,
            archive: []const u8,
            scratch: []u8,

            pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
                _ = tail;
                return .{
                    .run = running,
                    .archive = archive,
                    .scratch = try running.core.workspace_state.take(u8, seamScratchSize(S, running.provider())),
                };
            }

            pub fn count(self: *Read) Exception!u64 {
                return S.inspectCount(self.run.provider(), self.archive, self.scratch);
            }

            pub fn locate(self: *Read, ordinal: u64) Exception!Info {
                return project(try S.inspectOrdinal(self.run.provider(), self.archive, ordinal, self.scratch));
            }

            pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
                return S.decodeOrdinal(self.run.provider(), self.archive, ordinal, output, self.scratch);
            }
        };

        pub const Write = struct {
            run: *Run,
            entries: []const S.Entry,
            scratch: []u8,

            pub fn init(running: *Run, entries: []const S.Entry) Exception!Write {
                return .{
                    .run = running,
                    .entries = entries,
                    .scratch = try running.core.workspace_state.take(u8, seamWriteScratchSize(S, running.provider(), entries)),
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

fn Onprem(comptime S: type, comptime sizing: anytype, comptime project: fn (S.EntryInfo) Info) type {
    return struct {
        pub const Entry = S.Entry;
        pub const capabilities: run.Capabilities = .{};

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

            pub fn locate(self: *Read, ordinal: u64) Exception!Info {
                return project(try S.inspectOrdinal(self.archive, ordinal, self.scratch));
            }

            pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
                return S.decodeOrdinal(self.archive, ordinal, output, self.scratch);
            }
        };

        pub const Write = struct {
            run: *Run,
            entries: []const S.Entry,
            scratch: []u8,

            pub fn init(running: *Run, entries: []const S.Entry) Exception!Write {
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

fn withFill(comptime Codec: type, comptime mapping: anytype) type {
    return struct {
        pub const Entry = Codec.Entry;
        pub const capabilities = Codec.capabilities;
        pub const Read = Codec.Read;
        pub const Write = Codec.Write;

        pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
            _ = running;
            return mapping(entry, node);
        }
    };
}

pub const xar = withFill(Onprem(xar_archive, xar_archive.archiveSize, infoFromXar), fillOwned);

pub const xip = struct {
    pub const capabilities: run.Capabilities = .{ .init_view = true, .manifest = true };
    pub const Entry = xip_archive.Entry;

    pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
        _ = running;
        return fillOwned(entry, node);
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        scratch: []u8,
        view: ?window.View = null,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            _ = tail;
            return .{
                .run = running,
                .archive = archive,
                .scratch = try running.core.workspace_state.take(u8, xip_archive.scratch_size),
            };
        }

        pub fn initView(running: *Run, tail: []const []const u8) Exception!Read {
            _ = tail;
            const source = running.source();
            const limit = running.limits().encoded_bytes;
            const declared = try window.View.declaredSize(source, limit);
            const buffer = try running.core.workspace_state.take(u8, @min(declared orelse xip_archive.window_capacity, xip_archive.window_capacity));
            return .{
                .run = running,
                .archive = &.{},
                .scratch = try running.core.workspace_state.take(u8, xip_archive.scratch_size),
                .view = try window.View.init(source, buffer, declared, limit),
            };
        }

        fn restart(self: *Read) Exception!void {
            const view = &(self.view orelse return);
            return view.restart();
        }

        pub fn count(self: *Read) Exception!u64 {
            try self.restart();
            if (self.view) |*view| return xip_archive.View(window.View).inspectCount(view, self.scratch);
            return xip_archive.Slice.inspectCount(self.archive, self.scratch);
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            try self.restart();
            if (self.view) |*view| {
                const info = try xip_archive.View(window.View).inspectOrdinal(view, ordinal, self.scratch);
                return infoFromChained(info);
            }
            const info = try xip_archive.Slice.inspectOrdinal(self.archive, ordinal, self.scratch);
            return infoFromChained(info);
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            try self.restart();
            if (self.view) |*view| return xip_archive.View(window.View).decodeOrdinal(view, ordinal, output, self.scratch);
            return xip_archive.Slice.decodeOrdinal(self.archive, ordinal, output, self.scratch);
        }

        pub fn manifest(self: *Read, call: *abi.Call, reply: *abi.Node) Exception!u64 {
            try self.restart();
            var walk = ManifestWalk{ .call = call, .groups = reply.child };
            const sink = xip_archive.ManifestSink{ .ctx = @ptrCast(&walk), .fill = manifestEntry };
            const total = if (self.view) |*view|
                try xip_archive.View(window.View).inspectAll(view, self.scratch, sink)
            else
                try xip_archive.Slice.inspectAll(self.archive, self.scratch, sink);
            return finishManifest(&walk, call, total);
        }
    };

    pub const Write = struct {
        run: *Run,
        entries: []const Entry,
        scratch: []u8,

        pub fn init(running: *Run, entries: []const Entry) Exception!Write {
            return .{
                .run = running,
                .entries = entries,
                .scratch = try running.core.workspace_state.take(u8, xip_archive.writer_scratch_size),
            };
        }

        pub fn size(self: *Write) Exception!u64 {
            return xip_archive.archiveSize(self.entries, self.scratch);
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return xip_archive.encode(self.entries, output, self.scratch);
        }
    };
};

pub const squashfs = withFill(Seam(squashfs_seam, squashfs_seam.archiveSize, infoFromSquashfs), fillPlain);
pub const apfs = withFill(Onprem(apfs_archive, apfs_archive.archiveSize, infoFromApfs), fillPlain);
pub const dwarfs = withFill(Onprem(dwarfs_archive, dwarfs_archive.archiveSize, infoFromDwarfs), fillPlain);
pub const iso = withFill(Onprem(iso_archive, sizeEntries(iso_archive), infoFromIso), fillPlain);

pub const cpio = struct {
    pub const capabilities: run.Capabilities = .{};
    pub const Entry = cpio_archive.Entry;

    pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
        _ = running;
        return fillOwned(entry, node);
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            _ = tail;
            return .{ .run = running, .archive = archive };
        }

        pub fn count(self: *Read) Exception!u64 {
            return cpio_archive.inspectCount(self.archive);
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            return infoFromCpio(try cpio_archive.inspectOrdinal(self.archive, ordinal));
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            return cpio_archive.decodeOrdinal(self.archive, ordinal, output);
        }
    };

    pub const Write = struct {
        run: *Run,
        entries: []const Entry,

        pub fn init(running: *Run, entries: []const Entry) Exception!Write {
            return .{ .run = running, .entries = entries };
        }

        pub fn size(self: *Write) Exception!u64 {
            return cpio_archive.archiveSize(self.entries);
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return cpio_archive.encode(self.entries, output);
        }
    };
};

const pkg_compression: pkg_archive.Compression = .gzip;

pub const pkg = struct {
    pub const capabilities: run.Capabilities = .{ .manifest = true };
    pub const Entry = pkg_archive.Entry;

    pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
        _ = running;
        return fillOwned(entry, node);
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        scratch: []u8,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            _ = tail;
            try requireInternalProvider(running);
            return .{ .run = running, .archive = archive, .scratch = try running.core.workspace_state.take(u8, pkg_archive.scratch_size) };
        }

        pub fn count(self: *Read) Exception!u64 {
            return pkg_archive.inspectCount(self.archive, self.scratch);
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            const info = try pkg_archive.inspectOrdinal(self.archive, ordinal, self.scratch);
            return infoFromChained(info);
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            return pkg_archive.decodeOrdinal(self.archive, ordinal, output, self.scratch);
        }

        pub fn manifest(self: *Read, call: *abi.Call, reply: *abi.Node) Exception!u64 {
            var walk = ManifestWalk{ .call = call, .groups = reply.child };
            const sink = pkg_archive.ManifestSink{ .ctx = @ptrCast(&walk), .fill = manifestEntry };
            const total = try pkg_archive.inspectAll(self.archive, self.scratch, sink);
            return finishManifest(&walk, call, total);
        }
    };

    pub const Write = struct {
        writer: pkg_archive.Writer,

        pub fn init(running: *Run, entries: []const Entry) Exception!Write {
            try requireInternalProvider(running);
            const scratch = try running.core.workspace_state.take(u8, try pkg_archive.writeScratchSize(entries, pkg_compression));
            return .{
                .writer = try pkg_archive.Writer.init(entries, scratch, pkg_compression),
            };
        }

        pub fn size(self: *Write) Exception!u64 {
            return self.writer.size();
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return self.writer.encode(output);
        }
    };
};

pub const age = struct {
    pub const capabilities: run.Capabilities = .{ .credential_component = "age" };
    pub const Entry = age_archive.Entry;

    pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
        _ = running;
        return fillPlain(entry, node);
    }

    fn parseOptions(credentials: ?request.Credentials, nodes: ?*Node) Exception!age_archive.Options {
        var selected = age_archive.Options{ .password = request.Credentials.passwordOrEmpty(credentials) };
        if (try request.componentBytes(nodes, "age", "identity")) |bytes| selected.identity = bytes;
        if (try request.componentBytes(nodes, "age", "recipient")) |bytes| selected.recipient = bytes;
        if (request.componentField(nodes, "age", "work_factor")) |field| {
            const value = try request.narrow(u8, field.value_low);
            if (value > age_archive.scrypt_work_factor_max) return error.UnsupportedException;
            selected.work_factor = value;
        }
        if (request.componentField(nodes, "age", "armor")) |field| selected.armor = field.value_low != 0;
        return selected;
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        options: age_archive.Options,
        scratch: []u8,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            _ = tail;
            const selected = try parseOptions(running.credentials, running.requestNode());
            return .{
                .run = running,
                .archive = archive,
                .options = selected,
                .scratch = try running.core.workspace_state.take(u8, try age_archive.readScratchSize(selected, archive)),
            };
        }

        pub fn count(self: *Read) Exception!u64 {
            _ = age_archive.inspectCount(self.archive, self.scratch) catch |err| switch (err) {
                error.UnsupportedException => return error.UnsupportedException,
                error.ResourceException => return error.ResourceException,
                else => return error.DataException,
            };
            return 1;
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            const raw = age_archive.inspectOrdinal(self.archive, ordinal, self.options, self.scratch) catch |err| {
                self.run.cause = switch (err) {
                    error.IntegrityException => .wrong_password,
                    error.ResourceException => .kdf_limit,
                    error.UnsupportedException => .unsupported_algorithm,
                    else => .none,
                };
                return err;
            };
            return infoFromAge(raw);
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            return age_archive.decodeOrdinal(self.archive, ordinal, output, self.scratch, self.options) catch |err| {
                self.run.cause = switch (err) {
                    error.IntegrityException => .wrong_password,
                    error.ResourceException => .kdf_limit,
                    error.UnsupportedException => .unsupported_algorithm,
                    else => .none,
                };
                return err;
            };
        }
    };

    pub const Write = struct {
        run: *Run,
        entries: []const Entry,
        options: age_archive.Options,
        scratch: []u8,

        pub fn init(running: *Run, entries: []const Entry) Exception!Write {
            const selected = try parseOptions(running.credentials, running.requestNode());
            return .{
                .run = running,
                .entries = entries,
                .options = selected,
                .scratch = try running.core.workspace_state.take(u8, try age_archive.writeScratchSize(selected)),
            };
        }

        pub fn size(self: *Write) Exception!u64 {
            return age_archive.archiveSize(self.entries, self.options);
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return age_archive.encode(self.entries, output, self.scratch, self.options);
        }
    };
};

pub const wim = struct {
    pub const capabilities: run.Capabilities = .{ .volume = true };
    pub const Entry = wim_archive.Entry;

    pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
        _ = running;
        return fillPlain(entry, node);
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        parts: []const []const u8,
        scratch: []u8,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            const parts: []const []const u8 = if (tail.len == 0) &.{} else try volumes.list(archive, tail, running.core.workspace_state);
            var one = [_][]const u8{archive};
            return .{
                .run = running,
                .archive = archive,
                .parts = parts,
                .scratch = try running.core.workspace_state.take(u8, try wim_archive.parseScratchLen(if (parts.len == 0) one[0..] else parts)),
            };
        }

        pub fn count(self: *Read) Exception!u64 {
            return if (self.parts.len == 0)
                wim_archive.inspectCount(self.archive, self.scratch)
            else
                wim_archive.volumeInspectCount(self.parts, self.scratch);
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            return infoFromWim(if (self.parts.len == 0)
                try wim_archive.inspectOrdinal(self.archive, ordinal, self.scratch)
            else
                try wim_archive.volumeInspectOrdinal(self.parts, ordinal, self.scratch, .{}));
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            if (self.parts.len == 0) return wim_archive.decodeOrdinal(self.archive, ordinal, output, self.scratch);
            return wim_archive.volumeDecodeOrdinal(self.parts, ordinal, output, self.scratch, .{});
        }
    };

    pub const Write = struct {
        run: *Run,
        entries: []const Entry,
        scratch: []u8,
        encoded: []u8 = &.{},
        split_scratch: []u8 = &.{},

        pub fn init(running: *Run, entries: []const Entry) Exception!Write {
            return .{
                .run = running,
                .entries = entries,
                .scratch = try running.core.workspace_state.take(u8, try wim_archive.writeScratchLen(entries)),
            };
        }

        pub fn size(self: *Write) Exception!u64 {
            return wim_archive.archiveSize(self.entries, self.scratch);
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return wim_archive.encode(self.entries, output, self.scratch);
        }

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!run.Extent {
            const required = std.math.cast(usize, try self.size()) orelse return error.ResourceException;
            self.encoded = try self.run.core.workspace_state.take(u8, required);
            if (try self.encode(self.encoded) != required) return error.InternalException;
            self.split_scratch = try self.run.core.workspace_state.take(u8, try wim_archive.splitScratchLen(self.encoded));
            const plan = try wim_archive.wimSplitPlan(self.encoded, volume_size, self.split_scratch);
            return .{ .total = plan.total, .count = plan.count };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: run.Extent) Exception![]const []const u8 {
            const lengths = try self.run.core.workspace_state.take(u64, extent.count);
            const emitted = try wim_archive.wimSplitEmit(self.encoded, volume_size, output, lengths, self.split_scratch);
            if (emitted.total != extent.total or emitted.count != extent.count) return error.InternalException;
            return volumes.byLength(output, lengths[0..emitted.count], self.run.core.workspace_state);
        }
    };
};

pub const tar = struct {
    pub const capabilities: run.Capabilities = .{ .volume = true };
    pub const Entry = tar_seam.Entry;

    pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
        _ = running;
        entry.* = .{
            .name = try request.bytes(node.child, "entry_name"),
            .data = try request.bytes(node.child, "entry_data"),
            .link_name = try request.bytes(node.child, "entry_link_name"),
            .uid = if (request.find(node.child, "entry_uid")) |field| try request.narrow(u32, field.value_low) else 0,
            .modification_time = request.scalar(node.child, "entry_mtime"),
            .typeflag = if (request.find(node.child, "entry_typeflag")) |field| try request.narrow(u8, field.value_low) else 0,
            .mode = if (request.find(node.child, "entry_mode")) |field| try request.narrow(u32, field.value_low) else 0o644,
        };
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        parts: []const []const u8,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            return .{
                .run = running,
                .archive = archive,
                .parts = if (tail.len == 0) &.{} else try volumes.list(archive, tail, running.core.workspace_state),
            };
        }

        pub fn count(self: *Read) Exception!u64 {
            return if (self.parts.len == 0)
                tar_seam.inspectCount(self.run.provider(), self.archive)
            else
                tar_seam.volumeInspectCount(self.run.provider(), self.parts);
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            if (self.parts.len != 0) {
                const raw = try tar_seam.volumeInspectOrdinal(self.run.provider(), self.parts, ordinal);
                return self.nameInfo(infoFromTar(raw), raw.prefix, raw.name);
            }
            const raw = try tar_seam.inspectOrdinal(self.run.provider(), self.archive, ordinal);
            var info = infoFromTar(raw);
            if (raw.sparse == null and tar_seam.mayPublishSpan(self.run.provider())) info.ready = .{ .offset = raw.data_offset, .len = raw.size };
            return self.nameInfo(info, raw.prefix, raw.name);
        }

        fn nameInfo(self: *Read, info: Info, prefix: []const u8, name: []const u8) Exception!Info {
            if (prefix.len == 0) return info;
            const joined = try self.run.core.workspace_state.take(u8, prefix.len + 1 + name.len);
            @memcpy(joined[0..prefix.len], prefix);
            joined[prefix.len] = '/';
            @memcpy(joined[prefix.len + 1 ..], name);
            var named = info;
            named.name = joined;
            return named;
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            if (self.parts.len == 0) return tar_seam.decodeOrdinal(self.run.provider(), self.archive, ordinal, output);
            const segments = try self.run.core.workspace_state.take(tar_archive.VolumeSegment, self.parts.len);
            return tar_seam.volumeDecodeOrdinal(self.run.provider(), self.parts, ordinal, output, segments);
        }
    };

    pub const Write = struct {
        run: *Run,
        entries: []const Entry,

        pub fn init(running: *Run, entries: []const Entry) Exception!Write {
            return .{
                .run = running,
                .entries = entries,
            };
        }

        pub fn size(self: *Write) Exception!u64 {
            return tar_seam.archiveSize(self.run.provider(), self.entries);
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return tar_seam.encode(self.run.provider(), self.entries, output);
        }

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!run.Extent {
            const plan = try tar_seam.volumeSizeGnu(self.run.provider(), self.entries, volume_size);
            return .{ .total = plan.total, .count = plan.count };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: run.Extent) Exception![]const []const u8 {
            const lengths = try self.run.core.workspace_state.take(u64, extent.count);
            const emitted = try tar_seam.volumeEncodeGnu(self.run.provider(), self.entries, output, lengths, volume_size);
            if (emitted.total != extent.total or emitted.count != extent.count) return error.InternalException;
            return volumes.byLength(output, lengths[0..emitted.count], self.run.core.workspace_state);
        }
    };
};

pub const zip = struct {
    pub const capabilities: run.Capabilities = .{ .credential_component = "zip", .volume = true };
    pub const Entry = zip_archive.Entry;

    pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
        const name = try request.bytes(node.child, "entry_name");
        const directory = zip_archive.isDirectoryName(name);
        const permissions: u32 = if (request.find(node.child, "entry_mode")) |field|
            try request.narrow(u32, field.value_low)
        else if (directory)
            0o755
        else
            0o644;
        const method: u16 = if (directory)
            0
        else if (request.find(node.child, "entry_method")) |field|
            try request.narrow(u16, field.value_low)
        else
            8;
        const stamp = zip_archive.dosStamp(request.scalar(node.child, "entry_mtime"));
        entry.* = .{
            .name = name,
            .data = try request.bytes(node.child, "entry_data"),
            .method = method,
            .dos_time = stamp.time,
            .dos_date = stamp.date,
            .external_attributes = zip_archive.externalAttributes(permissions, directory),
        };
        if (request.componentScalar(node.child, "zip", "data_descriptor") != 0 and !directory) entry.flags |= 0x0008;
        if (directory) return;
        const credentials = running.credentials orelse return;
        entry.encrypted = true;
        entry.password = credentials.password;
        entry.zipcrypto = credentials.algorithm == 0;
        if (!entry.zipcrypto) entry.aes_strength = credentials.algorithm;
        entry.kdf_rounds_limit = credentials.kdf_rounds_limit;
        entry.password_lifetime = credentials.password_lifetime;
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        parts: []const []const u8,
        join: []u8,
        disk_starts: []usize,
        entry: zip_archive.Info = undefined,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            var selected: Read = .{
                .run = running,
                .archive = archive,
                .parts = &.{},
                .join = &.{},
                .disk_starts = &.{},
            };
            if (tail.len != 0) {
                selected.parts = try volumes.list(archive, tail, running.core.workspace_state);
                selected.join = try running.core.workspace_state.take(u8, try volumes.setBytes(archive, tail));
                selected.disk_starts = try running.core.workspace_state.take(usize, selected.parts.len);
            }
            return selected;
        }

        pub fn count(self: *Read) Exception!u64 {
            const total = if (self.parts.len == 0)
                try zip_seam.inspectCount(self.run.provider(), self.archive, self.run.limits())
            else
                try zip_seam.spannedInspectCount(self.run.provider(), self.parts, self.join, self.disk_starts, self.run.limits());
            return total;
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            const index = std.math.cast(usize, ordinal) orelse return error.CallException;
            self.entry = if (self.parts.len == 0)
                try zip_seam.inspectOrdinal(self.run.provider(), self.archive, index, self.run.core.workspace_state, self.run.limits())
            else
                try zip_seam.spannedInspectOrdinal(self.run.provider(), self.parts, index, self.join, self.disk_starts, self.run.limits());
            return infoFromZip(self.entry);
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            const index = std.math.cast(usize, ordinal) orelse return error.CallException;
            if (zip_seam.isExternal(self.run.provider())) {
                if (self.parts.len != 0) return error.UnsupportedException;
                return zip_seam.decodeOrdinal(self.run.provider(), self.archive, index, output, .{ .failure_cause = &self.run.cause });
            }
            const buffers = zip_archive.decodeBuffers(self.entry);
            const staging = try self.run.core.workspace_state.take(u8, buffers.staging);
            const history = try self.run.core.workspace_state.take(u8, buffers.history);
            const options: zip_archive.ZipDecodeOptions = .{
                .password = request.Credentials.optionalPassword(self.run.credentials),
                .kdf_rounds_limit = request.Credentials.kdfLimit(self.run.credentials),
                .password_lifetime = request.Credentials.lifetime(self.run.credentials),
                .failure_cause = &self.run.cause,
                .staging = staging,
                .scratch = try self.run.core.workspace_state.take(u8, self.run.core.workspace_state.remaining()),
                .history = history,
                .provider = self.run.provider(),
            };
            return if (self.parts.len == 0)
                zip_seam.decodeOrdinal(self.run.provider(), self.archive, index, output, options)
            else
                zip_seam.spannedDecodeOrdinal(self.run.provider(), self.parts, index, output, self.join, self.disk_starts, options);
        }
    };

    pub const Write = struct {
        run: *Run,
        entries: []const Entry,
        comment: []const u8,
        history: []u8,
        scratch: []u8,

        pub fn init(running: *Run, entries: []const Entry) Exception!Write {
            const comment = try request.bytes(running.requestNode(), "comment");
            if (zip_seam.isExternal(running.provider())) {
                return .{
                    .run = running,
                    .entries = entries,
                    .comment = comment,
                    .history = &.{},
                    .scratch = &.{},
                };
            }
            const history = try running.core.workspace_state.take(u8, zip_archive.writeHistorySize(entries));
            const scratch = try running.core.workspace_state.take(u8, try zip_archive.writeScratchSize(entries));
            return .{
                .run = running,
                .entries = entries,
                .comment = comment,
                .history = history,
                .scratch = scratch,
            };
        }

        pub fn size(self: *Write) Exception!u64 {
            return try zip_seam.requiredSize(self.run.provider(), self.entries, self.comment, self.history, self.scratch, &self.run.cause);
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return zip_seam.encode(self.run.provider(), self.entries, self.comment, output, self.history, self.scratch, &self.run.cause);
        }

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!run.Extent {
            const total = try zip_seam.spannedRequiredSize(self.run.provider(), self.entries, self.comment, self.history, self.scratch, &self.run.cause);
            const plan = try zip_seam.spannedVolumeExtents(self.run.provider(), total, volume_size);
            return .{ .total = total, .count = std.math.cast(usize, plan.volumes) orelse return error.ResourceException };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: run.Extent) Exception![]const []const u8 {
            const result = try zip_seam.encodeSpanned(self.run.provider(), self.entries, self.comment, output, volume_size, self.history, self.scratch, &self.run.cause);
            if (result.total_len != extent.total) return error.InternalException;
            return volumes.byChunk(output[0..result.total_len], volume_size, self.run.core.workspace_state);
        }
    };
};

pub const sevenzip = struct {
    pub const capabilities: run.Capabilities = .{ .credential_component = "sevenzip", .materialization = .replay, .volume = true };
    pub const Entry = sevenzip_archive.Entry;

    pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
        entry.* = .{
            .name = try request.bytes(node.child, "entry_name"),
            .data = try request.bytes(node.child, "entry_data"),
            .coder = if (request.find(node.child, "entry_method")) |field| try method(field.value_low) else .copy,
            .seal = if (running.credentials) |credentials| .{
                .password = credentials.password,
                .kdf_rounds_limit = credentials.kdf_rounds_limit,
                .password_lifetime = credentials.password_lifetime,
            } else null,
        };
        if (request.find(node.child, "entry_filter")) |field| {
            const slot = try running.core.workspace_state.take(sevenzip_archive.Coder, 1);
            slot[0] = try method(field.value_low);
            entry.filters = slot;
        }
    }

    fn method(selector: u64) Exception!sevenzip_archive.Coder {
        return switch (selector) {
            0 => .copy,
            1 => .deflate,
            2 => .bzip2,
            3 => .lzma,
            4 => .lzma2,
            5 => .delta,
            6 => .x86,
            7 => .ppc,
            8 => .ia64,
            9 => .arm,
            10 => .armt,
            11 => .sparc,
            12 => .arm64,
            13 => .riscv,
            14 => .ppmd,
            else => error.CallException,
        };
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            const joined = if (tail.len == 0)
                archive
            else
                try sevenzip_seam.joinVolumes(running.provider(), try volumes.list(archive, tail, running.core.workspace_state), running.core.workspace_state, running.limits());
            return .{
                .run = running,
                .archive = joined,
            };
        }

        fn loadOptions(self: *Read) sevenzip_archive.Options {
            return .{
                .password = request.Credentials.optionalPassword(self.run.credentials),
                .kdf_rounds_limit = request.Credentials.kdfLimit(self.run.credentials),
                .password_lifetime = request.Credentials.lifetime(self.run.credentials),
                .failure_cause = &self.run.cause,
                .provider = self.run.provider(),
            };
        }

        pub fn count(self: *Read) Exception!u64 {
            const options = self.loadOptions();
            return sevenzip_seam.inspectCount(self.run.provider(), self.archive, self.run.core.workspace_state, self.run.limits(), &options);
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            const options = self.loadOptions();
            return infoFromSevenZip(try sevenzip_seam.inspectOrdinal(self.run.provider(), self.archive, self.run.core.workspace_state, self.run.limits(), ordinal, &options));
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            return sevenzip_seam.decodeOrdinal(self.run.provider(), self.archive, self.run.core.workspace_state, self.run.limits(), ordinal, output, self.loadOptions());
        }
    };

    pub const Write = struct {
        run: *Run,
        entries: []const Entry,
        packed_entries: []const sevenzip_archive.PackedEntry,
        header: sevenzip_archive.HeaderOptions,

        pub fn init(running: *Run, entries: []const Entry) Exception!Write {
            const header_encode = try request.headerEncode("sevenzip", running.requestNode());
            const packed_entries: []const sevenzip_archive.PackedEntry = if (sevenzip_seam.isExternal(running.provider()))
                &.{}
            else
                try sevenzip_archive.pack(entries, running.provider(), running.core.workspace_state, running.limits(), &running.cause);
            return .{
                .run = running,
                .entries = entries,
                .packed_entries = packed_entries,
                .header = .{
                    .compress = header_encode == 1,
                    .encrypt = header_encode == 2,
                    .password = request.Credentials.passwordOrEmpty(running.credentials),
                    .kdf_rounds_limit = request.Credentials.kdfLimit(running.credentials),
                    .password_lifetime = request.Credentials.lifetime(running.credentials),
                    .failure_cause = &running.cause,
                },
            };
        }

        pub fn size(self: *Write) Exception!u64 {
            return try sevenzip_seam.packedSize(self.run.provider(), self.entries, self.packed_entries, self.run.core.workspace_state, self.run.limits(), self.header);
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return sevenzip_seam.writePacked(self.run.provider(), self.entries, self.packed_entries, output, self.run.core.workspace_state, self.run.limits(), self.header);
        }

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!run.Extent {
            const required = std.math.cast(usize, try self.size()) orelse return error.ResourceException;
            const layout = try sevenzip_seam.volumeExtents(self.run.provider(), required, volume_size);
            return .{ .total = layout.total_len, .count = std.math.cast(usize, layout.volumes) orelse return error.ResourceException };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: run.Extent) Exception![]const []const u8 {
            const layout = try sevenzip_seam.writeVolumes(self.run.provider(), self.entries, self.packed_entries, output, volume_size, self.run.core.workspace_state, self.run.limits(), self.header);
            if (layout.total_len != extent.total or layout.volumes != extent.count) return error.InternalException;
            return volumes.byChunk(output[0..layout.total_len], volume_size, self.run.core.workspace_state);
        }
    };
};

const rar_header_scratch_size = 2 * 1024 * 1024 + 16;

const StateOctet = extern struct { bytes: [8]u8 align(8) };

pub const rar = struct {
    pub const capabilities: run.Capabilities = .{ .credential_component = "rar", .volume = true };
    pub const Entry = rar_writer.RarEntry;

    fn validateAlgorithm(running: *Run) Exception!void {
        const credentials = running.credentials orelse return;
        if (credentials.algorithm != request.Credentials.default_algorithm) {
            running.cause = .unsupported_algorithm;
            return error.UnsupportedException;
        }
    }

    fn validateHeaderEncode(running: *Run) Exception!u64 {
        const header_encode = try request.headerEncode("rar", running.requestNode());
        if (header_encode == 1) return error.UnsupportedException;
        return header_encode;
    }

    pub fn fill(entry: *Entry, node: *Node, running: *Run) Exception!void {
        _ = running;
        const name = try request.bytes(node.child, "entry_name");
        if (!std.unicode.utf8ValidateSlice(name)) return error.CallException;
        entry.* = .{
            .name = name,
            .data = try request.bytes(node.child, "entry_data"),
            .mtime = @truncate(request.scalar(node.child, "entry_mtime")),
            .method = if (request.find(node.child, "entry_method")) |field| try request.narrow(u8, field.value_low) else 0,
        };
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        parts: []const []const u8,
        options: rar_archive.DecodeOptions,
        entry: rar_archive.RarInfo = undefined,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            try validateAlgorithm(running);
            _ = try validateHeaderEncode(running);
            const header_scratch = if (running.credentials != null)
                try running.core.workspace_state.take(u8, @min(rar_header_scratch_size, volumes.largest(archive, tail) + 16))
            else
                try running.core.workspace_state.take(u8, 0);
            return .{
                .run = running,
                .archive = archive,
                .parts = if (tail.len == 0) &.{} else try volumes.list(archive, tail, running.core.workspace_state),
                .options = .{
                    .password = request.Credentials.optionalPassword(running.credentials),
                    .scratch = header_scratch,
                    .kdf_rounds_limit = request.Credentials.kdfLimit(running.credentials),
                    .password_lifetime = request.Credentials.lifetime(running.credentials),
                    .failure_cause = &running.cause,
                    .provider = running.provider(),
                    .name_scratch = try running.core.workspace_state.take(u8, @min(rar_archive.rar4_name_stage_max, volumes.largest(archive, tail))),
                },
            };
        }

        pub fn count(self: *Read) Exception!u64 {
            const total = if (self.parts.len == 0)
                try rar_archive.rarInspectCountOpts(self.archive, self.run.limits().entries, self.options)
            else
                try rar_archive.rarVolumeCount(self.parts, self.run.limits().entries, self.options);
            return total;
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            const index = std.math.cast(usize, ordinal) orelse return error.ResourceException;
            self.entry = if (self.parts.len == 0)
                try rar_archive.rarInspectOrdinalOpts(self.archive, index, self.run.limits().entries, self.options)
            else
                try rar_archive.rarVolumeInspectOrdinal(self.parts, index, self.run.limits().entries, self.options);
            return infoFromRar(self.entry);
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            const index = std.math.cast(usize, ordinal) orelse return error.ResourceException;
            const entry = self.entry;
            const decrypting = self.options.password != null;
            const packed_stage = if (self.parts.len != 0)
                try self.run.core.workspace_state.take(u8, try volumes.totalBytes(self.parts))
            else if (decrypting)
                try self.run.core.workspace_state.take(u8, @min(self.archive.len, std.math.cast(usize, self.run.limits().encoded_bytes) orelse std.math.maxInt(usize)))
            else
                try self.run.core.workspace_state.take(u8, 0);
            const split_parts = try self.run.core.workspace_state.take(rar_archive.SplitPart, self.parts.len);
            const window_len = std.math.cast(usize, @max(entry.window_bytes, entry.group_window_bytes)) orelse return error.ResourceException;
            var buffers: rar_archive.DecodeBuffers = .{
                .state = &.{},
                .window = &.{},
                .table_pool = &.{},
                .pending = &.{},
                .filter_scratch = &.{},
                .ppm_heap = &.{},
                .packed_stage = packed_stage,
                .split_parts = split_parts,
            };
            if (entry.method != 0) {
                const state_octets = try self.run.core.workspace_state.take(StateOctet, (rar_archive.max_unpacker_bytes + 7) / 8);
                buffers = .{
                    .state = std.mem.sliceAsBytes(state_octets),
                    .window = try self.run.core.workspace_state.take(u8, window_len),
                    .table_pool = try self.run.core.workspace_state.take(u16, rar_archive.table_pool_words),
                    .pending = try self.run.core.workspace_state.take(rar_archive.PendingFilter, rar_archive.max_pending),
                    .filter_scratch = try self.run.core.workspace_state.take(u8, window_len + rar_archive.filter_scratch_extra),
                    .ppm_heap = try self.run.core.workspace_state.take(u8, self.run.core.workspace_state.remaining()),
                    .packed_stage = packed_stage,
                    .split_parts = split_parts,
                };
            }
            return if (self.parts.len == 0)
                rar_archive.rarDecodeOrdinal(self.archive, index, output, &buffers, self.options)
            else
                rar_archive.rarVolumeDecodeOrdinal(self.parts, index, output, &buffers, self.options);
        }
    };

    pub const Write = struct {
        run: *Run,
        entries: []const Entry,
        options: rar_writer.WriteOptions,
        buffers: rar_writer.WriteBuffers,

        pub fn init(running: *Run, entries: []const Entry) Exception!Write {
            try validateAlgorithm(running);
            const header_encode = try validateHeaderEncode(running);
            var write_options: rar_writer.WriteOptions = .{
                .password = request.Credentials.passwordOrEmpty(running.credentials),
                .encrypt_headers = header_encode == 2,
                .kdf_rounds_limit = request.Credentials.kdfLimit(running.credentials),
                .failure_cause = &running.cause,
            };
            if (write_options.encrypt_headers and write_options.password.len == 0) return error.CallException;
            const volume_size = try request.volumeSize(running.requestNode());
            if (volume_size != 0) write_options.volume_size = std.math.cast(usize, volume_size) orelse return error.ResourceException;
            if (request.componentField(running.requestNode(), "rar", "recovery_percent")) |field| {
                write_options.recovery_percent = try request.narrow(u16, field.value_low);
            }
            var widest: usize = 0;
            var packed_total: usize = 0;
            for (entries) |entry| {
                widest = @max(widest, entry.data.len);
                packed_total = try bounds.addUsize(packed_total, try rar_writer.packedBoundEx(entry, write_options.password.len != 0 and !entry.is_directory));
            }
            const sizes = try rar_writer.pack50Sizes(widest);
            const packed_buf = try running.core.workspace_state.take(u8, packed_total);
            var buffers = rar_writer.WriteBuffers{
                .hash = try running.core.workspace_state.take(u32, sizes.hash_words),
                .hash2 = try running.core.workspace_state.take(u32, sizes.hash2_words),
                .hash3 = try running.core.workspace_state.take(u32, sizes.hash3_words),
                .bt_left = try running.core.workspace_state.take(u32, sizes.bt_words),
                .bt_right = try running.core.workspace_state.take(u32, sizes.bt_words),
                .tokens = try running.core.workspace_state.take(rar_writer.LzToken, sizes.token_count),
                .staging = try running.core.workspace_state.take(u8, sizes.staging_bytes),
                .packed_buf = packed_buf,
                .packed_sizes = try running.core.workspace_state.take(usize, entries.len),
                .crypt_salts = try running.core.workspace_state.take([16]u8, entries.len),
                .crypt_ivs = try running.core.workspace_state.take([16]u8, entries.len),
            };
            if (write_options.recovery_percent != 0) {
                buffers.rs_exp = try running.core.workspace_state.take(u16, rar_recovery.gf_exp_len);
                buffers.rs_log = try running.core.workspace_state.take(u32, rar_recovery.gf_log_len);
            }
            return .{
                .run = running,
                .entries = entries,
                .options = write_options,
                .buffers = buffers,
            };
        }

        pub fn size(self: *Write) Exception!u64 {
            return try rar_writer.rarWriteSizeEx(self.entries, &self.buffers, self.options);
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return rar_writer.rarEncodeEx(self.entries, output, &self.buffers, self.run.provider(), self.options);
        }

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!run.Extent {
            _ = volume_size;
            const plan = try rar_writer.rarVolumeSize(self.entries, &self.buffers, self.options);
            return .{ .total = plan.total, .count = plan.count };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: run.Extent) Exception![]const []const u8 {
            _ = volume_size;
            const slices = try self.run.core.workspace_state.take([]u8, extent.count);
            if (try rar_writer.rarEncodeVolumes(self.entries, output, slices, &self.buffers, self.run.provider(), self.options) != extent.count) return error.InternalException;
            const parts = try self.run.core.workspace_state.take([]const u8, extent.count);
            for (slices, 0..) |slice, index| parts[index] = slice;
            return parts;
        }
    };
};

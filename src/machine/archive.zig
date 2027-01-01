const std = @import("std");

const seam = @import("seam");
const substrate = @import("substrate");

const catalog = @import("../abi/catalog.zig");
const abi = @import("../abi/types.zig");
const age_archive = @import("../representation/age/onprem.zig");
const apfs_archive = @import("../representation/apfs/onprem.zig");
const archive_engine = @import("../representation/archive.zig");
const cpio_archive = @import("../representation/cpio/onprem.zig");
const dwarfs_archive = @import("../representation/dwarfs/onprem.zig");
pub const entry_mod = @import("../representation/entry.zig");
const iso_archive = @import("../representation/iso/onprem.zig");
const pkg_archive = @import("../representation/pkg/onprem.zig");
const rar_archive = @import("../representation/rar/onprem.zig");
const rar_recovery = @import("../representation/rar/recovery.zig");
const rar_writer = @import("../representation/rar/writer.zig");
const sevenzip_archive = @import("../representation/sevenzip/onprem.zig");
const sevenzip_seam = @import("../representation/sevenzip/seam.zig");
const squashfs_seam = @import("../representation/squashfs/seam.zig");
const tar_archive = @import("../representation/tar/onprem.zig");
const tar_seam = @import("../representation/tar/seam.zig");
const wim_archive = @import("../representation/wim/onprem.zig");
const xar_archive = @import("../representation/xar/onprem.zig");
const xip_archive = @import("../representation/xip/onprem.zig");
const zip_archive = @import("../representation/zip/onprem.zig");
const zip_seam = @import("../representation/zip/seam.zig");

pub const Provider = seam.Provider;
const bounds = substrate.primitive.bounds;
const crypto = substrate.primitive.crypto;
pub const Exception = substrate.primitive.exception.Exception;
const io_prim = substrate.primitive.io;
pub const Workspace = io_prim.Workspace;
pub const Limits = substrate.primitive.limits.Limits;
pub const Info = entry_mod.Info;

pub const Extent = struct { total: u64, count: usize };

pub const Credentials = struct {
    pub const default_algorithm: u8 = 3;

    password: []const u8,
    algorithm: u8 = default_algorithm,
    kdf_rounds_limit: u64 = 0,
    password_lifetime: u64 = 0,

    pub fn optionalPassword(held: ?Credentials) ?[]const u8 {
        return if (held) |present| present.password else null;
    }

    pub fn passwordOrEmpty(held: ?Credentials) []const u8 {
        return if (held) |present| present.password else &.{};
    }

    pub fn kdfLimit(held: ?Credentials) u64 {
        return if (held) |present| present.kdf_rounds_limit else 0;
    }

    pub fn lifetime(held: ?Credentials) u64 {
        return if (held) |present| present.password_lifetime else 0;
    }
};

pub const Run = struct {
    pub const Core = struct {
        workspace_state: *Workspace,
        provider_value: Provider,
        limits_value: Limits,

        pub fn provider(self: Core) Provider {
            return self.provider_value;
        }

        pub fn limits(self: Core) Limits {
            return self.limits_value;
        }
    };

    core: Core,
    credentials: ?Credentials = null,
    cause: crypto.FailureCause = .none,
    comment: []const u8 = &.{},
    data_descriptor: bool = false,
    header_encode: u64 = 0,
    recovery_percent: u16 = 0,
    volume_size: u64 = 0,
    age_identity: ?[]const u8 = null,
    age_recipient: ?[]const u8 = null,
    age_work_factor: ?u64 = null,
    age_armor: bool = false,

    pub fn provider(self: Run) Provider {
        return self.core.provider();
    }

    pub fn limits(self: Run) Limits {
        return self.core.limits();
    }
};

pub const State = struct {
    run: Run,
    workspace_obj: Workspace,
    tracker: usize = 0,
    format: abi.Format = 0,
    parts: []const []const u8 = &.{},
    archive: []const u8 = &.{},
    count: u64 = 0,
    cursor_mark: usize = 0,
    entries_ptr: [*]u8 = undefined,
    entries_len: usize = 0,
    manifest: []const abi.Metadata = &.{},
    output: []u8 = &.{},
    parts_out: []const []const u8 = &.{},
    state_bytes: [4096]u8 align(8) = undefined,
};

pub fn credentialFormat(format: abi.Format) bool {
    return format == fmt_age or format == fmt_zip or format == fmt_sevenzip or format == fmt_rar;
}

pub fn supportsSplit(format: abi.Format) bool {
    return format == fmt_tar or format == fmt_wim or format == fmt_zip or format == fmt_sevenzip or format == fmt_rar;
}

pub const fmt_tar: abi.Format = catalog.formatValue("tar").?;
pub const fmt_zip: abi.Format = catalog.formatValue("zip").?;
pub const fmt_sevenzip: abi.Format = catalog.formatValue("sevenzip").?;
pub const fmt_rar: abi.Format = catalog.formatValue("rar").?;
pub const fmt_cpio: abi.Format = catalog.formatValue("cpio").?;
pub const fmt_xar: abi.Format = catalog.formatValue("xar").?;
pub const fmt_xip: abi.Format = catalog.formatValue("xip").?;
pub const fmt_pkg: abi.Format = catalog.formatValue("pkg").?;
pub const fmt_wim: abi.Format = catalog.formatValue("wim").?;
pub const fmt_age: abi.Format = catalog.formatValue("age").?;
pub const fmt_apfs: abi.Format = catalog.formatValue("apfs").?;
pub const fmt_dwarfs: abi.Format = catalog.formatValue("dwarfs").?;
pub const fmt_iso: abi.Format = catalog.formatValue("iso").?;
pub const fmt_squashfs: abi.Format = catalog.formatValue("squashfs").?;

pub fn volumesList(head: []const u8, tail: []const []const u8, workspace: *Workspace) Exception![]const []const u8 {
    const parts = try workspace.take([]const u8, 1 + tail.len);
    parts[0] = head;
    for (tail, 0..) |part, index| parts[1 + index] = part;
    return parts;
}

pub fn volumesLargest(head: []const u8, tail: []const []const u8) usize {
    var widest = head.len;
    for (tail) |part| {
        if (part.len > widest) widest = part.len;
    }
    return widest;
}

pub fn volumesSetBytes(head: []const u8, tail: []const []const u8) Exception!usize {
    var total = head.len;
    for (tail) |part| total = try bounds.addUsize(total, part.len);
    return total;
}

pub fn volumesTotalBytes(parts: []const []const u8) Exception!usize {
    var total: usize = 0;
    for (parts) |part| total = try bounds.addUsize(total, part.len);
    return total;
}

pub fn volumesByChunk(set: []const u8, volume_size: u64, workspace: *Workspace) Exception![]const []const u8 {
    const width = std.math.cast(usize, volume_size) orelse return error.ResourceException;
    if (width == 0) return error.CallException;
    if (set.len == 0) return &.{};
    const count = 1 + (set.len - 1) / width;
    const parts = try workspace.take([]const u8, count);
    var at: usize = 0;
    for (0..count) |index| {
        const take = @min(width, set.len - at);
        parts[index] = set[at..][0..take];
        at += take;
    }
    return parts;
}

pub fn volumesByLength(set: []const u8, lengths: []const u64, workspace: *Workspace) Exception![]const []const u8 {
    const parts = try workspace.take([]const u8, lengths.len);
    var at: usize = 0;
    for (lengths, 0..) |len, index| {
        const take = std.math.cast(usize, len) orelse return error.ResourceException;
        if ((bounds.addUsize(at, take) catch return error.InternalException) > set.len) return error.InternalException;
        parts[index] = set[at..][0..take];
        at += take;
    }
    if (at != set.len) return error.InternalException;
    return parts;
}

fn narrow(comptime T: type, value: u64) Exception!T {
    return std.math.cast(T, value) orelse error.CallException;
}

pub fn manifestOf(metadata: *const abi.Metadata, data: []const u8, method: ?u64, filter: ?u64) entry_mod.Manifest {
    var manifest: entry_mod.Manifest = .{};
    const flags = metadata.flags;
    if ((flags & abi.metadata_flags.name) != 0 and metadata.name != null) {
        manifest.name = metadata.name.?[0..@intCast(metadata.name_length)];
        manifest.flags.name = true;
    }
    manifest.data = data;
    manifest.flags.data = true;
    if ((flags & abi.metadata_flags.link) != 0 and metadata.link != null) {
        manifest.link_name = metadata.link.?[0..@intCast(metadata.link_length)];
        manifest.flags.link_name = true;
    }
    if ((flags & abi.metadata_flags.size) != 0) {
        manifest.size = metadata.size;
        manifest.flags.size = true;
    }
    if ((flags & abi.metadata_flags.mtime) != 0) {
        manifest.mtime = metadata.mtime;
        manifest.flags.mtime = true;
    }
    if ((flags & abi.metadata_flags.mode) != 0) {
        manifest.mode = metadata.mode;
        manifest.flags.mode = true;
    }
    if ((flags & abi.metadata_flags.uid) != 0) {
        manifest.uid = metadata.uid;
        manifest.flags.uid = true;
    }
    if ((flags & abi.metadata_flags.gid) != 0) {
        manifest.gid = metadata.gid;
        manifest.flags.gid = true;
    }
    if ((flags & abi.metadata_flags.type) != 0) {
        manifest.typeflag = metadata.type;
        manifest.flags.typeflag = true;
    }
    if (method) |value| {
        manifest.method = value;
        manifest.flags.method = true;
    }
    if (filter) |value| {
        manifest.filter = value;
        manifest.flags.filter = true;
    }
    return manifest;
}

pub fn methodCode(value: entry_mod.Method) u32 {
    return switch (value) {
        .store => abi.compression_method.store,
        .shrink => abi.compression_method.shrink,
        .implode => abi.compression_method.implode,
        .deflate => abi.compression_method.deflate,
        .deflate64 => abi.compression_method.deflate64,
        .bzip2 => abi.compression_method.bzip2,
        .lzma => abi.compression_method.lzma,
        .lzma2 => abi.compression_method.lzma2,
        .xz => abi.compression_method.xz,
        .zstd => abi.compression_method.zstd,
        .lz4 => abi.compression_method.lz4,
        .lzo => abi.compression_method.lzo,
        .ppmd => abi.compression_method.ppmd,
        .rar => abi.compression_method.rar,
        .xpress => abi.compression_method.xpress,
        .lzx => abi.compression_method.lzx,
        .lzms => abi.compression_method.lzms,
        .jpeg => abi.compression_method.jpeg,
        .wavpack => abi.compression_method.wavpack,
    };
}

pub fn encodingCode(value: entry_mod.NameEncoding) u32 {
    return switch (value) {
        .utf8 => abi.name_encoding.utf8,
        .cp437 => abi.name_encoding.cp437,
        .bytes => abi.name_encoding.bytes,
    };
}

fn zipMethod(raw: zip_archive.Info) ?entry_mod.Method {
    return switch (raw.actual_method) {
        zip_archive.method_store => .store,
        zip_archive.method_shrink => .shrink,
        zip_archive.method_implode => .implode,
        zip_archive.method_deflate => .deflate,
        zip_archive.method_deflate64 => .deflate64,
        zip_archive.method_bzip2 => .bzip2,
        zip_archive.method_lzma => .lzma,
        zip_archive.method_zstd => .zstd,
        zip_archive.method_xz => .xz,
        zip_archive.method_jpeg => .jpeg,
        zip_archive.method_wavpack => .wavpack,
        zip_archive.method_ppmd => .ppmd,
        else => null,
    };
}

fn sevenZipMethod(coder: sevenzip_archive.Coder) ?entry_mod.Method {
    return switch (coder) {
        .copy => .store,
        .deflate => .deflate,
        .bzip2 => .bzip2,
        .lzma => .lzma,
        .lzma2 => .lzma2,
        .ppmd => .ppmd,
        .delta, .x86, .ppc, .ia64, .arm, .armt, .sparc, .arm64, .riscv, .bcj2 => null,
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
        .method = .store,
        .encrypted = false,
        .encoding = entry_mod.nameEncoding(raw.name),
    };
}

fn infoFromZip(raw: zip_archive.Info) Info {
    return .{
        .size = raw.uncompressed_size,
        .name = raw.name,
        .typeflag = raw.typeflag,
        .method = zipMethod(raw),
        .encrypted = raw.encrypted,
        .encoding = raw.name_encoding,
    };
}

fn infoFromSevenZip(raw: sevenzip_archive.Info) Info {
    return .{
        .size = raw.size,
        .name = raw.name,
        .mtime = raw.modification_time,
        .typeflag = raw.typeflag,
        .method = if (raw.coder) |coder| sevenZipMethod(coder) else null,
        .encrypted = raw.encrypted,
        .encoding = .utf8,
    };
}

fn infoFromWim(raw: wim_archive.EntryInfo) Info {
    return .{
        .size = raw.size,
        .name = raw.name,
        .method = raw.method,
        .encrypted = false,
        .encoding = .utf8,
    };
}

fn infoFromRar(raw: rar_archive.RarInfo) Info {
    return .{
        .size = raw.size,
        .name = raw.name,
        .mtime = raw.mtime,
        .method = if (raw.method == 0) .store else .rar,
        .encrypted = raw.encrypted,
        .encoding = if (raw.family == .rar5) .utf8 else entry_mod.nameEncoding(raw.name),
    };
}

fn infoFromCpio(raw: cpio_archive.Record) Info {
    return .{
        .size = raw.size,
        .name = raw.name,
        .mtime = raw.modification_time,
        .uid = raw.uid,
        .method = .store,
        .encrypted = false,
        .encoding = entry_mod.nameEncoding(raw.name),
    };
}

fn infoFromChained(raw: xip_archive.EntryInfo) Info {
    return infoFromCpio(raw.record);
}

fn requireInternalProvider(running: *Run) Exception!void {
    return switch (running.provider()) {
        .onprem, .offprem => {},
        .vendor, .system => return error.UnsupportedException,
    };
}

fn sizeEntries(comptime S: type) fn ([]const entry_mod.Manifest, []u8) Exception!u64 {
    return struct {
        fn size(entries: []const entry_mod.Manifest, scratch: []u8) Exception!u64 {
            _ = scratch;
            return S.archiveSize(entries);
        }
    }.size;
}

const codec_xar = archive_engine.Onprem(xar_archive, Run, xar_archive.archiveSize);
const codec_squashfs = archive_engine.Seam(squashfs_seam, Run, squashfs_seam.archiveSize);
const codec_apfs = archive_engine.Onprem(apfs_archive, Run, apfs_archive.archiveSize);
const codec_dwarfs = archive_engine.Onprem(dwarfs_archive, Run, dwarfs_archive.archiveSize);
const codec_iso = archive_engine.Onprem(iso_archive, Run, sizeEntries(iso_archive));

const codec_xip = struct {
    pub const Entry = entry_mod.Manifest;

    pub fn fromManifest(manifest: entry_mod.Manifest, running: *Run) Exception!Entry {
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
                .scratch = try running.core.workspace_state.take(u8, xip_archive.scratch_size),
            };
        }

        pub fn count(self: *Read) Exception!u64 {
            return xip_archive.Slice.inspectCount(self.archive, self.scratch);
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            const info = try xip_archive.Slice.inspectOrdinal(self.archive, ordinal, self.scratch);
            return infoFromChained(info);
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            return xip_archive.Slice.decodeOrdinal(self.archive, ordinal, output, self.scratch);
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

const codec_cpio = struct {
    pub const Entry = entry_mod.Manifest;

    pub fn fromManifest(manifest: entry_mod.Manifest, running: *Run) Exception!Entry {
        _ = running;
        return manifest;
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

const codec_pkg = struct {
    pub const Entry = entry_mod.Manifest;

    pub fn fromManifest(manifest: entry_mod.Manifest, running: *Run) Exception!Entry {
        _ = running;
        return manifest;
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

const codec_age = struct {
    pub const Entry = entry_mod.Manifest;

    pub fn fromManifest(manifest: entry_mod.Manifest, running: *Run) Exception!Entry {
        _ = running;
        return manifest;
    }

    fn parseOptions(running: *Run) Exception!age_archive.Options {
        var selected = age_archive.Options{ .password = Credentials.passwordOrEmpty(running.credentials) };
        if (running.age_identity) |bytes| selected.identity = bytes;
        if (running.age_recipient) |bytes| selected.recipient = bytes;
        if (running.age_work_factor) |value| {
            const wf = try narrow(u8, value);
            if (wf > age_archive.scrypt_work_factor_max) return error.UnsupportedException;
            selected.work_factor = wf;
        }
        selected.armor = running.age_armor;
        return selected;
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        options: age_archive.Options,
        scratch: []u8,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            _ = tail;
            const selected = try parseOptions(running);
            return .{
                .run = running,
                .archive = archive,
                .options = selected,
                .scratch = try running.core.workspace_state.take(u8, try age_archive.readScratchSize(selected, archive)),
            };
        }

        pub fn count(self: *Read) Exception!u64 {
            _ = age_archive.inspectCountEx(self.archive, self.options, self.scratch) catch |err| {
                self.run.cause = switch (err) {
                    error.IntegrityException => .wrong_password,
                    error.ResourceException => .kdf_limit,
                    error.UnsupportedException => .unsupported_algorithm,
                    else => .none,
                };
                return err;
            };
            return 1;
        }

        pub fn locate(self: *Read, ordinal: u64) Exception!Info {
            return age_archive.inspectOrdinal(self.archive, ordinal, self.options, self.scratch) catch |err| {
                self.run.cause = switch (err) {
                    error.IntegrityException => .wrong_password,
                    error.ResourceException => .kdf_limit,
                    error.UnsupportedException => .unsupported_algorithm,
                    else => .none,
                };
                return err;
            };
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
            const selected = try parseOptions(running);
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

const codec_wim = struct {
    pub const Entry = entry_mod.Manifest;

    pub fn fromManifest(manifest: entry_mod.Manifest, running: *Run) Exception!Entry {
        _ = running;
        return manifest;
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        parts: []const []const u8,
        scratch: []u8,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            const parts: []const []const u8 = if (tail.len == 0) &.{} else try volumesList(archive, tail, running.core.workspace_state);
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

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!Extent {
            const required = std.math.cast(usize, try self.size()) orelse return error.ResourceException;
            self.encoded = try self.run.core.workspace_state.take(u8, required);
            if (try self.encode(self.encoded) != required) return error.InternalException;
            self.split_scratch = try self.run.core.workspace_state.take(u8, try wim_archive.splitScratchLen(self.encoded));
            const plan = try wim_archive.wimSplitPlan(self.encoded, volume_size, self.split_scratch);
            return .{ .total = plan.total, .count = plan.count };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: Extent) Exception![]const []const u8 {
            const lengths = try self.run.core.workspace_state.take(u64, extent.count);
            const emitted = try wim_archive.wimSplitEmit(self.encoded, volume_size, output, lengths, self.split_scratch);
            if (emitted.total != extent.total or emitted.count != extent.count) return error.InternalException;
            return volumesByLength(output, lengths[0..emitted.count], self.run.core.workspace_state);
        }
    };
};

const codec_tar = struct {
    pub const Entry = entry_mod.Manifest;

    pub fn fromManifest(manifest: entry_mod.Manifest, running: *Run) Exception!Entry {
        _ = running;
        return manifest;
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        parts: []const []const u8,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            return .{
                .run = running,
                .archive = archive,
                .parts = if (tail.len == 0) &.{} else try volumesList(archive, tail, running.core.workspace_state),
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
            named.encoding = entry_mod.nameEncoding(joined);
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

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!Extent {
            const plan = try tar_seam.volumeSizeGnu(self.run.provider(), self.entries, volume_size);
            return .{ .total = plan.total, .count = plan.count };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: Extent) Exception![]const []const u8 {
            const lengths = try self.run.core.workspace_state.take(u64, extent.count);
            const emitted = try tar_seam.volumeEncodeGnu(self.run.provider(), self.entries, output, lengths, volume_size);
            if (emitted.total != extent.total or emitted.count != extent.count) return error.InternalException;
            return volumesByLength(output, lengths[0..emitted.count], self.run.core.workspace_state);
        }
    };
};

const codec_zip = struct {
    pub const Entry = zip_archive.Entry;

    pub fn fromManifest(manifest: entry_mod.Manifest, running: *Run) Exception!Entry {
        const directory = zip_archive.isDirectoryName(manifest.name);
        const permissions: u32 = if (manifest.flags.mode)
            try narrow(u32, manifest.mode)
        else if (directory)
            0o755
        else
            0o644;
        const method: u16 = if (directory)
            0
        else if (manifest.flags.method)
            try narrow(u16, manifest.method)
        else
            8;
        const stamp = zip_archive.dosStamp(manifest.mtime);
        var entry: Entry = .{
            .name = manifest.name,
            .data = manifest.data,
            .method = method,
            .dos_time = stamp.time,
            .dos_date = stamp.date,
            .external_attributes = zip_archive.externalAttributes(permissions, directory),
        };
        if (running.data_descriptor and !directory) entry.flags |= 0x0008;
        if (directory) return entry;
        const credentials = running.credentials orelse return entry;
        entry.encrypted = true;
        entry.password = credentials.password;
        entry.zipcrypto = credentials.algorithm == 0;
        if (!entry.zipcrypto) entry.aes_strength = credentials.algorithm;
        entry.kdf_rounds_limit = credentials.kdf_rounds_limit;
        entry.password_lifetime = credentials.password_lifetime;
        return entry;
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        parts: []const []const u8,
        join: []u8,
        disk_starts: []usize,
        entry: zip_archive.Info = undefined,
        located_ordinal: ?usize = null,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            var selected: Read = .{
                .run = running,
                .archive = archive,
                .parts = &.{},
                .join = &.{},
                .disk_starts = &.{},
            };
            if (tail.len != 0) {
                selected.parts = try volumesList(archive, tail, running.core.workspace_state);
                selected.join = try running.core.workspace_state.take(u8, try volumesSetBytes(archive, tail));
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
            self.located_ordinal = index;
            return infoFromZip(self.entry);
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            const index = std.math.cast(usize, ordinal) orelse return error.CallException;
            if (!ordinalLocated(self.located_ordinal, ordinal)) return error.CallException;
            if (zip_seam.isExternal(self.run.provider())) {
                if (self.parts.len != 0) return error.UnsupportedException;
                return zip_seam.decodeOrdinal(self.run.provider(), self.archive, index, output, .{ .failure_cause = &self.run.cause });
            }
            const buffers = zip_archive.decodeBuffers(self.entry);
            const staging = try self.run.core.workspace_state.take(u8, buffers.staging);
            const history = try self.run.core.workspace_state.take(u8, buffers.history);
            const options: zip_archive.ZipDecodeOptions = .{
                .password = Credentials.optionalPassword(self.run.credentials),
                .kdf_rounds_limit = Credentials.kdfLimit(self.run.credentials),
                .password_lifetime = Credentials.lifetime(self.run.credentials),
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
            if (zip_seam.isExternal(running.provider())) {
                return .{
                    .run = running,
                    .entries = entries,
                    .comment = running.comment,
                    .history = &.{},
                    .scratch = &.{},
                };
            }
            const history = try running.core.workspace_state.take(u8, zip_archive.writeHistorySize(entries));
            const scratch = try running.core.workspace_state.take(u8, try zip_archive.writeScratchSize(entries));
            return .{
                .run = running,
                .entries = entries,
                .comment = running.comment,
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

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!Extent {
            const total = try zip_seam.spannedRequiredSize(self.run.provider(), self.entries, self.comment, self.history, self.scratch, &self.run.cause);
            const plan = try zip_seam.spannedVolumeExtents(self.run.provider(), total, volume_size);
            return .{ .total = total, .count = std.math.cast(usize, plan.volumes) orelse return error.ResourceException };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: Extent) Exception![]const []const u8 {
            const result = try zip_seam.encodeSpanned(self.run.provider(), self.entries, self.comment, output, volume_size, self.history, self.scratch, &self.run.cause);
            if (result.total_len != extent.total) return error.InternalException;
            return volumesByChunk(output[0..result.total_len], volume_size, self.run.core.workspace_state);
        }
    };
};

const codec_sevenzip = struct {
    pub const Entry = sevenzip_archive.Entry;

    pub fn fromManifest(manifest: entry_mod.Manifest, running: *Run) Exception!Entry {
        var entry: Entry = .{
            .name = manifest.name,
            .data = manifest.data,
            .coder = if (manifest.flags.method) try method(manifest.method) else .copy,
            .seal = if (running.credentials) |credentials| .{
                .password = credentials.password,
                .kdf_rounds_limit = credentials.kdf_rounds_limit,
                .password_lifetime = credentials.password_lifetime,
            } else null,
        };
        if (manifest.flags.filter) {
            const slot = try running.core.workspace_state.take(sevenzip_archive.Coder, 1);
            slot[0] = try method(manifest.filter);
            entry.filters = slot;
        }
        return entry;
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
                try sevenzip_seam.joinVolumes(running.provider(), try volumesList(archive, tail, running.core.workspace_state), running.core.workspace_state, running.limits());
            return .{
                .run = running,
                .archive = joined,
            };
        }

        fn loadOptions(self: *Read) sevenzip_archive.Options {
            return .{
                .password = Credentials.optionalPassword(self.run.credentials),
                .kdf_rounds_limit = Credentials.kdfLimit(self.run.credentials),
                .password_lifetime = Credentials.lifetime(self.run.credentials),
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
            const header_encode = running.header_encode;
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
                    .password = Credentials.passwordOrEmpty(running.credentials),
                    .kdf_rounds_limit = Credentials.kdfLimit(running.credentials),
                    .password_lifetime = Credentials.lifetime(running.credentials),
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

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!Extent {
            const required = std.math.cast(usize, try self.size()) orelse return error.ResourceException;
            const layout = try sevenzip_seam.volumeExtents(self.run.provider(), required, volume_size);
            return .{ .total = layout.total_len, .count = std.math.cast(usize, layout.volumes) orelse return error.ResourceException };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: Extent) Exception![]const []const u8 {
            const layout = try sevenzip_seam.writeVolumes(self.run.provider(), self.entries, self.packed_entries, output, volume_size, self.run.core.workspace_state, self.run.limits(), self.header);
            if (layout.total_len != extent.total or layout.volumes != extent.count) return error.InternalException;
            return volumesByChunk(output[0..layout.total_len], volume_size, self.run.core.workspace_state);
        }
    };
};

const rar_header_scratch_size = 2 * 1024 * 1024 + 16;

const StateOctet = extern struct { bytes: [8]u8 align(8) };

const codec_rar = struct {
    pub const Entry = rar_writer.RarEntry;

    fn validateAlgorithm(running: *Run) Exception!void {
        const credentials = running.credentials orelse return;
        if (credentials.algorithm != Credentials.default_algorithm) {
            running.cause = .unsupported_algorithm;
            return error.UnsupportedException;
        }
    }

    fn validateHeaderEncode(running: *Run) Exception!u64 {
        const header_encode = running.header_encode;
        if (header_encode == 1) return error.UnsupportedException;
        return header_encode;
    }

    pub fn fromManifest(manifest: entry_mod.Manifest, running: *Run) Exception!Entry {
        _ = running;
        if (!std.unicode.utf8ValidateSlice(manifest.name)) return error.CallException;
        return .{
            .name = manifest.name,
            .data = manifest.data,
            .mtime = @truncate(manifest.mtime),
            .method = if (manifest.flags.method) try narrow(u8, manifest.method) else 0,
        };
    }

    pub const Read = struct {
        run: *Run,
        archive: []const u8,
        parts: []const []const u8,
        options: rar_archive.DecodeOptions,
        entry: rar_archive.RarInfo = undefined,
        located_ordinal: ?usize = null,

        pub fn init(running: *Run, archive: []const u8, tail: []const []const u8) Exception!Read {
            try validateAlgorithm(running);
            _ = try validateHeaderEncode(running);
            const header_scratch = if (running.credentials != null)
                try running.core.workspace_state.take(u8, @min(rar_header_scratch_size, volumesLargest(archive, tail) +| 16))
            else
                try running.core.workspace_state.take(u8, 0);
            return .{
                .run = running,
                .archive = archive,
                .parts = if (tail.len == 0) &.{} else try volumesList(archive, tail, running.core.workspace_state),
                .options = .{
                    .password = Credentials.optionalPassword(running.credentials),
                    .scratch = header_scratch,
                    .kdf_rounds_limit = Credentials.kdfLimit(running.credentials),
                    .password_lifetime = Credentials.lifetime(running.credentials),
                    .failure_cause = &running.cause,
                    .provider = running.provider(),
                    .name_scratch = try running.core.workspace_state.take(u8, @min(rar_archive.rar4_name_stage_max, volumesLargest(archive, tail))),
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
            const index = std.math.cast(usize, ordinal) orelse return error.CallException;
            self.entry = if (self.parts.len == 0)
                try rar_archive.rarInspectOrdinalOpts(self.archive, index, self.run.limits().entries, self.options)
            else
                try rar_archive.rarVolumeInspectOrdinal(self.parts, index, self.run.limits().entries, self.options);
            self.located_ordinal = index;
            return infoFromRar(self.entry);
        }

        pub fn read(self: *Read, ordinal: u64, output: []u8) Exception!usize {
            const index = std.math.cast(usize, ordinal) orelse return error.CallException;
            if (!ordinalLocated(self.located_ordinal, ordinal)) return error.CallException;
            const entry = self.entry;
            const decrypting = self.options.password != null;
            const packed_stage = if (self.parts.len != 0)
                try self.run.core.workspace_state.take(u8, try volumesTotalBytes(self.parts))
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
                .password = Credentials.passwordOrEmpty(running.credentials),
                .encrypt_headers = header_encode == 2,
                .kdf_rounds_limit = Credentials.kdfLimit(running.credentials),
                .failure_cause = &running.cause,
            };
            if (write_options.encrypt_headers and write_options.password.len == 0) return error.CallException;
            if (running.volume_size != 0) write_options.volume_size = std.math.cast(usize, running.volume_size) orelse return error.ResourceException;
            write_options.recovery_percent = running.recovery_percent;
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
            return try rar_writer.rarWriteSizeEx(self.entries, &self.buffers, self.run.provider(), self.options);
        }

        pub fn encode(self: *Write, output: []u8) Exception!usize {
            return rar_writer.rarEncodeEx(self.entries, output, &self.buffers, self.run.provider(), self.options);
        }

        pub fn volumePlan(self: *Write, volume_size: u64) Exception!Extent {
            _ = volume_size;
            const plan = try rar_writer.rarVolumeSize(self.entries, &self.buffers, self.run.provider(), self.options);
            return .{ .total = plan.total, .count = plan.count };
        }

        pub fn volumeEmit(self: *Write, output: []u8, volume_size: u64, extent: Extent) Exception![]const []const u8 {
            _ = volume_size;
            const slices = try self.run.core.workspace_state.take([]u8, extent.count);
            if (try rar_writer.rarEncodeVolumes(self.entries, output, slices, &self.buffers, self.run.provider(), self.options) != extent.count) return error.InternalException;
            const parts = try self.run.core.workspace_state.take([]const u8, extent.count);
            for (slices, 0..) |slice, index| parts[index] = slice;
            return parts;
        }
    };
};

fn readPtr(state: *State, comptime Codec: type) *Codec.Read {
    const ptr: *Codec.Read = @ptrCast(@alignCast(&state.state_bytes));
    return ptr;
}

fn writePtr(state: *State, comptime Codec: type) *Codec.Write {
    const ptr: *Codec.Write = @ptrCast(@alignCast(&state.state_bytes));
    return ptr;
}

fn entriesSlice(state: *State, comptime Codec: type) []const Codec.Entry {
    const ptr: [*]const Codec.Entry = @ptrCast(@alignCast(state.entries_ptr));
    return ptr[0..state.entries_len];
}

pub fn buildEntries(state: *State, manifests: []const entry_mod.Manifest) Exception!void {
    const ws = state.run.core.workspace_state;
    switch (state.format) {
        fmt_tar => try buildEntriesImpl(state, codec_tar, manifests),
        fmt_zip => try buildEntriesImpl(state, codec_zip, manifests),
        fmt_sevenzip => try buildEntriesImpl(state, codec_sevenzip, manifests),
        fmt_rar => try buildEntriesImpl(state, codec_rar, manifests),
        fmt_cpio => try buildEntriesImpl(state, codec_cpio, manifests),
        fmt_xar => try buildEntriesImpl(state, codec_xar, manifests),
        fmt_xip => try buildEntriesImpl(state, codec_xip, manifests),
        fmt_pkg => try buildEntriesImpl(state, codec_pkg, manifests),
        fmt_wim => try buildEntriesImpl(state, codec_wim, manifests),
        fmt_age => try buildEntriesImpl(state, codec_age, manifests),
        fmt_apfs => try buildEntriesImpl(state, codec_apfs, manifests),
        fmt_dwarfs => try buildEntriesImpl(state, codec_dwarfs, manifests),
        fmt_iso => try buildEntriesImpl(state, codec_iso, manifests),
        fmt_squashfs => try buildEntriesImpl(state, codec_squashfs, manifests),
        else => return error.UnsupportedException,
    }
    _ = ws;
}

fn buildEntriesImpl(state: *State, comptime Codec: type, manifests: []const entry_mod.Manifest) Exception!void {
    const entries = try state.run.core.workspace_state.take(Codec.Entry, manifests.len);
    for (manifests, 0..) |manifest, index| {
        entries[index] = try Codec.fromManifest(manifest, &state.run);
    }
    state.entries_ptr = @ptrCast(entries.ptr);
    state.entries_len = entries.len;
}

pub fn readInit(state: *State) Exception!void {
    const tail: []const []const u8 = if (state.parts.len > 1) state.parts[1..] else &.{};
    switch (state.format) {
        fmt_tar => readPtr(state, codec_tar).* = try codec_tar.Read.init(&state.run, state.archive, tail),
        fmt_zip => readPtr(state, codec_zip).* = try codec_zip.Read.init(&state.run, state.archive, tail),
        fmt_sevenzip => readPtr(state, codec_sevenzip).* = try codec_sevenzip.Read.init(&state.run, state.archive, tail),
        fmt_rar => readPtr(state, codec_rar).* = try codec_rar.Read.init(&state.run, state.archive, tail),
        fmt_cpio => readPtr(state, codec_cpio).* = try codec_cpio.Read.init(&state.run, state.archive, tail),
        fmt_xar => readPtr(state, codec_xar).* = try codec_xar.Read.init(&state.run, state.archive, tail),
        fmt_xip => readPtr(state, codec_xip).* = try codec_xip.Read.init(&state.run, state.archive, tail),
        fmt_pkg => readPtr(state, codec_pkg).* = try codec_pkg.Read.init(&state.run, state.archive, tail),
        fmt_wim => readPtr(state, codec_wim).* = try codec_wim.Read.init(&state.run, state.archive, tail),
        fmt_age => readPtr(state, codec_age).* = try codec_age.Read.init(&state.run, state.archive, tail),
        fmt_apfs => readPtr(state, codec_apfs).* = try codec_apfs.Read.init(&state.run, state.archive, tail),
        fmt_dwarfs => readPtr(state, codec_dwarfs).* = try codec_dwarfs.Read.init(&state.run, state.archive, tail),
        fmt_iso => readPtr(state, codec_iso).* = try codec_iso.Read.init(&state.run, state.archive, tail),
        fmt_squashfs => readPtr(state, codec_squashfs).* = try codec_squashfs.Read.init(&state.run, state.archive, tail),
        else => return error.UnsupportedException,
    }
    state.cursor_mark = state.run.core.workspace_state.cursor;
}

pub fn readCount(state: *State) Exception!u64 {
    return switch (state.format) {
        fmt_tar => readPtr(state, codec_tar).count(),
        fmt_zip => readPtr(state, codec_zip).count(),
        fmt_sevenzip => readPtr(state, codec_sevenzip).count(),
        fmt_rar => readPtr(state, codec_rar).count(),
        fmt_cpio => readPtr(state, codec_cpio).count(),
        fmt_xar => readPtr(state, codec_xar).count(),
        fmt_xip => readPtr(state, codec_xip).count(),
        fmt_pkg => readPtr(state, codec_pkg).count(),
        fmt_wim => readPtr(state, codec_wim).count(),
        fmt_age => readPtr(state, codec_age).count(),
        fmt_apfs => readPtr(state, codec_apfs).count(),
        fmt_dwarfs => readPtr(state, codec_dwarfs).count(),
        fmt_iso => readPtr(state, codec_iso).count(),
        fmt_squashfs => readPtr(state, codec_squashfs).count(),
        else => error.UnsupportedException,
    };
}

pub fn ordinalLocated(located: ?usize, ordinal: u64) bool {
    const index = std.math.cast(usize, ordinal) orelse return false;
    return located != null and located.? == index;
}

pub fn readLocate(state: *State, ordinal: u64) Exception!Info {
    return switch (state.format) {
        fmt_tar => readPtr(state, codec_tar).locate(ordinal),
        fmt_zip => readPtr(state, codec_zip).locate(ordinal),
        fmt_sevenzip => readPtr(state, codec_sevenzip).locate(ordinal),
        fmt_rar => readPtr(state, codec_rar).locate(ordinal),
        fmt_cpio => readPtr(state, codec_cpio).locate(ordinal),
        fmt_xar => readPtr(state, codec_xar).locate(ordinal),
        fmt_xip => readPtr(state, codec_xip).locate(ordinal),
        fmt_pkg => readPtr(state, codec_pkg).locate(ordinal),
        fmt_wim => readPtr(state, codec_wim).locate(ordinal),
        fmt_age => readPtr(state, codec_age).locate(ordinal),
        fmt_apfs => readPtr(state, codec_apfs).locate(ordinal),
        fmt_dwarfs => readPtr(state, codec_dwarfs).locate(ordinal),
        fmt_iso => readPtr(state, codec_iso).locate(ordinal),
        fmt_squashfs => readPtr(state, codec_squashfs).locate(ordinal),
        else => error.UnsupportedException,
    };
}

pub fn readDecode(state: *State, ordinal: u64, output: []u8) Exception!usize {
    return switch (state.format) {
        fmt_tar => readPtr(state, codec_tar).read(ordinal, output),
        fmt_zip => readPtr(state, codec_zip).read(ordinal, output),
        fmt_sevenzip => readPtr(state, codec_sevenzip).read(ordinal, output),
        fmt_rar => readPtr(state, codec_rar).read(ordinal, output),
        fmt_cpio => readPtr(state, codec_cpio).read(ordinal, output),
        fmt_xar => readPtr(state, codec_xar).read(ordinal, output),
        fmt_xip => readPtr(state, codec_xip).read(ordinal, output),
        fmt_pkg => readPtr(state, codec_pkg).read(ordinal, output),
        fmt_wim => readPtr(state, codec_wim).read(ordinal, output),
        fmt_age => readPtr(state, codec_age).read(ordinal, output),
        fmt_apfs => readPtr(state, codec_apfs).read(ordinal, output),
        fmt_dwarfs => readPtr(state, codec_dwarfs).read(ordinal, output),
        fmt_iso => readPtr(state, codec_iso).read(ordinal, output),
        fmt_squashfs => readPtr(state, codec_squashfs).read(ordinal, output),
        else => error.UnsupportedException,
    };
}

pub fn writeInit(state: *State) Exception!void {
    switch (state.format) {
        fmt_tar => writePtr(state, codec_tar).* = try codec_tar.Write.init(&state.run, entriesSlice(state, codec_tar)),
        fmt_zip => writePtr(state, codec_zip).* = try codec_zip.Write.init(&state.run, entriesSlice(state, codec_zip)),
        fmt_sevenzip => writePtr(state, codec_sevenzip).* = try codec_sevenzip.Write.init(&state.run, entriesSlice(state, codec_sevenzip)),
        fmt_rar => writePtr(state, codec_rar).* = try codec_rar.Write.init(&state.run, entriesSlice(state, codec_rar)),
        fmt_cpio => writePtr(state, codec_cpio).* = try codec_cpio.Write.init(&state.run, entriesSlice(state, codec_cpio)),
        fmt_xar => writePtr(state, codec_xar).* = try codec_xar.Write.init(&state.run, entriesSlice(state, codec_xar)),
        fmt_xip => writePtr(state, codec_xip).* = try codec_xip.Write.init(&state.run, entriesSlice(state, codec_xip)),
        fmt_pkg => writePtr(state, codec_pkg).* = try codec_pkg.Write.init(&state.run, entriesSlice(state, codec_pkg)),
        fmt_wim => writePtr(state, codec_wim).* = try codec_wim.Write.init(&state.run, entriesSlice(state, codec_wim)),
        fmt_age => writePtr(state, codec_age).* = try codec_age.Write.init(&state.run, entriesSlice(state, codec_age)),
        fmt_apfs => writePtr(state, codec_apfs).* = try codec_apfs.Write.init(&state.run, entriesSlice(state, codec_apfs)),
        fmt_dwarfs => writePtr(state, codec_dwarfs).* = try codec_dwarfs.Write.init(&state.run, entriesSlice(state, codec_dwarfs)),
        fmt_iso => writePtr(state, codec_iso).* = try codec_iso.Write.init(&state.run, entriesSlice(state, codec_iso)),
        fmt_squashfs => writePtr(state, codec_squashfs).* = try codec_squashfs.Write.init(&state.run, entriesSlice(state, codec_squashfs)),
        else => return error.UnsupportedException,
    }
    state.cursor_mark = state.run.core.workspace_state.cursor;
}

pub fn writeSize(state: *State) Exception!u64 {
    return switch (state.format) {
        fmt_tar => writePtr(state, codec_tar).size(),
        fmt_zip => writePtr(state, codec_zip).size(),
        fmt_sevenzip => writePtr(state, codec_sevenzip).size(),
        fmt_rar => writePtr(state, codec_rar).size(),
        fmt_cpio => writePtr(state, codec_cpio).size(),
        fmt_xar => writePtr(state, codec_xar).size(),
        fmt_xip => writePtr(state, codec_xip).size(),
        fmt_pkg => writePtr(state, codec_pkg).size(),
        fmt_wim => writePtr(state, codec_wim).size(),
        fmt_age => writePtr(state, codec_age).size(),
        fmt_apfs => writePtr(state, codec_apfs).size(),
        fmt_dwarfs => writePtr(state, codec_dwarfs).size(),
        fmt_iso => writePtr(state, codec_iso).size(),
        fmt_squashfs => writePtr(state, codec_squashfs).size(),
        else => error.UnsupportedException,
    };
}

pub fn writeEncode(state: *State, output: []u8, planned: ?u64) Exception!usize {
    return switch (state.format) {
        fmt_tar => writePtr(state, codec_tar).encode(output),
        fmt_zip => writePtr(state, codec_zip).encode(output),
        fmt_sevenzip => writePtr(state, codec_sevenzip).encode(output),
        fmt_rar => writePtr(state, codec_rar).encode(output),
        fmt_cpio => writePtr(state, codec_cpio).encode(output),
        fmt_xar => writePtr(state, codec_xar).encode(output),
        fmt_xip => writePtr(state, codec_xip).encode(output),
        fmt_pkg => writePtr(state, codec_pkg).encode(output),
        fmt_wim => writePtr(state, codec_wim).encode(output),
        fmt_age => writePtr(state, codec_age).encode(output),
        fmt_apfs => writePtr(state, codec_apfs).encode(output),
        fmt_dwarfs => writePtr(state, codec_dwarfs).encode(output),
        fmt_iso => writePtr(state, codec_iso).encode(output),
        fmt_squashfs => blk: {
            const w = writePtr(state, codec_squashfs);
            if (planned) |n| break :blk w.encodeSized(output, n);
            break :blk w.encode(output);
        },
        else => error.UnsupportedException,
    };
}

pub fn writeVolumePlan(state: *State, volume_size: u64) Exception!Extent {
    return switch (state.format) {
        fmt_tar => writePtr(state, codec_tar).volumePlan(volume_size),
        fmt_zip => writePtr(state, codec_zip).volumePlan(volume_size),
        fmt_sevenzip => writePtr(state, codec_sevenzip).volumePlan(volume_size),
        fmt_rar => writePtr(state, codec_rar).volumePlan(volume_size),
        fmt_wim => writePtr(state, codec_wim).volumePlan(volume_size),
        else => error.UnsupportedException,
    };
}

pub fn writeVolumeEmit(state: *State, output: []u8, volume_size: u64, extent: Extent) Exception![]const []const u8 {
    return switch (state.format) {
        fmt_tar => writePtr(state, codec_tar).volumeEmit(output, volume_size, extent),
        fmt_zip => writePtr(state, codec_zip).volumeEmit(output, volume_size, extent),
        fmt_sevenzip => writePtr(state, codec_sevenzip).volumeEmit(output, volume_size, extent),
        fmt_rar => writePtr(state, codec_rar).volumeEmit(output, volume_size, extent),
        fmt_wim => writePtr(state, codec_wim).volumeEmit(output, volume_size, extent),
        else => error.UnsupportedException,
    };
}

pub fn probeWorkspace(format: abi.Format, archive_total: usize, largest_part: usize) Exception!usize {
    const mib = 1024 * 1024;
    return switch (format) {
        fmt_tar, fmt_cpio, fmt_iso => 256 * 1024,
        fmt_xar => @max(xar_archive.scratch_size, 256 * 1024),
        fmt_xip => @max(xip_archive.scratch_size, 256 * 1024),
        fmt_pkg => @max(pkg_archive.scratch_size, 256 * 1024),
        fmt_wim => @max(archive_total / 4, 256 * 1024),
        fmt_age => @max(@min(archive_total, 2 * mib), 256 * 1024),
        fmt_zip => std.math.add(usize, @max(archive_total, 256 * 1024), 16 * mib) catch return error.ResourceException,
        fmt_sevenzip => std.math.add(usize, archive_total, mib) catch return error.ResourceException,
        fmt_rar => blk: {
            const header_scratch = @min(rar_header_scratch_size, largest_part +| 16);
            const with_name = std.math.add(usize, header_scratch, rar_archive.rar4_name_stage_max) catch return error.ResourceException;
            break :blk std.math.add(usize, with_name, 16 * mib) catch return error.ResourceException;
        },
        fmt_apfs => @max(apfs_archive.scratch_size, 256 * 1024),
        fmt_dwarfs => @max(dwarfs_archive.scratch_size, 256 * 1024),
        fmt_squashfs => @max(squashfs_seam.scratchSize(squashfs_seam.default_provider), 256 * 1024),
        else => 256 * 1024,
    };
}

comptime {
    const codecs = .{ codec_tar, codec_zip, codec_sevenzip, codec_rar, codec_cpio, codec_xar, codec_xip, codec_pkg, codec_wim, codec_age, codec_apfs, codec_dwarfs, codec_iso, codec_squashfs };
    for (codecs) |Codec| {
        if (@sizeOf(Codec.Read) > 4096) @compileError("archive read state exceeds the erased buffer");
        if (@sizeOf(Codec.Write) > 4096) @compileError("archive write state exceeds the erased buffer");
    }
}

const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;

const method_store: u16 = 0;
const method_deflate: u16 = 8;

pub fn Body(comptime c: type, comptime prefix: []const u8) type {
    const zip_open_from_source = @field(c, prefix ++ "zip_open_from_source");
    const zip_get_error = @field(c, prefix ++ "zip_get_error");
    const zip_error_code_zip = @field(c, prefix ++ "zip_error_code_zip");
    const zip_error_init = @field(c, prefix ++ "zip_error_init");
    const zip_error_fini = @field(c, prefix ++ "zip_error_fini");
    const zip_source_buffer_create = @field(c, prefix ++ "zip_source_buffer_create");
    const zip_source_buffer = @field(c, prefix ++ "zip_source_buffer");
    const zip_source_function_create = @field(c, prefix ++ "zip_source_function_create");
    const zip_source_free = @field(c, prefix ++ "zip_source_free");
    const zip_discard = @field(c, prefix ++ "zip_discard");
    const zip_close = @field(c, prefix ++ "zip_close");
    const zip_get_num_entries = @field(c, prefix ++ "zip_get_num_entries");
    const zip_stat_init = @field(c, prefix ++ "zip_stat_init");
    const zip_stat_index = @field(c, prefix ++ "zip_stat_index");
    const zip_fopen_index = @field(c, prefix ++ "zip_fopen_index");
    const zip_fread = @field(c, prefix ++ "zip_fread");
    const zip_fclose = @field(c, prefix ++ "zip_fclose");
    const zip_file_get_error = @field(c, prefix ++ "zip_file_get_error");
    const zip_set_archive_flag = @field(c, prefix ++ "zip_set_archive_flag");
    const zip_set_archive_comment = @field(c, prefix ++ "zip_set_archive_comment");
    const zip_dir_add = @field(c, prefix ++ "zip_dir_add");
    const zip_file_add = @field(c, prefix ++ "zip_file_add");
    const zip_file_set_dostime = @field(c, prefix ++ "zip_file_set_dostime");
    const zip_file_set_external_attributes = @field(c, prefix ++ "zip_file_set_external_attributes");
    const zip_file_get_external_attributes = @field(c, prefix ++ "zip_file_get_external_attributes");
    const zip_set_file_compression = @field(c, prefix ++ "zip_set_file_compression");

    return struct {
        pub const Entry = model.Entry;
        pub const Info = model.Info;
        pub const ZipDecodeOptions = model.Options;

        pub fn readMethodSupported(method: u16) bool {
            return method == method_store or method == method_deflate;
        }

        pub fn writeMethodSupported(method: u16) bool {
            return method == method_store or method == method_deflate;
        }

        pub fn writeUnsupported(entries: []const Entry) ?[]const u8 {
            for (entries) |entry| {
                if (entry.encrypted) return "the libzip closure links no cipher backend for entry encryption";
                if (!writeMethodSupported(entry.method)) return "the libzip closure links only the store and deflate methods";
                if (entry.flags & 0x0008 != 0) return "the libzip writer states local sizes instead of a trailing data descriptor";
                if (entry.flags & model.flag_lzma_eopm != 0) return "the libzip writer emits no LZMA end-of-payload flag";
                if (entry.extra.len != 0) return "the entry record carries no extra-field mapping for the libzip writer";
                if (entry.comment.len != 0) return "the libzip writer emits no per-entry comment";
                if (entry.version_made_by != 0x0314) return "the libzip writer emits no custom version-made-by field";
                if (entry.internal_attributes != 0) return "the libzip writer emits no internal attributes";
            }
            return null;
        }

        fn validateEntries(entries: []const Entry) Exception!void {
            for (entries) |entry| {
                try model.validateWriteFields(entry);
                try wire.validateExtra(entry.extra, error.CallException);
            }
        }

        extern "c" fn malloc(size: usize) ?*anyopaque;
        extern "c" fn free(address: ?*anyopaque) void;

        fn allocate(size: usize) Exception![*]u8 {
            const pointer = malloc(@max(size, 1)) orelse return error.CapacityException;
            return @ptrCast(pointer);
        }

        fn release(pointer: [*]u8) void {
            free(pointer);
        }

        fn mapError(code: c_int) Exception {
            return switch (code) {
                c.ZIP_ER_MEMORY => error.CapacityException,
                c.ZIP_ER_COMPNOTSUPP, c.ZIP_ER_ENCRNOTSUPP => error.UnsupportedException,
                c.ZIP_ER_CRC => error.IntegrityException,
                else => error.DataException,
            };
        }

        fn archiveError(za: *c.zip_t) Exception {
            const err: [*c]c.zip_error_t = zip_get_error(za);
            if (err == null) return error.DataException;
            return mapError(zip_error_code_zip(err));
        }

        fn fileError(zf: *c.zip_file_t) Exception {
            const err: [*c]c.zip_error_t = zip_file_get_error(zf);
            if (err == null) return error.DataException;
            return mapError(zip_error_code_zip(err));
        }

        fn openRead(archive: []const u8) Exception!*c.zip_t {
            var zip_error: c.zip_error_t = undefined;
            zip_error_init(&zip_error);
            defer zip_error_fini(&zip_error);
            const source = zip_source_buffer_create(
                if (archive.len == 0) null else archive.ptr,
                archive.len,
                0,
                &zip_error,
            ) orelse return error.DataException;
            const za = zip_open_from_source(source, c.ZIP_RDONLY, &zip_error) orelse {
                zip_source_free(source);
                return mapError(zip_error_code_zip(&zip_error));
            };
            return za;
        }

        fn entryCount(za: *c.zip_t) Exception!usize {
            const count = zip_get_num_entries(za, 0);
            if (count < 0) return archiveError(za);
            return std.math.cast(usize, count) orelse error.ResourceException;
        }

        fn statEntry(za: *c.zip_t, ordinal: usize, stat: *c.zip_stat_t) Exception!void {
            zip_stat_init(stat);
            if (zip_stat_index(za, @intCast(ordinal), c.ZIP_FL_UNCHANGED, stat) != 0) return archiveError(za);
            const required: c.zip_uint64_t = @as(c.zip_uint64_t, c.ZIP_STAT_NAME) | c.ZIP_STAT_SIZE | c.ZIP_STAT_COMP_SIZE | c.ZIP_STAT_COMP_METHOD | c.ZIP_STAT_ENCRYPTION_METHOD | c.ZIP_STAT_CRC;
            if ((stat.valid & required) != required) return error.DataException;
            if (stat.name == null) return error.DataException;
        }

        pub fn inspectCount(archive: []const u8, limits: Limits) Exception!usize {
            const za = try openRead(archive);
            defer zip_discard(za);
            const count = try entryCount(za);
            if (count > limits.entries) return error.ResourceException;
            return count;
        }

        pub fn inspectOrdinal(archive: []const u8, ordinal: usize, workspace: *Workspace, limits: Limits) Exception!Info {
            const za = try openRead(archive);
            defer zip_discard(za);
            const count = try entryCount(za);
            if (count > limits.entries) return error.ResourceException;
            if (ordinal >= count) return error.DataException;
            var stat: c.zip_stat_t = undefined;
            try statEntry(za, ordinal, &stat);
            const name_len = std.mem.len(stat.name);
            const name = try workspace.take(u8, name_len);
            @memcpy(name, stat.name[0..name_len]);
            try model.validatePath(name, 0, error.DataException);
            var opsys: c.zip_uint8_t = 0;
            var external_attributes: c.zip_uint32_t = 0;
            if (zip_file_get_external_attributes(za, @intCast(ordinal), c.ZIP_FL_UNCHANGED, &opsys, &external_attributes) != 0) return archiveError(za);
            return .{
                .name = name,
                .method = stat.comp_method,
                .flags = 0,
                .dos_time = 0,
                .crc = stat.crc,
                .compressed_size = std.math.cast(usize, stat.comp_size) orelse return error.ResourceException,
                .uncompressed_size = std.math.cast(usize, stat.size) orelse return error.ResourceException,
                .local_offset = 0,
                .ordinal = ordinal,
                .version_made_by = 0,
                .internal_attributes = 0,
                .external_attributes = external_attributes,
                .encrypted = stat.encryption_method != c.ZIP_EM_NONE,
                .actual_method = stat.comp_method,
                .typeflag = model.typeflagFor(name, external_attributes),
            };
        }

        pub fn decodeOrdinal(archive: []const u8, ordinal: usize, output: []u8, options: ZipDecodeOptions) Exception!usize {
            options.failure_cause.* = .none;
            const za = try openRead(archive);
            defer zip_discard(za);
            const count = try entryCount(za);
            if (ordinal >= count) return error.DataException;
            var stat: c.zip_stat_t = undefined;
            try statEntry(za, ordinal, &stat);
            if (stat.encryption_method != c.ZIP_EM_NONE) return error.UnsupportedException;
            if (!readMethodSupported(stat.comp_method)) return error.UnsupportedException;
            const expected = std.math.cast(usize, stat.size) orelse return error.ResourceException;
            if (output.len < expected) return error.CapacityException;
            const zf = zip_fopen_index(za, @intCast(ordinal), 0) orelse return archiveError(za);
            var produced: usize = 0;
            while (produced < expected) {
                const read = zip_fread(zf, output[produced..].ptr, expected - produced);
                if (read < 0) {
                    const failure = fileError(zf);
                    _ = zip_fclose(zf);
                    return failure;
                }
                if (read == 0) {
                    _ = zip_fclose(zf);
                    return error.DataException;
                }
                produced += std.math.cast(usize, read) orelse return error.DataException;
            }
            var probe: [1]u8 = undefined;
            const trailing = zip_fread(zf, &probe, probe.len);
            if (trailing < 0) {
                const failure = fileError(zf);
                _ = zip_fclose(zf);
                return failure;
            }
            _ = zip_fclose(zf);
            if (trailing != 0) return error.DataException;
            return produced;
        }

        const Sink = struct {
            output: ?[]u8 = null,
            position: usize = 0,
            length: usize = 0,
            discard: bool = false,
            error_code: c_int = c.ZIP_ER_INTERNAL,
        };

        const seek_set = 0;
        const seek_cur = 1;
        const seek_end = 2;

        fn commandBit(comptime command: c_int) c.zip_int64_t {
            return @as(c.zip_int64_t, 1) << @intCast(command);
        }

        const supports_mask: c.zip_int64_t = blk: {
            var mask: c.zip_int64_t = 0;
            const commands = [_]c_int{
                c.ZIP_SOURCE_OPEN,         c.ZIP_SOURCE_READ,           c.ZIP_SOURCE_CLOSE,
                c.ZIP_SOURCE_STAT,         c.ZIP_SOURCE_ERROR,          c.ZIP_SOURCE_FREE,
                c.ZIP_SOURCE_SEEK,         c.ZIP_SOURCE_TELL,           c.ZIP_SOURCE_BEGIN_WRITE,
                c.ZIP_SOURCE_COMMIT_WRITE, c.ZIP_SOURCE_ROLLBACK_WRITE, c.ZIP_SOURCE_WRITE,
                c.ZIP_SOURCE_SEEK_WRITE,   c.ZIP_SOURCE_TELL_WRITE,     c.ZIP_SOURCE_SUPPORTS,
                c.ZIP_SOURCE_ACCEPT_EMPTY, c.ZIP_SOURCE_AT_EOF,         c.ZIP_SOURCE_REMOVE,
            };
            for (commands) |command| mask |= commandBit(command);
            break :blk mask;
        };

        fn sinkSeek(sink: *Sink, args: *const c.zip_source_args_seek_t) Exception!void {
            const base: i128 = switch (args.whence) {
                seek_set => 0,
                seek_cur => @intCast(sink.position),
                seek_end => @intCast(sink.length),
                else => return error.DataException,
            };
            const next = base + args.offset;
            if (next < 0) return error.DataException;
            const position = std.math.cast(usize, next) orelse return error.ResourceException;
            if (!sink.discard) {
                if (position > sink.output.?.len) return error.DataException;
            }
            sink.position = position;
        }

        fn sinkCallback(userdata: ?*anyopaque, data: ?*anyopaque, length: c.zip_uint64_t, command: c.zip_source_cmd_t) callconv(.c) c.zip_int64_t {
            const sink: *Sink = @ptrCast(@alignCast(userdata orelse return -1));
            switch (command) {
                c.ZIP_SOURCE_SUPPORTS => return supports_mask,
                c.ZIP_SOURCE_OPEN, c.ZIP_SOURCE_CLOSE, c.ZIP_SOURCE_FREE, c.ZIP_SOURCE_REMOVE => return 0,
                c.ZIP_SOURCE_READ => {
                    const destination = data orelse return 0;
                    const capacity = std.math.cast(usize, length) orelse return -1;
                    const remaining = sink.length - @min(sink.position, sink.length);
                    const count = @min(capacity, remaining);
                    if (count != 0) @memcpy(@as([*]u8, @ptrCast(destination))[0..count], sink.output.?[sink.position..][0..count]);
                    sink.position += count;
                    return @intCast(count);
                },
                c.ZIP_SOURCE_STAT => {
                    const stat = data orelse return -1;
                    const target: *c.zip_stat_t = @ptrCast(@alignCast(stat));
                    target.* = std.mem.zeroes(c.zip_stat_t);
                    target.valid = @as(c.zip_uint64_t, c.ZIP_STAT_SIZE) | c.ZIP_STAT_MTIME;
                    target.size = sink.length;
                    target.mtime = 0;
                    return 0;
                },
                c.ZIP_SOURCE_ERROR => {
                    const payload = data orelse return -1;
                    const target: *c.zip_error_t = @ptrCast(@alignCast(payload));
                    target.* = .{ .zip_err = sink.error_code, .sys_err = 0, .str = null };
                    return 0;
                },
                c.ZIP_SOURCE_SEEK => {
                    const args = data orelse return -1;
                    if (length < @sizeOf(c.zip_source_args_seek_t)) return -1;
                    sinkSeek(sink, @ptrCast(@alignCast(args))) catch return -1;
                    return @intCast(sink.position);
                },
                c.ZIP_SOURCE_TELL => return @intCast(sink.position),
                c.ZIP_SOURCE_BEGIN_WRITE => {
                    sink.position = 0;
                    sink.length = 0;
                    return 0;
                },
                c.ZIP_SOURCE_COMMIT_WRITE, c.ZIP_SOURCE_ROLLBACK_WRITE => return 0,
                c.ZIP_SOURCE_WRITE => {
                    const count = std.math.cast(usize, length) orelse {
                        sink.error_code = c.ZIP_ER_MEMORY;
                        return -1;
                    };
                    const end = std.math.add(usize, sink.position, count) catch {
                        sink.error_code = c.ZIP_ER_MEMORY;
                        return -1;
                    };
                    if (!sink.discard) {
                        if (end > sink.output.?.len) {
                            sink.error_code = c.ZIP_ER_MEMORY;
                            return -1;
                        }
                        if (count != 0) {
                            const source = data orelse return -1;
                            @memcpy(sink.output.?[sink.position..][0..count], @as([*]const u8, @ptrCast(source))[0..count]);
                        }
                    }
                    sink.position = end;
                    sink.length = @max(sink.length, end);
                    return @intCast(count);
                },
                c.ZIP_SOURCE_SEEK_WRITE => {
                    const args = data orelse return -1;
                    if (length < @sizeOf(c.zip_source_args_seek_t)) return -1;
                    sinkSeek(sink, @ptrCast(@alignCast(args))) catch return -1;
                    return @intCast(sink.position);
                },
                c.ZIP_SOURCE_TELL_WRITE => return @intCast(sink.position),
                c.ZIP_SOURCE_ACCEPT_EMPTY => return 1,
                c.ZIP_SOURCE_AT_EOF => return if (sink.position >= sink.length) 1 else 0,
                else => return -1,
            }
        }

        const Names = struct {
            bytes: [*]u8,
            length: usize,

            fn deinit(self: Names) void {
                release(self.bytes);
            }
        };

        fn copyNames(entries: []const Entry) Exception!?Names {
            var total: usize = 0;
            for (entries) |entry| {
                if (std.mem.findScalar(u8, entry.name, 0) != null) return error.CallException;
                total = try bounds.addUsize(total, try bounds.addUsize(entry.name.len, 1));
            }
            if (total == 0) return null;
            const bytes = try allocate(total);
            var cursor: usize = 0;
            for (entries) |entry| {
                @memcpy(bytes[cursor..][0..entry.name.len], entry.name);
                cursor += entry.name.len;
                bytes[cursor] = 0;
                cursor += 1;
            }
            return Names{ .bytes = bytes, .length = total };
        }

        fn encodeInto(entries: []const Entry, comment: []const u8, sink: *Sink) Exception!void {
            if (comment.len > std.math.maxInt(c.zip_uint16_t)) return error.CapacityException;
            const names = try copyNames(entries);
            defer if (names) |value| value.deinit();
            var zip_error: c.zip_error_t = undefined;
            zip_error_init(&zip_error);
            defer zip_error_fini(&zip_error);
            const source = zip_source_function_create(&sinkCallback, sink, &zip_error) orelse return error.DataException;
            const za = zip_open_from_source(source, c.ZIP_CREATE | c.ZIP_TRUNCATE, &zip_error) orelse {
                zip_source_free(source);
                return mapError(zip_error_code_zip(&zip_error));
            };
            var open = true;
            defer if (open) zip_discard(za);
            if (zip_set_archive_flag(za, c.ZIP_AFL_CREATE_OR_KEEP_FILE_FOR_EMPTY_ARCHIVE, 1) != 0) return archiveError(za);
            if (comment.len != 0 and zip_set_archive_comment(za, comment.ptr, @intCast(comment.len)) != 0) return archiveError(za);
            var name_cursor: usize = 0;
            for (entries) |entry| {
                const name: [*c]const u8 = @ptrCast(names.?.bytes + name_cursor);
                name_cursor += entry.name.len + 1;
                const directory = model.isDirectoryName(entry.name);
                var index: c.zip_int64_t = undefined;
                if (directory) {
                    index = zip_dir_add(za, name, c.ZIP_FL_ENC_UTF_8);
                } else {
                    const payload = zip_source_buffer(za, if (entry.data.len == 0) null else entry.data.ptr, entry.data.len, 0) orelse return archiveError(za);
                    index = zip_file_add(za, name, payload, c.ZIP_FL_ENC_UTF_8);
                    if (index < 0) {
                        zip_source_free(payload);
                        return archiveError(za);
                    }
                }
                if (index < 0) return archiveError(za);
                const ordinal: c.zip_uint64_t = @intCast(index);
                if (zip_file_set_dostime(za, ordinal, entry.dos_time, entry.dos_date, 0) != 0) return archiveError(za);
                if (zip_file_set_external_attributes(za, ordinal, 0, c.ZIP_OPSYS_DEFAULT, entry.external_attributes) != 0) return archiveError(za);
                if (!directory and zip_set_file_compression(za, ordinal, entry.method, 0) != 0) return archiveError(za);
            }
            if (zip_close(za) != 0) {
                const failure = archiveError(za);
                zip_discard(za);
                open = false;
                return failure;
            }
            open = false;
        }

        pub fn requiredSize(entries: []const Entry, comment: []const u8) Exception!usize {
            try validateEntries(entries);
            if (writeUnsupported(entries) != null) return error.UnsupportedException;
            var sink = Sink{ .discard = true, .error_code = c.ZIP_ER_INTERNAL };
            try encodeInto(entries, comment, &sink);
            return sink.length;
        }

        pub fn encode(entries: []const Entry, comment: []const u8, output: []u8) Exception!usize {
            try validateEntries(entries);
            if (writeUnsupported(entries) != null) return error.UnsupportedException;
            const required = try requiredSize(entries, comment);
            if (required > output.len) return error.CapacityException;
            if (required == 0) return 0;
            const staging = try allocate(required);
            defer release(staging);
            var sink = Sink{ .output = staging[0..required], .error_code = c.ZIP_ER_INTERNAL };
            try encodeInto(entries, comment, &sink);
            if (sink.length != required) return error.InternalException;
            @memcpy(output[0..required], staging[0..required]);
            return required;
        }
    };
}

const std = @import("std");

const options = @import("options");

pub const Provider = enum { onprem, offprem, vendor, system };

pub const Mode = @TypeOf(options.primitives_impl);
pub const default_provider: Provider = defaultProvider(options.primitives_impl);

const capability_impls = .{
    options.sha256_impl,  options.sha1_impl,    options.hmac_impl,       options.pbkdf2_impl,
    options.adler32_impl, options.xxh32_impl,   options.xxh64_impl,      options.aes_impl,
    options.crc32_impl,   options.crc64xz_impl, options.bzip2crc32_impl,
};

const layer_impls = .{ options.primitives_impl, options.leaf_impl, options.grammar_impl };

pub const system_declared = options.system_zlib or options.system_bzip2 or
    options.system_liblzma or options.system_zstd or options.system_lz4 or
    options.system_libzip or options.system_libarchive or options.system_openssl;

pub const mergeable_serves: []const Provider = if (system_declared) &.{ .onprem, .offprem, .vendor, .system } else &.{ .onprem, .offprem, .vendor };

pub fn isExternal(comptime impl: Mode) bool {
    return impl == .vendor or impl == .mergeable;
}

pub fn isSystem(comptime impl: Mode, comptime integration: bool) bool {
    return integration and (impl == .system or impl == .mergeable);
}

const Served = struct {
    onprem: bool = false,
    offprem: bool = false,
    vendor: bool = false,
    system: bool = false,

    fn mark(self: *Served, comptime provider: Provider) void {
        switch (provider) {
            .onprem => self.onprem = true,
            .offprem => self.offprem = true,
            .vendor => self.vendor = true,
            .system => self.system = true,
        }
    }

    fn markLayer(self: *Served, comptime impl: Mode) void {
        switch (impl) {
            .onprem => self.mark(.onprem),
            .offprem => self.mark(.offprem),
            .mergeable => inline for (mergeable_serves) |provider| self.mark(provider),
            .vendor => self.mark(.vendor),
            .system => self.mark(.system),
        }
    }
};

const served = blk: {
    var result = Served{};
    for (capability_impls) |impl| result.markLayer(impl);
    for (layer_impls) |impl| result.markLayer(impl);
    if (options.primitives_system or options.leaf_system or options.grammar_system) result.mark(.system);
    break :blk result;
};

pub fn isServed(provider: Provider) bool {
    return switch (provider) {
        .onprem => served.onprem,
        .offprem => served.offprem,
        .vendor => served.vendor,
        .system => served.system,
    };
}

const Family = enum { digest, mac, hash, checksum };

fn hashSeed(comptime Impl: type) type {
    return @typeInfo(@TypeOf(Impl.init)).@"fn".param_types[0].?;
}

fn hashFinal(comptime Impl: type) type {
    return @typeInfo(@TypeOf(Impl.final)).@"fn".return_type.?;
}

fn assertEmptyDigestOptions(comptime on: type, comptime off: type) void {
    if (@typeInfo(on) != .@"struct" or @typeInfo(off) != .@"struct" or
        @typeInfo(on).@"struct".field_names.len != 0 or @typeInfo(off).@"struct".field_names.len != 0)
        @compileError("distinct digest Options must both be empty: " ++ @typeName(off));
}

fn finish(comptime family: Family, inner: anytype, args: anytype) hashFinal(@TypeOf(inner.*)) {
    var copy = inner.*;
    return switch (family) {
        .digest, .mac => blk: {
            if (@TypeOf(args) == void) @compileError("out-style final requires an output pointer");
            copy.final(args);
            break :blk;
        },
        .hash, .checksum => blk: {
            if (@TypeOf(args) != void) @compileError("value-style final takes no arguments");
            break :blk copy.final();
        },
    };
}

fn OptionsOf(comptime family: Family, comptime Impl: type) type {
    return if (family == .digest) Impl.Options else void;
}

fn ArgsOf(comptime family: Family, comptime Impl: type) type {
    return switch (family) {
        .digest => Impl.Options,
        .mac => []const u8,
        .hash => hashSeed(Impl),
        .checksum => void,
    };
}

fn FinalArgsOf(comptime family: Family, comptime Impl: type) type {
    return switch (family) {
        .digest => *[Impl.digest_length]u8,
        .mac => *[Impl.mac_length]u8,
        .hash, .checksum => void,
    };
}

fn ResultOf(comptime family: Family, comptime Impl: type) type {
    return switch (family) {
        .digest => [Impl.digest_length]u8,
        .mac => [Impl.mac_length]u8,
        .hash, .checksum => @compileError("hash and checksum finish with final, not finalResult"),
    };
}

fn make(comptime mode: Mode, comptime family: Family, comptime OnOptions: type, comptime Impl: type, args: anytype) Impl {
    return switch (family) {
        .checksum => Impl.init(),
        .digest => if (comptime mode == .mergeable)
            (if (comptime Impl.Options != OnOptions) blk: {
                assertEmptyDigestOptions(OnOptions, Impl.Options);
                break :blk Impl.init(.{});
            } else Impl.init(args))
        else
            Impl.init(args),
        .hash, .mac => Impl.init(args),
    };
}

fn Selected(comptime mode: Mode, comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: ?type) type {
    return switch (mode) {
        .onprem => On,
        .offprem => Off,
        .vendor => Vendor,
        .mergeable => On,
        .system => System orelse @compileError("the system primitive implementation is absent for this capability"),
    };
}

pub fn Union(comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: ?type) type {
    return Merge(On, Off, Vendor, System);
}

fn Merge(comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: ?type) type {
    if (System) |Implementation| {
        return union(enum) {
            onprem: On,
            offprem: Off,
            vendor: Vendor,
            system: Implementation,
        };
    }
    return union(enum) {
        onprem: On,
        offprem: Off,
        vendor: Vendor,
    };
}

fn Storage(comptime mode: Mode, comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: ?type) type {
    return if (mode == .mergeable) Merge(On, Off, Vendor, System) else Selected(mode, On, Off, Vendor, System);
}

fn Wrapper(comptime mode: Mode, comptime family: Family, comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: ?type) type {
    const Impl = Selected(mode, On, Off, Vendor, System);
    const State = Storage(mode, On, Off, Vendor, System);
    return struct {
        state: State,

        pub const digest_length = Impl.digest_length;
        pub const block_length = Impl.block_length;
        pub const mac_length = Impl.mac_length;
        pub const Options = OptionsOf(family, Impl);
        pub const Seed = hashSeed(Impl);
        pub const Final = hashFinal(Impl);

        const Args = ArgsOf(family, Impl);
        const FinalArgs = FinalArgsOf(family, Impl);

        pub fn init(args: Args) @This() {
            if (comptime mode == .mergeable) return bind(default_provider, args);
            return .{ .state = make(mode, family, OptionsOf(family, On), Impl, args) };
        }

        pub fn bind(provider: Provider, args: Args) @This() {
            if (comptime mode != .mergeable) return init(args);
            std.debug.assert(provider == .onprem or provider == .offprem or provider == .vendor or
                (provider == .system and System != null));
            return .{ .state = switch (provider) {
                .onprem => .{ .onprem = make(mode, family, OptionsOf(family, On), On, args) },
                .offprem => .{ .offprem = make(mode, family, OptionsOf(family, On), Off, args) },
                .vendor => .{ .vendor = make(mode, family, OptionsOf(family, On), Vendor, args) },
                .system => if (System) |Implementation|
                    .{ .system = make(mode, family, OptionsOf(family, On), Implementation, args) }
                else
                    @panic("the selected system primitive implementation is absent"),
            } };
        }

        pub fn served(provider: Provider) bool {
            if (comptime mode == .mergeable) {
                return switch (provider) {
                    .onprem, .offprem, .vendor => true,
                    .system => System != null,
                };
            }
            return switch (mode) {
                .onprem => provider == .onprem,
                .offprem => provider == .offprem,
                .vendor => provider == .vendor,
                .system => provider == .system,
                .mergeable => unreachable,
            };
        }

        pub fn update(self: *@This(), input: []const u8) void {
            if (comptime mode == .mergeable) {
                switch (self.state) {
                    inline else => |*inner| inner.update(input),
                }
            } else {
                self.state.update(input);
            }
        }

        pub fn final(self: *const @This(), args: FinalArgs) Final {
            if (comptime mode == .mergeable) {
                switch (self.state) {
                    inline else => |*inner| return finish(family, inner, args),
                }
            } else {
                return finish(family, &self.state, args);
            }
        }

        pub fn finalResult(self: *const @This()) ResultOf(family, Impl) {
            if (comptime mode == .mergeable) {
                switch (self.state) {
                    inline else => |*inner| {
                        var copy = inner.*;
                        return copy.finalResult();
                    },
                }
            } else {
                var copy = self.state;
                return copy.finalResult();
            }
        }
    };
}

pub fn FacadeWith(comptime family: Family, comptime mode: Mode, comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: ?type) type {
    return Wrapper(mode, family, On, Off, Vendor, System);
}

pub fn Facade(comptime family: Family, comptime mode: Mode, comptime On: type, comptime Off: type, comptime Vendor: type) type {
    return FacadeWith(family, mode, On, Off, Vendor, null);
}

pub fn DigestWith(comptime mode: Mode, comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: ?type) type {
    return FacadeWith(.digest, mode, On, Off, Vendor, System);
}

pub fn Hash(comptime mode: Mode, comptime On: type, comptime Off: type, comptime Vendor: type) type {
    return Facade(.hash, mode, On, Off, Vendor);
}

pub fn Checksum(comptime mode: Mode, comptime On: type, comptime Off: type, comptime Vendor: type) type {
    return Facade(.checksum, mode, On, Off, Vendor);
}

pub fn ChecksumWith(comptime mode: Mode, comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: ?type) type {
    return FacadeWith(.checksum, mode, On, Off, Vendor, System);
}

pub fn MacWith(comptime mode: Mode, comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: ?type) type {
    return FacadeWith(.mac, mode, On, Off, Vendor, System);
}

pub fn requireServed(provider: Provider, comptime allowed: Provider) error{UnsupportedException}!void {
    if (provider != allowed) return error.UnsupportedException;
}

pub fn requireInternal(comptime impl: anytype) error{UnsupportedException}!void {
    return switch (impl) {
        .onprem, .offprem, .mergeable => {},
        .vendor, .system => error.UnsupportedException,
    };
}

pub fn fixedServed(comptime impl: anytype, provider: Provider, comptime system_linked: bool) bool {
    return switch (impl) {
        .mergeable => provider == .onprem or provider == .offprem or provider == .vendor or
            (system_linked and provider == .system),
        .onprem => provider == .onprem,
        .offprem => provider == .offprem,
        .vendor => provider == .vendor,
        .system => system_linked and provider == .system,
    };
}

pub fn serveFixed(
    comptime impl: anytype,
    provider: Provider,
    comptime system_linked: bool,
    comptime on: type,
    comptime off: type,
    comptime vendor: type,
    comptime system: ?type,
    comptime with: anytype,
    args: anytype,
) @TypeOf(@call(.auto, with, .{on} ++ args)) {
    if (comptime !system_linked) {
        if (provider == .system) return error.UnsupportedException;
    }
    if (comptime impl != .mergeable) try requireServed(provider, defaultProvider(impl));
    return serve(impl, provider, on, off, vendor, system, with, args);
}

pub fn defaultProvider(comptime impl: anytype) Provider {
    return switch (impl) {
        .onprem, .mergeable => .onprem,
        .offprem => .offprem,
        .vendor => .vendor,
        .system => .system,
    };
}

pub fn serve(
    comptime mode: Mode,
    provider: Provider,
    comptime on: type,
    comptime off: type,
    comptime vendor: type,
    comptime system: ?type,
    comptime with: anytype,
    args: anytype,
) @TypeOf(@call(.auto, with, .{on} ++ args)) {
    if (comptime mode == .mergeable) {
        return switch (provider) {
            .onprem => @call(.auto, with, .{on} ++ args),
            .offprem => @call(.auto, with, .{off} ++ args),
            .vendor => @call(.auto, with, .{vendor} ++ args),
            .system => if (system) |Implementation|
                @call(.auto, with, .{Implementation} ++ args)
            else
                error.UnsupportedException,
        };
    }
    const selected = Selected(mode, on, off, vendor, system);
    return @call(.auto, with, .{selected} ++ args);
}

pub fn dispatchOnprem(comptime impl: anytype, provider: Provider, comptime on: anytype, args: anytype) @typeInfo(@TypeOf(on)).@"fn".return_type.? {
    return dispatchOnpremAs(@typeInfo(@TypeOf(on)).@"fn".return_type.?, impl, provider, on, args);
}

pub fn dispatchOnpremAs(comptime Result: type, comptime impl: anytype, provider: Provider, comptime on: anytype, args: anytype) Result {
    return switch (impl) {
        .onprem => blk: {
            try requireServed(provider, .onprem);
            break :blk @call(.auto, on, args);
        },
        .offprem => blk: {
            try requireServed(provider, .offprem);
            break :blk error.UnsupportedException;
        },
        .mergeable => switch (provider) {
            .onprem => @call(.auto, on, args),
            .offprem => error.UnsupportedException,
            .vendor, .system => error.UnsupportedException,
        },
        .vendor, .system => error.UnsupportedException,
    };
}

pub fn dispatch(comptime impl: anytype, provider: Provider, comptime on: anytype, comptime off: anytype, args: anytype) @typeInfo(@TypeOf(on)).@"fn".return_type.? {
    return switch (impl) {
        .onprem => blk: {
            try requireServed(provider, .onprem);
            break :blk @call(.auto, on, args);
        },
        .offprem => blk: {
            try requireServed(provider, .offprem);
            break :blk @call(.auto, off, args);
        },
        .mergeable => switch (provider) {
            .onprem => @call(.auto, on, args),
            .offprem => @call(.auto, off, args),
            .vendor, .system => error.UnsupportedException,
        },
        .vendor, .system => error.UnsupportedException,
    };
}

pub fn byteTable(comptime T: type, comptime poly: T, comptime reflected: bool) [256]T {
    @setEvalBranchQuota(10000);
    const bits = @bitSizeOf(T);
    var table: [256]T = undefined;
    for (0..256) |i| {
        var crc: T = if (reflected) @intCast(i) else @as(T, @intCast(i)) << @intCast(bits - 8);
        var j: u32 = 0;
        while (j < 8) : (j += 1) {
            if (reflected) {
                crc = if (crc & 1 != 0) (crc >> 1) ^ poly else crc >> 1;
            } else {
                const high: T = @as(T, 1) << @intCast(bits - 1);
                crc = if (crc & high != 0) (crc << 1) ^ poly else crc << 1;
            }
        }
        table[i] = crc;
    }
    return table;
}

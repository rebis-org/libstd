const std = @import("std");

const registry = @import("components");
const build_options = @import("options");
const selector = @import("seam");
const io = @import("substrate").primitive.io;
pub const Exception = @import("substrate").primitive.exception.Exception;

pub const Provider = selector.Provider;
pub const defaultProvider = selector.defaultProvider;
pub const dispatch = selector.dispatch;
pub const dispatchOnprem = selector.dispatchOnprem;
pub const fixedServed = selector.fixedServed;
pub const forward = selector.forward;
pub const requireInternal = selector.requireInternal;
pub const requireServed = selector.requireServed;
pub const serve = selector.serve;
pub const serveFixed = selector.serveFixed;

pub const Implementation = @TypeOf(build_options.leaf_impl);

pub const Layer = enum { leaf, grammar };

pub const Tag = enum { internal, vendor, system };

fn layerImpl(comptime layer: Layer) Implementation {
    return switch (layer) {
        .leaf => build_options.leaf_impl,
        .grammar => build_options.grammar_impl,
    };
}

fn layerSystem(comptime layer: Layer) bool {
    return switch (layer) {
        .leaf => build_options.leaf_system,
        .grammar => build_options.grammar_system,
    };
}

fn targetSystem(comptime target: registry.ProviderTarget) bool {
    return switch (target) {
        .none => false,
        .zlib => build_options.system_zlib,
        .bzip2 => build_options.system_bzip2,
        .liblzma => build_options.system_liblzma,
        .zstd => build_options.system_zstd,
        .lz4 => build_options.system_lz4,
        .libzip => build_options.system_libzip,
        .libarchive => build_options.system_libarchive,
        .openssl => build_options.system_openssl,
    };
}

pub fn fixedServedFor(self: Record, provider: Provider) bool {
    return switch (self.implementation) {
        .onprem => provider == .onprem,
        .offprem => provider == .offprem,
        .vendor => provider == .vendor,
        .system => self.system_linked and provider == .system,
        .mergeable => provider == .onprem or provider == .offprem or provider == .vendor or (self.system_linked and provider == .system),
    };
}

fn internalServed(self: Record, provider: Provider) bool {
    return switch (self.implementation) {
        .onprem => provider == .onprem,
        .offprem => provider == .offprem,
        .mergeable => provider == .onprem or provider == .offprem,
        .vendor, .system => false,
    };
}

pub const Record = struct {
    name: []const u8,
    layer: Layer,
    implementation: Implementation,
    target: registry.ProviderTarget,
    capability: registry.ProviderCapability,
    system_linked: bool,
    vendor_linked: bool,
    served_predicate: *const fn (Record, Provider) bool,
    encode_predicate: ?*const fn (Record, Provider) bool = null,

    pub fn served(self: Record, provider: Provider) bool {
        return self.served_predicate(self, provider);
    }

    pub fn encodeServed(self: Record, provider: Provider) bool {
        return if (self.encode_predicate) |predicate| predicate(self, provider) else self.served(provider);
    }

    pub fn defaultProvider(comptime self: Record) Provider {
        return selector.defaultProvider(self.implementation);
    }

    pub fn tag(self: Record, provider: Provider) ?Tag {
        return switch (self.implementation) {
            .onprem, .offprem => if (provider == .onprem or provider == .offprem) .internal else null,
            .vendor => if (self.vendor_linked and provider == .vendor) .vendor else null,
            .system => if (self.system_linked and provider == .system) .system else null,
            .mergeable => switch (provider) {
                .onprem, .offprem => .internal,
                .vendor => if (self.vendor_linked) .vendor else null,
                .system => if (self.system_linked) .system else null,
            },
        };
    }

    pub fn serveFixed(comptime self: Record, provider: Provider, comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: type, comptime name: []const u8, args: anytype) @typeInfo(@TypeOf(@field(On, name))).@"fn".return_type.? {
        return selector.serveFixed(self.implementation, provider, self.system_linked, On, Off, Vendor, System, selector.forward, .{ name, args });
    }

    pub fn serve(comptime self: Record, provider: Provider, comptime On: type, comptime Off: type, comptime Vendor: type, comptime System: type, comptime name: []const u8, args: anytype) @typeInfo(@TypeOf(@field(On, name))).@"fn".return_type.? {
        return selector.serve(self.implementation, provider, On, Off, Vendor, System, selector.forward, .{ name, args });
    }
};

pub fn recordWith(comptime name: []const u8, comptime layer: Layer, comptime predicate: ?*const fn (Record, Provider) bool) Record {
    const policy = registry.providerPolicy(name);
    const has_policy = policy != null;
    const resolved = policy orelse registry.ProviderPolicy{};
    const raw = layerImpl(layer);
    const selected: Implementation = if (!has_policy)
        raw
    else if (resolved.onprem_only)
        .onprem
    else if (resolved.target != .none and layerSystem(layer))
        .system
    else
        raw;
    const system_linked = resolved.target != .none and targetSystem(resolved.target) and (selected == .system or selected == .mergeable);
    const vendor_linked = has_policy and !resolved.onprem_only and (selected == .vendor or selected == .mergeable);
    const served_predicate: *const fn (Record, Provider) bool = if (predicate) |given|
        given
    else if (has_policy)
        fixedServedFor
    else
        internalServed;
    return .{
        .name = name,
        .layer = layer,
        .implementation = selected,
        .target = resolved.target,
        .capability = resolved.capability,
        .system_linked = system_linked,
        .vendor_linked = vendor_linked,
        .served_predicate = served_predicate,
    };
}

pub fn record(comptime name: []const u8, comptime layer: Layer) Record {
    return recordWith(name, layer, null);
}

pub fn recordDirections(comptime name: []const u8, comptime layer: Layer, comptime served_predicate: ?*const fn (Record, Provider) bool, comptime encode_predicate: ?*const fn (Record, Provider) bool) Record {
    var built = recordWith(name, layer, served_predicate);
    built.encode_predicate = encode_predicate;
    return built;
}

pub const PumpStep = struct {
    consumed: usize = 0,
    produced: usize = 0,
    done: bool = false,
};

pub fn pumpSlice(comptime Context: type, context: *Context, input: []const u8, writer: *std.Io.Writer) Exception!usize {
    var out: [Context.output_chunk_size]u8 = undefined;
    var fed: usize = 0;
    while (true) {
        const step = if (fed == input.len) try finishStep(Context, context, &out) else try context.feed(input[fed..], &out);
        if (step.consumed > input.len - fed) return error.InternalException;
        fed += step.consumed;
        if (step.produced > out.len) return error.InternalException;
        if (step.produced != 0) io.writeBytes(writer, out[0..step.produced]) catch return error.IoException;
        if (step.done) return fed;
        if (step.consumed == 0 and step.produced == 0) return error.DataException;
    }
}

pub fn pumpReader(comptime Context: type, context: *Context, reader: *std.Io.Reader, writer: *std.Io.Writer) Exception!usize {
    var in: [Context.input_chunk_size]u8 = undefined;
    var out: [Context.output_chunk_size]u8 = undefined;
    var produced_total: usize = 0;
    while (true) {
        const count = reader.readSliceShort(&in) catch return error.IoException;
        var at: usize = 0;
        while (at < count) {
            const step = try context.feed(in[at..count], &out);
            if (step.consumed > count - at) return error.InternalException;
            at += step.consumed;
            if (step.produced > out.len) return error.InternalException;
            if (step.produced != 0) io.writeBytes(writer, out[0..step.produced]) catch return error.IoException;
            produced_total = std.math.add(usize, produced_total, step.produced) catch return error.ResourceException;
            if (step.done and at != count) return error.DataException;
            if (step.consumed == 0 and step.produced == 0) return error.DataException;
        }
        if (count != 0) continue;
        while (true) {
            const step = try finishStep(Context, context, &out);
            if (step.consumed != 0) return error.InternalException;
            if (step.produced > out.len) return error.InternalException;
            if (step.produced != 0) io.writeBytes(writer, out[0..step.produced]) catch return error.IoException;
            produced_total = std.math.add(usize, produced_total, step.produced) catch return error.ResourceException;
            if (step.done) return produced_total;
            if (step.produced == 0) return error.DataException;
        }
    }
}

fn finishStep(comptime Context: type, context: *Context, out: []u8) Exception!PumpStep {
    if (@hasDecl(Context, "finish")) return context.finish(out);
    return context.feed(&.{}, out);
}

pub fn Bridge(comptime Context: type) type {
    return struct {
        context: *Context,

        pub const output_chunk_size = Context.output_chunk_size;
        pub const input_chunk_size = if (@hasDecl(Context, "input_chunk_size")) Context.input_chunk_size else 64 * 1024;

        pub fn create(context: *Context) @This() {
            return .{ .context = context };
        }

        pub fn feed(self: *@This(), input: []const u8, out: []u8) Exception!PumpStep {
            return self.context.feed(input, out);
        }

        pub fn finish(self: *@This(), out: []u8) Exception!PumpStep {
            if (@hasDecl(Context, "finish")) return self.context.finish(out);
            return self.context.feed(&.{}, out);
        }

        pub fn destroy(self: *@This()) void {
            if (@hasDecl(Context, "destroy")) self.context.destroy();
        }

        pub fn pump(self: *@This(), input: []const u8, writer: *std.Io.Writer) Exception!usize {
            return pumpSlice(@This(), self, input, writer);
        }

        pub fn pumpRead(self: *@This(), reader: *std.Io.Reader, writer: *std.Io.Writer) Exception!usize {
            return pumpReader(@This(), self, reader, writer);
        }
    };
}

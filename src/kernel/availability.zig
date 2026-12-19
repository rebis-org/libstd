const options = @import("options");
const seam = @import("seam");

const catalog = @import("catalog.zig");
const envelope = @import("envelope.zig");
const vocabulary = @import("vocabulary.zig");

const Id = envelope.Id;

const Implementation = @TypeOf(options.primitives_impl);

pub const Request = struct {
    profile: Id,
    operation: Id,
    direction: u32,
};

pub fn providerForWire(value: u64) ?seam.Provider {
    return switch (value) {
        vocabulary.protocol_parameter.provider_onprem => .onprem,
        vocabulary.protocol_parameter.provider_offprem => .offprem,
        vocabulary.protocol_parameter.provider_vendor => .vendor,
        vocabulary.protocol_parameter.provider_system => .system,
        else => null,
    };
}

const Layer = enum { leaf, primitive, grammar, volume };
const Target = enum { none, zlib, bzip2, liblzma, zstd, lz4, libzip, libarchive, openssl };
const Capability = enum { none, adler32, crc32, sha1, sha256, hmac, aes, pbkdf2 };

const ProfilePolicy = struct {
    id: Id,
    layer: Layer,
    target: Target = .none,
    capability: Capability = .none,
};

const profiles = [_]ProfilePolicy{
    .{ .id = catalog.named.deflate, .layer = .leaf, .target = .zlib },
    .{ .id = catalog.named.gzip, .layer = .leaf, .target = .zlib },
    .{ .id = catalog.named.zstd, .layer = .leaf, .target = .zstd },
    .{ .id = catalog.named.bzip2, .layer = .leaf, .target = .bzip2 },
    .{ .id = catalog.named.lzma, .layer = .leaf, .target = .liblzma },
    .{ .id = catalog.named.lzma2, .layer = .leaf, .target = .liblzma },
    .{ .id = catalog.named.zlib, .layer = .leaf, .target = .zlib },
    .{ .id = catalog.named.lz4, .layer = .leaf, .target = .lz4 },
    .{ .id = catalog.named.crc32, .layer = .primitive, .target = .zlib, .capability = .crc32 },
    .{ .id = catalog.named.adler32, .layer = .primitive, .target = .zlib, .capability = .adler32 },
    .{ .id = catalog.named.xxh32, .layer = .primitive },
    .{ .id = catalog.named.xxh64, .layer = .primitive },
    .{ .id = catalog.named.sha1, .layer = .primitive, .target = .openssl, .capability = .sha1 },
    .{ .id = catalog.named.sha256, .layer = .primitive, .target = .openssl, .capability = .sha256 },
    .{ .id = catalog.named.hmac_sha1, .layer = .primitive, .target = .openssl, .capability = .hmac },
    .{ .id = catalog.named.hmac_sha256, .layer = .primitive, .target = .openssl, .capability = .hmac },
    .{ .id = catalog.named.aes, .layer = .primitive, .target = .openssl, .capability = .aes },
    .{ .id = catalog.named.pbkdf2, .layer = .primitive, .target = .openssl, .capability = .pbkdf2 },
    .{ .id = catalog.named.zip, .layer = .grammar, .target = .libzip },
    .{ .id = catalog.named.sevenzip, .layer = .grammar, .target = .libarchive },
    .{ .id = catalog.named.squashfs, .layer = .volume },
};

comptime {
    for (profiles, 0..) |policy, index| {
        const descriptor = catalog.descriptorFor(policy.id) orelse
            @compileError("availability policy names an unknown descriptor.");
        if (descriptor.kind != .profile) @compileError("availability policy names a non-profile descriptor.");
        for (profiles[index + 1 ..]) |other| {
            if (other.id.eql(policy.id)) @compileError("availability policies must name unique profiles.");
        }
        switch (policy.layer) {
            .leaf, .grammar => if (policy.target == .none) @compileError("leaf and grammar policies need a target."),
            .volume => if (policy.target != .none) @compileError("volume policies have no system target."),
            .primitive => if (policy.capability != .none and policy.target == .none) @compileError("primitive capabilities need a target."),
        }
    }
}

pub const Build = struct {
    primitives: Implementation,
    leaf: Implementation,
    grammar: Implementation,
    primitives_system: bool,
    leaf_system: bool,
    grammar_system: bool,
    capabilities: Capabilities,
    system: Systems,

    pub const Capabilities = struct {
        adler32: Implementation,
        crc32: Implementation,
        sha1: Implementation,
        sha256: Implementation,
        hmac: Implementation,
        aes: Implementation,
        pbkdf2: Implementation,
    };

    pub const Systems = struct {
        zlib: bool,
        bzip2: bool,
        liblzma: bool,
        zstd: bool,
        lz4: bool,
        libzip: bool,
        libarchive: bool,
        openssl: bool,
    };
};

const build: Build = .{
    .primitives = options.primitives_impl,
    .leaf = options.leaf_impl,
    .grammar = options.grammar_impl,
    .primitives_system = options.primitives_system,
    .leaf_system = options.leaf_system,
    .grammar_system = options.grammar_system,
    .capabilities = .{
        .adler32 = options.adler32_impl,
        .crc32 = options.crc32_impl,
        .sha1 = options.sha1_impl,
        .sha256 = options.sha256_impl,
        .hmac = options.hmac_impl,
        .aes = options.aes_impl,
        .pbkdf2 = options.pbkdf2_impl,
    },
    .system = .{
        .zlib = options.system_zlib,
        .bzip2 = options.system_bzip2,
        .liblzma = options.system_liblzma,
        .zstd = options.system_zstd,
        .lz4 = options.system_lz4,
        .libzip = options.system_libzip,
        .libarchive = options.system_libarchive,
        .openssl = options.system_openssl,
    },
};

fn policyOf(id: Id) ?*const ProfilePolicy {
    for (&profiles) |*policy| {
        if (policy.id.eql(id)) return policy;
    }
    return null;
}

fn layerImpl(config: Build, layer: Layer) Implementation {
    return switch (layer) {
        .leaf => config.leaf,
        .primitive => config.primitives,
        .grammar, .volume => config.grammar,
    };
}

fn isLayer(policy: *const ProfilePolicy, layer: Layer) bool {
    return policy.layer == layer;
}

fn vendorLinked(impl: Implementation) bool {
    return impl == .vendor or impl == .mergeable;
}

fn systemLeafLinked(config: Build) bool {
    return config.leaf_system or config.leaf == .mergeable;
}

fn systemGrammarLinked(config: Build) bool {
    return config.grammar_system or config.grammar == .mergeable;
}

fn systemPrimitiveLinked(config: Build) bool {
    if (config.primitives_system or config.primitives == .mergeable) return true;
    return config.capabilities.adler32 == .system or
        config.capabilities.crc32 == .system or
        config.capabilities.sha1 == .system or
        config.capabilities.sha256 == .system or
        config.capabilities.hmac == .system or
        config.capabilities.pbkdf2 == .system or
        config.capabilities.aes == .system;
}

fn pbkdf2SystemPrf(config: Build) bool {
    return config.system.openssl and (config.capabilities.hmac == .system or config.capabilities.hmac == .mergeable);
}

fn targetDeclared(config: Build, target: Target) bool {
    return switch (target) {
        .none => false,
        .zlib => config.system.zlib,
        .bzip2 => config.system.bzip2,
        .liblzma => config.system.liblzma,
        .zstd => config.system.zstd,
        .lz4 => config.system.lz4,
        .libzip => config.system.libzip,
        .libarchive => config.system.libarchive,
        .openssl => config.system.openssl,
    };
}

fn capabilityImpl(config: Build, capability: Capability) Implementation {
    return switch (capability) {
        .adler32 => config.capabilities.adler32,
        .crc32 => config.capabilities.crc32,
        .sha1 => config.capabilities.sha1,
        .sha256 => config.capabilities.sha256,
        .hmac => config.capabilities.hmac,
        .aes => config.capabilities.aes,
        .pbkdf2 => config.capabilities.pbkdf2,
        .none => unreachable,
    };
}

fn systemPrimitive(config: Build, policy: *const ProfilePolicy) bool {
    if (policy.layer != .primitive) return false;
    if (!targetDeclared(config, policy.target)) return false;
    const impl = capabilityImpl(config, policy.capability);
    if (policy.capability == .pbkdf2) return (impl == .system or impl == .mergeable) and pbkdf2SystemPrf(config);
    return impl == .system or impl == .mergeable;
}

fn systemLeaf(config: Build, policy: *const ProfilePolicy) bool {
    if (policy.layer != .leaf) return false;
    if (!systemLeafLinked(config)) return false;
    return targetDeclared(config, policy.target);
}

fn systemGrammar(config: Build, policy: *const ProfilePolicy) bool {
    if (policy.layer != .grammar) return false;
    if (!systemGrammarLinked(config)) return false;
    return targetDeclared(config, policy.target);
}

fn vendorServes(config: Build, policy: *const ProfilePolicy, layer: Layer) bool {
    return isLayer(policy, layer) and vendorLinked(layerImpl(config, layer));
}

fn layerProvider(impl: Implementation) seam.Provider {
    return switch (impl) {
        .onprem, .mergeable, .system => .onprem,
        .offprem => .offprem,
        .vendor => .vendor,
    };
}

fn defaultProviderIn(config: Build, profile: Id, fallback: seam.Provider) seam.Provider {
    const policy = policyOf(profile) orelse return if (fallback == .vendor) .onprem else fallback;
    if (systemPrimitive(config, policy)) {
        if (config.primitives_system) return .system;
        if (capabilityImpl(config, policy.capability) == .system) return .system;
        return .onprem;
    }
    if (systemLeaf(config, policy)) return if (config.leaf_system) .system else .onprem;
    if (config.leaf_system and isLayer(policy, .leaf)) return .system;
    if (systemGrammar(config, policy)) return if (config.grammar_system) .system else .onprem;
    if (config.grammar_system and isLayer(policy, .grammar)) return .system;
    if (isLayer(policy, .leaf)) return layerProvider(config.leaf);
    if (isLayer(policy, .primitive)) return layerProvider(config.primitives);
    if (isLayer(policy, .grammar)) return layerProvider(config.grammar);
    if (isLayer(policy, .volume)) return layerProvider(config.grammar);
    return if (fallback == .vendor) .onprem else fallback;
}

fn volumeDirection(request: Request) bool {
    const read = request.direction == vocabulary.command_mask_read and
        (request.operation.eql(vocabulary.ids.read) or request.operation.eql(vocabulary.ids.query));
    const write = request.direction == vocabulary.command_mask_write and
        (request.operation.eql(vocabulary.ids.write) or request.operation.eql(vocabulary.ids.query));
    return read or write;
}

fn servesIn(config: Build, provider: seam.Provider, request: Request) bool {
    const policy = policyOf(request.profile) orelse {
        return provider == .onprem or provider == .offprem;
    };
    return switch (provider) {
        .onprem, .offprem => true,
        .vendor => vendorServes(config, policy, .leaf) or
            vendorServes(config, policy, .primitive) or
            vendorServes(config, policy, .grammar) or
            (vendorServes(config, policy, .volume) and volumeDirection(request)),
        .system => (systemPrimitiveLinked(config) and systemPrimitive(config, policy)) or
            (systemLeafLinked(config) and systemLeaf(config, policy)) or
            (systemGrammarLinked(config) and systemGrammar(config, policy)),
    };
}

pub fn defaultProvider(profile: Id) seam.Provider {
    return defaultProviderIn(build, profile, seam.default_provider);
}

pub fn hasPolicy(profile: Id) bool {
    return policyOf(profile) != null;
}

pub fn serves(provider: seam.Provider, request: Request) bool {
    return servesIn(build, provider, request);
}

pub fn requireAvailable(provider: seam.Provider, request: Request) error{UnsupportedException}!void {
    if (!serves(provider, request)) return error.UnsupportedException;
}

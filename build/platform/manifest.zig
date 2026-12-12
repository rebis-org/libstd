const std = @import("std");

pub const Layout = enum { pe, elf, dylib, wasi, aar, cjpm, apple };

pub const Form = struct {
    stem: []const u8,
    os: []const u8,
    abi: ?[]const u8 = null,
    layout: Layout,
    arches: []const []const u8 = &.{},
};

pub const apple_arches = [_][]const u8{ "aarch64", "x86_64" };
pub const linux_gnu_arches = [_][]const u8{ "x86_64", "x86", "aarch64", "aarch64_be", "riscv64", "riscv32", "loongarch64", "s390x", "powerpc64le" };
pub const linux_gnueabi_arches = [_][]const u8{ "arm", "armeb" };
pub const linux_gnueabihf_arches = [_][]const u8{"arm"};
pub const linux_gnuabi64_arches = [_][]const u8{ "mips64", "mips64el" };
pub const linux_musl_arches = [_][]const u8{ "x86_64", "x86", "aarch64", "aarch64_be", "riscv64", "riscv32", "loongarch64", "s390x", "powerpc64", "powerpc64le", "hexagon" };
pub const linux_musleabi_arches = [_][]const u8{ "arm", "armeb", "thumb", "thumbeb" };
pub const linux_musleabihf_arches = [_][]const u8{ "arm", "thumb" };
pub const freebsd_arches = [_][]const u8{ "x86_64", "x86", "aarch64", "arm", "riscv64", "powerpc64", "powerpc64le" };
pub const netbsd_arches = [_][]const u8{ "x86_64", "x86", "aarch64", "arm", "armeb", "riscv64", "riscv32", "powerpc", "mips", "mipsel", "sparc64" };
pub const openbsd_arches = [_][]const u8{ "x86_64", "x86", "aarch64", "arm", "riscv64", "powerpc", "powerpc64", "mips64", "mips64el", "sparc64" };
pub const windows_arches = [_][]const u8{ "x86_64", "x86", "aarch64" };
pub const ohos_arches = [_][]const u8{ "x86_64", "aarch64" };
pub const wasm_arches = [_][]const u8{"wasm32"};

pub const form_list = [_]Form{
    .{ .stem = "libstd", .os = "macos", .layout = .dylib, .arches = &apple_arches },
    .{ .stem = "libstd", .os = "linux", .abi = "gnu", .layout = .elf, .arches = &linux_gnu_arches },
    .{ .stem = "libstd", .os = "linux", .abi = "gnueabi", .layout = .elf, .arches = &linux_gnueabi_arches },
    .{ .stem = "libstd", .os = "linux", .abi = "gnueabihf", .layout = .elf, .arches = &linux_gnueabihf_arches },
    .{ .stem = "libstd", .os = "linux", .abi = "gnuabi64", .layout = .elf, .arches = &linux_gnuabi64_arches },
    .{ .stem = "libstd", .os = "linux", .abi = "musl", .layout = .elf, .arches = &linux_musl_arches },
    .{ .stem = "libstd", .os = "linux", .abi = "musleabi", .layout = .elf, .arches = &linux_musleabi_arches },
    .{ .stem = "libstd", .os = "linux", .abi = "musleabihf", .layout = .elf, .arches = &linux_musleabihf_arches },
    .{ .stem = "libstd", .os = "freebsd", .layout = .elf, .arches = &freebsd_arches },
    .{ .stem = "libstd", .os = "netbsd", .layout = .elf, .arches = &netbsd_arches },
    .{ .stem = "libstd", .os = "openbsd", .layout = .elf, .arches = &openbsd_arches },
    .{ .stem = "libstd", .os = "windows", .abi = "gnu", .layout = .pe, .arches = &windows_arches },
    .{ .stem = "libstd", .os = "windows", .abi = "msvc", .layout = .pe, .arches = &windows_arches },
    .{ .stem = "libstd", .os = "wasi", .layout = .wasi, .arches = &wasm_arches },
    .{ .stem = "stdk", .os = "darwin", .layout = .apple, .arches = &apple_arches },
    .{ .stem = "stdk", .os = "linux", .abi = "android", .layout = .aar },
    .{ .stem = "stdk", .os = "linux", .abi = "ohos", .layout = .cjpm },
};

pub const TargetSlice = struct {
    arch: std.Target.Cpu.Arch,
    elf_machine: u16,
    pe_machine: u16,
    macho_cputype: u32 = 0,
};

pub const elf_x86_64: u16 = @backingInt(std.elf.EM.X86_64);
pub const elf_aarch64: u16 = @backingInt(std.elf.EM.AARCH64);
pub const elf_riscv: u16 = @backingInt(std.elf.EM.RISCV);
pub const elf_loongarch: u16 = @backingInt(std.elf.EM.LOONGARCH);
pub const elf_arm: u16 = @backingInt(std.elf.EM.ARM);
pub const elf_x86: u16 = @backingInt(std.elf.EM.@"386");
pub const elf_s390: u16 = @backingInt(std.elf.EM.S390);
pub const elf_ppc: u16 = @backingInt(std.elf.EM.PPC);
pub const elf_ppc64: u16 = @backingInt(std.elf.EM.PPC64);
pub const elf_mips: u16 = @backingInt(std.elf.EM.MIPS);
pub const elf_sparcv9: u16 = @backingInt(std.elf.EM.SPARCV9);
pub const elf_hexagon: u16 = @backingInt(std.elf.EM.QDSP6);
pub const pe_x86_64: u16 = 0x8664;
pub const pe_x86: u16 = 0x014c;
pub const pe_aarch64: u16 = 0xaa64;
pub const macho_x86_64: u32 = 0x01000007;
pub const macho_aarch64: u32 = 0x0100000c;

pub const slices = [_]TargetSlice{
    .{ .arch = .x86_64, .elf_machine = elf_x86_64, .pe_machine = pe_x86_64, .macho_cputype = macho_x86_64 },
    .{ .arch = .aarch64, .elf_machine = elf_aarch64, .pe_machine = pe_aarch64, .macho_cputype = macho_aarch64 },
    .{ .arch = .aarch64_be, .elf_machine = elf_aarch64, .pe_machine = 0 },
    .{ .arch = .x86, .elf_machine = elf_x86, .pe_machine = pe_x86 },
    .{ .arch = .arm, .elf_machine = elf_arm, .pe_machine = 0 },
    .{ .arch = .armeb, .elf_machine = elf_arm, .pe_machine = 0 },
    .{ .arch = .thumb, .elf_machine = elf_arm, .pe_machine = 0 },
    .{ .arch = .thumbeb, .elf_machine = elf_arm, .pe_machine = 0 },
    .{ .arch = .riscv32, .elf_machine = elf_riscv, .pe_machine = 0 },
    .{ .arch = .riscv64, .elf_machine = elf_riscv, .pe_machine = 0 },
    .{ .arch = .loongarch64, .elf_machine = elf_loongarch, .pe_machine = 0 },
    .{ .arch = .s390x, .elf_machine = elf_s390, .pe_machine = 0 },
    .{ .arch = .powerpc, .elf_machine = elf_ppc, .pe_machine = 0 },
    .{ .arch = .powerpc64, .elf_machine = elf_ppc64, .pe_machine = 0 },
    .{ .arch = .powerpc64le, .elf_machine = elf_ppc64, .pe_machine = 0 },
    .{ .arch = .mips, .elf_machine = elf_mips, .pe_machine = 0 },
    .{ .arch = .mipsel, .elf_machine = elf_mips, .pe_machine = 0 },
    .{ .arch = .mips64, .elf_machine = elf_mips, .pe_machine = 0 },
    .{ .arch = .mips64el, .elf_machine = elf_mips, .pe_machine = 0 },
    .{ .arch = .sparc64, .elf_machine = elf_sparcv9, .pe_machine = 0 },
    .{ .arch = .hexagon, .elf_machine = elf_hexagon, .pe_machine = 0 },
    .{ .arch = .wasm32, .elf_machine = 0, .pe_machine = 0 },
};

pub fn pickSlices(comptime os_tag: std.Target.Os.Tag, comptime abi: ?std.Target.Abi, comptime arch: ?[]const u8) []const TargetSlice {
    comptime {
        if (arch) |a| return &.{sliceFor(a).*};
        const os_arches: []const []const u8 = switch (os_tag) {
            .linux => switch (abi) {
                .musl => &linux_musl_arches,
                .musleabi => &linux_musleabi_arches,
                .musleabihf => &linux_musleabihf_arches,
                .gnueabi => &linux_gnueabi_arches,
                .gnueabihf => &linux_gnueabihf_arches,
                .gnuabi64 => &linux_gnuabi64_arches,
                .ohos => &ohos_arches,
                else => &linux_gnu_arches,
            },
            .windows => &windows_arches,
            .freebsd => &freebsd_arches,
            .netbsd => &netbsd_arches,
            .openbsd => &openbsd_arches,
            .macos => &apple_arches,
            .wasi => &wasm_arches,
            else => @compileError("no slice table for " ++ @tagName(os_tag)),
        };
        var chosen: [slices.len]TargetSlice = undefined;
        var n: usize = 0;
        for (&slices) |*slice| {
            for (os_arches) |name| {
                if (std.mem.eql(u8, @tagName(slice.arch), name)) {
                    chosen[n] = slice.*;
                    n += 1;
                }
            }
        }
        return chosen[0..n];
    }
}

pub fn sliceFor(comptime arch: []const u8) *const TargetSlice {
    comptime {
        for (&slices) |*entry| {
            if (std.mem.eql(u8, @tagName(entry.arch), arch)) return entry;
        }
        @compileError("unknown arch: " ++ arch);
    }
}

pub fn sliceOf(arch: []const u8) ?*const TargetSlice {
    for (&slices) |*entry| {
        if (std.mem.eql(u8, @tagName(entry.arch), arch)) return entry;
    }
    return null;
}

pub const AndroidAbi = struct { zip_path: []const u8, slice: *const TargetSlice, abi: std.Target.Abi };
pub const android_abis = [_]AndroidAbi{
    .{ .zip_path = "jni/arm64-v8a/libstd.so", .slice = sliceFor("aarch64"), .abi = .android },
    .{ .zip_path = "jni/x86_64/libstd.so", .slice = sliceFor("x86_64"), .abi = .android },
    .{ .zip_path = "jni/armeabi-v7a/libstd.so", .slice = sliceFor("arm"), .abi = .androideabi },
    .{ .zip_path = "jni/x86/libstd.so", .slice = sliceFor("x86"), .abi = .android },
};

pub const OhosAbi = struct { triple: []const u8, slice: *const TargetSlice };
pub const ohos_abis = [_]OhosAbi{
    .{ .triple = "aarch64-linux-ohos", .slice = sliceFor("aarch64") },
    .{ .triple = "x86_64-linux-ohos", .slice = sliceFor("x86_64") },
};

pub const AppleArch = struct {
    arch: std.Target.Cpu.Arch,
    os: std.Target.Os.Tag,
    abi: ?std.Target.Abi = null,
    os_version_min: ?std.SemanticVersion = null,
    zig: bool = false,
    sdk: []const u8 = "",
    triple: []const u8 = "",
};

pub const AppleSlice = struct {
    id: []const u8,
    library: []const u8,
    platform: []const u8,
    minimum: []const u8,
    arches: []const AppleArch,
};

pub const apple_slices = [_]AppleSlice{
    .{ .id = "ios-arm64", .library = "ios.dylib", .platform = "IOS", .minimum = "16.0", .arches = &.{
        .{ .arch = .aarch64, .os = .ios, .os_version_min = .{ .major = 16, .minor = 0, .patch = 0 }, .sdk = "iphoneos", .triple = "arm64-apple-ios16.0" },
    } },
    .{ .id = "ios-arm64_x86_64-simulator", .library = "ios_sim.dylib", .platform = "IOSSIMULATOR", .minimum = "16.0", .arches = &.{
        .{ .arch = .aarch64, .os = .ios, .abi = .simulator, .os_version_min = .{ .major = 16, .minor = 0, .patch = 0 }, .sdk = "iphonesimulator", .triple = "arm64-apple-ios16.0-simulator" },
        .{ .arch = .x86_64, .os = .ios, .abi = .simulator, .os_version_min = .{ .major = 16, .minor = 0, .patch = 0 }, .sdk = "iphonesimulator", .triple = "x86_64-apple-ios16.0-simulator" },
    } },
    .{ .id = "macos-arm64_x86_64", .library = "macos.dylib", .platform = "MACOS", .minimum = "13.0", .arches = &.{
        .{ .arch = .aarch64, .os = .macos, .os_version_min = .{ .major = 13, .minor = 0, .patch = 0 }, .sdk = "macosx", .triple = "arm64-apple-macos13.0" },
        .{ .arch = .x86_64, .os = .macos, .os_version_min = .{ .major = 13, .minor = 0, .patch = 0 }, .sdk = "macosx", .triple = "x86_64-apple-macos13.0" },
    } },
    .{ .id = "ios-arm64_x86_64-maccatalyst", .library = "catalyst.dylib", .platform = "MACCATALYST", .minimum = "16.0", .arches = &.{
        .{ .arch = .aarch64, .os = .maccatalyst, .os_version_min = .{ .major = 16, .minor = 0, .patch = 0 }, .zig = true },
        .{ .arch = .x86_64, .os = .maccatalyst, .os_version_min = .{ .major = 16, .minor = 0, .patch = 0 }, .zig = true },
    } },
};

pub const framework_bundle = "stdk.framework";
pub const framework_binary = "StdK";
pub const framework_install_name = "@rpath/stdk.framework/StdK";

pub fn isMacos(slice: AppleSlice) bool {
    return std.mem.eql(u8, slice.platform, "MACOS");
}

pub fn libraryEntry(slice: AppleSlice) []const u8 {
    if (isMacos(slice)) return framework_bundle ++ "/Versions/A/" ++ framework_binary;
    return framework_bundle ++ "/" ++ framework_binary;
}

pub fn archSlices(comptime arch: []const u8) []const AppleSlice {
    if (comptime std.mem.eql(u8, arch, "aarch64")) return aarch64_slices.items[0..aarch64_slices.len];
    if (comptime std.mem.eql(u8, arch, "x86_64")) return x86_64_slices.items[0..x86_64_slices.len];
    @compileError("unknown darwin arch: " ++ arch);
}

const aarch64_slices = filterSlices(.aarch64);
const x86_64_slices = filterSlices(.x86_64);

const SliceSet = struct { items: [apple_slices.len]AppleSlice, len: usize };

fn filterSlices(comptime arch: std.Target.Cpu.Arch) SliceSet {
    comptime {
        @setEvalBranchQuota(200_000);
        var list: [apple_slices.len]AppleSlice = undefined;
        var n: usize = 0;
        for (apple_slices) |slice| {
            var has = false;
            for (slice.arches) |a| {
                if (a.arch == arch) has = true;
            }
            if (has) {
                list[n] = slice;
                n += 1;
            }
        }
        return .{ .items = list, .len = n };
    }
}

pub const Distribution = struct {
    id: []const u8,
    archive: []const u8,
    header: []const u8,
    catalog: []const u8,
    entries: []const []const u8,
    apple: ?[]const AppleSlice = null,
    arch: ?[]const u8 = null,
};

pub const providers = [_][]const u8{ "onprem", "offprem", "mergeable", "vendor", "system" };

pub fn forms(comptime provider: []const u8) []const Distribution {
    if (comptime std.mem.eql(u8, provider, "onprem")) return &onprem_forms;
    if (comptime std.mem.eql(u8, provider, "offprem")) return &offprem_forms;
    if (comptime std.mem.eql(u8, provider, "mergeable")) return &mergeable_forms;
    if (comptime std.mem.eql(u8, provider, "vendor")) return &vendor_forms;
    if (comptime std.mem.eql(u8, provider, "system")) return &system_forms;
    @compileError("unknown provider: " ++ provider);
}

const onprem_forms = buildForms("onprem");
const offprem_forms = buildForms("offprem");
const mergeable_forms = buildForms("mergeable");
const vendor_forms = buildForms("vendor");
const system_forms = buildForms("system");

pub const HostFamily = enum { apple, linux_gnu, linux_musl, bsd, windows, wasi, other };

pub fn hostFamily() HostFamily {
    const builtin = @import("builtin");
    return switch (builtin.os.tag) {
        .macos => .apple,
        .linux => switch (builtin.target.abi) {
            .gnu, .gnuabin32, .gnuabi64, .gnueabi, .gnueabihf => .linux_gnu,
            .musl, .muslabin32, .muslabi64, .musleabi, .musleabihf => .linux_musl,
            else => .other,
        },
        .freebsd, .openbsd => .bsd,
        .windows => .windows,
        .wasi => .wasi,
        else => .other,
    };
}

pub const Support = union(enum) { supported, unsupported: []const u8 };

pub fn support(provider: []const u8, form: Distribution) Support {
    if (std.mem.eql(u8, provider, "onprem") or std.mem.eql(u8, provider, "offprem")) return .supported;
    if (std.mem.eql(u8, provider, "mergeable")) return mergeableSupport(form);
    if (std.mem.eql(u8, provider, "vendor")) return vendorSupport(form);
    if (std.mem.eql(u8, provider, "system")) return systemSupport(form);
    @panic("the support table has no entry for the distribution provider.");
}

const closure_evidence = [_][]const u8{
    "macos.aarch64",      "macos.x86_64",
    "linux.gnu.x86_64",   "linux.gnu.aarch64",
    "linux.gnu.riscv64",  "linux.gnu.loongarch64",
    "linux.musl.x86_64",  "linux.musl.aarch64",
    "linux.musl.riscv64", "freebsd.x86_64",
    "freebsd.aarch64",    "openbsd.x86_64",
    "openbsd.aarch64",
};

pub fn closureEvidence(form: Distribution) bool {
    for (closure_evidence) |id| {
        if (std.mem.eql(u8, form.id, id)) return true;
    }
    return false;
}

fn priorReleaseRow(form: Distribution) bool {
    if (std.mem.startsWith(u8, form.id, "windows.")) return true;
    if (std.mem.startsWith(u8, form.id, "wasi.")) return true;
    if (std.mem.startsWith(u8, form.id, "linux.android")) return true;
    if (std.mem.startsWith(u8, form.id, "linux.ohos")) return true;
    if (std.mem.startsWith(u8, form.id, "darwin.")) return true;
    return closureEvidence(form);
}

fn mergeableSupport(form: Distribution) Support {
    if (priorReleaseRow(form)) return .supported;
    return .{ .unsupported = "the mergeable row carries the vendor closures, and the closure set has no build evidence on this target; the first-party providers publish this row." };
}

fn vendorSupport(form: Distribution) Support {
    if (std.mem.startsWith(u8, form.id, "windows.")) return .{ .unsupported = "the libarchive, SquashFS reader and SquashFS writer form closures have no Windows source family." };
    if (std.mem.startsWith(u8, form.id, "wasi.")) return .{ .unsupported = "the form closures include POSIX file and process sources the WASI target does not provide." };
    if (std.mem.startsWith(u8, form.id, "linux.android")) return .{ .unsupported = "the pinned Zig toolchain ships no Android libc headers; the form closures need a provisioned NDK sysroot." };
    if (std.mem.startsWith(u8, form.id, "linux.ohos")) return .{ .unsupported = "the pinned Zig toolchain ships no OHOS libc headers; the form closures need a provisioned OHOS sysroot." };
    if (std.mem.startsWith(u8, form.id, "darwin.")) return .supported;
    if (std.mem.startsWith(u8, form.id, "linux.gnueabihf") or std.mem.startsWith(u8, form.id, "linux.musleabihf")) return .{ .unsupported = "the 7-Zip optimized AES and SHA sources crash the pinned clang frontend on the armv7a hard-float target; the first-party providers publish this row." };
    if (!closureEvidence(form)) return .{ .unsupported = "the vendor closure set has no build evidence on this target; the first-party providers publish this row." };
    return .supported;
}

fn systemSupport(form: Distribution) Support {
    const host = hostFamily();
    const builtin = @import("builtin");
    if (std.mem.startsWith(u8, form.id, "macos.")) {
        if (host != .apple) return .{ .unsupported = "the system provider needs the Apple target SDK on the build host." };
        return .supported;
    }
    if (std.mem.startsWith(u8, form.id, "linux.gnu.")) {
        if (host != .linux_gnu) return .{ .unsupported = "the linux-gnu system integration inputs are not provisioned on this host." };
        if (!std.mem.eql(u8, form.arch orelse "", @tagName(builtin.cpu.arch))) return .{ .unsupported = "the linux-gnu row names a CPU the build host does not run, so its system libraries are not provisioned." };
        return .supported;
    }
    if (std.mem.startsWith(u8, form.id, "linux.musl.") or std.mem.startsWith(u8, form.id, "linux.musleabi") or std.mem.startsWith(u8, form.id, "linux.musleabihf")) return .{ .unsupported = "the musl target has no provisioned system codec development input." };
    if (std.mem.startsWith(u8, form.id, "linux.gnueabi") or std.mem.startsWith(u8, form.id, "linux.gnueabihf") or std.mem.startsWith(u8, form.id, "linux.gnuabi64")) return .{ .unsupported = "the target has no recorded system-library mapping for this ABI." };
    if (std.mem.startsWith(u8, form.id, "linux.android")) return .{ .unsupported = "the Android NDK serves zlib only and its link form is not verified for the system provider." };
    if (std.mem.startsWith(u8, form.id, "linux.ohos")) return .{ .unsupported = "the OHOS target has no recorded system-library mapping." };
    if (std.mem.startsWith(u8, form.id, "windows.")) return .{ .unsupported = "the Windows target ships no compatible system codec library." };
    if (std.mem.startsWith(u8, form.id, "wasi.")) return .{ .unsupported = "the WASI target has no system codec library." };
    if (std.mem.startsWith(u8, form.id, "freebsd.") or std.mem.startsWith(u8, form.id, "openbsd.") or std.mem.startsWith(u8, form.id, "netbsd.")) return .{ .unsupported = "the BSD target has no provisioned system codec input." };
    if (std.mem.startsWith(u8, form.id, "darwin.")) return .{ .unsupported = "the XCFramework spans iOS, simulator and Mac Catalyst SDKs whose system integration plans are not provisioned on this host." };
    return .{ .unsupported = "the target has no recorded system-library family." };
}

fn buildForms(comptime provider: []const u8) [countForms()]Distribution {
    comptime {
        @setEvalBranchQuota(1_000_000);
        var list: [countForms()]Distribution = undefined;
        var n: usize = 0;
        for (&form_list) |*form| {
            if (std.mem.eql(u8, form.stem, "libstd")) {
                for (form.arches) |arch| {
                    list[n] = makeForm(provider, form, arch);
                    n += 1;
                }
                continue;
            }
            list[n] = makeForm(provider, form, null);
            n += 1;
            if (form.arches.len > 1) {
                for (form.arches) |arch| {
                    list[n] = makeForm(provider, form, arch);
                    n += 1;
                }
            }
        }
        return list;
    }
}

fn countForms() usize {
    comptime {
        var n: usize = 0;
        for (form_list) |form| {
            if (std.mem.eql(u8, form.stem, "libstd")) {
                n += form.arches.len;
                continue;
            }
            n += 1 + (if (form.arches.len > 1) form.arches.len else 0);
        }
        return n;
    }
}

fn makeForm(comptime provider: []const u8, comptime form: *const Form, comptime arch: ?[]const u8) Distribution {
    const id = if (arch) |a|
        form.os ++ (if (form.abi) |abi| "." ++ abi else "") ++ "." ++ a
    else if (form.arches.len == 0)
        form.os ++ (if (form.abi) |abi| "." ++ abi else "")
    else
        form.os ++ (if (form.abi) |abi| "." ++ abi else "") ++ ".universal";
    const arch_segment = if (arch) |a| a else "universal";
    return .{
        .id = id,
        .archive = form.stem ++ "-" ++ provider ++ "-" ++ form.os ++ (if (form.abi) |abi| "-" ++ abi else "") ++ "-" ++ arch_segment,
        .header = switch (form.layout) {
            .apple => comptime std.fmt.comptimePrint("stdk.xcframework/{s}/{s}/Headers/stdk.h", .{ (if (arch) |a| archSlices(a) else &apple_slices)[0].id, framework_bundle }),
            .aar => "include/stdk.h",
            .cjpm => "stdk/libs/include/stdk.h",
            else => "libstd/include/stdk.h",
        },
        .catalog = switch (form.layout) {
            .apple => "stdk.xcframework/stdk.catalog.json",
            .aar => "assets/stdk.catalog.json",
            .cjpm => "stdk/stdk.catalog.json",
            else => "libstd/stdk.catalog.json",
        },
        .entries = makeEntries(form, arch),
        .apple = if (form.layout == .apple) (if (arch) |a| archSlices(a) else &apple_slices) else null,
        .arch = arch,
    };
}

fn makeEntries(comptime form: *const Form, comptime arch: ?[]const u8) []const []const u8 {
    const arch_list: []const []const u8 = if (arch) |a| &.{a} else if (form.arches.len == 0) &.{"universal"} else form.arches;
    return switch (form.layout) {
        .pe => libstdEntries(arch_list, &.{
            "libstd/lib/{s}/std.lib",
            "libstd/bin/{s}/std.dll",
            "libstd/import/{s}/" ++ (if (std.mem.eql(u8, form.abi.?, "msvc")) "std.lib" else "std.dll.a"),
        }),
        .elf => libstdEntries(arch_list, &.{ "libstd/lib/{s}/libstd.a", "libstd/lib/{s}/libstd.so" }),
        .dylib => libstdEntries(arch_list, &.{ "libstd/lib/{s}/libstd.a", "libstd/lib/{s}/libstd.dylib" }),
        .wasi => wasiEntries(),
        .aar => aarEntries(),
        .cjpm => cjpmEntries(),
        .apple => appleEntries(if (arch) |a| archSlices(a) else &apple_slices),
    };
}

const libstd_tree = [_][]const u8{
    "libstd/include/stdk.h",
    "libstd/include/module.modulemap",
    "libstd/lib/pkgconfig/libstd.pc",
    "libstd/stdk.catalog.json",
};

fn libstdEntries(comptime arch_ids: []const []const u8, comptime per_arch: []const []const u8) []const []const u8 {
    comptime {
        const entries = blk: {
            var list: [libstd_tree.len + per_arch.len * arch_ids.len][]const u8 = undefined;
            for (libstd_tree, 0..) |entry, index| list[index] = entry;
            for (arch_ids, 0..) |arch_id, index| {
                for (per_arch, 0..) |template, offset| {
                    list[libstd_tree.len + index * per_arch.len + offset] = std.fmt.comptimePrint(template, .{arch_id});
                }
            }
            break :blk list;
        };
        return &entries;
    }
}

fn wasiEntries() []const []const u8 {
    const entries: [libstd_tree.len + 1][]const u8 = blk: {
        var list: [libstd_tree.len + 1][]const u8 = undefined;
        for (libstd_tree, 0..) |entry, i| list[i] = entry;
        list[libstd_tree.len] = "libstd/lib/wasm32/libstd.a";
        break :blk list;
    };
    return &entries;
}

fn aarEntries() []const []const u8 {
    const count = 4 + android_abis.len;
    const entries: [count][]const u8 = blk: {
        var tmp: [count][]const u8 = undefined;
        tmp[0] = "AndroidManifest.xml";
        tmp[1] = "include/stdk.h";
        tmp[2] = "assets/stdk.catalog.json";
        tmp[3] = "classes.jar";
        inline for (android_abis, 0..) |abi, index| tmp[4 + index] = abi.zip_path;
        break :blk tmp;
    };
    return &entries;
}

const apple_entries_per_slice = 5;

fn appleEntries(comptime slices_list: []const AppleSlice) []const []const u8 {
    const count = 2 + apple_entries_per_slice * slices_list.len;
    const entries: [count][]const u8 = blk: {
        var tmp: [count][]const u8 = undefined;
        tmp[0] = "stdk.xcframework/Info.plist";
        tmp[1] = "stdk.xcframework/stdk.catalog.json";
        inline for (slices_list, 0..) |slice, index| {
            const root = comptime "stdk.xcframework/" ++ slice.id ++ "/" ++ framework_bundle;
            const prefix = comptime if (isMacos(slice)) "Versions/A/" else "";
            tmp[2 + apple_entries_per_slice * index] = root ++ "/" ++ prefix ++ framework_binary;
            tmp[2 + apple_entries_per_slice * index + 1] = root ++ "/" ++ prefix ++ "Headers/stdk.h";
            tmp[2 + apple_entries_per_slice * index + 2] = root ++ "/" ++ prefix ++ "Headers/module.modulemap";
            tmp[2 + apple_entries_per_slice * index + 3] = root ++ "/" ++ prefix ++ "Modules/module.modulemap";
            tmp[2 + apple_entries_per_slice * index + 4] = if (isMacos(slice)) root ++ "/Versions/A/Resources/Info.plist" else root ++ "/Info.plist";
        }
        break :blk tmp;
    };
    return &entries;
}

const cjpm_entries_per_abi = 2;

fn cjpmEntries() []const []const u8 {
    const count = 4 + cjpm_entries_per_abi * ohos_abis.len;
    const entries: [count][]const u8 = blk: {
        var tmp: [count][]const u8 = undefined;
        tmp[0] = "stdk/cjpm.toml";
        tmp[1] = "stdk/src/stdk.cj";
        tmp[2] = "stdk/libs/include/stdk.h";
        tmp[3] = "stdk/stdk.catalog.json";
        inline for (ohos_abis, 0..) |abi, index| {
            tmp[4 + cjpm_entries_per_abi * index] = "stdk/libs/" ++ abi.triple ++ "/libstd.a";
            tmp[4 + cjpm_entries_per_abi * index + 1] = "stdk/libs/" ++ abi.triple ++ "/libstd.so";
        }
        break :blk tmp;
    };
    return &entries;
}

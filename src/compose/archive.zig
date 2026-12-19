const components = @import("components");

const vocabulary = @import("../kernel/vocabulary.zig");
const driver = @import("archive/driver.zig");
const formats = @import("archive/formats.zig");
const invocation = @import("invocation.zig");

const Exception = vocabulary.Exception;

pub fn hookFor(tag: components.ProfileTag) ?invocation.Hook {
    return switch (tag) {
        .tar => bind(formats.tar),
        .cpio => bind(formats.cpio),
        .xar => bind(formats.xar),
        .xip => bind(formats.xip),
        .pkg => bind(formats.pkg),
        .wim => bind(formats.wim),
        .iso => bind(formats.iso),
        .apfs => bind(formats.apfs),
        .dwarfs => bind(formats.dwarfs),
        .squashfs => bind(formats.squashfs),
        .age => bind(formats.age),
        .zip => bind(formats.zip),
        .sevenzip => bind(formats.sevenzip),
        .rar => bind(formats.rar),
        else => null,
    };
}

fn bind(comptime F: type) invocation.Hook {
    return struct {
        fn hook(running: *invocation.Invocation) Exception!void {
            return driver.serve(F, running);
        }
    }.hook;
}

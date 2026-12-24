const options = @import("options");
const seam = @import("seam");

const catalog = @import("digests.zig");

pub const lanes_max: usize = 8;

pub fn checkLanes(comptime lanes: usize) void {
    if (lanes == 0 or lanes > lanes_max) @compileError("sha256_mb lanes must be 1..8, the ISA-L shape.");
}

fn Lanes(comptime H: type, comptime lanes: usize) type {
    return struct {
        const Self = @This();

        lanes: [lanes]H,

        pub const lane_count = lanes;
        pub const digest_length = H.digest_length;
        pub const block_length = H.block_length;

        pub fn init() Self {
            var self: Self = undefined;
            for (&self.lanes) |*lane| lane.* = H.init(.{});
            return self;
        }

        pub fn update(self: *Self, lane: usize, input: []const u8) void {
            if (lane >= lanes) @panic("sha256_mb: the lane index is out of range.");
            self.lanes[lane].update(input);
        }

        pub fn final(self: *const Self, lane: usize, out: *[digest_length]u8) void {
            if (lane >= lanes) @panic("sha256_mb: the lane index is out of range.");
            var copy = self.lanes[lane];
            copy.final(out);
        }

        pub fn finalResult(self: *const Self, lane: usize) [digest_length]u8 {
            if (lane >= lanes) @panic("sha256_mb: the lane index is out of range.");
            var copy = self.lanes[lane];
            return copy.finalResult();
        }
    };
}

pub fn Sha256Mb(comptime lanes: usize) type {
    checkLanes(lanes);
    return struct {
        const Self = @This();

        const On = Lanes(catalog.Sha256Onprem, lanes);
        const Off = Lanes(catalog.Sha256Offprem, lanes);
        const Vendor = Lanes(catalog.Sha256Vendor, lanes);
        const SystemLanes: ?type = if (catalog.Sha256System) |Implementation| Lanes(Implementation, lanes) else null;
        const State = if (options.sha256_impl == .mergeable)
            seam.Union(On, Off, Vendor, SystemLanes)
        else switch (options.sha256_impl) {
            .onprem => On,
            .offprem => Off,
            .vendor => Vendor,
            .system => SystemLanes orelse @compileError("the system sha256 implementation is absent for multi-buffer"),
            .mergeable => unreachable,
        };

        state: State,

        pub const lane_count = lanes;
        pub const digest_length = catalog.Sha256Onprem.digest_length;
        pub const block_length = catalog.Sha256Onprem.block_length;

        pub fn init() Self {
            return bind(seam.default_provider) catch unreachable;
        }

        pub fn bind(provider: seam.Provider) error{UnsupportedException}!Self {
            if (comptime options.sha256_impl != .mergeable) {
                return .{ .state = switch (options.sha256_impl) {
                    .onprem => On.init(),
                    .offprem => Off.init(),
                    .vendor => Vendor.init(),
                    .system => (SystemLanes orelse @compileError("the system sha256 implementation is absent for multi-buffer")).init(),
                    .mergeable => unreachable,
                } };
            }
            const state: State = switch (provider) {
                .onprem => .{ .onprem = On.init() },
                .offprem => .{ .offprem = Off.init() },
                .vendor => .{ .vendor = Vendor.init() },
                .system => if (SystemLanes) |Implementation|
                    .{ .system = Implementation.init() }
                else
                    return error.UnsupportedException,
            };
            return .{ .state = state };
        }

        pub fn update(self: *Self, lane: usize, input: []const u8) void {
            if (comptime options.sha256_impl == .mergeable) {
                switch (self.state) {
                    inline else => |*impl| impl.update(lane, input),
                }
            } else {
                self.state.update(lane, input);
            }
        }

        pub fn final(self: *const Self, lane: usize, out: *[digest_length]u8) void {
            if (comptime options.sha256_impl == .mergeable) {
                switch (self.state) {
                    inline else => |*impl| impl.final(lane, out),
                }
            } else {
                self.state.final(lane, out);
            }
        }

        pub fn finalResult(self: *const Self, lane: usize) [digest_length]u8 {
            if (comptime options.sha256_impl == .mergeable) {
                return switch (self.state) {
                    inline else => |*impl| impl.finalResult(lane),
                };
            }
            return self.state.finalResult(lane);
        }
    };
}

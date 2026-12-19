const std = @import("std");

const options = @import("options");
const seam = @import("seam");

const onprem = @import("pbkdf2/onprem.zig");

pub const OutputTooLongError = onprem.OutputTooLongError;
pub const WeakParametersError = onprem.WeakParametersError;

pub fn pbkdf2(comptime PrfOnprem: type, comptime PrfOffprem: type, comptime PrfVendor: type, comptime PrfSystem: ?type, provider: seam.Provider, dk: []u8, password: []const u8, salt: []const u8, rounds: u32) (WeakParametersError || OutputTooLongError || error{UnsupportedException})!void {
    return switch (options.pbkdf2_impl) {
        .onprem => onprem.pbkdf2(dk, password, salt, rounds, PrfOnprem),
        .offprem => std.crypto.pwhash.pbkdf2(dk, password, salt, rounds, PrfOffprem),
        .vendor => onprem.pbkdf2(dk, password, salt, rounds, PrfVendor),
        .mergeable => switch (provider) {
            .onprem => onprem.pbkdf2(dk, password, salt, rounds, PrfOnprem),
            .offprem => std.crypto.pwhash.pbkdf2(dk, password, salt, rounds, PrfOffprem),
            .vendor => onprem.pbkdf2(dk, password, salt, rounds, PrfVendor),
            .system => if (PrfSystem) |Prf| onprem.pbkdf2(dk, password, salt, rounds, Prf) else error.UnsupportedException,
        },
        .system => if (PrfSystem) |Prf| onprem.pbkdf2(dk, password, salt, rounds, Prf) else error.UnsupportedException,
    };
}

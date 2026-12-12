const seam = @import("seam");

const zip_crc_table = seam.byteTable(u32, 0xEDB8_8320, true);

fn zipCrcByte(crc: u32, byte: u8) u32 {
    return (crc >> 8) ^ zip_crc_table[(crc ^ byte) & 0xFF];
}

pub const Keys = struct {
    key0: u32 = 0x1234_5678,
    key1: u32 = 0x2345_6789,
    key2: u32 = 0x3456_7890,

    pub fn init(password: []const u8) Keys {
        var keys = Keys{};
        for (password) |byte| keys.update(byte);
        return keys;
    }

    pub fn update(self: *Keys, byte: u8) void {
        self.key0 = zipCrcByte(self.key0, byte);
        self.key1 = (self.key1 +% (self.key0 & 0xFF)) *% 134775813 +% 1;
        self.key2 = zipCrcByte(self.key2, @truncate(self.key1 >> 24));
    }

    pub fn decryptByte(self: *Keys) u8 {
        const temp: u16 = @truncate(self.key2 | 2);
        const product: u32 = @as(u32, temp) *% (temp ^ 1);
        return @truncate(product >> 8);
    }

    pub fn encrypt(self: *Keys, destination: []u8, source: []const u8) void {
        for (source, destination) |plain, *out| {
            out.* = self.decryptByte() ^ plain;
            self.update(plain);
        }
    }

    pub fn decrypt(self: *Keys, destination: []u8, source: []const u8) void {
        for (source, destination) |cipher, *out| {
            out.* = self.decryptByte() ^ cipher;
            self.update(out.*);
        }
    }
};

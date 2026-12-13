const std = @import("std");

const header = @import("header.zig");
const read = @import("read.zig");
const write = @import("write.zig");

pub const Entry = header.Entry;
pub const EntryInfo = header.EntryInfo;
pub const Format = header.Format;
const GnuLayout = header.GnuLayout;
const HeaderSpec = header.HeaderSpec;
const PaxRecord = header.PaxRecord;
pub const Sparse = header.Sparse;
const aligned = header.aligned;
const block_bytes = header.block_bytes;
pub const block_size = header.block_size;
const formatHeader = header.formatHeader;
pub const formatHeaderBlock = header.formatHeaderBlock;
const nul_byte = header.nul_byte;
const octalMax = header.octalMax;
const padding = header.padding;
const parseHeader = header.parseHeader;
pub const parseHeaderDataSize = header.parseHeaderDataSize;
const paxWriteRecord = header.paxWriteRecord;
const sealHeader = header.sealHeader;
const typeflag_gnu_long_name = header.typeflag_gnu_long_name;
const typeflag_gnu_multivol = header.typeflag_gnu_multivol;
const typeflag_gnu_sparse = header.typeflag_gnu_sparse;
const typeflag_gnu_volume_label = header.typeflag_gnu_volume_label;
const typeflag_pax = header.typeflag_pax;
pub const typeflag_regular = header.typeflag_regular;
const writeNumber = header.writeNumber;
const zero_block = header.zero_block;
pub const decodeOrdinal = read.decodeOrdinal;
pub const inspectCount = read.inspectCount;
pub const inspectOrdinal = read.inspectOrdinal;
pub const volumeDecodeOrdinal = read.volumeDecodeOrdinal;
pub const volumeInspectCount = read.volumeInspectCount;
pub const volumeInspectOrdinal = read.volumeInspectOrdinal;
const SliceSink = write.SliceSink;
pub const VolumePlan = write.VolumePlan;
pub const VolumeSegment = write.VolumeSegment;
pub const archiveSize = write.archiveSize;
pub const archiveSizeGnu = write.archiveSizeGnu;
pub const encode = write.encode;
pub const encodeGnu = write.encodeGnu;
pub const volumeEncodeGnu = write.volumeEncodeGnu;
pub const volumeSizeGnu = write.volumeSizeGnu;

fn fillPayload(payload: []u8) void {
    for (payload, 0..) |*byte, index| byte.* = @truncate(index + 1);
}

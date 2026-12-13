const std = @import("std");

const decode_impl = @import("decode.zig");
const encode_impl = @import("encode.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");

pub const InPlaceResult = decode_impl.InPlaceResult;
pub const decode = decode_impl.decode;
pub const decodeInPlace = decode_impl.decodeInPlace;
pub const decodeStream = decode_impl.decodeStream;
pub const decodeToWriter = decode_impl.decodeToWriter;
pub const decodedSize = decode_impl.decodedSize;
pub const decodeInPlaceWorkspaceSize = decode_impl.inPlaceWorkspaceSize;
pub const decodeWorkspaceSize = decode_impl.workspaceSize;
pub const encode = encode_impl.encode;
pub const encodeToWriter = encode_impl.encodeToWriter;
pub const requiredSize = encode_impl.requiredSize;
pub const encodeWorkspaceSize = encode_impl.workspaceSize;
pub const encodeWorkspaceSizeBt = encode_impl.workspaceSizeBt;
pub const MatchFinder = model.MatchFinder;
pub const Options = model.Options;
pub const Properties = model.Properties;
pub const chunk_max_unpacked = model.chunk_max_unpacked;
pub const defaultProperties = model.defaultProperties;
pub const encodedSizeBound = model.encodedSizeBound;
pub const Scan = wire.Scan;
pub const dictionarySizeFromProperties = wire.dictionarySize;
pub const propertiesFromDictionarySize = wire.propertyFor;
pub const scan = wire.scan;

pub const in_place_result = true;

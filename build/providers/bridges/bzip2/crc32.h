#ifndef STDK_BZIP2_CRC32_BRIDGE_H
#define STDK_BZIP2_CRC32_BRIDGE_H

#include "bzlib_private.h"

#ifdef __cplusplus
extern "C" {
#endif

UInt32 StdkBzip2Crc32Update(UInt32 crc, const void *data, size_t size);

#ifdef __cplusplus
}
#endif

#endif

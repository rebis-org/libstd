#ifndef STDK_SEVENZIP_CRC64_BRIDGE_H
#define STDK_SEVENZIP_CRC64_BRIDGE_H

#include "7zTypes.h"

EXTERN_C_BEGIN

UInt64 Z7_FASTCALL XzCrc64UpdateT12(UInt64 value, const void *data, size_t size,
				    const UInt64 *table);
UInt64 Z7_FASTCALL XzCrc64UpdateBeT12(UInt64 value, const void *data,
				      size_t size, const UInt64 *table);

EXTERN_C_END

#endif

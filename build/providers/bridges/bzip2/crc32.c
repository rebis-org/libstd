#include "bzip2/map.h"

#include "bzlib_private.h"

UInt32 StdkBzip2Crc32Update(UInt32 crc, const void *data, size_t size)
{
	const UChar *bytes = (const UChar *)data;

	while (size-- != 0) {
		BZ_UPDATE_CRC(crc, *bytes++);
	}
	return crc;
}

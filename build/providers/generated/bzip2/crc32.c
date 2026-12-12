/* First-party bridge over the bzip2 CRC update macro. */
#include "bzip2/map.h"

#include "bzlib_private.h"

UInt32 StdkBzip2Crc32Update(UInt32 crc, const void *data, size_t size)
{
	const UChar *bytes = (const UChar *)data;

	/* A count-driven walk keeps a zero-length call clear of the null base:
	 * forming bytes + size is undefined even when the loop would not run. */
	while (size-- != 0) {
		BZ_UPDATE_CRC(crc, *bytes++);
	}
	return crc;
}

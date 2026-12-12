
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#define PAYLOAD	     "the quick brown fox jumps over the lazy dog"
#define PAYLOAD_LEN  (sizeof(PAYLOAD) - 1)
#define CRC32_KAT    0xcbf43926UL
#define APP_SENTINEL 0xdeadbeefUL

unsigned long crc32(unsigned long crc, const unsigned char *buf,
		    unsigned int len);

unsigned long crc32(unsigned long crc, const unsigned char *buf,
		    unsigned int len)
{
	(void)crc;
	(void)buf;
	return APP_SENTINEL + len;
}

static unsigned long (*const app_crc32)(unsigned long, const unsigned char *,
					unsigned int) = crc32;
static const void *const app_identity = (const void *)&crc32;

#include "zlib/bridge.h"

typedef unsigned long (*system_crc32_fn)(unsigned long, const unsigned char *,
					 unsigned int);
typedef unsigned long (*system_adler32_fn)(unsigned long, const unsigned char *,
					   unsigned int);
typedef int (*system_compress_fn)(unsigned char *, unsigned long *,
				  const unsigned char *, unsigned long);
typedef int (*system_uncompress_fn)(unsigned char *, unsigned long *,
				    const unsigned char *, unsigned long);

static int check(int condition, const char *what)
{
	if (condition) {
		return 0;
	}
	fprintf(stderr, "link identity: %s\n", what);
	return 1;
}

int link_identity(unsigned long linked_system_adler32)
{
	const char *library_name;
	void *handle;
	system_crc32_fn system_crc32;
	system_compress_fn system_compress;
	system_uncompress_fn system_uncompress;
	unsigned char speculative[256];
	unsigned char system_frame[256];
	unsigned char decoded[256];
	unsigned long speculative_len = sizeof(speculative);
	unsigned long system_frame_len = sizeof(system_frame);
	unsigned long decoded_len = sizeof(decoded);
	const void *spec_identity = (const void *)&crc32;
	int failures = 0;

	if (sizeof(unsigned long) < 8) {
		fprintf(stderr,
			"link identity: SKIP: unsigned long is not LP64\n");
		return 2;
	}
#ifdef __APPLE__
	library_name = "/usr/lib/libz.1.dylib";
#else
	library_name = "libz.so.1";
#endif
	handle = dlopen(library_name, RTLD_NOW | RTLD_LOCAL);
	if (handle == NULL) {
		fprintf(stderr, "link identity: SKIP: %s\n", dlerror());
		return 2;
	}
	system_crc32 = (system_crc32_fn)dlsym(handle, "crc32");
	{
		system_adler32_fn system_adler32 =
			(system_adler32_fn)dlsym(handle, "adler32");

		if (system_adler32 == NULL) {
			fprintf(stderr,
				"link identity: SKIP: system zlib lacks adler32\n");
			dlclose(handle);
			return 2;
		}
		if (linked_system_adler32 != 0) {
			failures +=
				check((const void *)linked_system_adler32 ==
					      (const void *)system_adler32,
				      "linked system and dlsym adler32 differ");
			failures += check(
				system_adler32(
					1UL, (const unsigned char *)"123456789",
					9) == 0x091e01deUL,
				"system adler32 failed its known-answer test");
		}
	}
	system_compress = (system_compress_fn)dlsym(handle, "compress");
	system_uncompress = (system_uncompress_fn)dlsym(handle, "uncompress");
	if (system_crc32 == NULL || system_compress == NULL ||
	    system_uncompress == NULL) {
		fprintf(stderr,
			"link identity: SKIP: system zlib lacks a symbol\n");
		dlclose(handle);
		return 2;
	}

	failures += check(app_identity != spec_identity,
			  "application and vendor crc32 share an address");
	failures += check((const void *)system_crc32 != spec_identity,
			  "system and vendor crc32 share an address");
	failures += check((const void *)system_crc32 != app_identity,
			  "system and application crc32 share an address");
	failures += check(app_crc32(0UL, (const unsigned char *)PAYLOAD,
				    (unsigned int)PAYLOAD_LEN) ==
				  APP_SENTINEL + PAYLOAD_LEN,
			  "application crc32 did not run its own definition");
	failures += check(crc32(0UL, (const unsigned char *)"123456789", 9) ==
				  CRC32_KAT,
			  "vendor crc32 failed its known-answer test");
	failures += check(system_crc32(0UL, (const unsigned char *)"123456789",
				       9) == CRC32_KAT,
			  "system crc32 failed its known-answer test");

	if (compress(speculative, &speculative_len,
		     (const unsigned char *)PAYLOAD, PAYLOAD_LEN) != 0) {
		fprintf(stderr,
			"link identity: SKIP: vendor compress is unavailable\n");
		dlclose(handle);
		return 2;
	}
	decoded_len = sizeof(decoded);
	failures += check(system_uncompress(decoded, &decoded_len, speculative,
					    speculative_len) == 0 &&
				  decoded_len == PAYLOAD_LEN &&
				  memcmp(decoded, PAYLOAD, PAYLOAD_LEN) == 0,
			  "system zlib could not decode the vendor stream");
	if (system_compress(system_frame, &system_frame_len,
			    (const unsigned char *)PAYLOAD, PAYLOAD_LEN) != 0) {
		fprintf(stderr,
			"link identity: SKIP: system compress failed\n");
		dlclose(handle);
		return 2;
	}
	decoded_len = sizeof(decoded);
	failures += check(uncompress(decoded, &decoded_len, system_frame,
				     system_frame_len) == 0 &&
				  decoded_len == PAYLOAD_LEN &&
				  memcmp(decoded, PAYLOAD, PAYLOAD_LEN) == 0,
			  "vendor zlib could not decode the system stream");

	dlclose(handle);
	if (failures == 0) {
		printf("link identity: vendor, system and application zlib stay distinct\n");
	}
	return failures == 0 ? 0 : 1;
}

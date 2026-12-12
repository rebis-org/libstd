/* Validation rules shared by the SquashFS reader and writer adapters.
 *
 * One path rule covers both shapes: a single component for the reader's
 * directory entries and a relative '/'-separated path for the writer's flat
 * entry tree. One geometry rule and one compressor set keep the two sides from
 * drifting apart.
 */
#ifndef STDK_SQ_RULES_H
#define STDK_SQ_RULES_H

#include <stddef.h>

#include "squashfs_fs.h"

#define STDK_SQ_MIN_BLOCK_SIZE 4096u
#define STDK_SQ_MAX_BLOCK_SIZE (1u << 20)
#define STDK_SQ_MAX_DEPTH      64u
#define STDK_SQ_MAX_SEGMENT    256u

static inline int stdk_sq_ascii_alphabetic(char character)
{
	return (character >= 'a' && character <= 'z') ||
	       (character >= 'A' && character <= 'Z');
}

/* A component rejects separators; a path splits on them and rejects every
 * empty segment. Both reject a drive prefix, a dot segment, an embedded NUL,
 * a backslash, an over-long segment and a depth above the cap. */
static inline int stdk_sq_name_ok(const char *name, size_t length, int separate,
				  unsigned int max_depth,
				  unsigned int max_segment)
{
	size_t at = 0;
	unsigned int depth = 0;

	if (name == NULL || length == 0) {
		return 0;
	}
	if (length >= 2 && stdk_sq_ascii_alphabetic(name[0]) &&
	    name[1] == ':') {
		return 0;
	}
	for (;;) {
		size_t start = at;
		size_t segment_length;

		while (at < length && name[at] != '/') {
			if (name[at] == '\0' || name[at] == '\\') {
				return 0;
			}
			++at;
		}
		segment_length = at - start;
		if (segment_length == 0 || segment_length > max_segment) {
			return 0;
		}
		if (segment_length == 1 && name[start] == '.') {
			return 0;
		}
		if (segment_length == 2 && name[start] == '.' &&
		    name[start + 1] == '.') {
			return 0;
		}
		++depth;
		if (max_depth != 0 && depth > max_depth) {
			return 0;
		}
		if (at == length) {
			break;
		}
		if (!separate) {
			return 0;
		}
		++at;
		if (at == length) {
			return 0;
		}
	}
	return 1;
}

/* A power of two in [4096, 1 MiB]; *block_log receives its base-two power. */
static inline int stdk_sq_block_log(unsigned int block_size,
				    unsigned int *block_log)
{
	unsigned int value = block_size;
	unsigned int log = 0;

	if (block_size < STDK_SQ_MIN_BLOCK_SIZE ||
	    block_size > STDK_SQ_MAX_BLOCK_SIZE ||
	    (block_size & (block_size - 1)) != 0) {
		return 0;
	}
	while (value > 1) {
		value >>= 1;
		++log;
	}
	*block_log = log;
	return 1;
}

/* The pinned wrappers link gzip, lzo, lz4, xz and zstd; legacy LZMA does not. */
static inline int stdk_sq_compression_linked(unsigned int identifier)
{
	switch (identifier) {
	case ZLIB_COMPRESSION:
	case LZO_COMPRESSION:
	case LZ4_COMPRESSION:
	case XZ_COMPRESSION:
	case ZSTD_COMPRESSION:
		return 1;
	default:
		return 0;
	}
}

#endif

#ifndef STDK_SQ_RULES_H
#define STDK_SQ_RULES_H

#include <stddef.h>

#include "squashfs_fs.h"

#define STDK_SQ_MIN_BLOCK_SIZE 4096u
#define STDK_SQ_MAX_BLOCK_SIZE (1u << 20U)
#define STDK_SQ_MAX_DEPTH      64u
#define STDK_SQ_MAX_SEGMENT    256u

static inline int stdk_sq_ascii_alphabetic(char character)
{
	return (character >= 'a' && character <= 'z') ||
	       (character >= 'A' && character <= 'Z');
}

static inline int stdk_sq_name_ok(const char *name, size_t length, int separate,
				  unsigned int max_depth,
				  unsigned int max_segment)
{
	size_t index = 0;
	unsigned int depth = 0;

	if (name == NULL || length == 0) {
		return 0;
	}
	if (length >= 2 && stdk_sq_ascii_alphabetic(name[0]) &&
	    name[1] == ':') {
		return 0;
	}
	for (;;) {
		size_t start = index;
		size_t segment_length = 0;

		while (index < length && name[index] != '/') {
			if (name[index] == '\0' || name[index] == '\\') {
				return 0;
			}
			++index;
		}
		segment_length = index - start;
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
		if (index == length) {
			break;
		}
		if (!separate) {
			return 0;
		}
		++index;
		if (index == length) {
			return 0;
		}
	}
	return 1;
}

static inline int stdk_sq_block_log(unsigned int block_size,
				    unsigned int *block_log)
{
	unsigned int value = block_size;
	unsigned int log = 0;

	if (block_size < STDK_SQ_MIN_BLOCK_SIZE ||
	    block_size > STDK_SQ_MAX_BLOCK_SIZE ||
	    (block_size & (block_size - 1U)) != 0) {
		return 0;
	}
	while (value > 1) {
		value >>= 1U;
		++log;
	}
	*block_log = log;
	return 1;
}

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

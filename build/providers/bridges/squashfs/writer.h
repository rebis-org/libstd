#ifndef STDK_SQUASHFS_WRITER_BRIDGE_H
#define STDK_SQUASHFS_WRITER_BRIDGE_H

#include <stddef.h>

#include "writer/error.h"

struct stdk_sqw_context;

struct stdk_sqw_xattr {
	const char *name;
	size_t name_length;
	const void *value;
	size_t value_length;
};

#define STDK_SQW_XATTR_MAX_COUNT 64
#define STDK_SQW_XATTR_NAME_MAX	 255
#define STDK_SQW_XATTR_VALUE_MAX 65535

struct stdk_sqw_entry {
	const char *name;
	size_t name_length;
	const void *data;
	size_t data_length;
	unsigned int is_directory;
	const struct stdk_sqw_xattr *xattrs;
	size_t xattr_count;
};

struct stdk_sqw_options {
	unsigned int compression;
	unsigned int block_size;
	unsigned int fragments;
	unsigned int always_fragments;
	unsigned int xattrs;
	unsigned int exportable;
};

int stdk_sqw_create(const struct stdk_sqw_entry *entries, size_t count,
		    struct stdk_sqw_context **writer);

int stdk_sqw_create_with_options(const struct stdk_sqw_entry *entries,
				 size_t count,
				 const struct stdk_sqw_options *options,
				 struct stdk_sqw_context **writer);
void stdk_sqw_destroy(struct stdk_sqw_context *writer);

int stdk_sqw_measure(struct stdk_sqw_context *writer, unsigned long long *size);

int stdk_sqw_encode(struct stdk_sqw_context *writer, void *output,
		    size_t capacity, unsigned long long expected,
		    size_t *written);

size_t stdk_sqw_live_allocations(const struct stdk_sqw_context *writer);
size_t stdk_sqw_live_bytes(const struct stdk_sqw_context *writer);

void stdk_sqw_set_fail_at(struct stdk_sqw_context *writer, size_t index);

#endif

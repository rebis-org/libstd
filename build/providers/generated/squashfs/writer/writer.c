/* First-party bridge over the converted SquashFS v4 writer sources.
 *
 * One context owns the synthetic entry tree, the position sink and every
 * tracked allocation. Measure counts the pipeline output; encode stages it and
 * publishes only when the staged length equals the measured length.
 */
#include "squashfs/writer/map.h"

#define STDK_SQUASHFS_WRITER_BRIDGE 1

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "writer/writer.h"

#define STDK_SQUASHFS_WRITER_MAGIC 0x5753514bu
#define STDK_SQUASHFS_WRITER_LIMIT ((size_t)256 << 20)

static void release_allocations(struct stdk_sqw_context *ctx)
{
	stdk_sq_release(&ctx->arena);
}

void *stdk_sqw_alloc(struct stdk_sqw_context *ctx, size_t size,
		     const char *func)
{
	void *block;

	(void)func;
	if (ctx == NULL) {
		abort();
	}
	if (ctx->run.status != STDK_SQUASHFS_WRITER_OK) {
		return NULL;
	}
	block = stdk_sq_alloc(&ctx->arena, size);
	if (block == NULL) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_CAPACITY, func);
		return NULL;
	}
	return block;
}

void *stdk_sqw_calloc(struct stdk_sqw_context *ctx, size_t count, size_t size,
		      const char *func)
{
	void *block;

	if (ctx == NULL) {
		abort();
	}
	if (ctx->run.status != STDK_SQUASHFS_WRITER_OK) {
		return NULL;
	}
	block = stdk_sq_calloc(&ctx->arena, count, size);
	if (block == NULL) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_CAPACITY, func);
		return NULL;
	}
	return block;
}

void *stdk_sqw_realloc(struct stdk_sqw_context *ctx, void *pointer, size_t size,
		       const char *func)
{
	void *block;

	if (pointer == NULL) {
		return stdk_sqw_alloc(ctx, size, func);
	}
	if (ctx == NULL) {
		abort();
	}
	if (size == 0) {
		stdk_sqw_free(ctx, pointer);
		return NULL;
	}
	if (ctx->run.status != STDK_SQUASHFS_WRITER_OK) {
		return NULL;
	}
	if (!stdk_sq_owns(pointer)) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, func);
		return NULL;
	}
	block = stdk_sq_realloc(&ctx->arena, pointer, size);
	if (block == NULL) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_CAPACITY, func);
		return NULL;
	}
	return block;
}

char *stdk_sqw_strdup(struct stdk_sqw_context *ctx, const char *text,
		      const char *func)
{
	size_t length = strlen(text);
	char *copy = stdk_sqw_alloc(ctx, length + 1, func);

	if (copy == NULL) {
		return NULL;
	}
	memcpy(copy, text, length + 1);
	return copy;
}

char *stdk_sqw_strndup(struct stdk_sqw_context *ctx, const char *text,
		       size_t length, const char *func)
{
	size_t observed = strnlen(text, length);
	char *copy = stdk_sqw_alloc(ctx, observed + 1, func);

	if (copy == NULL) {
		return NULL;
	}
	memcpy(copy, text, observed);
	copy[observed] = '\0';
	return copy;
}

void stdk_sqw_free(struct stdk_sqw_context *ctx, void *pointer)
{
	if (pointer == NULL) {
		return;
	}
	if (ctx == NULL || !stdk_sq_owns(pointer)) {
		abort();
	}
	stdk_sq_free(&ctx->arena, pointer);
}

void stdk_sqw_fail(struct stdk_sqw_context *ctx, int status, const char *func)
{
	(void)func;
	if (ctx == NULL) {
		abort();
	}
	if (ctx->run.status == STDK_SQUASHFS_WRITER_OK) {
		ctx->run.status = status;
	}
}

void stdk_sqw_note(struct stdk_sqw_context *ctx, const char *func)
{
	(void)ctx;
	(void)func;
}

void stdk_sqw_sink_write(struct stdk_sqw_context *ctx, long long position,
			 long long bytes, const void *buffer)
{
	unsigned long long start;
	unsigned long long length;
	unsigned long long end;

	if (ctx->run.status != STDK_SQUASHFS_WRITER_OK) {
		return;
	}
	if (position < 0 || bytes < 0) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, "sink");
		return;
	}
	start = (unsigned long long)position;
	length = (unsigned long long)bytes;
	if (start > ULLONG_MAX - length) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, "sink");
		return;
	}
	end = start + length;
	if (ctx->run.sink_buffer != NULL) {
		if (end > ctx->run.sink_capacity) {
			stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_CAPACITY,
				      "sink");
			return;
		}
		if (length != 0) {
			memcpy(ctx->run.sink_buffer + start, buffer, length);
		}
	}
	if (end > ctx->run.sink_max) {
		ctx->run.sink_max = end;
	}
}

long long stdk_sqw_dpos_get(struct stdk_sqw_context *ctx)
{
	return ctx->run.dpos;
}

void stdk_sqw_dpos_set(struct stdk_sqw_context *ctx, long long value)
{
	ctx->run.dpos = value;
}

long long stdk_sqw_dpos_add(struct stdk_sqw_context *ctx, long long value)
{
	long long previous = ctx->run.dpos;

	ctx->run.dpos += value;
	return previous;
}

long long stdk_sqw_vpos_get(struct stdk_sqw_context *ctx)
{
	return ctx->run.vpos;
}

long long stdk_sqw_vpos_add(struct stdk_sqw_context *ctx, long long value)
{
	long long previous = ctx->run.vpos;

	if (!ctx->run.vpos_marked) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, "vpos");
	}
	ctx->run.vpos += value;
	return previous;
}

void stdk_sqw_vpos_inc(struct stdk_sqw_context *ctx)
{
	if (!ctx->run.vpos_marked) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, "vpos");
	}
	ctx->run.vpos += 1;
}

void stdk_sqw_vpos_mark(struct stdk_sqw_context *ctx)
{
	if (ctx->run.vpos_marked) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, "vpos");
	}
	ctx->run.vpos_marked = 1;
	ctx->run.vpos_mark = ctx->run.vpos;
}

void stdk_sqw_vpos_unmark(struct stdk_sqw_context *ctx)
{
	if (!ctx->run.vpos_marked) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, "vpos");
	}
	ctx->run.vpos_marked = 0;
}

long long stdk_sqw_vpos_marked(struct stdk_sqw_context *ctx)
{
	if (!ctx->run.vpos_marked) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, "vpos");
		return ctx->run.vpos;
	}
	return ctx->run.vpos_mark;
}

int stdk_sqw_vpos_is_marked(struct stdk_sqw_context *ctx)
{
	if (!ctx->run.vpos_marked) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, "vpos");
		return 0;
	}
	return 1;
}

void stdk_sqw_virt_map(struct stdk_sqw_context *ctx, long long virt,
		       long long disk)
{
	struct stdk_sqw_virt_disk *node;
	unsigned int bucket;

	if (ctx->run.status != STDK_SQUASHFS_WRITER_OK) {
		return;
	}
	node = malloc(sizeof(*node));
	if (node == NULL) {
		stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_CAPACITY, "virt");
		return;
	}
	bucket = (unsigned int)(virt & 255);
	node->virt = virt;
	node->disk = disk;
	node->next = ctx->run.virt_disk[bucket];
	ctx->run.virt_disk[bucket] = node;
}

void stdk_sqw_flush_map(struct stdk_sqw_context *ctx, long long virt)
{
	stdk_sqw_virt_map(ctx, virt, ctx->run.dpos);
}

long long stdk_sqw_virt_get(struct stdk_sqw_context *ctx, long long virt)
{
	struct stdk_sqw_virt_disk *node;

	if (virt == 0) {
		return 0;
	}
	for (node = ctx->run.virt_disk[(unsigned int)(virt & 255)];
	     node != NULL; node = node->next) {
		if (node->virt == virt) {
			return node->disk;
		}
	}
	stdk_sqw_fail(ctx, STDK_SQUASHFS_WRITER_INTERNAL, "virt");
	return 0;
}

struct file_buffer *stdk_sqw_buffer_new(struct stdk_sqw_context *ctx,
					int payload_size)
{
	struct file_buffer *buffer;

	buffer = stdk_sqw_alloc(ctx, sizeof(*buffer) + (size_t)payload_size,
				"buffer");
	if (buffer == NULL) {
		return NULL;
	}
	memset(buffer, 0, sizeof(*buffer));
	return buffer;
}

void stdk_sqw_buffer_release(struct stdk_sqw_context *ctx,
			     struct file_buffer *buffer)
{
	if (buffer == NULL) {
		return;
	}
	stdk_sqw_free(ctx, buffer);
}

void stdk_sqw_put_block(struct stdk_sqw_context *ctx,
			struct file_buffer *buffer)
{
	long long virt;
	long long disk;

	if (ctx->run.status != STDK_SQUASHFS_WRITER_OK) {
		stdk_sqw_buffer_release(ctx, buffer);
		return;
	}
	virt = stdk_sqw_vpos_add(ctx, buffer->size);
	disk = stdk_sqw_dpos_add(ctx, buffer->size);
	stdk_sqw_virt_map(ctx, virt, disk);
	stdk_sqw_sink_write(ctx, disk, buffer->size, buffer->data);
	stdk_sqw_buffer_release(ctx, buffer);
}

static void reset_state(struct stdk_sqw_context *ctx)
{
	unsigned int bucket;

	release_allocations(ctx);
	for (bucket = 0; bucket < 256; bucket++) {
		struct stdk_sqw_virt_disk *node = ctx->run.virt_disk[bucket];

		while (node != NULL) {
			struct stdk_sqw_virt_disk *next = node->next;

			free(node);
			node = next;
		}
	}
	memset(&ctx->run, 0, sizeof(ctx->run));
	ctx->run.inode_no = 1;
	ctx->run.inode_start_no = 1;
}

static int run_pipeline(struct stdk_sqw_context *ctx, unsigned char *staging,
			unsigned long long capacity)
{
	int result;

	ctx->run.sink_buffer = staging;
	ctx->run.sink_capacity = capacity;
	ctx->run.sink_max = 0;
	result = stdk_sqw_run(ctx);
	release_allocations(ctx);
	return result;
}

/* The flat entry name rule: a relative '/'-separated path of non-empty,
 * non-dot components inside the depth and segment caps. */
static int name_is_safe(const char *name, size_t length)
{
	return stdk_sq_name_ok(name, length, 1, STDK_SQ_MAX_DEPTH,
			       STDK_SQ_MAX_SEGMENT);
}

static int names_equal(const char *left, size_t left_length, const char *right,
		       size_t right_length)
{
	return left_length == right_length &&
	       memcmp(left, right, left_length) == 0;
}

static int name_seen_before(const struct stdk_sqw_entry *entries, size_t index)
{
	size_t prior;

	for (prior = 0; prior < index; prior++) {
		if (names_equal(entries[prior].name, entries[prior].name_length,
				entries[index].name,
				entries[index].name_length)) {
			return 1;
		}
	}
	return 0;
}

/* One xattr record rule: a representable prefix, a bounded name, a bounded
 * value and no embedded terminator. The pinned sources represent user.,
 * trusted. and security. only; every other prefix stays unwritable. */
static int xattr_prefix_known(const char *name, size_t length)
{
	static const struct {
		const char *text;
		size_t length;
	} prefixes[] = {
		{ "user.", sizeof("user.") - 1 },
		{ "trusted.", sizeof("trusted.") - 1 },
		{ "security.", sizeof("security.") - 1 },
	};

	size_t index;

	for (index = 0; index < sizeof(prefixes) / sizeof(prefixes[0]);
	     index++) {
		if (length > prefixes[index].length &&
		    memcmp(name, prefixes[index].text,
			   prefixes[index].length) == 0) {
			return 1;
		}
	}
	return 0;
}

static int xattr_is_safe(const struct stdk_sqw_xattr *xattr)
{
	if (xattr == NULL || xattr->name == NULL || xattr->name_length == 0 ||
	    xattr->name_length > STDK_SQW_XATTR_NAME_MAX) {
		return 0;
	}
	if (xattr->value_length > STDK_SQW_XATTR_VALUE_MAX) {
		return 0;
	}
	if (xattr->value_length != 0 && xattr->value == NULL) {
		return 0;
	}
	if (memchr(xattr->name, '\0', xattr->name_length) != NULL) {
		return 0;
	}
	return xattr_prefix_known(xattr->name, xattr->name_length);
}

/* A second record with the same full name is a duplicate. */
static int xattr_duplicates(const struct stdk_sqw_xattr *xattrs, size_t index)
{
	size_t prior;

	for (prior = 0; prior < index; prior++) {
		if (names_equal(xattrs[prior].name, xattrs[prior].name_length,
				xattrs[index].name,
				xattrs[index].name_length)) {
			return 1;
		}
	}
	return 0;
}

static int add_name(size_t *total, size_t length)
{
	if (length > SIZE_MAX - 1 || *total > SIZE_MAX - (length + 1)) {
		return 0;
	}
	*total += length + 1;
	return 1;
}

/* The one entry pass: shape, directory marker, every xattr record, the name
 * duplicate check and the two copy windows. Nothing allocates, so a rejected
 * entry never reaches a sink. */
static int entries_measure(const struct stdk_sqw_entry *entries, size_t count,
			   size_t *names_length, size_t *record_count)
{
	size_t names = 0;
	size_t records = 0;
	size_t index;

	if (entries == NULL && count != 0) {
		return STDK_SQUASHFS_WRITER_INVALID_DATA;
	}
	for (index = 0; index < count; index++) {
		const struct stdk_sqw_entry *entry = &entries[index];
		size_t xattr_index;

		if (!name_is_safe(entry->name, entry->name_length) ||
		    name_seen_before(entries, index)) {
			return STDK_SQUASHFS_WRITER_INVALID_DATA;
		}
		if (entry->data_length != 0 && entry->data == NULL) {
			return STDK_SQUASHFS_WRITER_INVALID_DATA;
		}
		if (entry->is_directory > 1 ||
		    (entry->is_directory && entry->data_length != 0)) {
			return STDK_SQUASHFS_WRITER_INVALID_DATA;
		}
		if (!add_name(&names, entry->name_length)) {
			return STDK_SQUASHFS_WRITER_CAPACITY;
		}
		if (entry->xattr_count == 0) {
			continue;
		}
		if (entry->xattrs == NULL ||
		    entry->xattr_count > STDK_SQW_XATTR_MAX_COUNT) {
			return STDK_SQUASHFS_WRITER_INVALID_DATA;
		}
		for (xattr_index = 0; xattr_index < entry->xattr_count;
		     ++xattr_index) {
			const struct stdk_sqw_xattr *xattr =
				&entry->xattrs[xattr_index];

			if (!xattr_is_safe(xattr) ||
			    xattr_duplicates(entry->xattrs, xattr_index)) {
				return STDK_SQUASHFS_WRITER_INVALID_DATA;
			}
			if (!add_name(&names, xattr->name_length)) {
				return STDK_SQUASHFS_WRITER_CAPACITY;
			}
			if (records == SIZE_MAX) {
				return STDK_SQUASHFS_WRITER_CAPACITY;
			}
			++records;
		}
	}
	*names_length = names;
	*record_count = records;
	return STDK_SQUASHFS_WRITER_OK;
}

/* The default record is the pre-option image: gzip, 128 KiB blocks, no
 * fragments, no xattrs and no inode lookup table. */
static const struct stdk_sqw_options stdk_sqw_default_options = {
	.compression = ZLIB_COMPRESSION,
	.block_size = SQUASHFS_FILE_SIZE,
	.fragments = 0,
	.always_fragments = 0,
	.xattrs = 0,
	.exportable = 0,
};

/* Validates the block geometry and returns its log. */
static int options_block_log(unsigned int block_size, unsigned int *block_log)
{
	return stdk_sq_block_log(block_size, block_log) ?
		       STDK_SQUASHFS_WRITER_OK :
		       STDK_SQUASHFS_WRITER_INVALID_DATA;
}

/* A rejected option record writes nothing; the status names the exact class. */
static int options_status(const struct stdk_sqw_options *options,
			  unsigned int *block_log)
{
	int status = options_block_log(options->block_size, block_log);

	if (status != STDK_SQUASHFS_WRITER_OK) {
		return status;
	}
	if (options->fragments > 1 || options->always_fragments > 1 ||
	    options->xattrs > 1 || options->exportable > 1) {
		return STDK_SQUASHFS_WRITER_INVALID_DATA;
	}
	if (options->always_fragments && !options->fragments) {
		return STDK_SQUASHFS_WRITER_INVALID_DATA;
	}
	/* The legacy LZMA id and every foreign id stay unlinked. */
	if (!stdk_sq_compression_linked(options->compression)) {
		return STDK_SQUASHFS_WRITER_UNSUPPORTED;
	}
	return STDK_SQUASHFS_WRITER_OK;
}

static int add_bytes(size_t *total, size_t count, size_t size)
{
	size_t bytes;

	if (count != 0 && size > SIZE_MAX / count) {
		return 0;
	}
	bytes = count * size;
	if (*total > SIZE_MAX - bytes) {
		return 0;
	}
	*total += bytes;
	return 1;
}

static int align_bytes(size_t *total, size_t alignment)
{
	size_t remainder = *total % alignment;

	if (remainder == 0) {
		return 1;
	}
	if (*total > SIZE_MAX - (alignment - remainder)) {
		return 0;
	}
	*total += alignment - remainder;
	return 1;
}

/* One flat block holds the entry records, the xattr records and the names in
 * that order, so create has one failure point and destroy one free. */
static int create_common(const struct stdk_sqw_entry *entries, size_t count,
			 const struct stdk_sqw_options *options,
			 struct stdk_sqw_context **writer)
{
	struct stdk_sqw_options selected = stdk_sqw_default_options;
	struct stdk_sqw_context *ctx;
	struct stdk_sqw_entry *copy;
	struct stdk_sqw_xattr *records;
	char *tree;
	char *names;
	size_t names_length = 0;
	size_t record_count = 0;
	size_t xattrs_offset;
	size_t names_offset;
	size_t total;
	size_t index;
	unsigned int block_log = 0;
	int status;

	if (options != NULL) {
		selected = *options;
	}
	if (writer == NULL) {
		return STDK_SQUASHFS_WRITER_CALL;
	}
	*writer = NULL;
	status = options_status(&selected, &block_log);
	if (status != STDK_SQUASHFS_WRITER_OK) {
		return status;
	}
	status = entries_measure(entries, count, &names_length, &record_count);
	if (status != STDK_SQUASHFS_WRITER_OK) {
		return status;
	}
	total = 0;
	if (!add_bytes(&total, count, sizeof(*copy)) ||
	    !align_bytes(&total, _Alignof(struct stdk_sqw_xattr))) {
		return STDK_SQUASHFS_WRITER_CAPACITY;
	}
	xattrs_offset = total;
	if (!add_bytes(&total, record_count, sizeof(*records))) {
		return STDK_SQUASHFS_WRITER_CAPACITY;
	}
	names_offset = total;
	if (!add_bytes(&total, 1, names_length)) {
		return STDK_SQUASHFS_WRITER_CAPACITY;
	}
	ctx = calloc(1, sizeof(*ctx));
	if (ctx == NULL) {
		return STDK_SQUASHFS_WRITER_CAPACITY;
	}
	ctx->magic = STDK_SQUASHFS_WRITER_MAGIC;
	ctx->arena.limit = STDK_SQUASHFS_WRITER_LIMIT;
	ctx->options = selected;
	ctx->block_log = block_log;
	ctx->comp = lookup_compressor_id((int)selected.compression);
	if (ctx->comp == NULL || !ctx->comp->supported ||
	    ctx->comp->id != (int)selected.compression) {
		status = STDK_SQUASHFS_WRITER_UNSUPPORTED;
		goto fail;
	}
	if (compressor_init(ctx->comp, &ctx->stream, SQUASHFS_METADATA_SIZE,
			    0) != 0 ||
	    compressor_init(ctx->comp, &ctx->block_stream,
			    (int)selected.block_size, 1) != 0 ||
	    compressor_init(ctx->comp, &ctx->fragment_stream,
			    (int)selected.block_size, 1) != 0) {
		status = STDK_SQUASHFS_WRITER_CAPACITY;
		goto fail;
	}
	tree = malloc(total == 0 ? 1 : total);
	if (tree == NULL) {
		status = STDK_SQUASHFS_WRITER_CAPACITY;
		goto fail;
	}
	ctx->tree = tree;
	copy = (struct stdk_sqw_entry *)tree;
	records = (struct stdk_sqw_xattr *)(tree + xattrs_offset);
	names = tree + names_offset;
	{
		size_t name_at = 0;
		size_t record_at = 0;

		for (index = 0; index < count; index++) {
			size_t length = entries[index].name_length;
			size_t xattr_index;

			memcpy(names + name_at, entries[index].name, length);
			names[name_at + length] = '\0';
			copy[index].name = names + name_at;
			copy[index].name_length = length;
			copy[index].data = entries[index].data;
			copy[index].data_length = entries[index].data_length;
			copy[index].is_directory = entries[index].is_directory;
			copy[index].xattr_count = entries[index].xattr_count;
			name_at += length + 1;
			if (entries[index].xattr_count == 0) {
				copy[index].xattrs = NULL;
				continue;
			}
			copy[index].xattrs = records + record_at;
			for (xattr_index = 0;
			     xattr_index < entries[index].xattr_count;
			     ++xattr_index) {
				const struct stdk_sqw_xattr *source =
					&entries[index].xattrs[xattr_index];
				struct stdk_sqw_xattr *destination =
					&records[record_at];

				length = source->name_length;
				memcpy(names + name_at, source->name, length);
				names[name_at + length] = '\0';
				destination->name = names + name_at;
				destination->name_length = length;
				destination->value = source->value;
				destination->value_length =
					source->value_length;
				name_at += length + 1;
				++record_at;
			}
		}
	}
	ctx->entries = copy;
	ctx->entry_count = count;
	*writer = ctx;
	return STDK_SQUASHFS_WRITER_OK;

fail:
	stdk_sqw_destroy(ctx);
	return status;
}

int stdk_sqw_create(const struct stdk_sqw_entry *entries, size_t count,
		    struct stdk_sqw_context **writer)
{
	return create_common(entries, count, NULL, writer);
}

int stdk_sqw_create_with_options(const struct stdk_sqw_entry *entries,
				 size_t count,
				 const struct stdk_sqw_options *options,
				 struct stdk_sqw_context **writer)
{
	return create_common(entries, count, options, writer);
}

void stdk_sqw_destroy(struct stdk_sqw_context *writer)
{
	if (writer == NULL) {
		return;
	}
	reset_state(writer);
	compressor_teardown(writer->comp, writer->stream);
	compressor_teardown(writer->comp, writer->block_stream);
	compressor_teardown(writer->comp, writer->fragment_stream);
	free(writer->tree);
	writer->magic = 0;
	free(writer);
}

int stdk_sqw_measure(struct stdk_sqw_context *writer, unsigned long long *size)
{
	int result;

	if (writer == NULL || size == NULL ||
	    writer->magic != STDK_SQUASHFS_WRITER_MAGIC) {
		return STDK_SQUASHFS_WRITER_CALL;
	}
	reset_state(writer);
	result = run_pipeline(writer, NULL, ULLONG_MAX);
	if (result != STDK_SQUASHFS_WRITER_OK) {
		return result;
	}
	if ((unsigned long long)writer->run.dpos != writer->run.sink_max) {
		return STDK_SQUASHFS_WRITER_INTERNAL;
	}
	*size = writer->run.sink_max;
	return STDK_SQUASHFS_WRITER_OK;
}

int stdk_sqw_encode(struct stdk_sqw_context *writer, void *output,
		    size_t capacity, unsigned long long expected,
		    size_t *written)
{
	unsigned char *staging = NULL;
	int result;

	if (writer == NULL || written == NULL ||
	    (output == NULL && capacity != 0) ||
	    writer->magic != STDK_SQUASHFS_WRITER_MAGIC) {
		return STDK_SQUASHFS_WRITER_CALL;
	}
	*written = 0;
	if (expected == 0 || expected > (unsigned long long)capacity) {
		return STDK_SQUASHFS_WRITER_CAPACITY;
	}
	staging = malloc((size_t)expected);
	if (staging == NULL) {
		return STDK_SQUASHFS_WRITER_CAPACITY;
	}
	reset_state(writer);
	result = run_pipeline(writer, staging, expected);
	if (result != STDK_SQUASHFS_WRITER_OK) {
		free(staging);
		return result;
	}
	if (writer->run.sink_max != expected ||
	    (unsigned long long)writer->run.dpos != expected) {
		free(staging);
		return STDK_SQUASHFS_WRITER_INTERNAL;
	}
	memcpy(output, staging, (size_t)expected);
	free(staging);
	*written = (size_t)expected;
	return STDK_SQUASHFS_WRITER_OK;
}

size_t stdk_sqw_live_allocations(const struct stdk_sqw_context *writer)
{
	return writer == NULL ? 0 : stdk_sq_live_count(&writer->arena);
}

size_t stdk_sqw_live_bytes(const struct stdk_sqw_context *writer)
{
	return writer == NULL ? 0 : writer->arena.used;
}

void stdk_sqw_set_fail_at(struct stdk_sqw_context *writer, size_t index)
{
	if (writer != NULL) {
		writer->arena.fail_at = index;
	}
}

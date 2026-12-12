/* First-party bridge over the converted SquashFS reader sources.
 *
 * The bridge owns the call frame: initialization reads the superblock and the
 * filesystem tables, then one walk answers a count, an ordinal projection or
 * one decode. Foreign failures unwind to this frame's setjmp, so a longjmp
 * never crosses a Zig frame and a failed call leaves no tracked allocation.
 *
 * Layout 4.0 and legacy layouts 3.0/3.1 share the walk. A 3.x image is always
 * gzip data with no xattrs and no exportable table in the pinned reader; the
 * v3-only tables and inode header live beside the v4 fields in the context.
 */
#include "squashfs/reader/map.h"

#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "compressor.h"
#include "reader/reader.h"
#include "unsquashfs.h"

/* The tracked allocator replaces the vendor free through the reader header;
 * the bridge owns the arena that gives every record back. */
#undef free
#undef sBlk
#undef swap
#undef ops
#undef no_xattrs
#undef fragment_table
#undef uid_table
#undef guid_table
#undef id_table
#undef inumber_table
#undef lookup_table
#undef alloc_table
#undef alloc_size
#undef start_offset

#define STDK_SQUASHFS_READER_MAGIC 0x52534651u

_Thread_local struct stdk_squashfs_reader *stdk_squashfs_reader_current_slot;

static void release_allocations(struct stdk_squashfs_reader *ctx)
{
	stdk_sq_release(&ctx->arena);
	ctx->fragment_table = NULL;
	ctx->fragment_table_3 = NULL;
	ctx->uid_table = NULL;
	ctx->guid_table = NULL;
	ctx->id_table = NULL;
	ctx->index_table = NULL;
	ctx->index_size = 0;
	ctx->inumber_table = NULL;
	ctx->lookup_table = NULL;
	ctx->metadata_buffer = NULL;
	ctx->block_list = NULL;
	ctx->block_list_capacity = 0;
	ctx->compressed_buffer = NULL;
	ctx->data_buffer = NULL;
	ctx->block_size = 0;
}

static struct stdk_squashfs_reader *reader_allocation_context(void)
{
	struct stdk_squashfs_reader *ctx = stdk_squashfs_reader_active();

	if (ctx == NULL) {
		stdk_squashfs_reader_note("allocation outside a reader call");
		abort();
	}
	return ctx;
}

void *stdk_squashfs_reader_alloc(size_t size, const char *func)
{
	struct stdk_squashfs_reader *ctx = reader_allocation_context();
	void *block = stdk_sq_alloc(&ctx->arena, size);

	if (block == NULL) {
		stdk_squashfs_reader_fatal(STDK_SQUASHFS_READER_CAPACITY,
					   "allocation refused (%s)", func);
	}
	return block;
}

void *stdk_squashfs_reader_calloc(size_t count, size_t size, const char *func)
{
	struct stdk_squashfs_reader *ctx = reader_allocation_context();
	void *block = stdk_sq_calloc(&ctx->arena, count, size);

	if (block == NULL) {
		stdk_squashfs_reader_fatal(STDK_SQUASHFS_READER_CAPACITY,
					   "allocation refused (%s)", func);
	}
	return block;
}

void *stdk_squashfs_reader_realloc(void *pointer, size_t size, const char *func)
{
	struct stdk_squashfs_reader *ctx;
	void *block;

	if (pointer == NULL) {
		return stdk_squashfs_reader_alloc(size, func);
	}
	ctx = reader_allocation_context();
	if (!stdk_sq_owns(pointer)) {
		stdk_squashfs_reader_fatal(STDK_SQUASHFS_READER_INTERNAL,
					   "realloc of an untracked block (%s)",
					   func);
	}
	block = stdk_sq_realloc(&ctx->arena, pointer, size);
	if (block == NULL) {
		stdk_squashfs_reader_fatal(STDK_SQUASHFS_READER_CAPACITY,
					   "allocation refused (%s)", func);
	}
	return block;
}

char *stdk_squashfs_reader_strdup(const char *text, const char *func)
{
	size_t length = strlen(text);
	char *copy = stdk_squashfs_reader_alloc(length + 1, func);

	memcpy(copy, text, length + 1);
	return copy;
}

char *stdk_squashfs_reader_strndup(const char *text, size_t length,
				   const char *func)
{
	size_t observed = strnlen(text, length);
	char *copy = stdk_squashfs_reader_alloc(observed + 1, func);

	memcpy(copy, text, observed);
	copy[observed] = '\0';
	return copy;
}

void stdk_squashfs_reader_free(void *pointer)
{
	struct stdk_squashfs_reader *ctx;

	if (pointer == NULL) {
		return;
	}
	ctx = stdk_squashfs_reader_active();
	if (ctx == NULL || !stdk_sq_owns(pointer)) {
		abort();
	}
	stdk_sq_free(&ctx->arena, pointer);
}

_Noreturn void stdk_squashfs_reader_fatal(int status, const char *format, ...)
{
	struct stdk_squashfs_reader *ctx = stdk_squashfs_reader_active();

	if (ctx == NULL) {
		abort();
	}
	if (!ctx->status_set) {
		ctx->status = status;
		ctx->status_set = 1;
	}
	/* The format names the failing site; the call reports through status. */
	(void)format;
	longjmp(ctx->panic, 1);
}

void stdk_squashfs_reader_note(const char *format, ...)
{
	/* Diagnostics stay off stderr; the failing call names its status. */
	(void)format;
}

long long stdk_squashfs_reader_read_at(long long offset, void *buffer,
				       long long bytes)
{
	struct stdk_squashfs_reader *ctx = stdk_squashfs_reader_active();

	if (ctx == NULL || offset < 0 || bytes < 0) {
		return -1;
	}
	if ((unsigned long long)offset > ctx->archive_length) {
		return -1;
	}
	if ((unsigned long long)bytes >
	    ctx->archive_length - (unsigned long long)offset) {
		return -1;
	}
	if (bytes > 0) {
		memcpy(buffer, ctx->archive + offset, (size_t)bytes);
	}
	return bytes;
}

struct stdk_squashfs_metadata_entry *
stdk_squashfs_reader_metadata(struct stdk_squashfs_metadata_cache *cache,
			      long long start)
{
	struct stdk_squashfs_reader *ctx = stdk_squashfs_reader_active();
	struct stdk_squashfs_metadata_entry *entry =
		&cache->entries[(unsigned long long)start %
				STDK_SQUASHFS_CACHE_ENTRIES];
	long long next;
	int result;

	if (entry->used != 0 && entry->start == start) {
		return entry;
	}
	if (entry->buffer == NULL) {
		entry->buffer = stdk_squashfs_reader_alloc(
			SQUASHFS_METADATA_SIZE, __func__);
	}
	result = read_block(-1, start, &next, 0, entry->buffer);
	if (result == 0) {
		stdk_squashfs_reader_note("metadata block read failed");
		return NULL;
	}
	entry->start = start;
	entry->length = result;
	entry->next_index = next;
	entry->used = 1;
	return entry;
}

/* The component rule the volume-tree walk applies: no empty, dot, dot-dot,
 * separator, backslash or drive-prefix component, within the segment cap. */
static int name_is_safe(const char *name)
{
	return name != NULL && stdk_sq_name_ok(name, strlen(name), 0, 0,
					       STDK_SQUASHFS_MAX_SEGMENT);
}

static int path_push(struct stdk_squashfs_reader *ctx, const char *name,
		     size_t length)
{
	size_t extra = ctx->path_length == 0 ? length : length + 1;

	if (ctx->path_length + extra >= sizeof(ctx->path)) {
		return FALSE;
	}
	if (ctx->path_length != 0) {
		ctx->path[ctx->path_length++] = '/';
	}
	memcpy(ctx->path + ctx->path_length, name, length);
	ctx->path_length += (unsigned int)length;
	return TRUE;
}

struct stdk_squashfs_walk {
	int resolve;
	unsigned long long count;
	unsigned long long target;
	unsigned long long size;
	size_t name_length;
	char *name_out;
	size_t name_capacity;
	void *output;
	size_t output_capacity;
	size_t output_length;
};

static void ensure_buffers(struct stdk_squashfs_reader *ctx)
{
	if (ctx->block_size == 0) {
		ctx->block_size = ctx->sblk.s.block_size;
		ctx->compressed_buffer =
			stdk_squashfs_reader_alloc(ctx->block_size, __func__);
		ctx->data_buffer =
			stdk_squashfs_reader_alloc(ctx->block_size, __func__);
	}
}

/* Reads one compressed block and reports its decoded length. The caller
 * compares that length with the block descriptor's claim. */
static int decompress_at(struct stdk_squashfs_reader *ctx, long long position,
			 unsigned int compressed_size, unsigned int *produced)
{
	int error = 0;
	int result;

	ensure_buffers(ctx);
	if (compressed_size == 0 || compressed_size > ctx->block_size) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	if (stdk_squashfs_reader_read_at(position, ctx->compressed_buffer,
					 (long long)compressed_size) !=
	    (long long)compressed_size) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	result = compressor_uncompress(ctx->compressor, ctx->data_buffer,
				       ctx->compressed_buffer,
				       (int)compressed_size,
				       (int)ctx->block_size, &error);
	if (result < 0) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	*produced = (unsigned int)result;
	return STDK_SQUASHFS_READER_OK;
}

static int decode_file(struct stdk_squashfs_reader *ctx, struct inode *inode,
		       void *output, size_t output_capacity,
		       size_t *output_length)
{
	unsigned int block_size = ctx->sblk.s.block_size;
	size_t file_size;
	size_t written = 0;
	long long position = inode->start;
	int blocks = inode->blocks;
	size_t file_end;
	int index;
	unsigned char *target = output;

	if (inode->data < 0) {
		return STDK_SQUASHFS_READER_CAPACITY;
	}
	file_size = (size_t)inode->data;
	if (file_size > output_capacity) {
		return STDK_SQUASHFS_READER_CAPACITY;
	}
	if (blocks < 0 ||
	    (unsigned long long)blocks > ctx->archive_length / 4 + 1) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	if ((size_t)blocks > SIZE_MAX / sizeof(unsigned int)) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	file_end = file_size / block_size;
	ensure_buffers(ctx);
	if (blocks > 0) {
		size_t bytes = (size_t)blocks * sizeof(unsigned int);

		if (bytes > ctx->block_list_capacity) {
			ctx->block_list = stdk_squashfs_reader_realloc(
				ctx->block_list, bytes, __func__);
			ctx->block_list_capacity = bytes;
		}
		ctx->operations.read_block_list(ctx->block_list,
						inode->block_start,
						inode->block_offset, blocks);
	}
	for (index = 0; index < blocks; index++) {
		unsigned int word = ctx->block_list[index];
		unsigned int compressed_size =
			SQUASHFS_COMPRESSED_SIZE_BLOCK(word);
		size_t take = (size_t)index == file_end ?
				      file_size & (block_size - 1) :
				      block_size;

		if (written > file_size || take > file_size - written) {
			return STDK_SQUASHFS_READER_INVALID_DATA;
		}
		if (word == 0) {
			memset(target + written, 0, take);
		} else if (!SQUASHFS_COMPRESSED_BLOCK(word)) {
			if (compressed_size != take) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
			if (stdk_squashfs_reader_read_at(
				    position, target + written,
				    (long long)take) != (long long)take) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
		} else {
			unsigned int produced;
			int status = decompress_at(ctx, position,
						   compressed_size, &produced);

			if (status != STDK_SQUASHFS_READER_OK ||
			    produced != take) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
			memcpy(target + written, ctx->data_buffer, take);
		}
		position += (long long)compressed_size;
		written += take;
	}
	if (inode->fragment != SQUASHFS_INVALID_FRAG && inode->frag_bytes > 0) {
		unsigned int frag_bytes;
		long long start;
		int fragment_size;
		unsigned int compressed_size;
		size_t offset;
		const unsigned char *data;

		if (inode->frag_bytes < 0) {
			return STDK_SQUASHFS_READER_INVALID_DATA;
		}
		frag_bytes = (unsigned int)inode->frag_bytes;
		if (written > file_size || frag_bytes > file_size - written) {
			return STDK_SQUASHFS_READER_INVALID_DATA;
		}
		if (inode->fragment >= ctx->sblk.s.fragments ||
		    inode->offset < 0) {
			return STDK_SQUASHFS_READER_INVALID_DATA;
		}
		offset = (size_t)inode->offset;
		ctx->operations.read_fragment(inode->fragment, &start,
					      &fragment_size);
		if (fragment_size <= 0) {
			return STDK_SQUASHFS_READER_INVALID_DATA;
		}
		compressed_size = SQUASHFS_COMPRESSED_SIZE_BLOCK(fragment_size);
		if (compressed_size == 0 || compressed_size > block_size) {
			return STDK_SQUASHFS_READER_INVALID_DATA;
		}
		if (SQUASHFS_COMPRESSED_BLOCK(fragment_size)) {
			unsigned int produced;
			int status = decompress_at(ctx, start, compressed_size,
						   &produced);

			if (status != STDK_SQUASHFS_READER_OK ||
			    offset + frag_bytes > produced) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
			data = (const unsigned char *)ctx->data_buffer;
		} else {
			if (offset + frag_bytes > compressed_size) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
			if (stdk_squashfs_reader_read_at(
				    start, ctx->compressed_buffer,
				    (long long)compressed_size) !=
			    (long long)compressed_size) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
			data = (const unsigned char *)ctx->compressed_buffer;
		}
		memcpy(target + written, data + offset, frag_bytes);
		written += frag_bytes;
	}
	if (written != file_size) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	*output_length = written;
	return STDK_SQUASHFS_READER_OK;
}

static int read_inode_at(struct stdk_squashfs_reader *ctx,
			 unsigned int start_block, unsigned int offset,
			 struct inode **inode)
{
	*inode = ctx->operations.read_inode(start_block, offset);
	if (*inode == NULL) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	return STDK_SQUASHFS_READER_OK;
}

static int open_directory(struct stdk_squashfs_reader *ctx,
			  unsigned int start_block, unsigned int offset,
			  struct dir **dir, unsigned int *inode_number)
{
	struct inode *inode = NULL;

	*dir = ctx->operations.opendir(start_block, offset, &inode);
	if (*dir == NULL || inode == NULL) {
		if (*dir != NULL) {
			squashfs_closedir(*dir);
		}
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	*inode_number = inode->inode_number;
	return STDK_SQUASHFS_READER_OK;
}

static int resolve_entry(struct stdk_squashfs_reader *ctx,
			 struct stdk_squashfs_walk *state,
			 struct dir_ent *entry)
{
	struct inode *inode = NULL;
	int status;

	status = read_inode_at(ctx, entry->start_block, entry->offset, &inode);
	if (status != STDK_SQUASHFS_READER_OK) {
		return status;
	}
	if (inode->data < 0) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	if (!path_push(ctx, entry->name, strlen(entry->name))) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	state->size = (unsigned long long)inode->data;
	state->name_length = ctx->path_length;
	if (state->name_out != NULL) {
		if (state->name_capacity < state->name_length) {
			return STDK_SQUASHFS_READER_CAPACITY;
		}
		memcpy(state->name_out, ctx->path, state->name_length);
	}
	if (state->output != NULL) {
		return decode_file(ctx, inode, state->output,
				   state->output_capacity,
				   &state->output_length);
	}
	return STDK_SQUASHFS_READER_OK;
}

static int walk(struct stdk_squashfs_reader *ctx,
		struct stdk_squashfs_walk *state)
{
	struct dir *root = NULL;
	unsigned int root_inode_number = 0;
	int status;

	/* The visited-directory bits belong to one walk, like the program's
	 * two scans that reset them between passes. */
	free_inumber_table();
	ctx->path_length = 0;
	ctx->frame_count = 0;
	status = open_directory(ctx, SQUASHFS_INODE_BLK(ctx->sblk.s.root_inode),
				SQUASHFS_INODE_OFFSET(ctx->sblk.s.root_inode),
				&root, &root_inode_number);
	if (status != STDK_SQUASHFS_READER_OK) {
		return status;
	}
	if (inumber_lookup(root_inode_number)) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	ctx->frame_count = 1;
	ctx->frames[0].dir = root;
	ctx->frames[0].next = root->dirs;
	ctx->frames[0].depth = 0;
	ctx->frames[0].path_length = 0;
	while (ctx->frame_count > 0) {
		struct stdk_squashfs_frame *frame =
			&ctx->frames[ctx->frame_count - 1];
		struct dir_ent *entry = frame->next;

		if (entry == NULL) {
			squashfs_closedir(frame->dir);
			ctx->path_length = frame->path_length;
			ctx->frame_count--;
			continue;
		}
		frame->next = entry->next;
		if (!name_is_safe(entry->name)) {
			return STDK_SQUASHFS_READER_INVALID_DATA;
		}
		switch (entry->type) {
		case SQUASHFS_DIR_TYPE:
		case SQUASHFS_LDIR_TYPE: {
			unsigned int saved = ctx->path_length;
			unsigned int inode_number = 0;
			struct dir *child = NULL;
			struct stdk_squashfs_frame *next_frame;

			if (!path_push(ctx, entry->name, strlen(entry->name))) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
			if (frame->depth + 1 > STDK_SQUASHFS_MAX_DEPTH) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
			if (ctx->frame_count > STDK_SQUASHFS_MAX_DEPTH) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
			status = open_directory(ctx, entry->start_block,
						entry->offset, &child,
						&inode_number);
			if (status != STDK_SQUASHFS_READER_OK) {
				return status;
			}
			if (inumber_lookup(inode_number)) {
				return STDK_SQUASHFS_READER_INVALID_DATA;
			}
			next_frame = &ctx->frames[ctx->frame_count];
			next_frame->dir = child;
			next_frame->next = child->dirs;
			next_frame->depth = frame->depth + 1;
			next_frame->path_length = saved;
			ctx->frame_count++;
			continue;
		}
		case SQUASHFS_FILE_TYPE:
		case SQUASHFS_LREG_TYPE:
			if (state->resolve && state->count == state->target) {
				return resolve_entry(ctx, state, entry);
			}
			state->count++;
			continue;
		default:
			return STDK_SQUASHFS_READER_UNSUPPORTED;
		}
	}
	if (state->resolve) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	return STDK_SQUASHFS_READER_OK;
}

static int init_reader(struct stdk_squashfs_reader *ctx)
{
	struct squashfs_super_block probe;
	squashfs_operations *loaded = NULL;
	int version;
	int result;

	if (ctx->archive_length < sizeof(probe)) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	if (stdk_squashfs_reader_read_at(0, &probe, sizeof(probe)) !=
	    (long long)sizeof(probe)) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	if (probe.s_magic == SQUASHFS_MAGIC_STREAMED ||
	    probe.s_magic == SQUASHFS_MAGIC_STREAMED_SWAPPED) {
		return STDK_SQUASHFS_READER_UNSUPPORTED;
	}
	if (probe.s_magic != SQUASHFS_MAGIC) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	/* The 3.x superblock is 119 bytes and the pinned reader understands
	 * layouts 3.0 and 3.1; a later 3.x minor is unsupported. */
	if (probe.s_major == 3) {
		squashfs_super_block_3 legacy;

		if (probe.s_minor > 1) {
			return STDK_SQUASHFS_READER_UNSUPPORTED;
		}
		memset(&legacy, 0, sizeof(legacy));
		version = 3;
		result = read_super_3("", &loaded, &legacy);
	} else if (probe.s_major == 4 && probe.s_minor == 0) {
		version = 4;
		result = read_super_4(&loaded);
	} else {
		return STDK_SQUASHFS_READER_UNSUPPORTED;
	}
	if (result == TRUE && loaded != &ctx->operations) {
		return STDK_SQUASHFS_READER_INTERNAL;
	}
	if (result != TRUE) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	if (ctx->compressor == NULL || !ctx->compressor->supported) {
		return STDK_SQUASHFS_READER_UNSUPPORTED;
	}
	/* The pinned reader links the gzip, lzo, lz4, xz and zstd wrappers.
	 * The legacy LZMA id stays unlinked, so its images refuse before any
	 * output is produced; a 3.x image always selects gzip. */
	if (!stdk_sq_compression_linked(ctx->compressor->id)) {
		return STDK_SQUASHFS_READER_UNSUPPORTED;
	}
	{
		unsigned int block_log;

		if (!stdk_sq_block_log(ctx->sblk.s.block_size, &block_log) ||
		    ctx->sblk.s.block_log != block_log) {
			return STDK_SQUASHFS_READER_INVALID_DATA;
		}
	}
	if (ctx->sblk.s.bytes_used > ctx->archive_length) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	if (version == 3) {
		stdk_squashfs_reader_init_operations_3();
	} else {
		stdk_squashfs_reader_init_operations();
	}
	if (!ctx->operations.read_filesystem_tables()) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	return STDK_SQUASHFS_READER_OK;
}

typedef int (*stdk_squashfs_reader_action)(struct stdk_squashfs_reader *ctx,
					   void *argument);

/* One frame owns the TLS slot, the jump target and the failure release. A
 * success leaves the context valid; a failure leaves no live block. */
static int reader_guard(struct stdk_squashfs_reader *ctx,
			stdk_squashfs_reader_action action, void *argument)
{
	struct stdk_squashfs_reader *previous;
	int status;

	previous = stdk_squashfs_reader_current_slot;
	stdk_squashfs_reader_current_slot = ctx;
	if (setjmp(ctx->panic) != 0) {
		status = ctx->status_set ? ctx->status :
					   STDK_SQUASHFS_READER_INTERNAL;
		release_allocations(ctx);
		ctx->magic = 0;
		stdk_squashfs_reader_current_slot = previous;
		return status;
	}
	status = action(ctx, argument);
	if (status != STDK_SQUASHFS_READER_OK) {
		release_allocations(ctx);
		ctx->magic = 0;
	}
	stdk_squashfs_reader_current_slot = previous;
	return status;
}

static int init_action(struct stdk_squashfs_reader *ctx, void *argument)
{
	(void)argument;
	return init_reader(ctx);
}

static int walk_action(struct stdk_squashfs_reader *ctx, void *argument)
{
	int status = walk(ctx, argument);

	if (status == STDK_SQUASHFS_READER_OK) {
		ctx->path_length = 0;
		ctx->frame_count = 0;
	}
	return status;
}

int StdkSquashfsReaderInit(void *storage, size_t storage_length,
			   const void *archive, size_t archive_length,
			   size_t allocation_limit)
{
	struct stdk_squashfs_reader *ctx = storage;
	int status;

	if (storage == NULL || storage_length < sizeof(*ctx)) {
		return STDK_SQUASHFS_READER_CAPACITY;
	}
	if (archive == NULL && archive_length != 0) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	memset(ctx, 0, sizeof(*ctx));
	ctx->archive = archive;
	ctx->archive_length = archive_length;
	ctx->arena.limit = allocation_limit;
	ctx->no_xattrs = TRUE;
	status = reader_guard(ctx, init_action, NULL);
	if (status == STDK_SQUASHFS_READER_OK) {
		ctx->magic = STDK_SQUASHFS_READER_MAGIC;
	}
	return status;
}

void StdkSquashfsReaderRelease(void *storage)
{
	struct stdk_squashfs_reader *ctx = storage;

	if (ctx == NULL) {
		return;
	}
	release_allocations(ctx);
	ctx->magic = 0;
}

size_t StdkSquashfsReaderLiveAllocations(const void *storage)
{
	const struct stdk_squashfs_reader *ctx = storage;

	return ctx == NULL ? 0 : stdk_sq_live_count(&ctx->arena);
}

size_t StdkSquashfsReaderStorageSize(void)
{
	return sizeof(struct stdk_squashfs_reader);
}

size_t StdkSquashfsReaderStorageAlign(void)
{
	return _Alignof(struct stdk_squashfs_reader);
}

/* The three verbs share one frame shape: bind the context, run the walk, and
 * release the tracked blocks when the walk reports a failure. */
static int reader_entry(struct stdk_squashfs_reader *ctx,
			struct stdk_squashfs_walk *state)
{
	if (ctx == NULL || ctx->magic != STDK_SQUASHFS_READER_MAGIC) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	return reader_guard(ctx, walk_action, state);
}

int StdkSquashfsReaderCount(void *storage, unsigned long long *count)
{
	struct stdk_squashfs_reader *ctx = storage;
	struct stdk_squashfs_walk state;
	int status;

	if (count == NULL) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	memset(&state, 0, sizeof(state));
	status = reader_entry(ctx, &state);
	if (status != STDK_SQUASHFS_READER_OK) {
		return status;
	}
	*count = state.count;
	return STDK_SQUASHFS_READER_OK;
}

int StdkSquashfsReaderOrdinal(void *storage, unsigned long long ordinal,
			      StdkSquashfsReaderInfo *info, char *name,
			      size_t name_capacity)
{
	struct stdk_squashfs_reader *ctx = storage;
	struct stdk_squashfs_walk state;
	int status;

	if (info == NULL) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	info->size = 0;
	info->name_length = 0;
	memset(&state, 0, sizeof(state));
	state.resolve = TRUE;
	state.target = ordinal;
	state.name_out = name;
	state.name_capacity = name_capacity;
	status = reader_entry(ctx, &state);
	/* A short name destination still reports the required length. */
	info->size = state.size;
	info->name_length = state.name_length;
	return status;
}

int StdkSquashfsReaderDecode(void *storage, unsigned long long ordinal,
			     void *output, size_t output_capacity,
			     size_t *output_length)
{
	struct stdk_squashfs_reader *ctx = storage;
	struct stdk_squashfs_walk state;
	int status;

	if (output == NULL || output_length == NULL) {
		return STDK_SQUASHFS_READER_INVALID_DATA;
	}
	*output_length = 0;
	memset(&state, 0, sizeof(state));
	state.resolve = TRUE;
	state.target = ordinal;
	state.output = output;
	state.output_capacity = output_capacity;
	status = reader_entry(ctx, &state);
	if (status != STDK_SQUASHFS_READER_OK) {
		return status;
	}
	*output_length = state.output_length;
	return STDK_SQUASHFS_READER_OK;
}

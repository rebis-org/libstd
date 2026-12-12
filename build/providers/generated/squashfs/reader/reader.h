/* Library-mode context for the vendor SquashFS reader.
 *
 * The tracked patch compiles the vendor program paths out and redirects the
 * runtime state here, one context per call in caller storage. The current
 * context is thread-local, so interleaved readers stay independent without a
 * process-wide lock. The v4 fields serve layout 4.0 and the v3 fields serve
 * the legacy 3.0/3.1 layout, whose packed types are kept apart.
 */
#ifndef STDK_SQUASHFS_READER_CTX_H
#define STDK_SQUASHFS_READER_CTX_H

#include "../unsquashfs.h"

// The legacy layout types come after the unified header that pulls in the
// shared on-disk definitions.
#include "../squashfs_compat.h"

#include <setjmp.h>
#include <stddef.h>

#include "reader/bridge.h"
#include "stdk_sq_arena.h"
#include "stdk_sq_rules.h"

#define STDK_SQUASHFS_CACHE_ENTRIES 32
#define STDK_SQUASHFS_MAX_DEPTH	    64
#define STDK_SQUASHFS_MAX_SEGMENT   256
#define STDK_SQUASHFS_PATH_BYTES                                               \
	((STDK_SQUASHFS_MAX_DEPTH + 1) * (STDK_SQUASHFS_MAX_SEGMENT + 1))

struct stdk_squashfs_metadata_entry {
	long long start;
	int length;
	void *buffer;
	long long next_index;
	int used;
};

struct stdk_squashfs_metadata_cache {
	struct stdk_squashfs_metadata_entry entries[STDK_SQUASHFS_CACHE_ENTRIES];
};

struct stdk_squashfs_frame {
	struct dir *dir;
	struct dir_ent *next;
	unsigned int depth;
	unsigned int path_length;
};

struct stdk_squashfs_reader {
	jmp_buf panic;
	unsigned int magic;
	int status;
	int status_set;
	const unsigned char *archive;
	size_t archive_length;
	long long image_offset;
	long long read_cursor;
	struct stdk_sq_arena arena;
	struct super_block sblk;
	squashfs_operations operations;
	struct compressor *compressor;
	int swap;
	int no_xattrs;
	struct squashfs_fragment_entry *fragment_table;
	/* The 3.x reader keeps its own on-disk entry, id and inode types: the
	 * legacy fragment entry is not the v4 one, and the packed 3.x inode
	 * header union does not share the v4 bitfield layout. */
	squashfs_fragment_entry_3 *fragment_table_3;
	unsigned int *uid_table;
	unsigned int *guid_table;
	unsigned int *id_table;
	long long *index_table;
	int index_size;
	unsigned int **inumber_table;
	char ***lookup_table;
	union squashfs_inode_header inode_header;
	union squashfs_inode_header_3 inode_header_3;
	struct inode inode;
	char *metadata_buffer;
	struct stdk_squashfs_metadata_cache inode_cache;
	struct stdk_squashfs_metadata_cache directory_cache;
	unsigned int *block_list;
	size_t block_list_capacity;
	char *compressed_buffer;
	char *data_buffer;
	unsigned int block_size;
	unsigned int path_length;
	struct stdk_squashfs_frame frames[STDK_SQUASHFS_MAX_DEPTH + 1];
	int frame_count;
	char path[STDK_SQUASHFS_PATH_BYTES];
};

extern _Thread_local struct stdk_squashfs_reader
	*stdk_squashfs_reader_current_slot;

static inline struct stdk_squashfs_reader *stdk_squashfs_reader_active(void)
{
	return stdk_squashfs_reader_current_slot;
}

/* The converted vendor globals resolve to the current call's context. */
#define sBlk	       (stdk_squashfs_reader_active()->sblk)
#define swap	       (stdk_squashfs_reader_active()->swap)
#define ops	       (stdk_squashfs_reader_active()->operations)
#define no_xattrs      (stdk_squashfs_reader_active()->no_xattrs)
#define fragment_table (stdk_squashfs_reader_active()->fragment_table)
#define uid_table      (stdk_squashfs_reader_active()->uid_table)
#define guid_table     (stdk_squashfs_reader_active()->guid_table)
#define id_table       (stdk_squashfs_reader_active()->id_table)
#define inumber_table  (stdk_squashfs_reader_active()->inumber_table)
#define lookup_table   (stdk_squashfs_reader_active()->lookup_table)
#define alloc_table    (stdk_squashfs_reader_active()->index_table)
#define alloc_size     (stdk_squashfs_reader_active()->index_size)
#define start_offset   (stdk_squashfs_reader_active()->image_offset)
#define free(pointer)  stdk_squashfs_reader_free(pointer)

/* The patch-added operations tables and xattr table sanity check live in the
 * converted vendor units. The 3.x table keeps the legacy entry points. */
void stdk_squashfs_reader_init_operations(void);
void stdk_squashfs_reader_init_operations_3(void);
int stdk_squashfs_reader_xattr_table_sane(long long *table_start);

/* The only archive reader: a checked copy out of the immovable image. */
long long stdk_squashfs_reader_read_at(long long offset, void *buffer,
				       long long bytes);

/* One metadata cache slot: direct-mapped and replaced in place, so the cache
 * never grows past its fixed entry count. */
struct stdk_squashfs_metadata_entry *
stdk_squashfs_reader_metadata(struct stdk_squashfs_metadata_cache *cache,
			      long long start);

#endif

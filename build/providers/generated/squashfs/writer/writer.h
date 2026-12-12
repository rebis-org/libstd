/* Library-mode context for the vendor SquashFS writer.
 *
 * The tracked patch compiles the program paths out and keeps the vendor tree,
 * inode and table writers. Every per-call value lives in one run record that a
 * single zeroing resets, while the option record, the copied entry tree and
 * the compressor streams survive from create to destroy.
 */
#ifndef STDK_SQUASHFS_WRITER_CTX_H
#define STDK_SQUASHFS_WRITER_CTX_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>

#include "../squashfs_fs.h"
#include "stdk_sq_arena.h"
#include "stdk_sq_rules.h"
#include "writer/bridge.h"
#include "writer/error.h"

struct pseudo_dev;
struct tar_file;
struct pseudo_xattr;
struct xattr_list;
struct dupl_id;

#include "../compressor.h"
#include "../mksquashfs.h"

/* The vendor cache record the writer pipeline passes between stages. The
 * library keeps the record and drops the cache, queue and thread machinery. */
struct file_buffer {
	long long index;

	union {
		long long sequence;
		long long file_count;
	};

	long long file_size;
	long long block;

	union {
		struct cache *cache;
		struct queue_cache *queue_cache;
	};

	union {
		struct file_info *dupl_start;
		struct file_buffer *hash_next;
	};

	union {
		struct tar_file *tar_file;
		struct file_buffer *hash_prev;
	};

	union {
		struct {
			struct file_buffer *free_next;
			struct file_buffer *free_prev;
		};

		struct {
			struct file_buffer *seq_next;
			struct file_buffer *seq_prev;
		};
	};

	int size;
	int c_byte;
	unsigned short checksum;
	unsigned short version;
	unsigned short thread;
	char used;
	char fragment;
	char error;
	char locked;
	char wait_on_unlock;
	char noD;
	char duplicate;
	char next_state;
	char buffer_type;
	char hashed;
	char alignment;
	char data[0] __attribute__((aligned));
};

static inline int is_sparse(struct file_buffer *entry)
{
	return entry->c_byte < 0;
}

static inline int set_sparse(struct file_buffer *entry, long long sparse)
{
	if (sparse > INT_MAX) {
		return 0;
	}

	entry->c_byte = -sparse;
	return 1;
}

static inline int sparse_count(struct file_buffer *entry)
{
	return -entry->c_byte;
}

/* The virtual-to-disk position record the inode start values resolve through.
 * A synchronous pass keeps one ascending list, so a lookup walks it once. */
struct stdk_sqw_virt_disk {
	long long virt;
	long long disk;
	struct stdk_sqw_virt_disk *next;
};

/* One pipeline run. A zero fill is the initial state; only the two inode
 * counters need a non-zero seed. */
struct stdk_sqw_run {
	int status;

	/* The sink: absent bytes count, present bytes are bounded by capacity. */
	unsigned char *sink_buffer;
	unsigned long long sink_capacity;
	unsigned long long sink_max;

	long long dpos;
	long long vpos;
	int vpos_marked;
	long long vpos_mark;
	struct stdk_sqw_virt_disk *virt_disk[256];

	struct dir_info *root_dir;
	struct dir_info *root_parent;
	struct inode_info **inode_info;
	struct inode_info *feed_inode;
	unsigned long long feed_offset;
	long long feed_block;
	int feed_done;

	char *inode_table;
	long long inode_bytes;
	long long inode_size;
	long long total_inode_bytes;
	char *data_cache;
	unsigned int cache_bytes;
	unsigned int cache_size;
	char *directory_table;
	long long directory_bytes;
	long long directory_size;
	long long total_directory_bytes;
	char *directory_data_cache;
	unsigned int directory_cache_bytes;
	unsigned int directory_cache_size;

	struct squashfs_fragment_entry *fragment_table;
	unsigned int fragments;
	squashfs_inode *inode_lookup_table;
	struct file_buffer *def_fragment;
	struct file_buffer *tail_fragment;

	struct id **id_table;
	struct id *id_hash_table[ID_ENTRIES];
	unsigned int id_count;
	unsigned int uid_count;
	unsigned int guid_count;

	char *path_buffer;
	unsigned int path_buffer_size;
	char *subpath_buffer;
	unsigned int subpath_buffer_size;

	unsigned int file_count;
	unsigned int sym_count;
	unsigned int dev_count;
	unsigned int dir_count;
	unsigned int fifo_count;
	unsigned int sock_count;
	unsigned int inode_count;
	unsigned int inode_no;
	unsigned int root_inode_number;
	unsigned int inode_start_no;
	unsigned int next_ino;
	unsigned int inode_time_latest;
	long long total_bytes;
	long long hardlnk_count;
	unsigned int total_xattr_bytes;

	/* The xattr table and dedup state. One set per run keeps two live writers
	 * independent; the metadata cache names are distinct from the inode and
	 * directory caches the shared macros redirect. */
	char *xattr_table;
	unsigned int xattr_size;
	char *xattr_data_cache;
	int xattr_cache_bytes;
	int xattr_cache_size;
	struct squashfs_xattr_id *xattr_id_table;
	int xattr_ids;
	unsigned int xattr_bytes;
	struct xattr_list *xattr_dupl_value[65536];
	struct dupl_id *xattr_dupl_id[65536];
};

struct stdk_sqw_context {
	unsigned int magic;
	struct stdk_sq_arena arena;

	/* The validated option record and the block log it derives. */
	struct stdk_sqw_options options;
	unsigned int block_log;

	/* The copied tree: entries, xattr records and names in one block. */
	const struct stdk_sqw_entry *entries;
	size_t entry_count;
	void *tree;

	struct compressor *comp;
	void *stream;
	void *block_stream;
	void *fragment_stream;

	struct stdk_sqw_run run;
};

/* The vendor option names resolve to the pinned library option record; the
 * block geometry is read from the context where a function has no parameter
 * that shadows it. */
#ifndef STDK_SQUASHFS_WRITER_BRIDGE

#define STDK_CTX      struct stdk_sqw_context *ctx,
#define STDK_CTX_ONLY struct stdk_sqw_context *ctx

#define inode_table	      (ctx->run.inode_table)
#define inode_bytes	      (ctx->run.inode_bytes)
#define inode_size	      (ctx->run.inode_size)
#define total_inode_bytes     (ctx->run.total_inode_bytes)
#define data_cache	      (ctx->run.data_cache)
#define cache_bytes	      (ctx->run.cache_bytes)
#define cache_size	      (ctx->run.cache_size)
#define directory_table	      (ctx->run.directory_table)
#define directory_bytes	      (ctx->run.directory_bytes)
#define directory_size	      (ctx->run.directory_size)
#define total_directory_bytes (ctx->run.total_directory_bytes)
#define directory_data_cache  (ctx->run.directory_data_cache)
#define directory_cache_bytes (ctx->run.directory_cache_bytes)
#define directory_cache_size  (ctx->run.directory_cache_size)
#define fragment_table	      (ctx->run.fragment_table)
#define id_table	      (ctx->run.id_table)
#define id_hash_table	      (ctx->run.id_hash_table)
#define id_count	      (ctx->run.id_count)
#define uid_count	      (ctx->run.uid_count)
#define guid_count	      (ctx->run.guid_count)
#define root_dir	      (ctx->run.root_dir)
#define file_count	      (ctx->run.file_count)
#define sym_count	      (ctx->run.sym_count)
#define dev_count	      (ctx->run.dev_count)
#define dir_count	      (ctx->run.dir_count)
#define fifo_count	      (ctx->run.fifo_count)
#define sock_count	      (ctx->run.sock_count)
#define inode_count	      (ctx->run.inode_count)
#define inode_no	      (ctx->run.inode_no)
#define root_inode_number     (ctx->run.root_inode_number)
#define inode_start_no	      (ctx->run.inode_start_no)
#define inode_time_latest     (ctx->run.inode_time_latest)
#define total_bytes	      (ctx->run.total_bytes)
#define hardlnk_count	      (ctx->run.hardlnk_count)
#define total_xattr_bytes     (ctx->run.total_xattr_bytes)
#define comp		      (ctx->comp)
#define stream		      (ctx->stream)

#define free(pointer) stdk_sqw_free(ctx, pointer)

#define gen_cache_block_put(entry)   stdk_sqw_buffer_release(ctx, entry)
#define put_write_buffer_hash(entry) stdk_sqw_put_block(ctx, entry)
#define put_write_buffer(entry)	     stdk_sqw_put_block(ctx, entry)

#define get_dpos()		       stdk_sqw_dpos_get(ctx)
#define set_dpos(value)		       stdk_sqw_dpos_set(ctx, value)
#define get_and_inc_dpos(value)	       stdk_sqw_dpos_add(ctx, value)
#define get_vpos()		       stdk_sqw_vpos_get(ctx)
#define get_and_inc_vpos(value)	       stdk_sqw_vpos_add(ctx, value)
#define inc_vpos()		       stdk_sqw_vpos_inc(ctx)
#define mark_vpos()		       stdk_sqw_vpos_mark(ctx)
#define unmark_vpos()		       stdk_sqw_vpos_unmark(ctx)
#define get_marked_vpos()	       stdk_sqw_vpos_marked(ctx)
#define is_vpos_marked()	       stdk_sqw_vpos_is_marked(ctx)
#define send_orderer_create_map(value) stdk_sqw_flush_map(ctx, value)
#define get_virt_disk(value)	       stdk_sqw_virt_get(ctx, value)
#define get_virt_disk_wait(value)      stdk_sqw_virt_get(ctx, value)
#define add_virt_disk(virt, disk)      stdk_sqw_virt_map(ctx, virt, disk)
#define sync_writer_thread()	       ((void)0)
#define reset_and_truncate()	       ((void)0)

#define inc_progress_bar()	     ((void)0)
#define dec_progress_bar(count)	     ((void)(count))
#define progress_bar_size(count)     ((void)(count))
#define progress_bar_metadata(count) ((void)(count))
#define inc_meta_progress_bar()	     ((void)0)

/* A straggler that still reaches a program path fails the build here. */
#define exit(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_exit
#define abort(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_abort
#define fork(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_fork
#define execl(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_execl
#define execv(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_execv
#define execvp(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_execvp
#define system(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_system
#define open(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_open
#define fopen(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_fopen
#define pthread_create(...) STDK_SQUASHFS_WRITER_FORBIDDEN_pthread_create
#define lseek(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_lseek
#define ftruncate(...)	    STDK_SQUASHFS_WRITER_FORBIDDEN_ftruncate

#endif /* STDK_SQUASHFS_WRITER_BRIDGE */

/* The bridge-side helpers the adapted source calls. */
void stdk_sqw_sink_write(struct stdk_sqw_context *ctx, long long position,
			 long long bytes, const void *buffer);
long long stdk_sqw_dpos_get(struct stdk_sqw_context *ctx);
void stdk_sqw_dpos_set(struct stdk_sqw_context *ctx, long long value);
long long stdk_sqw_dpos_add(struct stdk_sqw_context *ctx, long long value);
long long stdk_sqw_vpos_get(struct stdk_sqw_context *ctx);
long long stdk_sqw_vpos_add(struct stdk_sqw_context *ctx, long long value);
void stdk_sqw_vpos_inc(struct stdk_sqw_context *ctx);
void stdk_sqw_vpos_mark(struct stdk_sqw_context *ctx);
void stdk_sqw_vpos_unmark(struct stdk_sqw_context *ctx);
long long stdk_sqw_vpos_marked(struct stdk_sqw_context *ctx);
int stdk_sqw_vpos_is_marked(struct stdk_sqw_context *ctx);
void stdk_sqw_flush_map(struct stdk_sqw_context *ctx, long long virt);
void stdk_sqw_virt_map(struct stdk_sqw_context *ctx, long long virt,
		       long long disk);
long long stdk_sqw_virt_get(struct stdk_sqw_context *ctx, long long virt);
struct file_buffer *stdk_sqw_buffer_new(struct stdk_sqw_context *ctx,
					int payload_size);
void stdk_sqw_buffer_release(struct stdk_sqw_context *ctx,
			     struct file_buffer *buffer);
void stdk_sqw_put_block(struct stdk_sqw_context *ctx,
			struct file_buffer *buffer);
void stdk_sqw_write_fragment(struct stdk_sqw_context *ctx,
			     struct file_buffer *fragment);

/* compressor.h declares the paired per-compressor teardown and the identity
 * dispatch the bridge uses in this library mode. */

/* Defined by the adapted writer source: one full pipeline pass. */
int stdk_sqw_run(struct stdk_sqw_context *ctx);

#endif

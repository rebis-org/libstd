/* Failure surface shared by the library-mode writer patches.
 *
 * Every status is sticky: the first failure wins and later calls only report
 * it. The tracked arena charges the caller's budget and records each live
 * block, so one teardown releases a partial tree exactly once.
 */
#ifndef STDK_SQUASHFS_WRITER_ERROR_H
#define STDK_SQUASHFS_WRITER_ERROR_H

#include <stddef.h>

#define STDK_SQUASHFS_WRITER_OK		  0
#define STDK_SQUASHFS_WRITER_INVALID_DATA 1
#define STDK_SQUASHFS_WRITER_UNSUPPORTED  2
#define STDK_SQUASHFS_WRITER_CAPACITY	  3
#define STDK_SQUASHFS_WRITER_RESOURCE	  4
#define STDK_SQUASHFS_WRITER_CALL	  5
#define STDK_SQUASHFS_WRITER_INTERNAL	  6

struct stdk_sqw_context;

void *stdk_sqw_alloc(struct stdk_sqw_context *ctx, size_t size,
		     const char *func);
void *stdk_sqw_calloc(struct stdk_sqw_context *ctx, size_t count, size_t size,
		      const char *func);
void *stdk_sqw_realloc(struct stdk_sqw_context *ctx, void *pointer, size_t size,
		       const char *func);
char *stdk_sqw_strdup(struct stdk_sqw_context *ctx, const char *text,
		      const char *func);
char *stdk_sqw_strndup(struct stdk_sqw_context *ctx, const char *text,
		       size_t length, const char *func);
void stdk_sqw_free(struct stdk_sqw_context *ctx, void *pointer);

/* The first status wins; the caller reads it after the pipeline returns. */
void stdk_sqw_fail(struct stdk_sqw_context *ctx, int status, const char *func);

/* Diagnostics never reach stderr: the bridge reports through its status. */
void stdk_sqw_note(struct stdk_sqw_context *ctx, const char *func);

#endif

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

void stdk_sqw_fail(struct stdk_sqw_context *ctx, int status, const char *func);

void stdk_sqw_note(struct stdk_sqw_context *ctx, const char *func);

#endif

#ifndef STDK_SQUASHFS_READER_ERROR_H
#define STDK_SQUASHFS_READER_ERROR_H

#include <stddef.h>

#define STDK_SQUASHFS_READER_OK		  0
#define STDK_SQUASHFS_READER_INVALID_DATA 1
#define STDK_SQUASHFS_READER_UNSUPPORTED  2
#define STDK_SQUASHFS_READER_CAPACITY	  3
#define STDK_SQUASHFS_READER_RESOURCE	  4
#define STDK_SQUASHFS_READER_INTERNAL	  5

void *stdk_squashfs_reader_alloc(size_t size, const char *func);
void *stdk_squashfs_reader_calloc(size_t count, size_t size, const char *func);
void *stdk_squashfs_reader_realloc(void *pointer, size_t size,
				   const char *func);
char *stdk_squashfs_reader_strdup(const char *text, const char *func);
char *stdk_squashfs_reader_strndup(const char *text, size_t length,
				   const char *func);
void stdk_squashfs_reader_free(void *pointer);

_Noreturn void stdk_squashfs_reader_fatal(int status, const char *format, ...);

void stdk_squashfs_reader_note(const char *format, ...);

#endif

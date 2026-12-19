#ifndef STDK_SQUASHFS_READER_BRIDGE_H
#define STDK_SQUASHFS_READER_BRIDGE_H

#include <stddef.h>

#include "reader/error.h"

typedef struct {
	unsigned long long size;
	unsigned long long name_length;
} StdkSquashfsReaderInfo;

size_t StdkSquashfsReaderStorageSize(void);
size_t StdkSquashfsReaderStorageAlign(void);

int StdkSquashfsReaderInit(void *storage, size_t storage_length,
			   const void *archive, size_t archive_length,
			   size_t allocation_limit);
void StdkSquashfsReaderRelease(void *storage);

size_t StdkSquashfsReaderLiveAllocations(const void *storage);

int StdkSquashfsReaderCount(void *storage, unsigned long long *count);

int StdkSquashfsReaderOrdinal(void *storage, unsigned long long ordinal,
			      StdkSquashfsReaderInfo *info, char *name,
			      size_t name_capacity);

int StdkSquashfsReaderDecode(void *storage, unsigned long long ordinal,
			     void *output, size_t output_capacity,
			     size_t *output_length);

#endif

#ifndef STDK_SEVENZIP_ARCHIVE_BRIDGE_H
#define STDK_SEVENZIP_ARCHIVE_BRIDGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	unsigned long long size;
	unsigned int crc;
	unsigned int attributes;
	unsigned long long mtime;
	int crc_defined;
	int attributes_defined;
	int mtime_defined;
	int is_directory;
	int encrypted;
	int supported;
	unsigned int method;
} Stdk7zFileInfo;

typedef struct Stdk7zArchive Stdk7zArchive;

enum {
	STDK7Z_OK = 0,
	STDK7Z_MEMORY = -1,
	STDK7Z_UNSUPPORTED = -2,
	STDK7Z_DATA = -3,
	STDK7Z_CAPACITY = -4,
	STDK7Z_FAIL = -5,
	STDK7Z_CRC = -6,
};

Stdk7zArchive *Stdk7zOpen(const void *data, size_t size, int *error_code);
void Stdk7zClose(Stdk7zArchive *archive);
unsigned int Stdk7zNumFiles(const Stdk7zArchive *archive);

int Stdk7zEntry(const Stdk7zArchive *archive, unsigned int index,
		Stdk7zFileInfo *info, char *name, size_t capacity,
		size_t *name_length);

int Stdk7zExtract(Stdk7zArchive *archive, unsigned int index, void *dest,
		  size_t capacity, size_t *processed);

#ifdef __cplusplus
}
#endif

#endif

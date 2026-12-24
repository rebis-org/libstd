#ifndef STDK_SEVENZIP_WRITER_BRIDGE_H
#define STDK_SEVENZIP_WRITER_BRIDGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
	STDK7Z_WRITER_OK = 0,
	STDK7Z_WRITER_MEMORY = -1,
	STDK7Z_WRITER_UNSUPPORTED = -2,
	STDK7Z_WRITER_DATA = -3,
	STDK7Z_WRITER_CAPACITY = -4,
	STDK7Z_WRITER_FAIL = -5,
	STDK7Z_WRITER_ABORTED = -6,
};

enum {
	STDK7Z_WRITER_METHOD_COPY = 0,
	STDK7Z_WRITER_METHOD_LZMA2 = 0x21,
	STDK7Z_WRITER_METHOD_LZMA = 0x030101,
	STDK7Z_WRITER_METHOD_PPMD = 0x030401,
};

enum {
	STDK7Z_WRITER_FILTER_NONE = 0,
	STDK7Z_WRITER_FILTER_DELTA = 0x03,
	STDK7Z_WRITER_FILTER_X86 = 0x03030103,
	STDK7Z_WRITER_FILTER_PPC = 0x03030205,
	STDK7Z_WRITER_FILTER_IA64 = 0x03030401,
	STDK7Z_WRITER_FILTER_ARM = 0x03030501,
	STDK7Z_WRITER_FILTER_ARMT = 0x03030701,
	STDK7Z_WRITER_FILTER_SPARC = 0x03030805,
	STDK7Z_WRITER_FILTER_ARM64 = 0x0A,
	STDK7Z_WRITER_FILTER_RISCV = 0x0B,
};

typedef struct Stdk7zWriter Stdk7zWriter;

typedef struct {
	const char *name;
	size_t name_length;
	const void *data;
	size_t size;
	int is_directory;
} Stdk7zWriterEntry;

typedef struct {
	unsigned int method;
	unsigned int level;
	unsigned int algorithm;
	unsigned int filter;
	unsigned int block_size;
	int compress_header;
} Stdk7zWriterOptions;

Stdk7zWriter *Stdk7zWriterCreate(const Stdk7zWriterOptions *options,
				 int *error_code);
void Stdk7zWriterDestroy(Stdk7zWriter *writer);

int Stdk7zWriterAdd(Stdk7zWriter *writer, const Stdk7zWriterEntry *entry);

size_t Stdk7zWriterRequiredSize(Stdk7zWriter *writer, int *error_code);

size_t Stdk7zWriterEncode(Stdk7zWriter *writer, void *dest, size_t capacity,
			  int *error_code);

void Stdk7zWriterAbort(Stdk7zWriter *writer);

#ifdef __cplusplus
}
#endif

#endif

#ifndef STDK_SYSTEM_LIBLZMA_H
#define STDK_SYSTEM_LIBLZMA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t lzma_vli;

typedef int lzma_reserved_enum;

typedef struct {
	const uint8_t *next_in;
	size_t avail_in;
	uint64_t total_in;
	uint8_t *next_out;
	size_t avail_out;
	uint64_t total_out;
	const void *allocator;
	void *internal;
	void *reserved_ptr1;
	void *reserved_ptr2;
	void *reserved_ptr3;
	void *reserved_ptr4;
	uint64_t seek_pos;
	uint64_t reserved_int2;
	size_t reserved_int3;
	size_t reserved_int4;
	lzma_reserved_enum reserved_enum1;
	lzma_reserved_enum reserved_enum2;
} lzma_stream;

typedef struct {
	uint32_t dict_size;
	const uint8_t *preset_dict;
	uint32_t preset_dict_size;
	uint32_t lc;
	uint32_t lp;
	uint32_t pb;
	int mode;
	uint32_t nice_len;
	int mf;
	uint32_t depth;
	uint32_t ext_flags;
	uint32_t ext_size_low;
	uint32_t ext_size_high;
	uint32_t reserved_int4;
	uint32_t reserved_int5;
	uint32_t reserved_int6;
	uint32_t reserved_int7;
	uint32_t reserved_int8;
	lzma_reserved_enum reserved_enum1;
	lzma_reserved_enum reserved_enum2;
	lzma_reserved_enum reserved_enum3;
	lzma_reserved_enum reserved_enum4;
	void *reserved_ptr1;
	void *reserved_ptr2;
} lzma_options_lzma;

typedef struct {
	lzma_vli id;
	void *options;
} lzma_filter;

#define LZMA_VLI_UNKNOWN     UINT64_MAX
#define LZMA_FILTER_LZMA1    UINT64_C(0x4000000000000001)
#define LZMA_FILTER_LZMA1EXT UINT64_C(0x4000000000000002)
#define LZMA_FILTER_LZMA2    UINT64_C(0x21)

#define LZMA_OK		       0
#define LZMA_STREAM_END	       1
#define LZMA_NO_CHECK	       2
#define LZMA_UNSUPPORTED_CHECK 3
#define LZMA_GET_CHECK	       4
#define LZMA_MEM_ERROR	       5
#define LZMA_MEMLIMIT_ERROR    6
#define LZMA_FORMAT_ERROR      7
#define LZMA_OPTIONS_ERROR     8
#define LZMA_DATA_ERROR	       9
#define LZMA_BUF_ERROR	       10
#define LZMA_PROG_ERROR	       11

#define LZMA_RUN	  0
#define LZMA_SYNC_FLUSH	  1
#define LZMA_FULL_FLUSH	  2
#define LZMA_FINISH	  3
#define LZMA_FULL_BARRIER 4

#define LZMA_MF_HC3 0x03
#define LZMA_MF_HC4 0x04
#define LZMA_MF_BT2 0x12
#define LZMA_MF_BT3 0x13
#define LZMA_MF_BT4 0x14

#define LZMA_MODE_FAST	 1
#define LZMA_MODE_NORMAL 2

#define LZMA_PRESET_DEFAULT	 6
#define LZMA_LZMA1EXT_ALLOW_EOPM 0x01

int lzma_code(lzma_stream *strm, int action);
void lzma_end(lzma_stream *strm);
int lzma_raw_decoder(lzma_stream *strm, const lzma_filter *filters);
int lzma_raw_encoder(lzma_stream *strm, const lzma_filter *filters);
unsigned char lzma_lzma_preset(lzma_options_lzma *options, uint32_t preset);
const char *lzma_version_string(void);

#ifdef __cplusplus
}
#endif

#endif

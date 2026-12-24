#include "sevenzip/map.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "7z.h"
#include "7zCrc.h"
#include "7zTypes.h"

#include "stdk_sevenzip_archive.h"

#define STDK_7Z_TICKS_PER_SECOND   10000000ull
#define STDK_7Z_UNIX_EPOCH_SECONDS 11644473600ull

typedef struct {
	ILookInStream vt;
	const Byte *data;
	size_t size;
	size_t pos;
} Stdk7zMemStream;

struct Stdk7zArchive {
	CSzArEx decoded;
	Stdk7zMemStream stream;
	UInt32 block_index;
	Byte *out_buffer;
	size_t out_buffer_size;
};

static void *stdk_alloc(ISzAllocPtr pointer, size_t size)
{
	(void)pointer;
	return malloc(size);
}

static void stdk_free(ISzAllocPtr pointer, void *address)
{
	(void)pointer;
	free(address);
}

static const ISzAlloc stdk_allocator = { stdk_alloc, stdk_free };

static size_t stdk_stream_remaining(const Stdk7zMemStream *stream)
{
	return stream->size - stream->pos;
}

static SRes stdk_look(ILookInStreamPtr pointer, const void **buf, size_t *size)
{
	Stdk7zMemStream *stream = (Stdk7zMemStream *)(void *)pointer;
	const size_t remaining = stdk_stream_remaining(stream);

	if (*size > remaining) {
		*size = remaining;
	}
	if (*size == 0) {
		*buf = NULL;
		return SZ_OK;
	}
	*buf = stream->data + stream->pos;
	return SZ_OK;
}

static SRes stdk_skip(ILookInStreamPtr pointer, size_t offset)
{
	Stdk7zMemStream *stream = (Stdk7zMemStream *)(void *)pointer;
	if (offset > stdk_stream_remaining(stream)) {
		return SZ_ERROR_INPUT_EOF;
	}
	stream->pos += offset;
	return SZ_OK;
}

static SRes stdk_read(ILookInStreamPtr pointer, void *buf, size_t *size)
{
	Stdk7zMemStream *stream = (Stdk7zMemStream *)(void *)pointer;
	const size_t requested = *size;
	const size_t remaining = stdk_stream_remaining(stream);
	const size_t count = requested < remaining ? requested : remaining;

	if (count != 0) {
		memcpy(buf, stream->data + stream->pos, count);
	}
	stream->pos += count;
	*size = count;
	return SZ_OK;
}

static SRes stdk_seek(ILookInStreamPtr pointer, Int64 *position, ESzSeek origin)
{
	Stdk7zMemStream *stream = (Stdk7zMemStream *)(void *)pointer;
	// NOLINTNEXTLINE(cppcoreguidelines-init-variables)
	UInt64 base;
	// NOLINTNEXTLINE(cppcoreguidelines-init-variables)
	UInt64 next;

	switch (origin) {
	case SZ_SEEK_SET:
		base = 0;
		break;
	case SZ_SEEK_CUR:
		base = stream->pos;
		break;
	case SZ_SEEK_END:
		base = stream->size;
		break;
	default:
		return SZ_ERROR_PARAM;
	}
	if (*position < 0) {
		const UInt64 magnitude = (UInt64)(-(*position + 1)) + 1;

		if (magnitude > base) {
			return SZ_ERROR_PARAM;
		}
		next = base - magnitude;
	} else {
		const UInt64 delta = (UInt64)*position;

		if (delta > (UInt64)stream->size - base) {
			return SZ_ERROR_PARAM;
		}
		next = base + delta;
	}
	if (next > (UInt64)INT64_MAX) {
		return SZ_ERROR_PARAM;
	}
	stream->pos = (size_t)next;
	*position = (Int64)next;
	return SZ_OK;
}

static int stdk_map_result(SRes result)
{
	switch (result) {
	case SZ_OK:
		return STDK7Z_OK;
	case SZ_ERROR_MEM:
		return STDK7Z_MEMORY;
	case SZ_ERROR_UNSUPPORTED:
		return STDK7Z_UNSUPPORTED;
	case SZ_ERROR_CRC:
		return STDK7Z_CRC;
	case SZ_ERROR_DATA:
	case SZ_ERROR_PARAM:
	case SZ_ERROR_INPUT_EOF:
	case SZ_ERROR_OUTPUT_EOF:
	case SZ_ERROR_READ:
	case SZ_ERROR_WRITE:
	case SZ_ERROR_FAIL:
	case SZ_ERROR_ARCHIVE:
	case SZ_ERROR_NO_ARCHIVE:
		return STDK7Z_DATA;
	default:
		return STDK7Z_FAIL;
	}
}

struct stdk_coder_rule {
	UInt32 method;
	unsigned char supported;
	unsigned char filter;
};

static const struct stdk_coder_rule stdk_coder_rules[] = {
	{ 0x00, 1, 0 },	      { 0x21, 1, 0 },	    { 0x030101, 1, 0 },
	{ 0x030401, 1, 0 },   { 0x03, 1, 1 },	    { 0x04, 0, 1 },
	{ 0x05, 0, 1 },	      { 0x06, 0, 1 },	    { 0x07, 0, 1 },
	{ 0x08, 0, 1 },	      { 0x09, 0, 1 },	    { 0x0a, 1, 1 },
	{ 0x0b, 1, 1 },	      { 0x03030103, 1, 1 }, { 0x03030205, 1, 1 },
	{ 0x03030401, 1, 1 }, { 0x03030501, 1, 1 }, { 0x03030701, 1, 1 },
	{ 0x03030805, 1, 1 }, { 0x0303011b, 1, 1 },
};

static const struct stdk_coder_rule *stdk_coder_rule(UInt32 method)
{
	for (size_t index = 0;
	     index < sizeof(stdk_coder_rules) / sizeof(stdk_coder_rules[0]);
	     ++index) {
		if (stdk_coder_rules[index].method == method) {
			return &stdk_coder_rules[index];
		}
	}
	return NULL;
}

static int stdk_filter_method(UInt32 method)
{
	const struct stdk_coder_rule *rule = stdk_coder_rule(method);

	return rule != NULL && rule->filter != 0;
}

static void stdk_folder_state(const CSzArEx *decoded, UInt32 index,
			      int *encrypted, int *supported, UInt32 *method)
{
	const UInt32 folder = decoded->FileToFolder[index];
	CSzFolder parsed = { 0 };
	int primary_found = 0;

	*encrypted = 0;
	*supported = 1;
	*method = 0;
	if (folder == (UInt32)-1) {
		return;
	}
	CSzData data = {
		.Data = decoded->db.CodersData +
			decoded->db.FoCodersOffsets[folder],
		.Size = decoded->db.FoCodersOffsets[(size_t)folder + 1] -
			decoded->db.FoCodersOffsets[folder],
	};

	if (SzGetNextFolderItem(&parsed, &data) != SZ_OK) {
		*supported = 0;
		return;
	}
	*method = parsed.Coders[parsed.UnpackStream].MethodID;
	for (unsigned i = 0; i < parsed.NumCoders; i++) {
		const UInt32 coder = parsed.Coders[i].MethodID;
		const struct stdk_coder_rule *rule = stdk_coder_rule(coder);

		if (!primary_found && !stdk_filter_method(coder)) {
			*method = coder;
			primary_found = 1;
		}
		if (coder == 0x06f10701) {
			*encrypted = 1;
			*supported = 0;
		}
		if (rule == NULL || !rule->supported) {
			*supported = 0;
		}
	}
}

struct stdk_utf16_cursor {
	const UInt16 *source;
	size_t count;
	size_t at;
};

static int stdk_utf16_next(struct stdk_utf16_cursor *cursor, UInt32 *code)
{
	if (cursor->at >= cursor->count) {
		return 0;
	}
	*code = cursor->source[cursor->at++];
	if (*code >= 0xd800 && *code <= 0xdbff) {
		if (cursor->at >= cursor->count) {
			return 0;
		}
		UInt32 low = cursor->source[cursor->at++];

		if (low < 0xdc00 || low > 0xdfff) {
			return 0;
		}
		*code = 0x10000U + ((*code - 0xd800U) << 10U) + (low - 0xdc00U);
	} else if (*code >= 0xdc00 && *code <= 0xdfff) {
		return 0;
	}
	return 1;
}

static size_t stdk_utf8_emit(UInt32 code, char *dest)
{
	if (code < 0x80) {
		if (dest != NULL) {
			dest[0] = (char)code;
		}
		return 1;
	}
	if (code < 0x800) {
		if (dest != NULL) {
			dest[0] = (char)(0xc0U | (code >> 6U));
			dest[1] = (char)(0x80U | (code & 0x3fU));
		}
		return 2;
	}
	if (code < 0x10000) {
		if (dest != NULL) {
			dest[0] = (char)(0xe0U | (code >> 12U));
			dest[1] = (char)(0x80U | ((code >> 6U) & 0x3fU));
			dest[2] = (char)(0x80U | (code & 0x3fU));
		}
		return 3;
	}
	if (dest != NULL) {
		dest[0] = (char)(0xf0U | (code >> 18U));
		dest[1] = (char)(0x80U | ((code >> 12U) & 0x3fU));
		dest[2] = (char)(0x80U | ((code >> 6U) & 0x3fU));
		dest[3] = (char)(0x80U | (code & 0x3fU));
	}
	return 4;
}

static size_t stdk_utf16_to_utf8(const UInt16 *source, size_t count, char *dest,
				 size_t capacity)
{
	struct stdk_utf16_cursor cursor = { source, count, 0 };
	size_t needed = 0;
	UInt32 code = 0;

	while (stdk_utf16_next(&cursor, &code)) {
		needed += stdk_utf8_emit(code, NULL);
	}
	if (dest == NULL || capacity < needed) {
		return needed;
	}
	cursor.at = 0;
	needed = 0;
	while (stdk_utf16_next(&cursor, &code)) {
		needed += stdk_utf8_emit(code, dest + needed);
	}
	return needed;
}

Stdk7zArchive *Stdk7zOpen(const void *data, size_t size, int *error_code)
{
	*error_code = STDK7Z_FAIL;
	if (data == NULL && size != 0) {
		return NULL;
	}
	Stdk7zArchive *archive = (Stdk7zArchive *)calloc(1, sizeof(*archive));

	if (archive == NULL) {
		*error_code = STDK7Z_MEMORY;
		return NULL;
	}
	archive->stream.data = (const Byte *)data;
	archive->stream.size = size;
	archive->stream.pos = 0;
	archive->stream.vt.Look = stdk_look;
	archive->stream.vt.Skip = stdk_skip;
	archive->stream.vt.Read = stdk_read;
	archive->stream.vt.Seek = stdk_seek;
	SzArEx_Init(&archive->decoded);
	SRes result = SzArEx_Open(&archive->decoded, &archive->stream.vt,
				  &stdk_allocator, &stdk_allocator);

	if (result != SZ_OK) {
		free(archive);
		*error_code = stdk_map_result(result);
		return NULL;
	}
	*error_code = STDK7Z_OK;
	return archive;
}

void Stdk7zClose(Stdk7zArchive *archive)
{
	if (archive == NULL) {
		return;
	}
	SzArEx_Free(&archive->decoded, &stdk_allocator);
	stdk_free(&stdk_allocator, archive->out_buffer);
	free(archive);
}

unsigned int Stdk7zNumFiles(const Stdk7zArchive *archive)
{
	return archive == NULL ? 0 : (unsigned int)archive->decoded.NumFiles;
}

int Stdk7zEntry(const Stdk7zArchive *archive, unsigned int index,
		Stdk7zFileInfo *info, char *name, size_t capacity,
		size_t *name_length)
{
	if (name_length != NULL) {
		*name_length = 0;
	}
	if (archive == NULL || info == NULL) {
		return STDK7Z_FAIL;
	}
	const CSzArEx *decoded = &archive->decoded;

	if (index >= decoded->NumFiles) {
		return STDK7Z_DATA;
	}
	memset(info, 0, sizeof(*info));
	// NOLINTNEXTLINE(bugprone-signed-bitwise)
	info->is_directory = SzArEx_IsDir(decoded, index) ? 1 : 0;
	info->size = SzArEx_GetFileSize(decoded, index);
	// NOLINTNEXTLINE(bugprone-signed-bitwise)
	if (SzBitWithVals_Check(&decoded->CRCs, index)) {
		info->crc_defined = 1;
		info->crc = decoded->CRCs.Vals[index];
	}
	// NOLINTNEXTLINE(bugprone-signed-bitwise)
	if (SzBitWithVals_Check(&decoded->Attribs, index)) {
		info->attributes_defined = 1;
		info->attributes = decoded->Attribs.Vals[index];
	}
	// NOLINTNEXTLINE(bugprone-signed-bitwise)
	if (SzBitWithVals_Check(&decoded->MTime, index)) {
		const CNtfsFileTime stamp = decoded->MTime.Vals[index];
		const UInt64 ticks = ((UInt64)stamp.High << 32U) |
				     (UInt64)stamp.Low;
		const UInt64 seconds = ticks / STDK_7Z_TICKS_PER_SECOND;

		if (seconds >= STDK_7Z_UNIX_EPOCH_SECONDS) {
			info->mtime_defined = 1;
			info->mtime = seconds - STDK_7Z_UNIX_EPOCH_SECONDS;
		}
	}
	stdk_folder_state(decoded, index, &info->encrypted, &info->supported,
			  &info->method);
	if (name == NULL && name_length == NULL) {
		return STDK7Z_OK;
	}
	size_t count = SzArEx_GetFileNameUtf16(decoded, index, NULL);

	if (count == 0) {
		return STDK7Z_OK;
	}
	if (count > SIZE_MAX / sizeof(UInt16)) {
		return STDK7Z_MEMORY;
	}
	UInt16 *utf16 = stdk_alloc(&stdk_allocator, count * sizeof(UInt16));

	if (utf16 == NULL) {
		return STDK7Z_MEMORY;
	}
	SzArEx_GetFileNameUtf16(decoded, index, utf16);
	size_t needed = stdk_utf16_to_utf8(utf16, count - 1, name, capacity);

	stdk_free(&stdk_allocator, utf16);
	if (name_length != NULL) {
		*name_length = needed;
	}
	return STDK7Z_OK;
}

int Stdk7zExtract(Stdk7zArchive *archive, unsigned int index, void *dest,
		  size_t capacity, size_t *processed)
{
	if (archive == NULL || dest == NULL || processed == NULL) {
		return STDK7Z_FAIL;
	}
	*processed = 0;
	if (index >= archive->decoded.NumFiles) {
		return STDK7Z_DATA;
	}
	size_t offset = 0;
	size_t produced = 0;
	SRes result =
		SzArEx_Extract(&archive->decoded, &archive->stream.vt, index,
			       &archive->block_index, &archive->out_buffer,
			       &archive->out_buffer_size, &offset, &produced,
			       &stdk_allocator, &stdk_allocator);

	if (result != SZ_OK) {
		return stdk_map_result(result);
	}
	if (offset > archive->out_buffer_size ||
	    produced > archive->out_buffer_size - offset) {
		return STDK7Z_DATA;
	}
	if (produced > capacity) {
		return STDK7Z_CAPACITY;
	}
	if (produced != 0) {
		memcpy(dest, archive->out_buffer + offset, produced);
	}
	*processed = produced;
	return STDK7Z_OK;
}

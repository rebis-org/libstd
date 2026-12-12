/* First-party bridge over the 7-Zip C SDK archive reader.
 *
 * The archive handle owns one memory look-in-stream, one CSzArEx, and one
 * solid-block cache; close releases them through the same allocator. The
 * vendor CRC entry point is supplied by the generated immutable-table
 * translation unit, so this closure keeps no mutable CRC state.
 */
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
	CSzArEx db;
	Stdk7zMemStream stream;
	UInt32 block_index;
	Byte *out_buffer;
	size_t out_buffer_size;
};

static void *stdk_alloc(ISzAllocPtr p, size_t size)
{
	(void)p;
	return malloc(size);
}

static void stdk_free(ISzAllocPtr p, void *address)
{
	(void)p;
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

	/* Look may only report up to the requested span; the caller copies
	 * exactly what it asked for before skipping. */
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
	UInt64 base;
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

/* The one coder table: the C SDK decodes every supported method and every
 * filter in the same folder. A folder that names any other method, encryption
 * included, is reported before output is consumed. */
struct stdk_coder_rule {
	UInt32 method;
	unsigned char supported;
	unsigned char filter;
};

static const struct stdk_coder_rule stdk_coder_rules[] = {
	{ 0x00, 1, 0 }, /* Copy */
	{ 0x21, 1, 0 }, /* LZMA2 */
	{ 0x030101, 1, 0 }, /* LZMA */
	{ 0x030401, 1, 0 }, /* PPMd */
	{ 0x03, 1, 1 }, /* Delta */
	{ 0x04, 0, 1 }, /* BCJ x86 */
	{ 0x05, 0, 1 }, /* BCJ PPC */
	{ 0x06, 0, 1 }, /* BCJ IA64 */
	{ 0x07, 0, 1 }, /* BCJ ARM */
	{ 0x08, 0, 1 }, /* BCJ ARMT */
	{ 0x09, 0, 1 }, /* BCJ SPARC */
	{ 0x0a, 1, 1 }, /* BCJ ARM64 */
	{ 0x0b, 1, 1 }, /* BCJ RISCV */
	{ 0x03030103, 1, 1 }, /* 7z BCJ x86 */
	{ 0x03030205, 1, 1 }, /* 7z BCJ PPC */
	{ 0x03030401, 1, 1 }, /* 7z BCJ IA64 */
	{ 0x03030501, 1, 1 }, /* 7z BCJ ARM */
	{ 0x03030701, 1, 1 }, /* 7z BCJ ARMT */
	{ 0x03030805, 1, 1 }, /* 7z BCJ SPARC */
	{ 0x0303011b, 1, 1 }, /* 7z BCJ2 */
};

static const struct stdk_coder_rule *stdk_coder_rule(UInt32 method)
{
	size_t index;

	for (index = 0;
	     index < sizeof(stdk_coder_rules) / sizeof(stdk_coder_rules[0]);
	     ++index) {
		if (stdk_coder_rules[index].method == method) {
			return &stdk_coder_rules[index];
		}
	}
	return NULL;
}

/* A filter coder consumes the primary coder's output. The folder's unpack
 * stream is the last coder in that chain, so the reported method is the first
 * non-filter coder: the reader names the compression method, not the filter. */
static int stdk_filter_method(UInt32 method)
{
	const struct stdk_coder_rule *rule = stdk_coder_rule(method);

	return rule != NULL && rule->filter != 0;
}

static void stdk_folder_state(const CSzArEx *db, UInt32 index, int *encrypted,
			      int *supported, UInt32 *method)
{
	const UInt32 folder = db->FileToFolder[index];
	CSzFolder parsed;
	CSzData data;
	int primary_found = 0;

	*encrypted = 0;
	*supported = 1;
	*method = 0;
	if (folder == (UInt32)-1) {
		return;
	}
	data.Data = db->db.CodersData + db->db.FoCodersOffsets[folder];
	data.Size = db->db.FoCodersOffsets[(size_t)folder + 1] -
		    db->db.FoCodersOffsets[folder];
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
		/* 7z AES-256 + SHA-256 is the encryption coder this closure lacks. */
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

/* One UTF-16 unit or surrogate pair from the name, without its terminator.
 * An unpaired surrogate ends the projection, matching the reference's
 * tolerant conversion. The measuring and writing passes share this iterator,
 * so they can never disagree about where the name ends. */
static int stdk_utf16_next(struct stdk_utf16_cursor *cursor, UInt32 *code)
{
	if (cursor->at >= cursor->count) {
		return 0;
	}
	*code = cursor->source[cursor->at++];
	if (*code >= 0xd800 && *code <= 0xdbff) {
		UInt32 low;

		if (cursor->at >= cursor->count) {
			return 0;
		}
		low = cursor->source[cursor->at++];
		if (low < 0xdc00 || low > 0xdfff) {
			return 0;
		}
		*code = 0x10000 + ((*code - 0xd800) << 10) + (low - 0xdc00);
	} else if (*code >= 0xdc00 && *code <= 0xdfff) {
		return 0;
	}
	return 1;
}

/* Writes when dest is non-null and always reports the byte count, so the
 * measuring pass is the same conversion with a null destination. */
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
			dest[0] = (char)(0xc0 | (code >> 6));
			dest[1] = (char)(0x80 | (code & 0x3f));
		}
		return 2;
	}
	if (code < 0x10000) {
		if (dest != NULL) {
			dest[0] = (char)(0xe0 | (code >> 12));
			dest[1] = (char)(0x80 | ((code >> 6) & 0x3f));
			dest[2] = (char)(0x80 | (code & 0x3f));
		}
		return 3;
	}
	if (dest != NULL) {
		dest[0] = (char)(0xf0 | (code >> 18));
		dest[1] = (char)(0x80 | ((code >> 12) & 0x3f));
		dest[2] = (char)(0x80 | ((code >> 6) & 0x3f));
		dest[3] = (char)(0x80 | (code & 0x3f));
	}
	return 4;
}

/* Measures first, then writes the whole name only when the destination covers
 * it. A short destination therefore stays byte-for-byte untouched. */
static size_t stdk_utf16_to_utf8(const UInt16 *source, size_t count, char *dest,
				 size_t capacity)
{
	struct stdk_utf16_cursor cursor = { source, count, 0 };
	size_t needed = 0;
	UInt32 code;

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
	Stdk7zArchive *archive;
	SRes result;
	*error_code = STDK7Z_FAIL;
	archive = (Stdk7zArchive *)calloc(1, sizeof(*archive));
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
	SzArEx_Init(&archive->db);
	result = SzArEx_Open(&archive->db, &archive->stream.vt, &stdk_allocator,
			     &stdk_allocator);
	if (result != SZ_OK) {
		/* SzArEx_Open frees the partially built database itself. */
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
	SzArEx_Free(&archive->db, &stdk_allocator);
	stdk_free(&stdk_allocator, archive->out_buffer);
	free(archive);
}

unsigned int Stdk7zNumFiles(const Stdk7zArchive *archive)
{
	return archive == NULL ? 0 : (unsigned int)archive->db.NumFiles;
}

int Stdk7zEntry(const Stdk7zArchive *archive, unsigned int index,
		Stdk7zFileInfo *info, char *name, size_t capacity,
		size_t *name_length)
{
	const CSzArEx *db;
	size_t count;
	size_t needed;
	UInt16 *utf16;

	if (name_length != NULL) {
		*name_length = 0;
	}
	if (archive == NULL || info == NULL) {
		return STDK7Z_FAIL;
	}
	db = &archive->db;
	if (index >= db->NumFiles) {
		return STDK7Z_DATA;
	}
	memset(info, 0, sizeof(*info));
	info->is_directory = SzArEx_IsDir(db, index) ? 1 : 0;
	info->size = SzArEx_GetFileSize(db, index);
	if (SzBitWithVals_Check(&db->CRCs, index)) {
		info->crc_defined = 1;
		info->crc = db->CRCs.Vals[index];
	}
	if (SzBitWithVals_Check(&db->Attribs, index)) {
		info->attributes_defined = 1;
		info->attributes = db->Attribs.Vals[index];
	}
	if (SzBitWithVals_Check(&db->MTime, index)) {
		const CNtfsFileTime stamp = db->MTime.Vals[index];
		const UInt64 ticks = ((UInt64)stamp.High << 32) | stamp.Low;
		const UInt64 seconds = ticks / STDK_7Z_TICKS_PER_SECOND;

		if (seconds >= STDK_7Z_UNIX_EPOCH_SECONDS) {
			info->mtime_defined = 1;
			info->mtime = seconds - STDK_7Z_UNIX_EPOCH_SECONDS;
		}
	}
	stdk_folder_state(db, index, &info->encrypted, &info->supported,
			  &info->method);
	if (name == NULL && name_length == NULL) {
		return STDK7Z_OK;
	}
	count = SzArEx_GetFileNameUtf16(db, index, NULL);
	if (count == 0) {
		return STDK7Z_OK;
	}
	/* The vendor returns a UTF-16 unit count that includes the
	 * terminator; the count is bounded by the archive's own name table,
	 * but the multiply still gets the CERT INT30-C guard. */
	if (count > SIZE_MAX / sizeof(*utf16)) {
		return STDK7Z_MEMORY;
	}
	utf16 = stdk_alloc(&stdk_allocator, count * sizeof(*utf16));
	if (utf16 == NULL) {
		return STDK7Z_MEMORY;
	}
	SzArEx_GetFileNameUtf16(db, index, utf16);
	needed = stdk_utf16_to_utf8(utf16, count - 1, name, capacity);
	stdk_free(&stdk_allocator, utf16);
	if (name_length != NULL) {
		*name_length = needed;
	}
	return STDK7Z_OK;
}

int Stdk7zExtract(Stdk7zArchive *archive, unsigned int index, void *dest,
		  size_t capacity, size_t *processed)
{
	SRes result;
	size_t offset = 0;
	size_t produced = 0;
	if (archive == NULL || dest == NULL || processed == NULL) {
		return STDK7Z_FAIL;
	}
	*processed = 0;
	if (index >= archive->db.NumFiles) {
		return STDK7Z_DATA;
	}
	result = SzArEx_Extract(&archive->db, &archive->stream.vt, index,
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

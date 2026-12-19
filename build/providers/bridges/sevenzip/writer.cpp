#include "sevenzip/map.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <new>

#include "Common/MyInitGuid.h"

#ifdef _WIN32
DEFINE_GUID(IID_IUnknown, 0x00000000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00,
	    0x00, 0x00, 0x00, 0x46);
#endif

#include "7zip/Archive/IArchive.h"
#include "7zip/Common/StreamObjects.h"
#include "7zip/IStream.h"
#include "7zip/PropID.h"
#include "Common/MyCom.h"
#include "Common/MyWindows.h"
#include "Common/UTFConvert.h"
#include "Windows/PropVariant.h"

#include "7zip/Archive/7z/7zHandler.h"

#include "stdk_sevenzip_writer.h"

namespace
{

const unsigned kAlgorithmDefault = 0xFFFFFFFFu;

const size_t kMaxProperties = 6;

struct Entry {
	UString name;
	const Byte *data;
	size_t size;
	bool is_dir;
};

struct Sink {
	enum class Failure : unsigned char {
		none,
		capacity,
		memory
	};

	Byte *data;
	size_t capacity;
	size_t length;
	bool grow;
	Failure failure;

	static Sink bounded(void *buffer, size_t size)
	{
		return Sink{ static_cast<Byte *>(buffer), size, 0, false,
			     Failure::none };
	}

	static Sink growing(Byte *buffer, size_t size)
	{
		return Sink{ buffer, size, 0, true, Failure::none };
	}

	bool reserve(UInt64 needed)
	{
		if (needed <= static_cast<UInt64>(capacity)) {
			return true;
		}
		if (!grow) {
			failure = Failure::capacity;
			return false;
		}
		if (needed > static_cast<UInt64>(SIZE_MAX)) {
			failure = Failure::memory;
			return false;
		}
		size_t grown = capacity == 0 ? 64 * 1024 : capacity;
		while (grown < static_cast<size_t>(needed)) {
			if (grown > SIZE_MAX / 2) {
				failure = Failure::memory;
				return false;
			}
			grown *= 2;
		}
		Byte *larger = static_cast<Byte *>(realloc(data, grown));
		if (larger == NULL) {
			failure = Failure::memory;
			return false;
		}
		data = larger;
		capacity = grown;
		return true;
	}
};

struct CodecName {
	unsigned id;
	const wchar_t *name;
};

const CodecName kMethods[] = {
	{ STDK7Z_WRITER_METHOD_COPY, L"Copy" },
	{ STDK7Z_WRITER_METHOD_LZMA2, L"LZMA2" },
	{ STDK7Z_WRITER_METHOD_LZMA, L"LZMA" },
	{ STDK7Z_WRITER_METHOD_PPMD, L"PPMd" },
};

const CodecName kFilters[] = {
	{ STDK7Z_WRITER_FILTER_DELTA, L"Delta" },
	{ STDK7Z_WRITER_FILTER_X86, L"BCJ" },
	{ STDK7Z_WRITER_FILTER_PPC, L"PPC" },
	{ STDK7Z_WRITER_FILTER_IA64, L"IA64" },
	{ STDK7Z_WRITER_FILTER_ARM, L"ARM" },
	{ STDK7Z_WRITER_FILTER_ARMT, L"ARMT" },
	{ STDK7Z_WRITER_FILTER_SPARC, L"SPARC" },
	{ STDK7Z_WRITER_FILTER_ARM64, L"ARM64" },
	{ STDK7Z_WRITER_FILTER_RISCV, L"RISCV" },
};

template <size_t N>
const wchar_t *codecName(const CodecName (&table)[N], unsigned id)
{
	for (const CodecName &codec : table) {
		if (codec.id == id) {
			return codec.name;
		}
	}
	return NULL;
}

template <typename F> HRESULT guardedCom(F &&body) noexcept
{
	try {
		return body();
	} catch (const std::bad_alloc &) {
		return E_OUTOFMEMORY;
	} catch (...) {
		return E_FAIL;
	}
}

}

struct Stdk7zWriter {
	CObjectVector<Entry> entries;
	Stdk7zWriterOptions options;
	const wchar_t *method_name;
	const wchar_t *filter_name;
	Byte *measure_data;
	size_t measure_capacity;
	size_t measured_length;
	bool measured;
	bool abort;
};

namespace
{

class CWriterStream Z7_final : public IOutStream, public CMyUnknownImp {
	// NOLINTBEGIN
	Z7_COM_QI_BEGIN
	Z7_COM_QI_ENTRY_UNKNOWN(ISequentialOutStream)
	Z7_COM_QI_ENTRY(ISequentialOutStream)
	Z7_COM_QI_ENTRY(IOutStream)
	Z7_COM_QI_END
	Z7_COM_ADDREF_RELEASE
	// NOLINTEND
	Sink *sink_;
	UInt64 position_;

    public:
	CWriterStream(Sink *sink)
		: sink_(sink)
		, position_(0)
	{
	}

	Z7_COM7F_IMF(Write(const void *data, UInt32 size,
			   UInt32 *processedSize))
	Z7_override
	{
		if (processedSize != NULL) {
			*processedSize = 0;
		}
		if (size == 0) {
			return S_OK;
		}
		if (position_ > UINT64_MAX - size) {
			sink_->failure = Sink::Failure::memory;
			return E_OUTOFMEMORY;
		}
		const UInt64 end = position_ + size;
		if (!sink_->reserve(end)) {
			return E_OUTOFMEMORY;
		}
		if (data != NULL) {
			memcpy(sink_->data + static_cast<size_t>(position_),
			       data, size);
		}
		position_ = end;
		if (position_ > sink_->length) {
			sink_->length = static_cast<size_t>(position_);
		}
		if (processedSize != NULL) {
			*processedSize = size;
		}
		return S_OK;
	}

	Z7_COM7F_IMF(Seek(Int64 offset, UInt32 seekOrigin, UInt64 *newPosition))
	Z7_override
	{
		UInt64 base;
		switch (seekOrigin) {
		case STREAM_SEEK_SET:
			base = 0;
			break;
		case STREAM_SEEK_CUR:
			base = position_;
			break;
		case STREAM_SEEK_END:
			base = sink_->length;
			break;
		default:
			return E_INVALIDARG;
		}
		UInt64 target;
		if (offset < 0) {
			const UInt64 back =
				static_cast<UInt64>(-(offset + 1)) + 1;
			if (back > base) {
				return E_INVALIDARG;
			}
			target = base - back;
		} else {
			const UInt64 forward = static_cast<UInt64>(offset);
			if (forward > UINT64_MAX - base) {
				return E_INVALIDARG;
			}
			target = base + forward;
		}
		position_ = target;
		if (newPosition != NULL) {
			*newPosition = position_;
		}
		return S_OK;
	}

	Z7_COM7F_IMF(SetSize(UInt64 newSize)) Z7_override
	{
		if (!sink_->grow) {
			return E_NOTIMPL;
		}
		if (!sink_->reserve(newSize)) {
			return E_OUTOFMEMORY;
		}
		sink_->length = static_cast<size_t>(newSize);
		return S_OK;
	}
};

class CWriterInStream Z7_final : public ISequentialInStream,
				 public CMyUnknownImp {
	// NOLINTBEGIN
	Z7_COM_QI_BEGIN
	Z7_COM_QI_ENTRY_UNKNOWN(ISequentialInStream)
	Z7_COM_QI_ENTRY(ISequentialInStream)
	Z7_COM_QI_END
	Z7_COM_ADDREF_RELEASE
	// NOLINTEND
	const Byte *data_;
	size_t size_;
	size_t position_;

    public:
	CWriterInStream(const Byte *data, size_t size)
		: data_(data)
		, size_(size)
		, position_(0)
	{
	}

	Z7_COM7F_IMF(Read(void *data, UInt32 size, UInt32 *processedSize))
	Z7_override
	{
		if (processedSize != NULL) {
			*processedSize = 0;
		}
		if (size == 0 || position_ >= size_) {
			return S_OK;
		}
		const size_t available = size_ - position_;
		const UInt32 count = static_cast<UInt32>(
			available < size ? available : size);
		if (count != 0) {
			memcpy(data, data_ + position_, count);
		}
		position_ += count;
		if (processedSize != NULL) {
			*processedSize = count;
		}
		return S_OK;
	}
};

class CWriterCallback Z7_final : public IArchiveUpdateCallback,
				 public CMyUnknownImp {
	// NOLINTBEGIN
	Z7_COM_QI_BEGIN
	Z7_COM_QI_ENTRY_UNKNOWN(IArchiveUpdateCallback)
	Z7_COM_QI_ENTRY(IArchiveUpdateCallback)
	Z7_COM_QI_ENTRY(IProgress)
	Z7_COM_QI_END
	Z7_COM_ADDREF_RELEASE
	// NOLINTEND
	const Stdk7zWriter *writer_;
	bool operation_failed_;

    public:
	CWriterCallback(const Stdk7zWriter *writer)
		: writer_(writer)
		, operation_failed_(false)
	{
	}

	bool OperationFailed() const
	{
		return operation_failed_;
	}

	Z7_COM7F_IMF(GetUpdateItemInfo(UInt32, Int32 *newData, Int32 *newProps,
				       UInt32 *indexInArchive))
	Z7_override
	{
		*newData = 1;
		*newProps = 1;
		*indexInArchive = static_cast<UInt32>(static_cast<Int32>(-1));
		return S_OK;
	}

	Z7_COM7F_IMF(GetProperty(UInt32 index, PROPID propID,
				 PROPVARIANT *value))
	Z7_override
	{
		return guardedCom([&]() -> HRESULT {
			if (value == NULL || index >= writer_->entries.Size()) {
				return E_INVALIDARG;
			}
			const Entry &entry = writer_->entries[index];
			NWindows::NCOM::CPropVariant prop;
			switch (propID) {
			case kpidPath:
				prop = entry.name;
				break;
			case kpidIsDir:
				prop = entry.is_dir;
				break;
			case kpidSize:
				prop = static_cast<UInt64>(entry.size);
				break;
			case kpidAttrib:
				prop = static_cast<UInt32>(entry.is_dir ? 0x10 :
									  0);
				break;
			default:
				break;
			}
			return prop.Detach(value);
		});
	}

	Z7_COM7F_IMF(GetStream(UInt32 index, ISequentialInStream **inStream))
	Z7_override
	{
		return guardedCom([&]() -> HRESULT {
			if (inStream == NULL) {
				return E_INVALIDARG;
			}
			*inStream = NULL;
			if (index >= writer_->entries.Size()) {
				return E_INVALIDARG;
			}
			const Entry &entry = writer_->entries[index];
			const bool empty = entry.is_dir || entry.size == 0;
			CWriterInStream *stream =
				new CWriterInStream(empty ? NULL : entry.data,
						    empty ? 0 : entry.size);
			CMyComPtr<ISequentialInStream> ref(stream);
			*inStream = ref.Detach();
			return S_OK;
		});
	}

	Z7_COM7F_IMF(SetOperationResult(Int32 operationResult))
	Z7_override
	{
		if (operationResult !=
		    NArchive::NExtract::NOperationResult::kOK) {
			operation_failed_ = true;
		}
		return S_OK;
	}

	Z7_COM7F_IMF(SetTotal(UInt64)) Z7_override
	{
		return writer_->abort ? E_ABORT : S_OK;
	}

	Z7_COM7F_IMF(SetCompleted(const UInt64 *)) Z7_override
	{
		return writer_->abort ? E_ABORT : S_OK;
	}
};

HRESULT setArchiveProperties(IOutArchive *archive, const Stdk7zWriter *writer)
{
	CMyComPtr<ISetProperties> set_properties;
	if (archive->QueryInterface(IID_ISetProperties,
				    (void **)&set_properties) != S_OK) {
		return E_FAIL;
	}
	NWindows::NCOM::CPropVariant values[kMaxProperties];
	const wchar_t *names[kMaxProperties];
	size_t count = 0;
	const auto put = [&](const wchar_t *name, const auto &value) {
		if (count < kMaxProperties) {
			names[count] = name;
			values[count] = value;
		}
		++count;
	};
	put(L"0", writer->method_name);
	if (writer->options.level != 0) {
		put(L"x", static_cast<UInt32>(writer->options.level));
	}
	if (writer->options.algorithm != kAlgorithmDefault) {
		put(L"a", static_cast<UInt32>(writer->options.algorithm));
	}
	if (writer->options.block_size != 0) {
		put(L"0cc", static_cast<UInt32>(writer->options.block_size));
	}
	if (writer->options.filter != STDK7Z_WRITER_FILTER_NONE) {
		put(L"f", writer->filter_name);
	}
	if (writer->options.compress_header == 0) {
		put(L"hc", false);
	}
	if (count > kMaxProperties) {
		return E_FAIL;
	}
	return set_properties->SetProperties(
		names, static_cast<const PROPVARIANT *>(values),
		static_cast<UInt32>(count));
}

int runUpdate(Stdk7zWriter *writer, Sink *sink)
{
	sink->length = 0;
	sink->failure = Sink::Failure::none;
	try {
		CMyComPtr<IOutArchive> archive(new NArchive::N7z::CHandler);
		if (!archive) {
			return STDK7Z_WRITER_MEMORY;
		}
		const HRESULT properties =
			setArchiveProperties(archive, writer);
		if (properties != S_OK) {
			return properties == E_OUTOFMEMORY ?
				       STDK7Z_WRITER_MEMORY :
				       STDK7Z_WRITER_UNSUPPORTED;
		}
		CWriterStream *stream = new CWriterStream(sink);
		CMyComPtr<ISequentialOutStream> out_stream(stream);
		CWriterCallback *callback = new CWriterCallback(writer);
		CMyComPtr<IArchiveUpdateCallback> update_callback(callback);
		const HRESULT result = archive->UpdateItems(
			out_stream, writer->entries.Size(), update_callback);
		if (sink->failure == Sink::Failure::capacity) {
			return STDK7Z_WRITER_CAPACITY;
		}
		if (sink->failure == Sink::Failure::memory) {
			return STDK7Z_WRITER_MEMORY;
		}
		if (result == E_ABORT) {
			return STDK7Z_WRITER_ABORTED;
		}
		if (result != S_OK) {
			return result == E_OUTOFMEMORY ? STDK7Z_WRITER_MEMORY :
							 STDK7Z_WRITER_FAIL;
		}
		if (callback->OperationFailed()) {
			return STDK7Z_WRITER_DATA;
		}
		return STDK7Z_WRITER_OK;
	} catch (const std::bad_alloc &) {
		return STDK7Z_WRITER_MEMORY;
	} catch (...) {
		return STDK7Z_WRITER_FAIL;
	}
}

}

Stdk7zWriter *Stdk7zWriterCreate(const Stdk7zWriterOptions *options,
				 int *error_code)
{
	if (error_code == NULL) {
		return NULL;
	}
	*error_code = STDK7Z_WRITER_OK;
	if (options == NULL || options->level > 9 ||
	    (options->algorithm != kAlgorithmDefault &&
	     options->algorithm > 1)) {
		*error_code = STDK7Z_WRITER_UNSUPPORTED;
		return NULL;
	}
	const wchar_t *method = codecName(kMethods, options->method);
	if (method == NULL) {
		*error_code = STDK7Z_WRITER_UNSUPPORTED;
		return NULL;
	}
	const wchar_t *filter = NULL;
	if (options->filter != STDK7Z_WRITER_FILTER_NONE) {
		filter = codecName(kFilters, options->filter);
		if (filter == NULL ||
		    options->method == STDK7Z_WRITER_METHOD_COPY) {
			*error_code = STDK7Z_WRITER_UNSUPPORTED;
			return NULL;
		}
	}
	try {
		Stdk7zWriter *writer = new Stdk7zWriter;
		writer->options = *options;
		writer->method_name = method;
		writer->filter_name = filter;
		writer->measure_data = NULL;
		writer->measure_capacity = 0;
		writer->measured_length = 0;
		writer->measured = false;
		writer->abort = false;
		return writer;
	} catch (const std::bad_alloc &) {
		*error_code = STDK7Z_WRITER_MEMORY;
		return NULL;
	} catch (...) {
		*error_code = STDK7Z_WRITER_FAIL;
		return NULL;
	}
}

void Stdk7zWriterDestroy(Stdk7zWriter *writer)
{
	if (writer == NULL) {
		return;
	}
	free(writer->measure_data);
	delete writer;
}

int Stdk7zWriterAdd(Stdk7zWriter *writer, const Stdk7zWriterEntry *entry)
{
	if (writer == NULL || entry == NULL || entry->name == NULL ||
	    entry->name_length == 0 ||
	    (entry->size != 0 && entry->data == NULL)) {
		return STDK7Z_WRITER_UNSUPPORTED;
	}
	writer->measured = false;
	try {
		UString name;
		if (!Convert_UTF8_Buf_To_Unicode(entry->name,
						 entry->name_length, name) ||
		    name.IsEmpty()) {
			return STDK7Z_WRITER_DATA;
		}
		Entry &stored = writer->entries.AddNew();
		stored.name = name;
		stored.data = static_cast<const Byte *>(entry->data);
		stored.size = entry->size;
		stored.is_dir = entry->is_directory != 0;
		return STDK7Z_WRITER_OK;
	} catch (const std::bad_alloc &) {
		return STDK7Z_WRITER_MEMORY;
	} catch (...) {
		return STDK7Z_WRITER_FAIL;
	}
}

size_t Stdk7zWriterRequiredSize(Stdk7zWriter *writer, int *error_code)
{
	if (error_code != NULL) {
		*error_code = STDK7Z_WRITER_OK;
	}
	if (writer == NULL || error_code == NULL) {
		if (error_code != NULL) {
			*error_code = STDK7Z_WRITER_FAIL;
		}
		return 0;
	}
	Sink sink =
		Sink::growing(writer->measure_data, writer->measure_capacity);
	const int result = runUpdate(writer, &sink);
	writer->measure_data = sink.data;
	writer->measure_capacity = sink.capacity;
	if (result != STDK7Z_WRITER_OK) {
		writer->measured = false;
		*error_code = result;
		return 0;
	}
	writer->measured = true;
	writer->measured_length = sink.length;
	return sink.length;
}

size_t Stdk7zWriterEncode(Stdk7zWriter *writer, void *dest, size_t capacity,
			  int *error_code)
{
	if (error_code != NULL) {
		*error_code = STDK7Z_WRITER_OK;
	}
	if (writer == NULL || error_code == NULL) {
		if (error_code != NULL) {
			*error_code = STDK7Z_WRITER_FAIL;
		}
		return 0;
	}
	if (capacity != 0 && dest == NULL) {
		*error_code = STDK7Z_WRITER_UNSUPPORTED;
		return 0;
	}
	if (writer->measured && capacity < writer->measured_length) {
		*error_code = STDK7Z_WRITER_CAPACITY;
		return 0;
	}
	Sink sink = Sink::bounded(dest, capacity);
	const int result = runUpdate(writer, &sink);
	if (result != STDK7Z_WRITER_OK) {
		*error_code = result;
		return 0;
	}
	if (writer->measured && sink.length != writer->measured_length) {
		*error_code = STDK7Z_WRITER_DATA;
		return 0;
	}
	return sink.length;
}

void Stdk7zWriterAbort(Stdk7zWriter *writer)
{
	if (writer != NULL) {
		writer->abort = true;
	}
}

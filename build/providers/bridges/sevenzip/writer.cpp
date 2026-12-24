#include "sevenzip/map.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include <new>
#include <utility>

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

const unsigned kAlgorithmDefault = 0xFFFFFFFFU;

const size_t kMaxProperties = 6;

struct Entry {
	UString name;
	const Byte *data = nullptr;
	size_t size = 0;
	bool is_dir = false;
};

struct Sink {
	enum class Failure : unsigned char {
		kNone,
		kCapacity,
		kMemory,
	};

	Byte *data;
	size_t capacity;
	size_t length;
	bool grow;
	Failure failure;

	static Sink bounded(void *buffer, size_t size)
	{
		return Sink{
			static_cast<Byte *>(buffer),
			size,
			0,
			false,
			Failure::kNone,
		};
	}

	static Sink growing(Byte *buffer, size_t size)
	{
		return Sink{ buffer, size, 0, true, Failure::kNone };
	}

	bool reserve(UInt64 needed)
	{
		if (needed <= static_cast<UInt64>(capacity)) {
			return true;
		}
		if (!grow) {
			failure = Failure::kCapacity;
			return false;
		}
		if (needed > static_cast<UInt64>(SIZE_MAX)) {
			failure = Failure::kMemory;
			return false;
		}
		size_t grown = capacity == 0 ? static_cast<size_t>(64) * 1024 :
					       capacity;
		while (grown < static_cast<size_t>(needed)) {
			if (grown > SIZE_MAX / 2) {
				failure = Failure::kMemory;
				return false;
			}
			grown *= 2;
		}
		Byte *larger = static_cast<Byte *>(realloc(data, grown));
		if (larger == nullptr) {
			failure = Failure::kMemory;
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
const wchar_t *codec_name(const CodecName (&table)[N], unsigned codec_id)
{
	for (const CodecName &codec : table) {
		if (codec.id == codec_id) {
			return codec.name;
		}
	}
	return nullptr;
}

template <typename F> HRESULT guarded_com(F &&body) noexcept
{
	try {
		return std::forward<F>(body)();
	} catch (const std::bad_alloc &) {
		return E_OUTOFMEMORY;
	} catch (...) {
		return E_FAIL;
	}
}

}

struct Stdk7zWriter {
	CObjectVector<Entry> entries;
	Stdk7zWriterOptions options{};
	const wchar_t *method_name = nullptr;
	const wchar_t *filter_name = nullptr;
	Byte *measure_data = nullptr;
	size_t measure_capacity = 0;
	size_t measured_length = 0;
	bool measured = false;
	bool abort = false;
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
	Sink *sink;
	UInt64 position{ 0 };

    public:
	explicit CWriterStream(Sink *sink)
		: sink(sink)

	{
	}

	Z7_COM7F_IMF(Write(const void *data, UInt32 size,
			   UInt32 *processed_size))
	Z7_override
	{
		if (processed_size != nullptr) {
			*processed_size = 0;
		}
		if (size == 0) {
			return S_OK;
		}
		if (position > UINT64_MAX - size) {
			sink->failure = Sink::Failure::kMemory;
			return E_OUTOFMEMORY;
		}
		const UInt64 end = position + size;
		if (!sink->reserve(end)) {
			return E_OUTOFMEMORY;
		}
		if (data != nullptr) {
			memcpy(sink->data + static_cast<size_t>(position), data,
			       size);
		}
		position = end;
		if (position > sink->length) {
			sink->length = static_cast<size_t>(position);
		}
		if (processed_size != nullptr) {
			*processed_size = size;
		}
		return S_OK;
	}

	Z7_COM7F_IMF(Seek(Int64 offset, UInt32 seek_origin,
			  UInt64 *new_position))
	Z7_override
	{
		// NOLINTNEXTLINE(cppcoreguidelines-init-variables)
		UInt64 base;
		switch (seek_origin) {
		case STREAM_SEEK_SET:
			base = 0;
			break;
		case STREAM_SEEK_CUR:
			base = position;
			break;
		case STREAM_SEEK_END:
			base = sink->length;
			break;
		default:
			return E_INVALIDARG;
		}
		// NOLINTNEXTLINE(cppcoreguidelines-init-variables)
		UInt64 target;
		if (offset < 0) {
			const UInt64 back =
				static_cast<UInt64>(-(offset + 1)) + 1;
			if (back > base) {
				return E_INVALIDARG;
			}
			target = base - back;
		} else {
			const auto forward = static_cast<UInt64>(offset);
			if (forward > UINT64_MAX - base) {
				return E_INVALIDARG;
			}
			target = base + forward;
		}
		position = target;
		if (new_position != nullptr) {
			*new_position = position;
		}
		return S_OK;
	}

	Z7_COM7F_IMF(SetSize(UInt64 new_size)) Z7_override
	{
		if (!sink->grow) {
			return E_NOTIMPL;
		}
		if (!sink->reserve(new_size)) {
			return E_OUTOFMEMORY;
		}
		sink->length = static_cast<size_t>(new_size);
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
	const Byte *data;
	size_t size;
	size_t position{ 0 };

    public:
	CWriterInStream(const Byte *data, size_t size)
		: data(data)
		, size(size)

	{
	}

	Z7_COM7F_IMF(Read(void *data, UInt32 size, UInt32 *processed_size))
	Z7_override
	{
		if (processed_size != nullptr) {
			*processed_size = 0;
		}
		if (size == 0 || this->position >= this->size) {
			return S_OK;
		}
		const size_t available = this->size - this->position;
		const auto count = static_cast<UInt32>(
			available < size ? available : size);
		if (count != 0) {
			memcpy(data, this->data + this->position, count);
		}
		position += count;
		if (processed_size != nullptr) {
			*processed_size = count;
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
	const Stdk7zWriter *writer;
	bool failed{ false };

    public:
	explicit CWriterCallback(const Stdk7zWriter *writer)
		: writer(writer)

	{
	}

	[[nodiscard]] bool operation_failed() const
	{
		return failed;
	}

	Z7_COM7F_IMF(GetUpdateItemInfo(UInt32, Int32 *new_data,
				       Int32 *new_props,
				       UInt32 *index_in_archive))
	Z7_override
	{
		*new_data = 1;
		*new_props = 1;
		*index_in_archive = static_cast<UInt32>(static_cast<Int32>(-1));
		return S_OK;
	}

	Z7_COM7F_IMF(GetProperty(UInt32 index, PROPID prop_id,
				 PROPVARIANT *value))
	Z7_override
	{
		return guarded_com([&]() -> HRESULT {
			if (value == nullptr ||
			    index >= writer->entries.Size()) {
				return E_INVALIDARG;
			}
			const Entry &entry = writer->entries[index];
			NWindows::NCOM::CPropVariant prop;
			switch (prop_id) {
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

	Z7_COM7F_IMF(GetStream(UInt32 index, ISequentialInStream **in_stream))
	Z7_override
	{
		return guarded_com([&]() -> HRESULT {
			if (in_stream == nullptr) {
				return E_INVALIDARG;
			}
			*in_stream = nullptr;
			if (index >= writer->entries.Size()) {
				return E_INVALIDARG;
			}
			const Entry &entry = writer->entries[index];
			const bool empty = entry.is_dir || entry.size == 0;
			auto *stream = new (std::nothrow)
				CWriterInStream(empty ? nullptr : entry.data,
						empty ? 0 : entry.size);
			if (stream == nullptr) {
				return E_OUTOFMEMORY;
			}
			CMyComPtr<ISequentialInStream> ref(stream);
			*in_stream = ref.Detach();
			return S_OK;
		});
	}

	Z7_COM7F_IMF(SetOperationResult(Int32 operation_result))
	Z7_override
	{
		if (operation_result !=
		    NArchive::NExtract::NOperationResult::kOK) {
			failed = true;
		}
		return S_OK;
	}

	Z7_COM7F_IMF(SetTotal(UInt64)) Z7_override
	{
		return writer->abort ? E_ABORT : S_OK;
	}

	Z7_COM7F_IMF(SetCompleted(const UInt64 *)) Z7_override
	{
		return writer->abort ? E_ABORT : S_OK;
	}
};

HRESULT set_archive_properties(IOutArchive *archive, const Stdk7zWriter *writer)
{
	CMyComPtr<ISetProperties> set_properties;
	if (archive->QueryInterface(
		    IID_ISetProperties,
		    reinterpret_cast<void **>(&set_properties)) != S_OK) {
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

int run_update(Stdk7zWriter const *writer, Sink *sink)
{
	sink->length = 0;
	sink->failure = Sink::Failure::kNone;
	try {
		CMyComPtr<IOutArchive> const archive(
			new NArchive::N7z::CHandler);
		if (!archive) {
			return STDK7Z_WRITER_MEMORY;
		}
		const HRESULT properties =
			set_archive_properties(archive, writer);
		if (properties != S_OK) {
			return properties == E_OUTOFMEMORY ?
				       STDK7Z_WRITER_MEMORY :
				       STDK7Z_WRITER_UNSUPPORTED;
		}
		auto *stream = new CWriterStream(sink);
		CMyComPtr<ISequentialOutStream> const out_stream(stream);
		auto *callback = new CWriterCallback(writer);
		CMyComPtr<IArchiveUpdateCallback> const update_callback(
			callback);
		const HRESULT result = archive->UpdateItems(
			out_stream, writer->entries.Size(), update_callback);
		if (sink->failure == Sink::Failure::kCapacity) {
			return STDK7Z_WRITER_CAPACITY;
		}
		if (sink->failure == Sink::Failure::kMemory) {
			return STDK7Z_WRITER_MEMORY;
		}
		if (result == E_ABORT) {
			return STDK7Z_WRITER_ABORTED;
		}
		if (result != S_OK) {
			return result == E_OUTOFMEMORY ? STDK7Z_WRITER_MEMORY :
							 STDK7Z_WRITER_FAIL;
		}
		if (callback->operation_failed()) {
			return STDK7Z_WRITER_DATA;
		}
		return STDK7Z_WRITER_OK;
	} catch (const std::bad_alloc &) {
		return STDK7Z_WRITER_MEMORY;
	} catch (...) {
		return STDK7Z_WRITER_FAIL;
	}
	// NOLINTNEXTLINE(clang-analyzer-cplusplus.NewDeleteLeaks)
}

}

Stdk7zWriter *Stdk7zWriterCreate(const Stdk7zWriterOptions *options,
				 int *error_code)
{
	if (error_code == nullptr) {
		return nullptr;
	}
	*error_code = STDK7Z_WRITER_OK;
	if (options == nullptr || options->level > 9 ||
	    (options->algorithm != kAlgorithmDefault &&
	     options->algorithm > 1)) {
		*error_code = STDK7Z_WRITER_UNSUPPORTED;
		return nullptr;
	}
	const wchar_t *method = codec_name(kMethods, options->method);
	if (method == nullptr) {
		*error_code = STDK7Z_WRITER_UNSUPPORTED;
		return nullptr;
	}
	const wchar_t *filter = nullptr;
	if (options->filter != STDK7Z_WRITER_FILTER_NONE) {
		filter = codec_name(kFilters, options->filter);
		if (filter == nullptr ||
		    options->method == STDK7Z_WRITER_METHOD_COPY) {
			*error_code = STDK7Z_WRITER_UNSUPPORTED;
			return nullptr;
		}
	}
	try {
		auto *writer = new Stdk7zWriter;
		writer->options = *options;
		writer->method_name = method;
		writer->filter_name = filter;
		writer->measure_data = nullptr;
		writer->measure_capacity = 0;
		writer->measured_length = 0;
		writer->measured = false;
		writer->abort = false;
		return writer;
	} catch (const std::bad_alloc &) {
		*error_code = STDK7Z_WRITER_MEMORY;
		return nullptr;
	} catch (...) {
		*error_code = STDK7Z_WRITER_FAIL;
		return nullptr;
	}
}

// NOLINTNEXTLINE(misc-const-correctness)
void Stdk7zWriterDestroy(Stdk7zWriter *writer)
{
	if (writer == nullptr) {
		return;
	}
	free(writer->measure_data);
	delete writer;
}

int Stdk7zWriterAdd(Stdk7zWriter *writer, const Stdk7zWriterEntry *entry)
{
	if (writer == nullptr || entry == nullptr || entry->name == nullptr ||
	    entry->name_length == 0 ||
	    (entry->size != 0 && entry->data == nullptr)) {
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
	if (error_code != nullptr) {
		*error_code = STDK7Z_WRITER_OK;
	}
	if (writer == nullptr || error_code == nullptr) {
		if (error_code != nullptr) {
			*error_code = STDK7Z_WRITER_FAIL;
		}
		return 0;
	}
	Sink sink =
		Sink::growing(writer->measure_data, writer->measure_capacity);
	const int result = run_update(writer, &sink);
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

// NOLINTNEXTLINE(misc-const-correctness)
size_t Stdk7zWriterEncode(Stdk7zWriter *writer, void *dest, size_t capacity,
			  int *error_code)
{
	if (error_code != nullptr) {
		*error_code = STDK7Z_WRITER_OK;
	}
	if (writer == nullptr || error_code == nullptr) {
		if (error_code != nullptr) {
			*error_code = STDK7Z_WRITER_FAIL;
		}
		return 0;
	}
	if (capacity != 0 && dest == nullptr) {
		*error_code = STDK7Z_WRITER_UNSUPPORTED;
		return 0;
	}
	if (writer->measured && capacity < writer->measured_length) {
		*error_code = STDK7Z_WRITER_CAPACITY;
		return 0;
	}
	Sink sink = Sink::bounded(dest, capacity);
	const int result = run_update(writer, &sink);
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
	if (writer != nullptr) {
		writer->abort = true;
	}
}

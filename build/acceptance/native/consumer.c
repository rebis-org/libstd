#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <stdk.h>

#include "stdk_ids.h"

#define PROTOCOL_FAMILY	     0u
#define ZSTD_FAMILY	     4u
#define ZSTD_WINDOW_ORDINAL  1u
#define ZSTD_WINDOW	     (1u << 16)
#define COMMAND_ALL	     7u
#define PARAM_ATTR_SCALAR_IN 0x11u
#define CAPABILITY_IO	     0x0fu
#define SIZING_MEASURED	     2u
#define COMMIT_IRREVERSIBLE  0u
#define COMMIT_REVERTIBLE    1u

#define WORKSPACE_BYTES (4u << 20)
#define ENCODED_BYTES	(64u * 1024)
#define DECODED_BYTES	(64u * 1024)
#define SINK_SENTINEL	0xa5u

static const stdk_id id_read = { STDK_TEST_ID_READ_LOW,
				 STDK_TEST_ID_READ_HIGH };
static const stdk_id id_write = { STDK_TEST_ID_WRITE_LOW,
				  STDK_TEST_ID_WRITE_HIGH };
static const stdk_id id_source = { STDK_TEST_ID_SOURCE_LOW,
				   STDK_TEST_ID_SOURCE_HIGH };
static const stdk_id id_sink = { STDK_TEST_ID_SINK_LOW,
				 STDK_TEST_ID_SINK_HIGH };
static const stdk_id id_parameter = { STDK_TEST_ID_PARAMETER_LOW,
				      STDK_TEST_ID_PARAMETER_HIGH };
static const stdk_id id_profile = { STDK_TEST_ID_PROFILE_LOW,
				    STDK_TEST_ID_PROFILE_HIGH };
static const stdk_id id_gzip = { STDK_TEST_ID_GZIP_LOW,
				 STDK_TEST_ID_GZIP_HIGH };
static const stdk_id id_zstd = { STDK_TEST_ID_ZSTD_LOW,
				 STDK_TEST_ID_ZSTD_HIGH };

static const char payload[] = "native consumer envelope";
#define PAYLOAD_LEN (sizeof(payload) - 1u)

static uint8_t workspace[WORKSPACE_BYTES];
static uint8_t encoded[ENCODED_BYTES];
static uint8_t decoded[DECODED_BYTES];

static void fail(const char *message, unsigned long long value)
{
	fprintf(stderr, "c consumer: %s (%llu)\n", message, value);
	exit(1);
}

static uint64_t parameter_selector(unsigned family, unsigned ordinal)
{
	return (((uint64_t)family) << 48) | (((uint64_t)ordinal) << 16) |
	       (((uint64_t)PARAM_ATTR_SCALAR_IN) << 8) | (uint64_t)COMMAND_ALL;
}

static uint64_t selector(unsigned ordinal)
{
	return parameter_selector(PROTOCOL_FAMILY, ordinal);
}

static void node_init(stdk_node *node)
{
	memset(node, 0, sizeof(*node));
	node->structure_size = STDK_SIZEOF_NODE;
}

static void scalar_node(stdk_node *node, stdk_id id, uint64_t low,
			uint64_t high)
{
	node_init(node);
	node->id = id;
	node->value_low = low;
	node->value_high = high;
}

static void parameter_node(stdk_node *node, unsigned ordinal, uint64_t value)
{
	scalar_node(node, id_parameter, value, selector(ordinal));
}

static void zstd_window_node(stdk_node *node, uint64_t window)
{
	scalar_node(node, id_parameter, window,
		    parameter_selector(ZSTD_FAMILY, ZSTD_WINDOW_ORDINAL));
}

static int id_equal(stdk_id left, stdk_id right)
{
	return left.low == right.low && left.high == right.high;
}

static void source_node(stdk_node *node, const void *bytes, size_t length)
{
	node_init(node);
	node->id = id_source;
	node->bytes = (uint8_t *)(uintptr_t)bytes;
	node->byte_capacity = (uint64_t)length;
	node->byte_length = (uint64_t)length;
}

static void sink_node(stdk_node *node, void *bytes, size_t capacity)
{
	node_init(node);
	node->id = id_sink;
	node->bytes = (uint8_t *)bytes;
	node->byte_capacity = (uint64_t)capacity;
}

static void link_nodes(stdk_node *nodes, size_t count)
{
	size_t index = 0;
	for (index = 0; index + 1 < count; index++) {
		nodes[index].next = &nodes[index + 1];
	}
}

static uint32_t invoke(stdk_id operation, stdk_node *request,
		       stdk_node *response)
{
	stdk_call_envelope envelope;
	memset(&envelope, 0, sizeof(envelope));
	envelope.structure_size = STDK_SIZEOF_CALL;
	envelope.operation = operation;
	envelope.request = request;
	envelope.response = response;
	envelope.workspace = workspace;
	envelope.workspace_capacity = WORKSPACE_BYTES;
	return stdk_call(&envelope);
}

static void check_catalog_query(void)
{
	stdk_id null_operation;
	stdk_node response;
	memset(&null_operation, 0, sizeof(null_operation));
	node_init(&response);
	uint32_t status = invoke(null_operation, NULL, &response);
	if (status != STDK_STATUS_INSUFFICIENT_CAPACITY &&
	    status != STDK_STATUS_OK) {
		fail("catalog query status", status);
	}
	if (response.byte_length == 0) {
		fail("catalog query reported no catalog bytes", 0);
	}
}

static uint32_t write_profile(stdk_id profile, uint64_t provider,
			      uint64_t commit, size_t *encoded_len)
{
	stdk_node nodes[8];
	stdk_node response;
	size_t count = 7;
	*encoded_len = 0;
	memset(encoded, (int)SINK_SENTINEL, sizeof(encoded));
	scalar_node(&nodes[0], id_profile, profile.low, profile.high);
	source_node(&nodes[1], payload, PAYLOAD_LEN);
	sink_node(&nodes[2], encoded, sizeof(encoded));
	parameter_node(&nodes[3], 3, CAPABILITY_IO);
	parameter_node(&nodes[4], 4, SIZING_MEASURED);
	parameter_node(&nodes[5], 5, commit);
	parameter_node(&nodes[6], 6, provider);
	if (id_equal(profile, id_zstd)) {
		zstd_window_node(&nodes[7], ZSTD_WINDOW);
		count = 8;
	}
	link_nodes(nodes, count);
	node_init(&response);
	uint32_t status = invoke(id_write, &nodes[0], &response);
	*encoded_len = (size_t)response.byte_length;
	return status;
}

static uint32_t read_profile(stdk_id profile, uint64_t provider,
			     uint64_t commit, const uint8_t *bytes,
			     size_t length, size_t *decoded_len)
{
	stdk_node nodes[8];
	stdk_node response;
	size_t count = 7;
	*decoded_len = 0;
	memset(decoded, 0, sizeof(decoded));
	scalar_node(&nodes[0], id_profile, profile.low, profile.high);
	source_node(&nodes[1], bytes, length);
	sink_node(&nodes[2], decoded, sizeof(decoded));
	parameter_node(&nodes[3], 3, CAPABILITY_IO);
	parameter_node(&nodes[4], 4, SIZING_MEASURED);
	parameter_node(&nodes[5], 5, commit);
	parameter_node(&nodes[6], 6, provider);
	if (id_equal(profile, id_zstd)) {
		zstd_window_node(&nodes[7], ZSTD_WINDOW);
		count = 8;
	}
	link_nodes(nodes, count);
	node_init(&response);
	uint32_t status = invoke(id_read, &nodes[0], &response);
	*decoded_len = (size_t)response.byte_length;
	return status;
}

static void check_round_trip(stdk_id profile, uint64_t provider,
			     uint64_t commit)
{
	size_t encoded_len = 0;
	uint32_t status =
		write_profile(profile, provider, commit, &encoded_len);
	if (status != STDK_STATUS_OK) {
		fail("served profile write status", status);
	}
	if (encoded_len == 0) {
		fail("served profile produced no encoded bytes", provider);
	}
	size_t decoded_len = 0;
	status = read_profile(profile, provider, commit, encoded, encoded_len,
			      &decoded_len);
	if (status != STDK_STATUS_OK) {
		fail("served profile read status", status);
	}
	if (decoded_len != PAYLOAD_LEN) {
		fail("served profile decoded length", decoded_len);
	}
	if (memcmp(decoded, payload, PAYLOAD_LEN) != 0) {
		fail("served profile decoded payload mismatch", provider);
	}
}

static void check_provider(uint64_t provider, int expect_served)
{
	if (!expect_served) {
		size_t encoded_len = 0;
		uint32_t status = write_profile(
			id_gzip, provider, COMMIT_IRREVERSIBLE, &encoded_len);
		if (status != STDK_STATUS_UNSUPPORTED) {
			fail("unserved provider status", status);
		}
		for (size_t index = 0; index < sizeof(encoded); index++) {
			if (encoded[index] != SINK_SENTINEL) {
				fail("rejected write changed the sink", index);
			}
		}
		return;
	}
	check_round_trip(id_gzip, provider, COMMIT_IRREVERSIBLE);
}

static void check_system_profile(const char *expectation)
{
	if (strcmp(expectation, "-") == 0) {
		return;
	}
	if (strcmp(expectation, "zstd-served") == 0) {
		check_round_trip(id_zstd, 3, COMMIT_REVERTIBLE);
		return;
	}
	if (strcmp(expectation, "zstd-unprovisioned") == 0) {
		size_t encoded_len = 0;
		uint32_t status = write_profile(id_zstd, 3, COMMIT_REVERTIBLE,
						&encoded_len);
		if (status != STDK_STATUS_UNSUPPORTED) {
			fail("unprovisioned system profile status", status);
		}
		return;
	}
	fail("unknown system profile expectation", 0);
}

#define FOREIGN_ABI_VERSION 1
#define QUERY_LIBRARIES	    0
#define QUERY_FUNCTIONS	    1
#define QUERY_LAYOUTS	    2
#define PROVIDER_VENDOR	    2
#define PROVIDER_SYSTEM	    3
#define ARGUMENT_TAG	    1
#define VALUE_SCALAR	    0
#define VALUE_BYTES	    1
#define VALUE_STRUCTURE	    3
#define VALUE_HANDLE	    5
#define VALUE_CALLBACK	    6
#define VALUE_BUFFER	    7
#define RESULT_TAG	    2
#define RESULT_OUT_TAG	    3
#define SECTION_BYTES	    (256u * 1024)

static uint8_t section[SECTION_BYTES];
static uint8_t diagnostic[512];

static const uint8_t adler_input[] = "the foreign surface";
#define ADLER_INPUT_LEN (sizeof(adler_input) - 1u)

static void store_u32(uint8_t *bytes, size_t at, uint32_t value)
{
	bytes[at + 0] = (uint8_t)(value & 0xffu);
	bytes[at + 1] = (uint8_t)((value >> 8) & 0xffu);
	bytes[at + 2] = (uint8_t)((value >> 16) & 0xffu);
	bytes[at + 3] = (uint8_t)((value >> 24) & 0xffu);
}

static void store_u64(uint8_t *bytes, size_t at, uint64_t value)
{
	store_u32(bytes, at, (uint32_t)(value & 0xffffffffu));
	store_u32(bytes, at + 4, (uint32_t)(value >> 32));
}

static uint32_t load_u32(const uint8_t *bytes)
{
	return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
	       ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static uint64_t load_u64(const uint8_t *bytes)
{
	return (uint64_t)bytes[0] | ((uint64_t)bytes[1] << 8) |
	       ((uint64_t)bytes[2] << 16) | ((uint64_t)bytes[3] << 24) |
	       ((uint64_t)bytes[4] << 32) | ((uint64_t)bytes[5] << 40) |
	       ((uint64_t)bytes[6] << 48) | ((uint64_t)bytes[7] << 56);
}

static const uint8_t *find_bytes(const uint8_t *haystack, size_t length,
				 const char *needle)
{
	size_t needle_length = strlen(needle);
	size_t index = 0;
	if (needle_length == 0 || needle_length > length) {
		return NULL;
	}
	for (index = 0; index + needle_length <= length; index++) {
		if (memcmp(haystack + index, needle, needle_length) == 0) {
			return haystack + index;
		}
	}
	return NULL;
}

static uint32_t parse_u32(const uint8_t *bytes, const uint8_t *limit)
{
	uint32_t value = 0;
	while (bytes < limit && *bytes >= '0' && *bytes <= '9') {
		value = value * 10u + (uint32_t)(*bytes - '0');
		bytes++;
	}
	return value;
}

static uint32_t json_id_for(const uint8_t *json, size_t length,
			    const char *name)
{
	const uint8_t *found = find_bytes(json, length, name);
	const char *key = "\"id\":";
	const uint8_t *scan = json;
	const uint8_t *best = NULL;
	if (found == NULL) {
		return 0;
	}
	while (scan < found) {
		const uint8_t *hit =
			find_bytes(scan, (size_t)(found - scan), key);
		if (hit == NULL) {
			break;
		}
		best = hit;
		scan = hit + strlen(key);
	}
	if (best == NULL) {
		return 0;
	}
	return parse_u32(best + strlen(key), found);
}

static uint32_t parse_foreign_mask(const char *text)
{
	char *end = NULL;
	unsigned long long value = strtoull(text, &end, 10);
	if (end == text || *end != '\0' || value > UINT32_MAX) {
		fail("malformed foreign provider mask", value);
	}
	return (uint32_t)value;
}

static uint32_t foreign_query(uint32_t provider, uint32_t library,
			      uint32_t kind, uint64_t *length_out)
{
	struct stdk_foreign_query_request request;
	uint64_t diagnostic_length = 0;
	uint64_t required = 0;
	memset(&request, 0, sizeof(request));
	request.structure_size = (uint32_t)sizeof(request);
	request.abi_version = FOREIGN_ABI_VERSION;
	request.provider = provider;
	request.library = library;
	request.kind = kind;
	request.output = section;
	request.output_capacity = sizeof(section);
	request.output_length = length_out;
	request.output_required = &required;
	request.diagnostic = diagnostic;
	request.diagnostic_capacity = sizeof(diagnostic);
	request.diagnostic_length = &diagnostic_length;
	uint32_t status = stdk_foreign_query(&request);
	return status;
}

static void append_item(uint8_t *frame, size_t *at, uint32_t parameter,
			uint32_t kind, const uint8_t *value,
			uint32_t value_length)
{
	size_t start = *at;
	store_u32(frame, *at, ARGUMENT_TAG);
	store_u32(frame, *at + 4, 8u + value_length);
	*at += 8;
	store_u32(frame, *at, parameter);
	store_u32(frame, *at + 4, kind);
	*at += 8;
	memcpy(frame + *at, value, value_length);
	*at += value_length;
	while ((*at - start) % 4u != 0u) {
		frame[*at] = 0;
		(*at)++;
	}
}

static uint64_t foreign_adler32(uint32_t provider, uint32_t function,
				int missing_required)
{
	uint8_t arguments[128];
	uint8_t result[32];
	uint8_t bytes[16];
	size_t at = 0;
	size_t start = 0;
	uint64_t result_length = 0;
	uint64_t result_required = 0;
	uint64_t diagnostic_length = 0;
	struct stdk_foreign_call_request call;
	store_u64(bytes, 0, 1);
	append_item(arguments, &at, 0, VALUE_SCALAR, bytes, 8);
	start = at;
	store_u32(arguments, at, ARGUMENT_TAG);
	store_u32(arguments, at + 4, 8u + 8u + (uint32_t)ADLER_INPUT_LEN);
	at += 8;
	store_u32(arguments, at, 1);
	store_u32(arguments, at + 4, VALUE_BYTES);
	at += 8;
	store_u64(arguments, at, ADLER_INPUT_LEN);
	at += 8;
	memcpy(arguments + at, adler_input, ADLER_INPUT_LEN);
	at += ADLER_INPUT_LEN;
	while ((at - start) % 4u != 0u) {
		arguments[at] = 0;
		at++;
	}
	store_u64(bytes, 0, ADLER_INPUT_LEN);
	append_item(arguments, &at, 2, VALUE_SCALAR, bytes, 8);
	memset(&call, 0, sizeof(call));
	call.structure_size = (uint32_t)sizeof(call);
	call.abi_version = FOREIGN_ABI_VERSION;
	call.provider = provider;
	call.library = 1;
	call.function = function;
	call.arguments = arguments;
	call.arguments_length = at;
	call.output = result;
	call.output_capacity = sizeof(result);
	call.output_length = &result_length;
	call.output_required = missing_required ? NULL : &result_required;
	call.diagnostic = diagnostic;
	call.diagnostic_capacity = sizeof(diagnostic);
	call.diagnostic_length = &diagnostic_length;
	uint32_t status = stdk_foreign_call(&call);
	if (missing_required) {
		if (status != STDK_STATUS_INVALID_CALL) {
			fail("foreign call missing output_required status",
			     status);
		}
		return 0;
	}
	if (status != STDK_STATUS_OK) {
		fail("foreign call status", status);
	}
	if (result_length < 12 || load_u32(result) != RESULT_TAG) {
		fail("foreign call result frame", result_length);
	}
	return load_u64(result + 12);
}

static uint32_t adler32_reference(void)
{
	uint32_t a = 1;
	uint32_t b = 0;
	size_t index = 0;
	for (index = 0; index < ADLER_INPUT_LEN; index++) {
		a = (a + adler_input[index]) % 65521u;
		b = (b + a) % 65521u;
	}
	return (b << 16) | a;
}

static uint64_t foreign_workspace[128];
static uint64_t foreign_diagnostic_length;
static uint32_t callback_reject_status;
static uint64_t callback_reject_token;
static uint32_t callback_reject_calls;

static uint32_t
callback_reject(void *context, uint64_t token, const uint8_t *arguments,
		uint64_t arguments_length, uint8_t *result,
		uint64_t result_capacity, uint64_t *result_length,
		uint8_t *diagnostic_bytes, uint64_t diagnostic_capacity,
		uint64_t *diagnostic_length)
{
	const char *text = "callback denied";
	size_t text_length = strlen(text);
	(void)context;
	(void)arguments;
	(void)arguments_length;
	(void)result;
	(void)result_capacity;
	(void)result_length;
	callback_reject_token = token;
	callback_reject_calls++;
	if (diagnostic_bytes != NULL && diagnostic_capacity > 0) {
		size_t copy = text_length < (size_t)diagnostic_capacity ?
				      text_length :
				      (size_t)diagnostic_capacity;
		memcpy(diagnostic_bytes, text, copy);
	}
	if (diagnostic_length != NULL) {
		*diagnostic_length = (uint64_t)text_length;
	}
	return callback_reject_status;
}

static size_t structure_prefix(uint8_t *body, uint32_t layout, uint64_t address,
			       uint32_t flags)
{
	store_u32(body, 0, layout);
	store_u64(body, 4, address);
	store_u32(body, 12, flags);
	return 16;
}

static size_t structure_field(uint8_t *body, size_t at, uint32_t ordinal,
			      uint32_t kind, uint64_t value)
{
	size_t start = at;
	store_u32(body, at, ordinal);
	store_u32(body, at + 4, 12);
	store_u32(body, at + 8, kind);
	store_u64(body, at + 12, value);
	at += 20;
	while ((at - start) % 4u != 0u) {
		body[at] = 0;
		at++;
	}
	return at;
}

static void append_scalar(uint8_t *frame, size_t *at, uint32_t parameter,
			  uint64_t value)
{
	uint8_t bytes[8];
	store_u64(bytes, 0, value);
	append_item(frame, at, parameter, VALUE_SCALAR, bytes, 8);
}

static void append_handle(uint8_t *frame, size_t *at, uint32_t parameter,
			  uint64_t address)
{
	uint8_t bytes[8];
	store_u64(bytes, 0, address);
	append_item(frame, at, parameter, VALUE_HANDLE, bytes, 8);
}

static void append_buffer(uint8_t *frame, size_t *at, uint32_t parameter,
			  uint64_t address, uint64_t capacity)
{
	uint8_t bytes[16];
	store_u64(bytes, 0, address);
	store_u64(bytes, 8, capacity);
	append_item(frame, at, parameter, VALUE_BUFFER, bytes, 16);
}

static void append_bytes(uint8_t *frame, size_t *at, uint32_t parameter,
			 const uint8_t *data, uint32_t length)
{
	uint8_t value[320];
	store_u64(value, 0, (uint64_t)length);
	if (length > 0) {
		memcpy(value + 8, data, length);
	}
	append_item(frame, at, parameter, VALUE_BYTES, value, 8u + length);
}

static uint32_t
foreign_call_raw(uint32_t provider, uint32_t library, uint32_t function,
		 const uint8_t *arguments, size_t arguments_length,
		 uint8_t *result, size_t result_capacity,
		 uint64_t *result_length, uint64_t *result_required,
		 stdk_foreign_callback callback, void *callback_context)
{
	struct stdk_foreign_call_request call;
	uint64_t diagnostic_length = 0;
	memset(&call, 0, sizeof(call));
	memset(diagnostic, 0, sizeof(diagnostic));
	foreign_diagnostic_length = 0;
	call.structure_size = (uint32_t)sizeof(call);
	call.abi_version = FOREIGN_ABI_VERSION;
	call.provider = provider;
	call.library = library;
	call.function = function;
	call.arguments = arguments_length == 0 ? NULL : arguments;
	call.arguments_length = (uint64_t)arguments_length;
	call.output = result;
	call.output_capacity = (uint64_t)result_capacity;
	call.output_length = result_length;
	call.output_required = result_required;
	call.diagnostic = diagnostic;
	call.diagnostic_capacity = sizeof(diagnostic);
	call.diagnostic_length = &diagnostic_length;
	call.workspace = (uint8_t *)foreign_workspace;
	call.workspace_capacity = sizeof(foreign_workspace);
	call.callback = callback;
	call.callback_context = callback_context;
	uint32_t status = stdk_foreign_call(&call);
	foreign_diagnostic_length = diagnostic_length;
	return status;
}

static void check_foreign_edges(uint32_t provider, uint32_t library)
{
	uint64_t length = 0;
	uint8_t arguments[512];
	uint8_t body[256];
	uint8_t result[512];
	uint64_t result_length = 0;
	uint64_t result_required = 0;
	const uint64_t base = (uint64_t)(uintptr_t)foreign_workspace;
	size_t at = 0;
	size_t blen = 0;
	uint32_t status =
		foreign_query(provider, library, QUERY_FUNCTIONS, &length);
	if (status != STDK_STATUS_OK) {
		fail("foreign edge functions query", status);
	}
	uint32_t compress =
		json_id_for(section, (size_t)length, "\"name\":\"compress\"");
	uint32_t deflate_end =
		json_id_for(section, (size_t)length, "\"name\":\"deflateEnd\"");
	uint32_t deflate_init = json_id_for(section, (size_t)length,
					    "\"name\":\"deflateInit_\"");
	uint32_t zlib_version = json_id_for(section, (size_t)length,
					    "\"name\":\"zlibVersion\"");
	if (compress == 0 || deflate_end == 0 || deflate_init == 0 ||
	    zlib_version == 0) {
		fail("foreign edge functions missing", provider);
	}
	length = 0;
	status = foreign_query(provider, library, QUERY_LAYOUTS, &length);
	if (status != STDK_STATUS_OK) {
		fail("foreign edge layouts query", status);
	}
	uint32_t zstream =
		json_id_for(section, (size_t)length, "\"name\":\"z_stream\"");
	if (zstream == 0) {
		fail("foreign edge z_stream missing", provider);
	}
	blen = structure_prefix(body, zstream, base + 1, 0);
	at = 0;
	append_item(arguments, &at, 0, VALUE_STRUCTURE, body, (uint32_t)blen);
	memset(result, 0xa5, sizeof(result));
	status = foreign_call_raw(provider, library, deflate_end, arguments, at,
				  result, sizeof(result), &result_length,
				  &result_required, NULL, NULL);
	if (status != STDK_STATUS_INVALID_CALL) {
		fail("foreign unaligned structure", status);
	}
	at = 0;
	append_buffer(arguments, &at, 0, base + 64, 32);
	append_buffer(arguments, &at, 1, base + 1, 8);
	append_bytes(arguments, &at, 2, (const uint8_t *)"abc", 3);
	append_scalar(arguments, &at, 3, 3);
	status = foreign_call_raw(provider, library, compress, arguments, at,
				  result, sizeof(result), &result_length,
				  &result_required, NULL, NULL);
	if (status != STDK_STATUS_INVALID_CALL) {
		fail("foreign unaligned buffer", status);
	}
	at = 0;
	append_buffer(arguments, &at, 0, base + 64, 32);
	append_handle(arguments, &at, 1, base + 1);
	append_bytes(arguments, &at, 2, (const uint8_t *)"abc", 3);
	append_scalar(arguments, &at, 3, 3);
	status = foreign_call_raw(provider, library, compress, arguments, at,
				  result, sizeof(result), &result_length,
				  &result_required, NULL, NULL);
	if (status != STDK_STATUS_INVALID_CALL) {
		fail("foreign unaligned handle", status);
	}
	at = 0;
	blen = structure_prefix(body, zstream, base + 64, 0);
	blen = structure_field(body, blen, 7, VALUE_HANDLE, base + 1);
	append_item(arguments, &at, 0, VALUE_STRUCTURE, body, (uint32_t)blen);
	status = foreign_call_raw(provider, library, deflate_end, arguments, at,
				  result, sizeof(result), &result_length,
				  &result_required, NULL, NULL);
	if (status != STDK_STATUS_INVALID_CALL) {
		fail("foreign unaligned optional pointer", status);
	}
	at = 0;
	status = foreign_call_raw(provider, library, zlib_version, NULL, 0,
				  result, sizeof(result), &result_length,
				  &result_required, NULL, NULL);
	if (status != STDK_STATUS_OK) {
		fail("foreign zlib version call", status);
	}
	if (result_length < 20) {
		fail("foreign zlib version frame",
		     (unsigned long long)result_length);
	}
	const char *version = (const char *)(uintptr_t)load_u64(result + 12);
	size_t version_len = strlen(version);
	if (version_len + 1 > 64) {
		fail("foreign zlib version length",
		     (unsigned long long)version_len);
	}
	uint8_t version_bytes[64];
	memcpy(version_bytes, version, version_len + 1);
	callback_reject_status = STDK_STATUS_RESOURCE_LIMIT;
	callback_reject_token = 0;
	callback_reject_calls = 0;
	blen = structure_prefix(body, zstream, base + 64, 0);
	blen = structure_field(body, blen, 8, VALUE_CALLBACK, 0x1234);
	at = 0;
	append_item(arguments, &at, 0, VALUE_STRUCTURE, body, (uint32_t)blen);
	append_scalar(arguments, &at, 1, 6);
	append_bytes(arguments, &at, 2, version_bytes,
		     (uint32_t)(version_len + 1));
	append_scalar(arguments, &at, 3, 112);
	status = foreign_call_raw(provider, library, deflate_init, arguments,
				  at, result, sizeof(result), &result_length,
				  &result_required, callback_reject, NULL);
	if (status != STDK_STATUS_RESOURCE_LIMIT) {
		fail("foreign callback status", status);
	}
	if (callback_reject_calls == 0) {
		fail("foreign callback not invoked", 0);
	}
	if (callback_reject_token != 0x1234) {
		fail("foreign callback token",
		     (unsigned long long)callback_reject_token);
	}
	if (foreign_diagnostic_length != strlen("callback denied") ||
	    memcmp(diagnostic, "callback denied",
		   (size_t)foreign_diagnostic_length) != 0) {
		fail("foreign callback diagnostic",
		     (unsigned long long)foreign_diagnostic_length);
	}
	callback_reject_status = 42;
	status = foreign_call_raw(provider, library, deflate_init, arguments,
				  at, result, sizeof(result), &result_length,
				  &result_required, callback_reject, NULL);
	if (status != STDK_STATUS_INVALID_CALL) {
		fail("foreign unmapped callback status", status);
	}
	at = 0;
	blen = structure_prefix(body, zstream, base + 128, 0);
	append_item(arguments, &at, 0, VALUE_STRUCTURE, body, (uint32_t)blen);
	append_scalar(arguments, &at, 1, 6);
	append_bytes(arguments, &at, 2, version_bytes,
		     (uint32_t)(version_len + 1));
	append_scalar(arguments, &at, 3, 112);
	memset(result, 0xa5, sizeof(result));
	status = foreign_call_raw(provider, library, deflate_init, arguments,
				  at, result, sizeof(result), &result_length,
				  &result_required, NULL, NULL);
	if (status != STDK_STATUS_OK) {
		fail("foreign deflateInit status", status);
	}
	if (load_u32(result + 20) != RESULT_OUT_TAG) {
		fail("foreign struct out tag", load_u32(result + 20));
	}
	if (load_u32(result + 28) != 0 || load_u32(result + 32) != zstream) {
		fail("foreign struct out metadata", load_u32(result + 32));
	}
	uint32_t field_count = load_u32(result + 36);
	if (field_count != 10) {
		fail("foreign struct out field count", field_count);
	}
	if (result_length != 40u + (uint64_t)field_count * 16u) {
		fail("foreign struct out length",
		     (unsigned long long)result_length);
	}
	static const uint32_t ordinals[10] = { 0, 1, 2, 3, 4, 5, 6, 11, 12, 13 };
	for (uint32_t index = 0; index < 10; index++) {
		size_t where = 40u + (size_t)index * 16u;
		if (load_u32(result + where) != ordinals[index]) {
			fail("foreign struct out ordinal",
			     (unsigned long long)ordinals[index]);
		}
		uint32_t expected_kind = (ordinals[index] == 0 ||
					  ordinals[index] == 3 ||
					  ordinals[index] == 6) ?
						 VALUE_HANDLE :
						 VALUE_SCALAR;
		if (load_u32(result + where + 4) != expected_kind) {
			fail("foreign struct out kind",
			     load_u32(result + where + 4));
		}
	}
	at = 0;
	blen = structure_prefix(body, zstream, base + 128, 1);
	append_item(arguments, &at, 0, VALUE_STRUCTURE, body, (uint32_t)blen);
	status = foreign_call_raw(provider, library, deflate_end, arguments, at,
				  result, sizeof(result), &result_length,
				  &result_required, NULL, NULL);
	if (status != STDK_STATUS_OK) {
		fail("foreign deflateEnd status", status);
	}
}

static void check_foreign(uint32_t expected_mask)
{
	struct stdk_foreign_version_info version;
	uint64_t length = 0;
	uint32_t provider = 0;
	uint32_t library = 0;
	uint32_t function = 0;
	uint64_t result = 0;
	memset(&version, 0, sizeof(version));
	version.structure_size = (uint32_t)sizeof(version);
	version.abi_version = FOREIGN_ABI_VERSION;
	uint32_t status = stdk_foreign_version(&version);
	if (status != STDK_STATUS_OK) {
		fail("foreign version status", status);
	}
	if (version.abi_version != FOREIGN_ABI_VERSION ||
	    version.descriptor_version == 0 || version.library_count != 11) {
		fail("foreign version metadata", version.descriptor_version);
	}
	if (version.provider_mask != expected_mask) {
		fail("foreign provider mask", version.provider_mask);
	}
	if (expected_mask == 0) {
		for (uint32_t absent = PROVIDER_VENDOR;
		     absent <= PROVIDER_SYSTEM; absent++) {
			uint32_t absent_status = foreign_query(
				absent, 0, QUERY_LIBRARIES, &length);
			if (absent_status != STDK_STATUS_UNSUPPORTED) {
				fail("foreign absent provider status",
				     absent_status);
			}
		}
		return;
	}
	provider = (expected_mask & (1u << PROVIDER_VENDOR)) != 0 ?
			   PROVIDER_VENDOR :
			   PROVIDER_SYSTEM;
	uint32_t query_status =
		foreign_query(provider, 0, QUERY_LIBRARIES, &length);
	if (query_status != STDK_STATUS_OK) {
		fail("foreign query status", query_status);
	}
	library = json_id_for(section, (size_t)length, "\"name\":\"zlib\"");
	if (library == 0) {
		fail("foreign library table lacks zlib", provider);
	}
	query_status =
		foreign_query(provider, library, QUERY_FUNCTIONS, &length);
	if (query_status != STDK_STATUS_OK) {
		fail("foreign function query status", query_status);
	}
	function = json_id_for(section, (size_t)length, "\"name\":\"adler32\"");
	if (function == 0) {
		fail("foreign function table lacks adler32", provider);
	}
	result = foreign_adler32(provider, function, 0);
	if (result != (uint64_t)adler32_reference()) {
		fail("foreign adler32 result", result);
	}
	(void)foreign_adler32(provider, function, 1);
	check_foreign_edges(provider, library);
	printf("foreign consumer ok: provider %u library %u function %u adler32 %llu\n",
	       provider, library, function, (unsigned long long)result);
}

static int check_values(const char *csv, int expect_served)
{
	const char *cursor = csv;
	while (*cursor != '\0') {
		char *end = NULL;
		unsigned long long value = strtoull(cursor, &end, 10);
		if (end == cursor) {
			fail("malformed provider list", 0);
		}
		check_provider((uint64_t)value, expect_served);
		cursor = end;
		if (*cursor == ',') {
			cursor++;
		}
	}
	return 1;
}

int main(int argc, char **argv)
{
	if (argc != 5) {
		fprintf(stderr,
			"usage: consumer <served-providers> <rejected-providers> "
			"<system-profile: -|zstd-served|zstd-unprovisioned> "
			"<foreign-provider-mask>\n");
		return 2;
	}
	check_catalog_query();
	check_values(argv[1], 1);
	check_values(argv[2], 0);
	check_foreign(parse_foreign_mask(argv[4]));
	check_system_profile(argv[3]);
	printf("c consumer ok: served %s; rejected %s\n", argv[1], argv[2]);
	return 0;
}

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
#define PROVIDER_VENDOR	    2
#define PROVIDER_SYSTEM	    3
#define ARGUMENT_TAG	    1
#define VALUE_SCALAR	    0
#define VALUE_BYTES	    1
#define RESULT_TAG	    2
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

static uint32_t provider_mask(const char *csv)
{
	uint32_t mask = 0;
	const char *cursor = csv;
	while (*cursor != '\0') {
		char *end = NULL;
		unsigned long long value = strtoull(cursor, &end, 10);
		if (end == cursor) {
			fail("malformed provider list", 0);
		}
		if (value < 32 && value >= 2) {
			mask |= (uint32_t)1u << (uint32_t)value;
		}
		cursor = end;
		if (*cursor == ',') {
			cursor++;
		}
	}
	return mask;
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

static uint64_t foreign_adler32(uint32_t provider, uint32_t function)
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
	call.output_required = &result_required;
	call.diagnostic = diagnostic;
	call.diagnostic_capacity = sizeof(diagnostic);
	call.diagnostic_length = &diagnostic_length;
	uint32_t status = stdk_foreign_call(&call);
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
		return;
	}
	provider = (expected_mask & (1u << PROVIDER_VENDOR)) != 0 ?
			   PROVIDER_VENDOR :
			   PROVIDER_SYSTEM;
	uint32_t query_status =
		foreign_query(provider, 0, QUERY_LIBRARIES, &length);
	if (query_status == STDK_STATUS_UNSUPPORTED) {
		printf("foreign surface absent: provider %u ships no generated "
		       "descriptor set\n",
		       provider);
		return;
	}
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
	result = foreign_adler32(provider, function);
	if (result != (uint64_t)adler32_reference()) {
		fail("foreign adler32 result", result);
	}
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
	if (argc != 4) {
		fprintf(stderr,
			"usage: consumer <served-providers> <rejected-providers> "
			"<system-profile: -|zstd-served|zstd-unprovisioned>\n");
		return 2;
	}
	check_catalog_query();
	check_values(argv[1], 1);
	check_values(argv[2], 0);
	check_foreign(provider_mask(argv[1]));
	check_system_profile(argv[3]);
	printf("c consumer ok: served %s; rejected %s\n", argv[1], argv[2]);
	return 0;
}

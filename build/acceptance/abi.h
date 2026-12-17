#ifndef STDK_ABI_CONTRACT_H
#define STDK_ABI_CONTRACT_H

#include <stdk.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#include <cstddef>
using stdk_call_signature = uint32_t (*)(stdk_call_envelope *);
#define STDK_NULLPTR_T std::nullptr_t
#else
typedef uint32_t (*stdk_call_signature)(stdk_call_envelope *);
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
#define STDK_NULLPTR_T nullptr_t
#else
#define STDK_NULLPTR_T void *
#endif
#endif

#define STDK_ABI_CONTRACT(CHECK) /* NOLINT(cppcoreguidelines-macro-usage) */   \
	CHECK(TYPE, ((stdk_id *)0)->low, uint64_t);                            \
	CHECK(TYPE, ((stdk_id *)0)->high, uint64_t);                           \
	CHECK(TYPE, ((stdk_node *)0)->structure_size, uint32_t);               \
	CHECK(TYPE, ((stdk_node *)0)->flags, uint32_t);                        \
	CHECK(TYPE, ((stdk_node *)0)->id, stdk_id);                            \
	CHECK(TYPE, ((stdk_node *)0)->value_low, uint64_t);                    \
	CHECK(TYPE, ((stdk_node *)0)->value_high, uint64_t);                   \
	CHECK(TYPE, ((stdk_node *)0)->bytes, uint8_t *);                       \
	CHECK(TYPE, ((stdk_node *)0)->byte_capacity, uint64_t);                \
	CHECK(TYPE, ((stdk_node *)0)->byte_length, uint64_t);                  \
	CHECK(TYPE, ((stdk_node *)0)->child, stdk_node *);                     \
	CHECK(TYPE, ((stdk_node *)0)->next, stdk_node *);                      \
	CHECK(TYPE, ((stdk_call_envelope *)0)->structure_size, uint32_t);      \
	CHECK(TYPE, ((stdk_call_envelope *)0)->flags, uint32_t);               \
	CHECK(TYPE, ((stdk_call_envelope *)0)->operation, stdk_id);            \
	CHECK(TYPE, ((stdk_call_envelope *)0)->request, stdk_node *);          \
	CHECK(TYPE, ((stdk_call_envelope *)0)->response, stdk_node *);         \
	CHECK(TYPE, ((stdk_call_envelope *)0)->diagnostic, stdk_node *);       \
	CHECK(TYPE, ((stdk_call_envelope *)0)->workspace, uint8_t *);          \
	CHECK(TYPE, ((stdk_call_envelope *)0)->workspace_capacity, uint64_t);  \
	CHECK(TYPE, ((stdk_call_envelope *)0)->callback, stdk_callback);       \
	CHECK(TYPE, ((stdk_call_envelope *)0)->callback_context, void *);      \
	CHECK(TYPE, nullptr, STDK_NULLPTR_T);                                  \
	CHECK(TYPE, &stdk_call, stdk_call_signature);                          \
	CHECK(SIZE, stdk_id, STDK_SIZEOF_ID);                                  \
	CHECK(SIZE, stdk_node, STDK_SIZEOF_NODE);                              \
	CHECK(SIZE, stdk_call_envelope, STDK_SIZEOF_CALL);                     \
	CHECK(OFFSET, stdk_id, low, 0);                                        \
	CHECK(OFFSET, stdk_id, high, 8);                                       \
	CHECK(OFFSET, stdk_node, structure_size, 0);                           \
	CHECK(OFFSET, stdk_node, flags, 4);                                    \
	CHECK(OFFSET, stdk_node, id, 8);                                       \
	CHECK(OFFSET, stdk_node, value_low, 24);                               \
	CHECK(OFFSET, stdk_node, value_high, 32);                              \
	CHECK(OFFSET, stdk_node, bytes, 40);                                   \
	CHECK(OFFSET, stdk_node, byte_capacity, 48);                           \
	CHECK(OFFSET, stdk_node, byte_length, 56);                             \
	CHECK(OFFSET, stdk_node, child, 64);                                   \
	CHECK(OFFSET, stdk_node, next, 72);                                    \
	CHECK(OFFSET, stdk_node, reserved, 80);                                \
	CHECK(OFFSET, stdk_call_envelope, structure_size, 0);                  \
	CHECK(OFFSET, stdk_call_envelope, flags, 4);                           \
	CHECK(OFFSET, stdk_call_envelope, operation, 8);                       \
	CHECK(OFFSET, stdk_call_envelope, request, 24);                        \
	CHECK(OFFSET, stdk_call_envelope, response, 32);                       \
	CHECK(OFFSET, stdk_call_envelope, diagnostic, 40);                     \
	CHECK(OFFSET, stdk_call_envelope, workspace, 48);                      \
	CHECK(OFFSET, stdk_call_envelope, workspace_capacity, 56);             \
	CHECK(OFFSET, stdk_call_envelope, callback, 64);                       \
	CHECK(OFFSET, stdk_call_envelope, callback_context, 72);               \
	CHECK(OFFSET, stdk_call_envelope, reserved, 80);                       \
	CHECK(TYPE, ((struct stdk_foreign_version_info *)0)->structure_size,   \
	      uint32_t);                                                       \
	CHECK(TYPE, ((struct stdk_foreign_version_info *)0)->abi_version,      \
	      uint32_t);                                                       \
	CHECK(TYPE,                                                            \
	      ((struct stdk_foreign_version_info *)0)->descriptor_version,     \
	      uint32_t);                                                       \
	CHECK(TYPE, ((struct stdk_foreign_version_info *)0)->provider_mask,    \
	      uint32_t);                                                       \
	CHECK(TYPE, ((struct stdk_foreign_version_info *)0)->library_count,    \
	      uint32_t);                                                       \
	CHECK(SIZE, struct stdk_foreign_version_info,                          \
	      STDK_SIZEOF_FOREIGN_VERSION);                                    \
	CHECK(OFFSET, struct stdk_foreign_version_info, abi_version, 4);       \
	CHECK(OFFSET, struct stdk_foreign_version_info, descriptor_version,    \
	      8);                                                              \
	CHECK(OFFSET, struct stdk_foreign_version_info, provider_mask, 12);    \
	CHECK(OFFSET, struct stdk_foreign_version_info, library_count, 16);    \
	CHECK(TYPE, ((struct stdk_foreign_query_request *)0)->output,          \
	      uint8_t *);                                                      \
	CHECK(TYPE, ((struct stdk_foreign_query_request *)0)->output_capacity, \
	      uint64_t);                                                       \
	CHECK(TYPE, ((struct stdk_foreign_query_request *)0)->output_length,   \
	      uint64_t *);                                                     \
	CHECK(TYPE, ((struct stdk_foreign_query_request *)0)->output_required, \
	      uint64_t *);                                                     \
	CHECK(TYPE, ((struct stdk_foreign_query_request *)0)->diagnostic,      \
	      uint8_t *);                                                      \
	CHECK(TYPE,                                                            \
	      ((struct stdk_foreign_query_request *)0)->diagnostic_capacity,   \
	      uint64_t);                                                       \
	CHECK(TYPE,                                                            \
	      ((struct stdk_foreign_query_request *)0)->diagnostic_length,     \
	      uint64_t *);                                                     \
	CHECK(SIZE, struct stdk_foreign_query_request,                         \
	      STDK_SIZEOF_FOREIGN_QUERY);                                      \
	CHECK(OFFSET, struct stdk_foreign_query_request, provider, 8);         \
	CHECK(OFFSET, struct stdk_foreign_query_request, library, 12);         \
	CHECK(OFFSET, struct stdk_foreign_query_request, kind, 16);            \
	CHECK(OFFSET, struct stdk_foreign_query_request, output, 24);          \
	CHECK(OFFSET, struct stdk_foreign_query_request, output_capacity, 32); \
	CHECK(OFFSET, struct stdk_foreign_query_request, output_length, 40);   \
	CHECK(OFFSET, struct stdk_foreign_query_request, output_required, 48); \
	CHECK(OFFSET, struct stdk_foreign_query_request, diagnostic, 56);      \
	CHECK(OFFSET, struct stdk_foreign_query_request, diagnostic_capacity,  \
	      64);                                                             \
	CHECK(OFFSET, struct stdk_foreign_query_request, diagnostic_length,    \
	      72);                                                             \
	CHECK(OFFSET, struct stdk_foreign_query_request, reserved_tail, 80);   \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->arguments,        \
	      const uint8_t *);                                                \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->arguments_length, \
	      uint64_t);                                                       \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->output,           \
	      uint8_t *);                                                      \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->output_capacity,  \
	      uint64_t);                                                       \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->output_length,    \
	      uint64_t *);                                                     \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->output_required,  \
	      uint64_t *);                                                     \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->diagnostic,       \
	      uint8_t *);                                                      \
	CHECK(TYPE,                                                            \
	      ((struct stdk_foreign_call_request *)0)->diagnostic_capacity,    \
	      uint64_t);                                                       \
	CHECK(TYPE,                                                            \
	      ((struct stdk_foreign_call_request *)0)->diagnostic_length,      \
	      uint64_t *);                                                     \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->workspace,        \
	      uint8_t *);                                                      \
	CHECK(TYPE,                                                            \
	      ((struct stdk_foreign_call_request *)0)->workspace_capacity,     \
	      uint64_t);                                                       \
	CHECK(SIZE, struct stdk_foreign_call_request,                          \
	      STDK_SIZEOF_FOREIGN_CALL);                                       \
	CHECK(OFFSET, struct stdk_foreign_call_request, arguments, 24);        \
	CHECK(OFFSET, struct stdk_foreign_call_request, arguments_length, 32); \
	CHECK(OFFSET, struct stdk_foreign_call_request, output, 40);           \
	CHECK(OFFSET, struct stdk_foreign_call_request, output_capacity, 48);  \
	CHECK(OFFSET, struct stdk_foreign_call_request, output_length, 56);    \
	CHECK(OFFSET, struct stdk_foreign_call_request, output_required, 64);  \
	CHECK(OFFSET, struct stdk_foreign_call_request, diagnostic, 72);       \
	CHECK(OFFSET, struct stdk_foreign_call_request, diagnostic_capacity,   \
	      80);                                                             \
	CHECK(OFFSET, struct stdk_foreign_call_request, diagnostic_length,     \
	      88);                                                             \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->callback,         \
	      stdk_foreign_callback);                                          \
	CHECK(TYPE, ((struct stdk_foreign_call_request *)0)->callback_context, \
	      void *);                                                         \
	CHECK(OFFSET, struct stdk_foreign_call_request, workspace, 96);        \
	CHECK(OFFSET, struct stdk_foreign_call_request, workspace_capacity,    \
	      104);                                                            \
	CHECK(OFFSET, struct stdk_foreign_call_request, callback, 112);        \
	CHECK(OFFSET, struct stdk_foreign_call_request, callback_context,      \
	      120);                                                            \
	CHECK(VALUE, STDK_FOREIGN_ABI_VERSION, 1);                             \
	CHECK(VALUE, STDK_FOREIGN_DESCRIPTOR_VERSION, 1);                      \
	CHECK(VALUE, STDK_FOREIGN_QUERY_LIBRARIES, 0);                         \
	CHECK(VALUE, STDK_FOREIGN_QUERY_FUNCTIONS, 1);                         \
	CHECK(VALUE, STDK_FOREIGN_QUERY_LAYOUTS, 2);                           \
	CHECK(VALUE, STDK_FOREIGN_QUERY_ENUMS, 3);                             \
	CHECK(VALUE, STDK_FOREIGN_QUERY_CONSTANTS, 4);                         \
	CHECK(VALUE, STDK_FOREIGN_QUERY_UNSUPPORTED, 5);                       \
	CHECK(VALUE, STDK_ABI_EPOCH, 13);                                      \
	CHECK(VALUE, STDK_PROVIDER_ONPREM, 0);                                 \
	CHECK(VALUE, STDK_PROVIDER_OFFPREM, 1);                                \
	CHECK(VALUE, STDK_PROVIDER_VENDOR, 2);                                 \
	CHECK(VALUE, STDK_PROVIDER_SYSTEM, 3);                                 \
	CHECK(VALUE, STDK_STATUS_OK, 0);                                       \
	CHECK(VALUE, STDK_STATUS_INVALID_CALL, 1);                             \
	CHECK(VALUE, STDK_STATUS_UNSUPPORTED, 2);                              \
	CHECK(VALUE, STDK_STATUS_INSUFFICIENT_CAPACITY, 3);                    \
	CHECK(VALUE, STDK_STATUS_INVALID_DATA, 4);                             \
	CHECK(VALUE, STDK_STATUS_INTEGRITY_FAILURE, 5);                        \
	CHECK(VALUE, STDK_STATUS_IO_FAILURE, 6);                               \
	CHECK(VALUE, STDK_STATUS_RESOURCE_LIMIT, 7);                           \
	CHECK(VALUE, STDK_STATUS_INTERNAL_FAILURE, 8);                         \
	CHECK(VALUE, STDK_STATUS_CANCELLED, 9);                                \
	CHECK(TYPE, ((struct stdk_completion *)0)->structure_size, uint32_t);  \
	CHECK(TYPE, ((struct stdk_completion *)0)->state, uint32_t);           \
	CHECK(TYPE, ((struct stdk_completion *)0)->status, uint32_t);          \
	CHECK(TYPE, ((struct stdk_completion *)0)->reserved, uint32_t);        \
	CHECK(TYPE, ((struct stdk_submission *)0)->call,                       \
	      stdk_call_envelope *);                                           \
	CHECK(TYPE, ((struct stdk_submission *)0)->completion,                 \
	      struct stdk_completion *);                                       \
	CHECK(TYPE, ((struct stdk_task *)0)->context, void *);                 \
	CHECK(TYPE, ((struct stdk_executor *)0)->ptr, void *);                 \
	CHECK(TYPE, ((struct stdk_executor *)0)->vtable,                       \
	      const struct stdk_executor_vtable *);                            \
	CHECK(SIZE, struct stdk_completion, STDK_SIZEOF_COMPLETION);           \
	CHECK(SIZE, struct stdk_submission, STDK_SIZEOF_SUBMISSION);           \
	CHECK(SIZE, struct stdk_task, STDK_SIZEOF_TASK);                       \
	CHECK(SIZE, struct stdk_executor_vtable, STDK_SIZEOF_EXECUTOR_VTABLE); \
	CHECK(SIZE, struct stdk_executor, STDK_SIZEOF_EXECUTOR);               \
	CHECK(OFFSET, struct stdk_completion, structure_size, 0);              \
	CHECK(OFFSET, struct stdk_completion, state, 4);                       \
	CHECK(OFFSET, struct stdk_completion, status, 8);                      \
	CHECK(OFFSET, struct stdk_completion, reserved, 12);                   \
	CHECK(OFFSET, struct stdk_submission, call, 0);                        \
	CHECK(OFFSET, struct stdk_submission, completion, sizeof(void *));     \
	CHECK(OFFSET, struct stdk_task, context, 0);                           \
	CHECK(OFFSET, struct stdk_task, invoke, sizeof(void *));               \
	CHECK(OFFSET, struct stdk_executor_vtable, run, 0);                    \
	CHECK(OFFSET, struct stdk_executor, ptr, 0);                           \
	CHECK(OFFSET, struct stdk_executor, vtable, sizeof(void *));           \
	CHECK(VALUE, STDK_COMPLETION_IN_PROGRESS, 0);                          \
	CHECK(VALUE, STDK_COMPLETION_DONE, 1);                                 \
	CHECK(VALUE, STDK_COMPLETION_CANCELLING, 2);                           \
	CHECK(VALUE, STDK_COMPLETION_PENDING, 4294967295);

#endif

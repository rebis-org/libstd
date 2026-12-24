#ifndef STDK_SQ_ARENA_H
#define STDK_SQ_ARENA_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define STDK_SQ_ALLOCATION_MAGIC 0x53514152u

struct stdk_sq_allocation {
	struct stdk_sq_allocation *next;
	size_t size;
	unsigned int magic;
} __attribute__((aligned(16)));

struct stdk_sq_arena {
	struct stdk_sq_allocation *allocations;
	size_t used;
	size_t limit;
	size_t count;
	size_t fail_at;
};

static inline struct stdk_sq_allocation *stdk_sq_header(void *pointer)
{
	unsigned char *bytes = pointer;
	unsigned char *header = bytes - sizeof(struct stdk_sq_allocation);

	return (struct stdk_sq_allocation *)header;
}

static inline const struct stdk_sq_allocation *
stdk_sq_const_header(const void *pointer)
{
	const unsigned char *bytes = pointer;
	const unsigned char *header = bytes - sizeof(struct stdk_sq_allocation);

	return (const struct stdk_sq_allocation *)header;
}

static inline void *stdk_sq_alloc(struct stdk_sq_arena *arena, size_t size)
{
	struct stdk_sq_allocation *block = NULL;
	size_t total = 0;

	if (size == 0) {
		size = 1;
	}
	if (size > SIZE_MAX - sizeof(*block)) {
		return NULL;
	}
	total = size + sizeof(*block);
	++arena->count;
	if (arena->fail_at != 0 && arena->count == arena->fail_at) {
		return NULL;
	}
	if (total > arena->limit || arena->used > arena->limit - total) {
		return NULL;
	}
	block = malloc(total);
	if (block == NULL) {
		return NULL;
	}
	block->next = arena->allocations;
	block->size = total;
	block->magic = STDK_SQ_ALLOCATION_MAGIC;
	arena->allocations = block;
	arena->used += total;
	return (unsigned char *)block + sizeof(*block);
}

static inline void *stdk_sq_calloc(struct stdk_sq_arena *arena, size_t count,
				   size_t size)
{
	size_t total = 0;
	void *block = NULL;

	if (count != 0 && size > SIZE_MAX / count) {
		return NULL;
	}
	total = count * size;
	block = stdk_sq_alloc(arena, total);
	if (block != NULL) {
		memset(block, 0, total);
	}
	return block;
}

static inline int stdk_sq_owns(const void *pointer)
{
	if (pointer == NULL) {
		return 0;
	}
	return stdk_sq_const_header(pointer)->magic == STDK_SQ_ALLOCATION_MAGIC;
}

static inline void stdk_sq_free(struct stdk_sq_arena *arena, void *pointer)
{
	struct stdk_sq_allocation **link = NULL;
	struct stdk_sq_allocation *block = NULL;

	if (pointer == NULL) {
		return;
	}
	if (!stdk_sq_owns(pointer)) {
		abort();
	}
	block = stdk_sq_header(pointer);
	link = &arena->allocations;
	while (*link != NULL && *link != block) {
		link = &(*link)->next;
	}
	if (*link == NULL) {
		abort();
	}
	*link = block->next;
	arena->used -= block->size;
	block->magic = 0;
	free(block);
}

static inline void *stdk_sq_realloc(struct stdk_sq_arena *arena, void *pointer,
				    size_t size)
{
	struct stdk_sq_allocation *block = NULL;
	size_t previous = 0;
	size_t copy = 0;
	void *next = NULL;

	if (pointer == NULL) {
		return stdk_sq_alloc(arena, size);
	}
	if (!stdk_sq_owns(pointer)) {
		abort();
	}
	block = stdk_sq_header(pointer);
	previous = block->size - sizeof(*block);
	copy = size < previous ? size : previous;
	next = stdk_sq_alloc(arena, size);
	if (next == NULL) {
		return NULL;
	}
	if (copy != 0) {
		memcpy(next, pointer, copy);
	}
	stdk_sq_free(arena, pointer);
	return next;
}

static inline void stdk_sq_release(struct stdk_sq_arena *arena)
{
	struct stdk_sq_allocation *block = arena->allocations;

	while (block != NULL) {
		struct stdk_sq_allocation *next = block->next;

		block->magic = 0;
		free(block);
		block = next;
	}
	arena->allocations = NULL;
	arena->used = 0;
	arena->count = 0;
}

static inline size_t stdk_sq_live_count(const struct stdk_sq_arena *arena)
{
	const struct stdk_sq_allocation *block = NULL;
	size_t count = 0;

	for (block = arena->allocations; block != NULL; block = block->next) {
		++count;
	}
	return count;
}

#endif

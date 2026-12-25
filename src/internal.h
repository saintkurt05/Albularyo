/* internal.h - helpers shared by the library sources; not public API. */
#ifndef ALB_INTERNAL_H
#define ALB_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Decode one UTF-8 sequence from a NUL-terminated string. Returns its length
 * (1-4), or 0 if it is malformed, overlong, a surrogate or above U+10FFFF.
 */
size_t alb_utf8_decode(const char *s, uint32_t *codepoint);

/*
 * Copy at most cap - 1 bytes of src[0..len) and terminate. A truncated copy
 * never ends in the middle of a UTF-8 sequence. Returns the copied length.
 */
size_t alb_copy_truncated(char *dst, size_t cap, const char *src, size_t len);

/*
 * Make room for one more element in a growable array. Returns the array, which
 * may have moved, or NULL with the old one intact on overflow or no memory.
 */
void *alb_grow(void *items, size_t count, size_t *cap, size_t item_size);

/* Bump allocator: many small objects, all released together. */
typedef struct arena_chunk arena_chunk;
typedef struct {
    arena_chunk *head;
} alb_arena;

void *alb_arena_alloc(alb_arena *arena, size_t size); /* NULL if no memory */
void alb_arena_free(alb_arena *arena);

/* String-keyed hash map. Keys are borrowed and must outlive the map. */
typedef struct {
    uint64_t hash;
    const char *key; /* NULL marks a free slot */
    void *value;
} alb_map_slot;

typedef struct {
    alb_map_slot *slots;
    size_t cap; /* zero or a power of two */
    size_t count;
    uint64_t seed;
} alb_map;

void alb_map_init(alb_map *map);
void *alb_map_get(const alb_map *map, const char *key);
/* The key must not be present yet. */
bool alb_map_add(alb_map *map, const char *key, void *value);
void alb_map_free(alb_map *map);

#endif

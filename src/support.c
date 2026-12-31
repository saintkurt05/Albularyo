/* support.c - UTF-8, growable arrays, arena and hash map. */
#include "internal.h"

#include <stdalign.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---- UTF-8 ---- */

size_t alb_utf8_decode(const char *s, uint32_t *codepoint)
{
    static const uint32_t smallest[5] = {0, 0, 0x80, 0x800, 0x10000};
    const unsigned char *p = (const unsigned char *)s;
    uint32_t cp;
    size_t len;

    if (p[0] < 0x80) {
        *codepoint = p[0];
        return 1;
    }
    if ((p[0] & 0xE0U) == 0xC0U) {
        len = 2;
        cp = p[0] & 0x1FU;
    } else if ((p[0] & 0xF0U) == 0xE0U) {
        len = 3;
        cp = p[0] & 0x0FU;
    } else if ((p[0] & 0xF8U) == 0xF0U) {
        len = 4;
        cp = p[0] & 0x07U;
    } else {
        return 0;
    }
    /* The terminating NUL is not a continuation byte, so this cannot overrun. */
    for (size_t i = 1; i < len; i++) {
        if ((p[i] & 0xC0U) != 0x80U)
            return 0;
        cp = (cp << 6) | (p[i] & 0x3FU);
    }
    if (cp < smallest[len] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        return 0;
    *codepoint = cp;
    return len;
}

static bool is_continuation(char c)
{
    return ((unsigned char)c & 0xC0U) == 0x80U;
}

size_t alb_copy_truncated(char *dst, size_t cap, const char *src, size_t len)
{
    if (len >= cap) {
        len = cap - 1;
        for (int back = 0; back < 3 && len > 0 && is_continuation(src[len]); back++)
            len--;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
    return len;
}

/* ---- Growable arrays ---- */

void *alb_grow(void *items, size_t count, size_t *cap, size_t item_size)
{
    if (count < *cap)
        return items;
    if (*cap > SIZE_MAX / 2 / item_size)
        return NULL;
    size_t new_cap = *cap ? *cap * 2 : 8;
    void *grown = realloc(items, new_cap * item_size);
    if (grown)
        *cap = new_cap;
    return grown;
}

/* ---- Arena ---- */

#define ARENA_CHUNK_SIZE ((size_t)64 * 1024)

struct arena_chunk {
    arena_chunk *next;
    size_t used, size;
    alignas(max_align_t) char data[];
};

void *alb_arena_alloc(alb_arena *arena, size_t size)
{
    const size_t align = alignof(max_align_t);

    if (size > SIZE_MAX - sizeof(arena_chunk) - align)
        return NULL;
    size = (size + align - 1) / align * align;

    arena_chunk *chunk = arena->head;
    if (!chunk || chunk->size - chunk->used < size) {
        size_t capacity = size > ARENA_CHUNK_SIZE ? size : ARENA_CHUNK_SIZE;
        chunk = malloc(sizeof *chunk + capacity);
        if (!chunk)
            return NULL;
        chunk->next = arena->head;
        chunk->used = 0;
        chunk->size = capacity;
        arena->head = chunk;
    }
    void *p = chunk->data + chunk->used;
    chunk->used += size;
    return p;
}

void alb_arena_free(alb_arena *arena)
{
    arena_chunk *chunk = arena->head;
    while (chunk) {
        arena_chunk *next = chunk->next;
        free(chunk);
        chunk = next;
    }
    arena->head = NULL;
}

/* ---- Hash map (open addressing, linear probing) ---- */

static uint64_t hash_string(uint64_t seed, const char *s)
{
    uint64_t h = UINT64_C(14695981039346656037) ^ seed;
    for (; *s; s++)
        h = (h ^ (unsigned char)*s) * UINT64_C(1099511628211);
    h ^= h >> 32;
    h *= UINT64_C(0x9E3779B97F4A7C15);
    return h ^ (h >> 29);
}

void alb_map_init(alb_map *map)
{
    memset(map, 0, sizeof *map);
    /* Attackers choose the keys (usernames), so do not let them precompute
     * collisions. Iteration order is never exposed, so output stays stable. */
    map->seed = (uint64_t)time(NULL) * UINT64_C(0x9E3779B97F4A7C15) ^
                (uint64_t)(uintptr_t)map;
}

static alb_map_slot *find_slot(const alb_map *map, uint64_t hash, const char *key)
{
    size_t i = (size_t)hash & (map->cap - 1);
    while (map->slots[i].key &&
           (map->slots[i].hash != hash || strcmp(map->slots[i].key, key) != 0))
        i = (i + 1) & (map->cap - 1);
    return &map->slots[i];
}

void *alb_map_get(const alb_map *map, const char *key)
{
    if (map->cap == 0)
        return NULL;
    return find_slot(map, hash_string(map->seed, key), key)->value;
}

static bool map_grow(alb_map *map)
{
    alb_map bigger = *map;

    if (map->cap > SIZE_MAX / 2)
        return false;
    bigger.cap = map->cap ? map->cap * 2 : 64;
    bigger.slots = calloc(bigger.cap, sizeof *bigger.slots);
    if (!bigger.slots)
        return false;
    for (size_t i = 0; i < map->cap; i++) {
        const alb_map_slot *old = &map->slots[i];
        if (old->key)
            *find_slot(&bigger, old->hash, old->key) = *old;
    }
    free(map->slots);
    *map = bigger;
    return true;
}

bool alb_map_add(alb_map *map, const char *key, void *value)
{
    if (map->count >= map->cap / 2 && !map_grow(map))
        return false;
    uint64_t hash = hash_string(map->seed, key);
    *find_slot(map, hash, key) = (alb_map_slot){hash, key, value};
    map->count++;
    return true;
}

void alb_map_free(alb_map *map)
{
    free(map->slots);
    map->slots = NULL;
    map->cap = map->count = 0;
}

char *alb_copy_string(const char *s)
{
    size_t size = strlen(s) + 1;
    char *copy = malloc(size);
    return copy ? memcpy(copy, s, size) : NULL;
}

/* internal.h - helpers shared by the library sources; not public API. */
#ifndef ALB_INTERNAL_H
#define ALB_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "albularyo.h"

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

char *alb_copy_string(const char *s); /* malloc'd; NULL if no memory */

/* Seconds since the epoch for a valid date; no time zone is applied. */
int64_t alb_civil_time(int year, int month, int day, int seconds);

/* ---- Indexed logins: filled by ingest.c, read by detect.c ---- */

/* ingest.c zero-initialises everything it does not set. The fields below each
 * "detection" line are working state of the detectors and nobody else's. */
typedef struct host host;
typedef struct login login;
typedef struct spray_pair spray_pair;

typedef struct {
    /* detection */
    uint64_t listed_in; /* last finding that listed this user            */
    login *latest;      /* newest failure of the run or window at hand   */
    const host *run_by; /* who made the current run of failures          */
    uint64_t run_weight;
    size_t in_window;   /* failures with this name in the sliding window */
    size_t sources, source_sum; /* spray: who tries it now, and their ids */
    spray_pair *pair;   /* spray: this user with the host being indexed  */
    bool pending;       /* spray: has failures not yet in a campaign     */
    char name[];
} user_entry;

/* One log line; `weight` is above 1 for "message repeated N times". */
struct login {
    int64_t time;
    unsigned long line_no; /* 1-based within its file */
    user_entry *user;
    const char *text; /* failures only */
    unsigned file;    /* index into alb_report.files */
    unsigned weight;
    bool by_key;   /* accepted only: publickey, so no password was guessed */
    bool forgiven; /* a typo before a login, or the login that excused it  */
    /* detection */
    host *source;
    login *previous;  /* earlier failure with the same user */
    spray_pair *pair;
    size_t campaign;  /* spray campaign it belongs to, from 1; 0 = none */
};

typedef struct {
    login *items;
    size_t count, cap;
} login_list;

struct host {
    char ip[ALB_IP_MAX];
    login_list failed, accepted; /* in input order until detect.c sorts them */
    /* detection */
    size_t id;              /* index into log_index.hosts                */
    uint64_t total;         /* all failures, with repeats                */
    uint64_t member_of;     /* last finding that listed this host ...    */
    uint64_t failures;      /* ... and its failures there                */
    host *next_in_net;      /* the next host in the same IPv6 /64        */
    size_t shared_users;    /* spray: names it tries that others try too */
    bool reported;          /* part of some finding                      */
    bool breached;          /* has a compromise finding from a spray     */
    bool cleared;           /* reached the burst limit with typos only   */
};

typedef struct {
    alb_map host_index, user_index;
    host **hosts; /* first-seen order */
    size_t host_count, host_cap;
    alb_arena arena; /* hosts, users and line texts */
} log_index;

void alb_index_init(log_index *ix);
void alb_index_free(log_index *ix);

/* Read one stream into the index. `latest` is the newest time a yearless stamp
 * may resolve to when config.year is 0. */
alb_status alb_ingest(FILE *in, unsigned file, int64_t latest, log_index *ix,
                      alb_report *report);

/* Run every detector and leave report->findings sorted worst first. */
alb_status alb_detect(log_index *ix, alb_report *report);

#endif

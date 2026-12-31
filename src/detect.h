/* detect.h - shared by the detect*.c files only. */
#ifndef ALB_DETECT_H
#define ALB_DETECT_H

#include "albularyo.h"
#include "internal.h"

/* Failures of one subject in time order. They belong to the log index. */
typedef struct {
    login **items;
    size_t count, cap;
} event_list;

/* Indices into an event_list. The limit was reached at `opened`. */
typedef struct {
    size_t first, opened, last;
    uint64_t failures;
    uint64_t peak; /* most failures in one window */
} span;

typedef struct {
    span *items; /* chronological, never overlapping */
    size_t count, cap;
} span_list;

typedef struct {
    host **items;
    size_t count, cap;
} host_list;

typedef struct {
    log_index *ix;
    alb_report *report;
    size_t finding_cap, typo_cap;
    uint64_t mark; /* number of the finding being built */
    /* Scratch space, reused so that a million quiet hosts cost no mallocs. */
    event_list events;
    span_list spans;
    host_list members;
} detection;

/* Every function that returns bool returns false only when out of memory. */

/* ---- detect_spans.c ---- */

int alb_compare_logins(const login *x, const login *y);
bool alb_push_event(event_list *events, login *entry);
void alb_sort_events(event_list *events);
/*
 * Find the spans in which `limit` failures naming at least `min_users` users
 * fall within `window` seconds. A span goes on while the gaps are no longer
 * than the window.
 */
bool alb_find_spans(const event_list *events, unsigned limit, unsigned window,
                    unsigned min_users, span_list *spans);
/* One span over all events, which must not be empty. */
bool alb_single_span(const event_list *events, unsigned window, span_list *spans);
/* The host's first password login between the opening of a span and
 * ALB_COMPROMISE_GRACE after its end, or NULL. */
const login *alb_find_breach(const host *h, const event_list *events,
                             const span_list *spans);

/* ---- detect_finding.c ---- */

/* Appends a finding; NULL if out of memory. Valid until the next call. */
alb_finding *alb_add_finding(detection *d, alb_attack attack);
/* d->members lists the hosts with failures inside some spans, each once. Its
 * hosts are those whose member_of is d->mark. */
void alb_clear_members(detection *d);
bool alb_add_members(detection *d, const span *sp);
bool alb_collect_members(detection *d); /* those of d->spans */
/* Fill in what follows from d->events, d->spans and d->members. */
bool alb_fill_finding(detection *d, alb_finding *out);
/* Turn a finding into a compromise by this login. */
void alb_set_breach(alb_finding *out, const login *breach);
alb_severity alb_grade(uint64_t value, unsigned limit);

/* ---- detect_spray.c ---- */

/* Password spraying by hosts that are not part of any finding yet. */
bool alb_detect_spray(detection *d);

#endif

/* detect_spans.c - sliding windows over failures in time order. */
#include "detect.h"

#include <stdlib.h>

int alb_compare_logins(const login *x, const login *y)
{
    if (x->time != y->time)
        return x->time < y->time ? -1 : 1;
    if (x->file != y->file)
        return x->file < y->file ? -1 : 1;
    return (x->line_no > y->line_no) - (x->line_no < y->line_no);
}

bool alb_push_event(event_list *events, login *entry)
{
    login **items = alb_grow(events->items, events->count, &events->cap,
                             sizeof *items);
    if (!items)
        return false;
    events->items = items;
    events->items[events->count++] = entry;
    return true;
}

static int compare_events(const void *a, const void *b)
{
    return alb_compare_logins(*(login *const *)a, *(login *const *)b);
}

void alb_sort_events(event_list *events)
{
    for (size_t i = 1; i < events->count; i++) {
        if (compare_events(&events->items[i - 1], &events->items[i]) > 0) {
            qsort(events->items, events->count, sizeof *events->items,
                  compare_events);
            return;
        }
    }
}

static bool open_span(span_list *spans, span opened)
{
    span *items = alb_grow(spans->items, spans->count, &spans->cap, sizeof *items);
    if (!items)
        return false;
    spans->items = items;
    spans->items[spans->count++] = opened;
    return true;
}

static void extend_span(span *current, size_t last, uint64_t weight,
                        uint64_t in_window)
{
    current->last = last;
    current->failures += weight;
    if (in_window > current->peak)
        current->peak = in_window;
}

/* `left` only moves forward, so this is linear. */
bool alb_find_spans(const event_list *events, unsigned limit, unsigned window,
                    unsigned min_users, span_list *spans)
{
    login *const *e = events->items;
    uint64_t in_window = 0;
    size_t left = 0, users = 0;
    bool open = false, ok = true;

    spans->count = 0;
    for (size_t i = 0; i < events->count && ok; i++) {
        for (; e[i]->time - e[left]->time > (int64_t)window; left++) {
            in_window -= e[left]->weight;
            users -= --e[left]->user->in_window == 0;
        }
        in_window += e[i]->weight;
        users += e[i]->user->in_window++ == 0;

        if (open && e[i]->time - e[i - 1]->time <= (int64_t)window) {
            extend_span(&spans->items[spans->count - 1], i, e[i]->weight, in_window);
            continue;
        }
        open = in_window >= limit && users >= min_users;
        if (open)
            ok = open_span(spans, (span){left, i, i, in_window, in_window});
    }
    for (; ok && left < events->count; left++)
        e[left]->user->in_window = 0;
    return ok;
}

bool alb_single_span(const event_list *events, unsigned window, span_list *spans)
{
    span all = {.last = events->count - 1};
    uint64_t in_window = 0;
    size_t left = 0;

    for (size_t i = 0; i < events->count; i++) {
        for (; events->items[i]->time - events->items[left]->time > (int64_t)window;
             left++)
            in_window -= events->items[left]->weight;
        in_window += events->items[i]->weight;
        extend_span(&all, i, events->items[i]->weight, in_window);
    }
    spans->count = 0;
    return open_span(spans, all);
}

/* The last span that opened before this login, or NULL. Spans do not overlap,
 * so if the login is too late for that one it is too late for all before. */
static const span *span_before(const login *entry, const event_list *events,
                               const span_list *spans)
{
    size_t low = 0, high = spans->count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (alb_compare_logins(events->items[spans->items[middle].opened], entry) < 0)
            low = middle + 1;
        else
            high = middle;
    }
    return low ? &spans->items[low - 1] : NULL;
}

const login *alb_find_breach(const host *h, const event_list *events,
                             const span_list *spans)
{
    for (size_t i = 0; i < h->accepted.count; i++) {
        const login *entry = &h->accepted.items[i];
        const span *s = entry->by_key ? NULL : span_before(entry, events, spans);
        if (s && entry->time <= events->items[s->last]->time + ALB_COMPROMISE_GRACE)
            return entry;
    }
    return NULL;
}

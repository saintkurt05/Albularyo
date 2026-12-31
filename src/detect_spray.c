/*
 * detect_spray.c - many sources that each try a little.
 *
 * A failure counts while another source tries the same username in the same
 * window. Counters per (source, user) pair, per user and per source are
 * updated as failures enter and leave the window, so each step costs O(1).
 */
#include "detect.h"

#include <stdlib.h>
#include <string.h>

struct spray_pair {
    host *source;
    size_t in_window; /* failures of this source with this user */
};

typedef struct {
    detection *d;
    event_list pool; /* every failure that may belong to a campaign */
    spray_pair *pairs;
    size_t pair_count;
    size_t active;   /* sources with a counted failure in the window */
    user_entry **pending;
    size_t pending_count, pending_cap;
} spray;

/* ---- The window ---- */

static void share(spray *s, host *h)
{
    s->active += h->shared_users++ == 0;
}

static void unshare(spray *s, host *h)
{
    s->active -= --h->shared_users == 0;
}

/* A user's `source_sum` adds up the ids of the sources that try it, so when
 * one source is left (or was there first) the sum says which one. */
static void enter_window(spray *s, const login *entry)
{
    user_entry *u = entry->user;
    host *h = entry->source;

    if (entry->pair->in_window++ > 0)
        return;
    if (u->sources == 1)
        share(s, s->d->ix->hosts[u->source_sum]);
    if (u->sources >= 1)
        share(s, h);
    u->sources++;
    u->source_sum += h->id;
}

static void leave_window(spray *s, const login *entry)
{
    user_entry *u = entry->user;
    host *h = entry->source;

    if (--entry->pair->in_window > 0)
        return;
    u->sources--;
    u->source_sum -= h->id;
    if (u->sources >= 1)
        unshare(s, h);
    if (u->sources == 1)
        unshare(s, s->d->ix->hosts[u->source_sum]);
}

/* ---- Campaigns ---- */

static bool add_pending(spray *s, user_entry *u)
{
    if (u->pending || u->sources < 2)
        return true;
    user_entry **pending = alb_grow(s->pending, s->pending_count,
                                    &s->pending_cap, sizeof *pending);
    if (!pending)
        return false;
    s->pending = pending;
    s->pending[s->pending_count++] = u;
    u->pending = true;
    return true;
}

/* Put the counted failures of the current window in the campaign. Only users
 * with new failures are looked at, and each failure is claimed once. Returns
 * the time of the newest failure in the campaign. */
static int64_t claim_window(spray *s, size_t campaign, int64_t start, int64_t newest)
{
    for (size_t i = 0; i < s->pending_count; i++) {
        user_entry *u = s->pending[i];
        u->pending = false;
        if (u->sources < 2)
            continue;
        if (u->latest->time > newest)
            newest = u->latest->time;
        for (login *e = u->latest; e && !e->campaign && e->time >= start;
             e = e->previous)
            e->campaign = campaign;
    }
    s->pending_count = 0;
    return newest;
}

/*
 * Number the failures of each campaign. A window that fills up again while it
 * still reaches the last campaign continues it: that is one attack whose pace
 * varies, not several.
 */
static bool mark_campaigns(spray *s)
{
    const alb_config *cfg = &s->d->report->config;
    login **e = s->pool.items;
    size_t left = 0, campaign = 0;
    int64_t newest = 0;

    for (size_t i = 0; i < s->pool.count; i++) {
        int64_t start = e[i]->time - (int64_t)cfg->spray_window;
        while (e[left]->time < start)
            leave_window(s, e[left++]);
        enter_window(s, e[i]);
        e[i]->previous = e[i]->user->latest;
        e[i]->user->latest = e[i];
        if (!add_pending(s, e[i]->user))
            return false;
        if (s->active < cfg->spray_sources)
            continue;
        if (campaign == 0 || newest < start) {
            campaign++;
            newest = start;
        }
        newest = claim_window(s, campaign, start, newest);
    }
    return true;
}

/* ---- Findings ---- */

static bool describe(detection *d, alb_finding *out)
{
    const alb_config *cfg = &d->report->config;
    out->detection = ALB_DETECT_SPRAY;
    out->threshold = cfg->spray_sources;
    out->window = cfg->spray_window;
    return alb_fill_finding(d, out);
}

/* A password login after the member's first counted failure. One that only
 * ended a run of typos is a person who got in, not a guess that worked. */
static const login *find_member_breach(const host *h, const login *first,
                                       int64_t campaign_end)
{
    for (size_t i = 0; i < h->accepted.count; i++) {
        const login *entry = &h->accepted.items[i];
        if (!entry->by_key && !entry->forgiven &&
            alb_compare_logins(first, entry) < 0 &&
            entry->time <= campaign_end + ALB_COMPROMISE_GRACE)
            return entry;
    }
    return NULL;
}

/* A member that got in is also reported by itself, once. */
static bool report_member(detection *d, host *h, size_t campaign, int64_t end)
{
    h->reported = true;
    if (h->breached)
        return true;
    d->events.count = 0;
    for (size_t i = 0; i < h->failed.count; i++)
        if (h->failed.items[i].campaign == campaign &&
            !alb_push_event(&d->events, &h->failed.items[i]))
            return false;
    const login *breach = find_member_breach(h, d->events.items[0], end);
    if (!breach)
        return true;
    h->breached = true;
    if (!alb_single_span(&d->events, d->report->config.spray_window, &d->spans) ||
        !alb_collect_members(d))
        return false;
    alb_finding *out = alb_add_finding(d, ALB_ATTACK_COMPROMISE);
    if (!out)
        return false;
    alb_set_breach(out, breach);
    out->scope = ALB_SCOPE_ADDRESS;
    memcpy(out->ip, h->ip, sizeof h->ip);
    return describe(d, out);
}

/* d->events holds the failures of one campaign. */
static bool report_campaign(detection *d)
{
    size_t campaign = d->events.items[0]->campaign;

    if (!alb_single_span(&d->events, d->report->config.spray_window, &d->spans) ||
        !alb_collect_members(d))
        return false;
    alb_finding *out = alb_add_finding(d, ALB_ATTACK_SPRAY);
    if (!out)
        return false;
    out->scope = ALB_SCOPE_DISTRIBUTED;
    out->severity = alb_grade(d->members.count, d->report->config.spray_sources);
    if (!describe(d, out))
        return false;

    int64_t end = out->last_seen;
    host_list members = d->members; /* the reports below fill it again */
    bool ok = true;
    d->members = (host_list){0};
    for (size_t i = 0; i < members.count && ok; i++)
        ok = report_member(d, members.items[i], campaign, end);
    free(members.items);
    return ok;
}

/* Campaigns are at least a window apart, so their failures do not mix. */
static bool report_campaigns(const spray *s)
{
    detection *d = s->d;
    size_t i = 0;

    for (size_t campaign = 1;; campaign++) {
        d->events.count = 0;
        for (; i < s->pool.count && s->pool.items[i]->campaign <= campaign; i++)
            if (s->pool.items[i]->campaign &&
                !alb_push_event(&d->events, s->pool.items[i]))
                return false;
        if (d->events.count == 0)
            return true;
        if (!report_campaign(d))
            return false;
    }
}

/* ---- Setup ---- */

static bool may_spray(const host *h, const login *entry)
{
    return !h->reported && !entry->forgiven;
}

static bool fill_pool(spray *s)
{
    const log_index *ix = s->d->ix;

    for (size_t i = 0; i < ix->host_count; i++) {
        host *h = ix->hosts[i];
        for (size_t k = 0; k < h->failed.count; k++) {
            login *entry = &h->failed.items[k];
            if (!may_spray(h, entry))
                continue;
            entry->user->latest = NULL;
            if (!alb_push_event(&s->pool, entry))
                return false;
        }
    }
    return true;
}

/* The pool is still grouped by host here, so a user's last pair is enough to
 * tell whether this host was seen with it before. */
static bool make_pairs(spray *s)
{
    if (s->pool.count == 0)
        return true;
    s->pairs = calloc(s->pool.count, sizeof *s->pairs);
    if (!s->pairs)
        return false;
    for (size_t i = 0; i < s->pool.count; i++) {
        login *entry = s->pool.items[i];
        user_entry *u = entry->user;
        if (!u->pair || u->pair->source != entry->source) {
            u->pair = &s->pairs[s->pair_count++];
            u->pair->source = entry->source;
        }
        entry->pair = u->pair;
    }
    return true;
}

bool alb_detect_spray(detection *d)
{
    spray s = {.d = d};

    if (d->report->config.spray_sources == 0)
        return true;
    bool ok = fill_pool(&s) && make_pairs(&s);
    if (ok) {
        alb_sort_events(&s.pool);
        ok = mark_campaigns(&s) && report_campaigns(&s);
    }
    free(s.pool.items);
    free(s.pairs);
    free(s.pending);
    return ok;
}

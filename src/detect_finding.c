/* detect_finding.c - describe what a detector found. */
#include "detect.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

static unsigned clamp_unsigned(uint64_t v)
{
    return v > UINT_MAX ? UINT_MAX : (unsigned)v;
}

alb_severity alb_grade(uint64_t value, unsigned limit)
{
    if (value >= (uint64_t)limit * 10)
        return ALB_SEV_CRITICAL;
    return value >= (uint64_t)limit * 4 ? ALB_SEV_HIGH : ALB_SEV_MEDIUM;
}

alb_finding *alb_add_finding(detection *d, alb_attack attack)
{
    alb_report *r = d->report;
    alb_finding *findings = alb_grow(r->findings, r->finding_count,
                                     &d->finding_cap, sizeof *findings);
    if (!findings)
        return NULL;
    r->findings = findings;
    /* Counted at once: if filling it fails, it is released with the report. */
    alb_finding *out = &r->findings[r->finding_count++];
    memset(out, 0, sizeof *out);
    out->rule = alb_rule_get(attack);
    return out;
}

void alb_set_breach(alb_finding *out, const login *breach)
{
    out->rule = alb_rule_get(ALB_ATTACK_COMPROMISE);
    out->severity = ALB_SEV_CRITICAL;
    out->compromise_suspected = true;
    memcpy(out->compromised_user, breach->user->name,
           strlen(breach->user->name) + 1);
}

/* ---- Members ---- */

static bool add_member(detection *d, const login *entry)
{
    host *h = entry->source;
    if (h->member_of != d->mark) {
        host **items = alb_grow(d->members.items, d->members.count,
                                &d->members.cap, sizeof *items);
        if (!items)
            return false;
        d->members.items = items;
        d->members.items[d->members.count++] = h;
        h->member_of = d->mark;
        h->failures = 0;
    }
    h->failures += entry->weight;
    return true;
}

void alb_clear_members(detection *d)
{
    d->mark++;
    d->members.count = 0;
}

bool alb_add_members(detection *d, const span *sp)
{
    for (size_t i = sp->first; i <= sp->last; i++)
        if (!add_member(d, d->events.items[i]))
            return false;
    return true;
}

bool alb_collect_members(detection *d)
{
    alb_clear_members(d);
    for (size_t s = 0; s < d->spans.count; s++)
        if (!alb_add_members(d, &d->spans.items[s]))
            return false;
    return true;
}

static int compare_sources(const void *a, const void *b)
{
    const alb_source *x = a, *y = b;
    if (x->failures != y->failures)
        return x->failures > y->failures ? -1 : 1;
    return strcmp(x->ip, y->ip);
}

static bool fill_sources(const detection *d, alb_finding *out)
{
    uint64_t total = 0;

    out->sources = calloc(d->members.count, sizeof *out->sources);
    if (!out->sources)
        return false;
    out->source_count = d->members.count;
    for (size_t i = 0; i < d->members.count; i++) {
        const host *h = d->members.items[i];
        memcpy(out->sources[i].ip, h->ip, sizeof h->ip);
        out->sources[i].failures = clamp_unsigned(h->failures);
        total += h->total;
    }
    out->total_failures = clamp_unsigned(total);
    qsort(out->sources, out->source_count, sizeof *out->sources, compare_sources);
    return true;
}

/* ---- Spans, users and evidence ---- */

static bool fill_bursts(const detection *d, alb_finding *out)
{
    uint64_t failures = 0, peak = 0;

    out->bursts = calloc(d->spans.count, sizeof *out->bursts);
    if (!out->bursts)
        return false;
    out->burst_count = d->spans.count;
    for (size_t s = 0; s < d->spans.count; s++) {
        const span *sp = &d->spans.items[s];
        out->bursts[s] = (alb_burst){
            .start = d->events.items[sp->first]->time,
            .end = d->events.items[sp->last]->time,
            .failures = clamp_unsigned(sp->failures),
        };
        failures += sp->failures;
        if (sp->peak > peak)
            peak = sp->peak;
    }
    out->failures = clamp_unsigned(failures);
    out->peak_in_window = clamp_unsigned(peak);
    out->first_seen = out->bursts[0].start;
    out->last_seen = out->bursts[out->burst_count - 1].end;
    return true;
}

static bool add_user(const detection *d, alb_finding *out, size_t *cap,
                     user_entry *user)
{
    if (user->listed_in == d->mark)
        return true;
    char **users = alb_grow(out->users, out->user_count, cap, sizeof *users);
    if (!users)
        return false;
    out->users = users;
    char *name = alb_copy_string(user->name);
    if (!name)
        return false;
    out->users[out->user_count++] = name;
    user->listed_in = d->mark;
    return true;
}

static bool add_evidence(alb_finding *out, const login *entry)
{
    if (out->evidence_count == ALB_EVIDENCE_MAX)
        return true;
    char *text = alb_copy_string(entry->text);
    if (!text)
        return false;
    out->evidence[out->evidence_count++] =
        (alb_evidence){entry->file, entry->line_no, text};
    return true;
}

static bool fill_users_and_evidence(const detection *d, alb_finding *out)
{
    size_t user_cap = 0;

    out->evidence = calloc(ALB_EVIDENCE_MAX, sizeof *out->evidence);
    if (!out->evidence)
        return false;
    for (size_t s = 0; s < d->spans.count; s++) {
        for (size_t i = d->spans.items[s].first; i <= d->spans.items[s].last; i++) {
            const login *entry = d->events.items[i];
            if (!add_user(d, out, &user_cap, entry->user) ||
                !add_evidence(out, entry))
                return false;
        }
    }
    return true;
}

bool alb_fill_finding(detection *d, alb_finding *out)
{
    return fill_bursts(d, out) && fill_sources(d, out) &&
           fill_users_and_evidence(d, out);
}

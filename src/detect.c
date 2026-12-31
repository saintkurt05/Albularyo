/*
 * detect.c - find attacks in the indexed logins.
 *
 * In this order, because each step leaves out what an earlier one explained:
 * typos, IPv6 networks, single addresses, distributed spraying.
 */
#include "detect.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* ---- Preparation ---- */

static int compare_entries(const void *a, const void *b)
{
    return alb_compare_logins(a, b);
}

static void sort_logins(login_list *list)
{
    /* Logs are nearly always in order already. */
    for (size_t i = 1; i < list->count; i++) {
        if (alb_compare_logins(&list->items[i - 1], &list->items[i]) > 0) {
            qsort(list->items, list->count, sizeof(login), compare_entries);
            return;
        }
    }
}

static void prepare_host(host *h, size_t id)
{
    h->id = id;
    sort_logins(&h->failed);
    sort_logins(&h->accepted);
    for (size_t i = 0; i < h->failed.count; i++) {
        h->failed.items[i].source = h;
        h->total += h->failed.items[i].weight;
    }
}

/* ---- Typos ---- */

static void extend_run(const host *h, login *failure)
{
    user_entry *u = failure->user;
    if (u->run_by != h) {
        u->run_by = h;
        u->latest = NULL;
    }
    if (!u->latest)
        u->run_weight = 0;
    failure->previous = u->latest;
    u->latest = failure;
    u->run_weight += failure->weight;
}

/* The run holds at most typo_limit failures, so the walk back is short. */
static void end_run(const host *h, login *success, const alb_config *cfg)
{
    user_entry *u = success->user;
    if (u->run_by != h || !u->latest)
        return;
    if (u->run_weight <= cfg->typo_limit &&
        success->time - u->latest->time <= (int64_t)cfg->window) {
        success->forgiven = true;
        for (login *e = u->latest; e; e = e->previous)
            e->forgiven = true;
    }
    u->latest = NULL;
}

/* Forgive a few failures by a person who then logs in with a password. */
static void forgive_typos(host *h, const alb_config *cfg)
{
    size_t a = 0;

    if (cfg->typo_limit == 0 || h->accepted.count == 0)
        return;
    for (size_t f = 0; f <= h->failed.count; f++) {
        for (; a < h->accepted.count; a++) {
            login *success = &h->accepted.items[a];
            if (f < h->failed.count &&
                alb_compare_logins(success, &h->failed.items[f]) > 0)
                break;
            if (!success->by_key)
                end_run(h, success, cfg);
        }
        if (f < h->failed.count)
            extend_run(h, &h->failed.items[f]);
    }
}

/* ---- Rules for one subject ---- */

static bool add_failures(detection *d, host *h, bool with_forgiven)
{
    for (size_t i = 0; i < h->failed.count; i++)
        if ((with_forgiven || !h->failed.items[i].forgiven) &&
            !alb_push_event(&d->events, &h->failed.items[i]))
            return false;
    return true;
}

static bool find_bursts(detection *d)
{
    const alb_config *cfg = &d->report->config;
    return alb_find_spans(&d->events, cfg->threshold, cfg->window, 1, &d->spans);
}

static bool find_slow_spans(detection *d)
{
    const alb_config *cfg = &d->report->config;
    d->spans.count = 0;
    return cfg->slow_threshold == 0 ||
           alb_find_spans(&d->events, cfg->slow_threshold, cfg->slow_window,
                          cfg->slow_users, &d->spans);
}

static void set_limits(alb_finding *out, const alb_config *cfg, alb_detection rule)
{
    bool slow = rule == ALB_DETECT_SLOW;
    out->detection = rule;
    out->threshold = slow ? cfg->slow_threshold : cfg->threshold;
    out->window = slow ? cfg->slow_window : cfg->window;
}

/* ---- Single addresses ---- */

static bool all_forgiven(const event_list *events, const span *sp)
{
    for (size_t i = sp->first; i <= sp->last; i++)
        if (!events->items[i]->forgiven)
            return false;
    return true;
}

/* Leaves the spans of the rule that fired in d->spans, or none. */
static bool examine_host(detection *d, host *h, alb_detection *rule)
{
    size_t kept = 0;

    *rule = ALB_DETECT_BURST;
    d->events.count = 0;
    if (!add_failures(d, h, true) || !find_bursts(d))
        return false;
    for (size_t s = 0; s < d->spans.count; s++)
        if (!all_forgiven(&d->events, &d->spans.items[s]))
            d->spans.items[kept++] = d->spans.items[s];
    h->cleared = kept < d->spans.count;
    d->spans.count = kept;
    if (kept > 0)
        return true;

    *rule = ALB_DETECT_SLOW;
    d->events.count = 0;
    return add_failures(d, h, false) && find_slow_spans(d);
}

static bool detect_address(detection *d, host *h)
{
    alb_detection rule;

    if (!examine_host(d, h, &rule))
        return false;
    if (d->spans.count == 0)
        return true;
    alb_finding *out = alb_add_finding(d, ALB_ATTACK_BRUTE_FORCE);
    if (!out || !alb_collect_members(d) || !alb_fill_finding(d, out))
        return false;
    h->reported = true;
    set_limits(out, &d->report->config, rule);
    out->scope = ALB_SCOPE_ADDRESS;
    memcpy(out->ip, h->ip, sizeof h->ip);
    out->severity = alb_grade(out->failures, out->threshold);
    const login *breach = alb_find_breach(h, &d->events, &d->spans);
    if (breach)
        alb_set_breach(out, breach);
    return true;
}

/* ---- IPv6 networks ---- */

/* One customer usually holds a whole /64 and can change address at will. */
typedef struct {
    char prefix[ALB_SUBJECT_MAX];
    host *hosts;
    size_t host_count;
} network;

typedef struct {
    alb_map index;
    network **items; /* first-seen order, so output does not depend on hashing */
    size_t count, cap;
} network_list;

static bool format_prefix(const char *ip, char prefix[ALB_SUBJECT_MAX])
{
    unsigned char addr[16];
    char text[INET6_ADDRSTRLEN];

    if (inet_pton(AF_INET6, ip, addr) != 1)
        return false; /* IPv4 */
    memset(addr + 8, 0, 8);
    if (!inet_ntop(AF_INET6, addr, text, sizeof text))
        return false;
    snprintf(prefix, ALB_SUBJECT_MAX, "%s/64", text);
    return true;
}

static network *intern_network(detection *d, network_list *list, const char *prefix)
{
    network *net = alb_map_get(&list->index, prefix);
    if (net)
        return net;
    network **items = alb_grow(list->items, list->count, &list->cap, sizeof *items);
    if (!items)
        return NULL;
    list->items = items;
    net = alb_arena_alloc(&d->ix->arena, sizeof *net);
    if (!net)
        return NULL;
    memset(net, 0, sizeof *net);
    memcpy(net->prefix, prefix, strlen(prefix) + 1);
    if (!alb_map_add(&list->index, net->prefix, net))
        return NULL;
    list->items[list->count++] = net;
    return net;
}

static bool group_hosts(detection *d, network_list *list)
{
    for (size_t i = 0; i < d->ix->host_count; i++) {
        host *h = d->ix->hosts[i];
        char prefix[ALB_SUBJECT_MAX];
        if (h->failed.count == 0 || !format_prefix(h->ip, prefix))
            continue;
        network *net = intern_network(d, list, prefix);
        if (!net)
            return false;
        h->next_in_net = net->hosts;
        net->hosts = h;
        net->host_count++;
    }
    return true;
}

static bool has_two_hosts(const event_list *events, const span *sp)
{
    for (size_t i = sp->first + 1; i <= sp->last; i++)
        if (events->items[i]->source != events->items[sp->first]->source)
            return true;
    return false;
}

/* Keep the spans several addresses took part in, and those that one of the
 * same addresses made alone. Any other lone address is judged by itself. */
static bool keep_shared_spans(detection *d)
{
    size_t kept = 0;

    alb_clear_members(d);
    for (size_t s = 0; s < d->spans.count; s++)
        if (has_two_hosts(&d->events, &d->spans.items[s]) &&
            !alb_add_members(d, &d->spans.items[s]))
            return false;
    for (size_t s = 0; s < d->spans.count; s++) {
        const span *sp = &d->spans.items[s];
        if (d->events.items[sp->first]->source->member_of == d->mark)
            d->spans.items[kept++] = *sp;
    }
    d->spans.count = kept;
    return true;
}

/* What a member did alone must not get lost: the finding is at least as severe
 * as the member's own would be, and knows about the member's break-in. */
static bool fold_member(detection *d, host *h, alb_finding *out, const login **breach)
{
    const alb_config *cfg = &d->report->config;
    alb_detection rule;
    uint64_t failures = 0;

    h->reported = true;
    if (!examine_host(d, h, &rule))
        return false;
    if (d->spans.count == 0)
        return true;
    for (size_t s = 0; s < d->spans.count; s++)
        failures += d->spans.items[s].failures;
    alb_severity own = alb_grade(failures, rule == ALB_DETECT_SLOW
                                               ? cfg->slow_threshold : cfg->threshold);
    if (own > out->severity)
        out->severity = own;
    const login *found = alb_find_breach(h, &d->events, &d->spans);
    if (found && (!*breach || alb_compare_logins(found, *breach) < 0))
        *breach = found;
    return true;
}

static bool report_network(detection *d, const network *net, alb_detection rule)
{
    const login *breach = NULL;
    alb_finding *out = alb_add_finding(d, ALB_ATTACK_BRUTE_FORCE);

    if (!out || !alb_collect_members(d) || !alb_fill_finding(d, out))
        return false;
    set_limits(out, &d->report->config, rule);
    out->scope = ALB_SCOPE_PREFIX;
    memcpy(out->ip, net->prefix, sizeof net->prefix);
    out->severity = alb_grade(out->failures, out->threshold);
    for (size_t i = 0; i < d->members.count; i++) {
        const login *found = alb_find_breach(d->members.items[i], &d->events, &d->spans);
        if (found && (!breach || alb_compare_logins(found, breach) < 0))
            breach = found;
    }
    for (size_t i = 0; i < d->members.count; i++)
        if (!fold_member(d, d->members.items[i], out, &breach))
            return false;
    if (breach)
        alb_set_breach(out, breach);
    return true;
}

static bool detect_network(detection *d, const network *net)
{
    alb_detection rule = ALB_DETECT_BURST;

    if (net->host_count < 2)
        return true;
    d->events.count = 0;
    for (host *h = net->hosts; h; h = h->next_in_net)
        if (!add_failures(d, h, false))
            return false;
    alb_sort_events(&d->events);
    if (!find_bursts(d) || !keep_shared_spans(d))
        return false;
    if (d->spans.count == 0) {
        rule = ALB_DETECT_SLOW;
        if (!find_slow_spans(d) || !keep_shared_spans(d))
            return false;
    }
    return d->spans.count == 0 || report_network(d, net, rule);
}

static bool detect_networks(detection *d)
{
    network_list list = {0};
    alb_map_init(&list.index);
    bool ok = group_hosts(d, &list);
    for (size_t i = 0; i < list.count && ok; i++)
        ok = detect_network(d, list.items[i]);
    alb_map_free(&list.index);
    free(list.items);
    return ok;
}

/* ---- Running the detectors ---- */

static bool list_cleared(detection *d)
{
    alb_report *r = d->report;
    for (size_t i = 0; i < d->ix->host_count; i++) {
        const host *h = d->ix->hosts[i];
        if (!h->cleared || h->reported)
            continue;
        void *grown = alb_grow(r->typo_ips, r->typo_ip_count, &d->typo_cap,
                               sizeof *r->typo_ips);
        if (!grown)
            return false;
        r->typo_ips = grown;
        memcpy(r->typo_ips[r->typo_ip_count++], h->ip, sizeof h->ip);
    }
    return true;
}

static bool run_detectors(detection *d)
{
    const log_index *ix = d->ix;

    for (size_t i = 0; i < ix->host_count; i++) {
        prepare_host(ix->hosts[i], i);
        forgive_typos(ix->hosts[i], &d->report->config);
    }
    if (!detect_networks(d))
        return false;
    for (size_t i = 0; i < ix->host_count; i++)
        if (!ix->hosts[i]->reported && !detect_address(d, ix->hosts[i]))
            return false;
    return alb_detect_spray(d) && list_cleared(d);
}

static int compare_findings(const void *a, const void *b)
{
    const alb_finding *x = a, *y = b;
    if (x->severity != y->severity)
        return x->severity > y->severity ? -1 : 1;
    if (x->failures != y->failures)
        return x->failures > y->failures ? -1 : 1;
    int by_ip = strcmp(x->ip, y->ip);
    if (by_ip)
        return by_ip;
    return (x->first_seen > y->first_seen) - (x->first_seen < y->first_seen);
}

alb_status alb_detect(log_index *ix, alb_report *report)
{
    detection d = {.ix = ix, .report = report};
    bool ok = run_detectors(&d);

    free(d.events.items);
    free(d.spans.items);
    free(d.members.items);
    if (ok && report->finding_count > 1)
        qsort(report->findings, report->finding_count, sizeof(alb_finding),
              compare_findings);
    return ok ? ALB_OK : ALB_ERR_NOMEM;
}

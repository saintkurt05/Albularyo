/* analyzer.c - read a log, group events by IP and run the detectors. */
#include "albularyo.h"
#include "internal.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

typedef struct {
    const void *seen_by; /* last host whose finding listed this user */
    char name[];
} user_entry;

/* One log line; `weight` is above 1 for "message repeated N times". */
typedef struct {
    int64_t time;
    unsigned long line_no;
    user_entry *user;
    const char *text; /* failures only */
    unsigned weight;
} login;

typedef struct {
    login *items;
    size_t count, cap;
} login_list;

typedef struct {
    char ip[ALB_IP_MAX];
    login_list failed, accepted;
} host;

typedef struct {
    alb_map host_index, user_index;
    host **hosts; /* first-seen order */
    size_t host_count, host_cap;
    alb_arena arena; /* hosts, users and line texts */
} log_index;

/* Indices into a host's failures. The burst counts as open from `opened`. */
typedef struct {
    size_t first, opened, last;
    uint64_t failures;
} span;

typedef struct {
    span *items;
    size_t count, cap;
    uint64_t failures, peak;
} span_list;

static unsigned clamp_unsigned(uint64_t v)
{
    return v > UINT_MAX ? UINT_MAX : (unsigned)v;
}

static char *copy_string(const char *s)
{
    size_t size = strlen(s) + 1;
    char *copy = malloc(size);
    return copy ? memcpy(copy, s, size) : NULL;
}

/* ---- Indexing ---- */

static void index_init(log_index *ix)
{
    memset(ix, 0, sizeof *ix);
    alb_map_init(&ix->host_index);
    alb_map_init(&ix->user_index);
}

static void index_free(log_index *ix)
{
    for (size_t i = 0; i < ix->host_count; i++) {
        free(ix->hosts[i]->failed.items);
        free(ix->hosts[i]->accepted.items);
    }
    free(ix->hosts);
    alb_map_free(&ix->host_index);
    alb_map_free(&ix->user_index);
    alb_arena_free(&ix->arena);
}

static host *intern_host(log_index *ix, const char *ip)
{
    host *h = alb_map_get(&ix->host_index, ip);
    if (h)
        return h;
    host **hosts = alb_grow(ix->hosts, ix->host_count, &ix->host_cap,
                            sizeof *hosts);
    if (!hosts)
        return NULL;
    ix->hosts = hosts;
    h = alb_arena_alloc(&ix->arena, sizeof *h);
    if (!h)
        return NULL;
    memset(h, 0, sizeof *h);
    memcpy(h->ip, ip, strlen(ip) + 1);
    if (!alb_map_add(&ix->host_index, h->ip, h))
        return NULL;
    ix->hosts[ix->host_count++] = h;
    return h;
}

static user_entry *intern_user(log_index *ix, const char *name)
{
    user_entry *u = alb_map_get(&ix->user_index, name);
    if (u)
        return u;
    size_t size = strlen(name) + 1;
    u = alb_arena_alloc(&ix->arena, sizeof *u + size);
    if (!u)
        return NULL;
    u->seen_by = NULL;
    memcpy(u->name, name, size);
    return alb_map_add(&ix->user_index, u->name, u) ? u : NULL;
}

/* Which lines become evidence is only known after sorting, so keep them all. */
static const char *keep_excerpt(log_index *ix, const char *line)
{
    size_t len = strlen(line);
    size_t cap = len < ALB_LINE_MAX ? len + 1 : ALB_LINE_MAX;
    char *text = alb_arena_alloc(&ix->arena, cap);
    if (text)
        alb_copy_truncated(text, cap, line, len);
    return text;
}

static bool index_event(log_index *ix, const alb_event *ev, const char *line,
                        unsigned long line_no)
{
    bool failed = ev->type == ALB_EVENT_FAILED;
    login entry = {.time = ev->time, .line_no = line_no, .weight = ev->repeat};
    host *h = intern_host(ix, ev->ip);

    entry.user = intern_user(ix, ev->user);
    if (!h || !entry.user)
        return false;
    if (failed && !(entry.text = keep_excerpt(ix, line)))
        return false;

    login_list *list = failed ? &h->failed : &h->accepted;
    login *items = alb_grow(list->items, list->count, &list->cap, sizeof *items);
    if (!items)
        return false;
    list->items = items;
    list->items[list->count++] = entry;
    return true;
}

/* ---- Reading ---- */

/*
 * Make a raw line safe to treat as a C string: drop the line ending, and the
 * NULs a crash can leave in front of a line, and mask any other NUL so it
 * cannot hide the rest of the line.
 */
static char *clean_line(char *line, size_t len)
{
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len > 0 && line[len - 1] == '\r')
        len--;
    line[len] = '\0';
    while (len > 0 && *line == '\0') {
        line++;
        len--;
    }
    for (size_t i = 0; i < len; i++)
        if (line[i] == '\0')
            line[i] = '?';
    return line;
}

static alb_status read_log(FILE *in, log_index *ix, alb_report *report)
{
    alb_status status = ALB_OK;
    char *buf = NULL;
    size_t cap = 0;
    ssize_t len;

    errno = 0;
    while ((len = getline(&buf, &cap, in)) >= 0) {
        alb_event ev;
        const char *line = clean_line(buf, (size_t)len);

        report->lines_total++;
        if (!alb_parse_line(line, report->config.year, &ev))
            continue;
        if (ev.type == ALB_EVENT_FAILED)
            report->events_failed += ev.repeat;
        else
            report->events_accepted += ev.repeat;
        if (!index_event(ix, &ev, line, report->lines_total)) {
            status = ALB_ERR_NOMEM;
            break;
        }
    }
    if (status == ALB_OK && !feof(in))
        status = errno == ENOMEM ? ALB_ERR_NOMEM : ALB_ERR_IO;
    if (ferror(in) && status == ALB_OK)
        status = ALB_ERR_IO;
    free(buf);
    return status;
}

/* ---- Brute-force detector ---- */

static int compare_logins(const void *a, const void *b)
{
    const login *x = a, *y = b;
    if (x->time != y->time)
        return x->time < y->time ? -1 : 1;
    return (x->line_no > y->line_no) - (x->line_no < y->line_no);
}

static void sort_logins(login_list *list)
{
    /* Logs are nearly always in order already. */
    for (size_t i = 1; i < list->count; i++) {
        if (compare_logins(&list->items[i - 1], &list->items[i]) > 0) {
            qsort(list->items, list->count, sizeof(login), compare_logins);
            return;
        }
    }
}

/* Sliding window over sorted failures; `left` only moves forward. */
static bool find_bursts(const login_list *failed, const alb_config *cfg,
                        span_list *spans)
{
    const login *f = failed->items;
    uint64_t in_window = 0;
    size_t left = 0;
    bool open = false;

    for (size_t i = 0; i < failed->count; i++) {
        for (; f[i].time - f[left].time > (int64_t)cfg->window; left++)
            in_window -= f[left].weight;
        in_window += f[i].weight;
        if (in_window > spans->peak)
            spans->peak = in_window;

        if (open && f[i].time - f[i - 1].time <= (int64_t)cfg->window) {
            span *current = &spans->items[spans->count - 1];
            current->last = i;
            current->failures += f[i].weight;
            spans->failures += f[i].weight;
            continue;
        }
        open = in_window >= cfg->threshold;
        if (!open)
            continue;
        span *items = alb_grow(spans->items, spans->count, &spans->cap,
                               sizeof *items);
        if (!items)
            return false;
        spans->items = items;
        spans->items[spans->count++] = (span){left, i, i, in_window};
        spans->failures += in_window;
    }
    return true;
}

/* Earliest accepted login after a burst opened and before its grace ended. */
static const login *find_compromise(const host *h, const span_list *spans)
{
    const login_list *accepted = &h->accepted;
    size_t a = 0;

    for (size_t s = 0; s < spans->count; s++) {
        const login *opened = &h->failed.items[spans->items[s].opened];
        const login *last = &h->failed.items[spans->items[s].last];

        while (a < accepted->count &&
               compare_logins(&accepted->items[a], opened) < 0)
            a++;
        if (a < accepted->count &&
            accepted->items[a].time <= last->time + ALB_COMPROMISE_GRACE)
            return &accepted->items[a];
    }
    return NULL;
}

static alb_severity grade(uint64_t failures, unsigned threshold, bool compromise)
{
    if (compromise || failures >= (uint64_t)threshold * 10)
        return ALB_SEV_CRITICAL;
    return failures >= (uint64_t)threshold * 4 ? ALB_SEV_HIGH : ALB_SEV_MEDIUM;
}

static bool fill_bursts(alb_finding *out, const host *h, const span_list *spans)
{
    out->bursts = calloc(spans->count, sizeof *out->bursts);
    if (!out->bursts)
        return false;
    out->burst_count = spans->count;
    for (size_t s = 0; s < spans->count; s++) {
        const span *sp = &spans->items[s];
        out->bursts[s] = (alb_burst){
            .start = h->failed.items[sp->first].time,
            .end = h->failed.items[sp->last].time,
            .failures = clamp_unsigned(sp->failures),
        };
    }
    out->first_seen = out->bursts[0].start;
    out->last_seen = out->bursts[spans->count - 1].end;
    return true;
}

static bool add_user(alb_finding *out, size_t *cap, const host *h, user_entry *user)
{
    if (user->seen_by == h)
        return true;
    char **users = alb_grow(out->users, out->user_count, cap, sizeof *users);
    if (!users)
        return false;
    out->users = users;
    char *name = copy_string(user->name);
    if (!name)
        return false;
    out->users[out->user_count++] = name;
    user->seen_by = h;
    return true;
}

static bool add_evidence(alb_finding *out, const login *entry)
{
    if (out->evidence_count == ALB_EVIDENCE_MAX)
        return true;
    char *text = copy_string(entry->text);
    if (!text)
        return false;
    out->evidence[out->evidence_count++] = (alb_evidence){entry->line_no, text};
    return true;
}

static bool fill_users_and_evidence(alb_finding *out, const host *h,
                                    const span_list *spans)
{
    size_t user_cap = 0;

    out->evidence = calloc(ALB_EVIDENCE_MAX, sizeof *out->evidence);
    if (!out->evidence)
        return false;
    for (size_t s = 0; s < spans->count; s++) {
        for (size_t i = spans->items[s].first; i <= spans->items[s].last; i++) {
            const login *entry = &h->failed.items[i];
            if (!add_user(out, &user_cap, h, entry->user) ||
                !add_evidence(out, entry))
                return false;
        }
    }
    return true;
}

static bool fill_brute_force(alb_finding *out, const host *h,
                             const span_list *spans, const alb_config *cfg)
{
    uint64_t total = 0;
    for (size_t i = 0; i < h->failed.count; i++)
        total += h->failed.items[i].weight;

    const login *breach = find_compromise(h, spans);
    out->rule = alb_rule_get(ALB_ATTACK_BRUTE_FORCE);
    memcpy(out->ip, h->ip, sizeof out->ip);
    out->severity = grade(spans->failures, cfg->threshold, breach != NULL);
    out->failures = clamp_unsigned(spans->failures);
    out->total_failures = clamp_unsigned(total);
    out->peak_in_window = clamp_unsigned(spans->peak);
    if (breach) {
        out->compromise_suspected = true;
        memcpy(out->compromised_user, breach->user->name,
               strlen(breach->user->name) + 1);
    }
    return fill_bursts(out, h, spans) && fill_users_and_evidence(out, h, spans);
}

/* ---- Running detectors ---- */

/* A detector sets out->rule if it found something. `out` starts zeroed, and
 * whatever it holds on failure is released with the report. */
typedef alb_status (*detector)(const host *h, const alb_config *cfg,
                               alb_finding *out);

static alb_status detect_brute_force(const host *h, const alb_config *cfg,
                                     alb_finding *out)
{
    span_list spans = {0};
    bool ok = find_bursts(&h->failed, cfg, &spans);
    if (ok && spans.count > 0)
        ok = fill_brute_force(out, h, &spans, cfg);
    free(spans.items);
    return ok ? ALB_OK : ALB_ERR_NOMEM;
}

static const detector detectors[ALB_ATTACK_COUNT] = {
    [ALB_ATTACK_BRUTE_FORCE] = detect_brute_force,
};

static int compare_findings(const void *a, const void *b)
{
    const alb_finding *x = a, *y = b;
    if (x->severity != y->severity)
        return x->severity > y->severity ? -1 : 1;
    if (x->failures != y->failures)
        return x->failures > y->failures ? -1 : 1;
    int by_ip = strcmp(x->ip, y->ip);
    return by_ip ? by_ip : (int)x->rule->attack - (int)y->rule->attack;
}

static alb_status run_detectors(log_index *ix, alb_report *report)
{
    size_t cap = 0;

    for (size_t i = 0; i < ix->host_count; i++) {
        host *h = ix->hosts[i];
        sort_logins(&h->failed);
        sort_logins(&h->accepted);
        for (size_t d = 0; d < ALB_ATTACK_COUNT; d++) {
            alb_finding *findings = alb_grow(
                report->findings, report->finding_count, &cap, sizeof *findings);
            if (!findings)
                return ALB_ERR_NOMEM;
            report->findings = findings;
            alb_finding *slot = &report->findings[report->finding_count];
            memset(slot, 0, sizeof *slot);
            alb_status status = detectors[d](h, &report->config, slot);
            if (slot->rule)
                report->finding_count++;
            if (status != ALB_OK)
                return status;
        }
    }
    if (report->finding_count > 1)
        qsort(report->findings, report->finding_count, sizeof(alb_finding),
              compare_findings);
    return ALB_OK;
}

/* ---- Public API ---- */

void alb_config_init(alb_config *cfg)
{
    cfg->threshold = ALB_DEFAULT_THRESHOLD;
    cfg->window = ALB_DEFAULT_WINDOW;
    cfg->year = 0;
}

static int current_year(void)
{
    struct tm tm;
    time_t now = time(NULL);
    return localtime_r(&now, &tm) ? tm.tm_year + 1900 : 1970;
}

alb_status alb_analyze_stream(FILE *in, const char *source,
                              const alb_config *cfg, alb_report *out)
{
    if (!out)
        return ALB_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (!in || !source || !cfg || cfg->threshold < 1 || cfg->window < 1 ||
        cfg->year < 0 || cfg->year > 9999)
        return ALB_ERR_ARG;

    out->config = *cfg;
    if (out->config.year == 0)
        out->config.year = current_year();
    out->source = copy_string(source);
    if (!out->source)
        return ALB_ERR_NOMEM;

    log_index ix;
    index_init(&ix);
    alb_status status = read_log(in, &ix, out);
    if (status == ALB_OK)
        status = run_detectors(&ix, out);
    out->unique_ips = ix.host_count;
    index_free(&ix);
    if (status != ALB_OK)
        alb_report_free(out);
    return status;
}

alb_status alb_analyze_file(const char *path, const alb_config *cfg,
                            alb_report *out)
{
    if (!out)
        return ALB_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (!path)
        return ALB_ERR_ARG;
    if (strcmp(path, "-") == 0)
        return alb_analyze_stream(stdin, path, cfg, out);

    FILE *in = fopen(path, "rb");
    if (!in)
        return ALB_ERR_IO;
    alb_status status = alb_analyze_stream(in, path, cfg, out);
    int saved = errno;
    fclose(in);
    errno = saved;
    return status;
}

static void finding_free(alb_finding *f)
{
    for (size_t i = 0; i < f->user_count; i++)
        free(f->users[i]);
    for (size_t i = 0; i < f->evidence_count; i++)
        free(f->evidence[i].text);
    free(f->users);
    free(f->evidence);
    free(f->bursts);
}

void alb_report_free(alb_report *report)
{
    if (!report)
        return;
    for (size_t i = 0; i < report->finding_count; i++)
        finding_free(&report->findings[i]);
    free(report->findings);
    free(report->source);
    memset(report, 0, sizeof *report);
}

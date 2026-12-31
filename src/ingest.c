/* ingest.c - read log streams and group their login events by IP. */
#include "albularyo.h"
#include "internal.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

/* ---- Indexing ---- */

void alb_index_init(log_index *ix)
{
    memset(ix, 0, sizeof *ix);
    alb_map_init(&ix->host_index);
    alb_map_init(&ix->user_index);
}

void alb_index_free(log_index *ix)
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
    memset(u, 0, sizeof *u);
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
                        unsigned file, unsigned long line_no)
{
    bool failed = ev->type == ALB_EVENT_FAILED;
    login entry = {.time = ev->time, .line_no = line_no, .file = file,
                   .weight = ev->repeat, .by_key = ev->by_key};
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

static bool parse(const char *line, int year, int64_t latest, alb_event *ev)
{
    return year != 0 ? alb_parse_line(line, year, ev)
                     : alb_parse_line_before(line, latest, ev);
}

alb_status alb_ingest(FILE *in, unsigned file, int64_t latest, log_index *ix,
                      alb_report *report)
{
    const alb_netlist *ignore = report->config.ignore;
    unsigned long line_no = 0;
    alb_status status = ALB_OK;
    char *buf = NULL;
    size_t cap = 0;
    ssize_t len;

    errno = 0;
    while ((len = getline(&buf, &cap, in)) >= 0) {
        alb_event ev;
        const char *line = clean_line(buf, (size_t)len);

        report->lines_total++;
        line_no++;
        if (!parse(line, report->config.year, latest, &ev))
            continue;
        if (ignore && alb_netlist_contains(ignore, ev.ip)) {
            report->events_ignored += ev.repeat;
            continue;
        }
        if (ev.type == ALB_EVENT_FAILED)
            report->events_failed += ev.repeat;
        else
            report->events_accepted += ev.repeat;
        if (!index_event(ix, &ev, line, file, line_no)) {
            status = ALB_ERR_NOMEM;
            break;
        }
    }
    if (status == ALB_OK && !feof(in))
        status = errno == ENOMEM ? ALB_ERR_NOMEM : ALB_ERR_IO;
    if (ferror(in) && status == ALB_OK)
        status = ALB_ERR_IO;
    int saved = errno;
    free(buf);
    errno = saved;
    return status;
}

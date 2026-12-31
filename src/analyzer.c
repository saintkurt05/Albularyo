/* analyzer.c - the public analysis API: open logs, ingest, detect, release. */
#include "albularyo.h"
#include "internal.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

void alb_config_init(alb_config *cfg)
{
    *cfg = (alb_config){
        .threshold = ALB_DEFAULT_THRESHOLD,
        .window = ALB_DEFAULT_WINDOW,
        .slow_threshold = ALB_DEFAULT_SLOW_THRESHOLD,
        .slow_window = ALB_DEFAULT_SLOW_WINDOW,
        .slow_users = ALB_DEFAULT_SLOW_USERS,
        .spray_sources = ALB_DEFAULT_SPRAY_SOURCES,
        .spray_window = ALB_DEFAULT_SPRAY_WINDOW,
        .typo_limit = ALB_DEFAULT_TYPO_LIMIT,
    };
}

static bool valid_config(const alb_config *cfg)
{
    return cfg && cfg->threshold >= 1 && cfg->window >= 1 &&
           cfg->slow_window >= 1 && cfg->slow_users >= 1 &&
           cfg->spray_window >= 1 && cfg->spray_sources != 1 &&
           cfg->year >= 0 && cfg->year <= 9999;
}

/* The local wall clock of `when`, on the same scale as syslog stamps. */
static int64_t wall_clock(time_t when)
{
    struct tm tm;
    tzset(); /* localtime_r alone need not read TZ */
    if (!localtime_r(&when, &tm))
        return (int64_t)when;
    return alb_civil_time(tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                          tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec);
}

/* Newest moment a line of this stream can carry: a regular file's last change,
 * even when the shell opened it as stdin, or now for pipes. A date of zero means
 * the real one was lost, as in some archives and images. One day covers logs
 * written in another zone. */
static int64_t latest_stamp(FILE *in)
{
    struct stat st;
    int fd = fileno(in); /* -1 for memory streams */
    time_t when = time(NULL);
    if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_mtime > 0)
        when = st.st_mtime;
    return wall_clock(when) + 24 * 60 * 60;
}

static alb_status begin(const alb_config *cfg, size_t files, alb_report *out)
{
    if (!out)
        return ALB_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (!valid_config(cfg) || files == 0)
        return ALB_ERR_ARG;
    out->config = *cfg;
    out->files = calloc(files, sizeof *out->files);
    return out->files ? ALB_OK : ALB_ERR_NOMEM;
}

static alb_status add_stream(FILE *in, const char *name, log_index *ix,
                             alb_report *out)
{
    char *copy = alb_copy_string(name);
    if (!copy)
        return ALB_ERR_NOMEM;
    out->files[out->file_count++] = copy;
    return alb_ingest(in, (unsigned)(out->file_count - 1), latest_stamp(in), ix,
                      out);
}

static alb_status add_path(const char *path, log_index *ix, alb_report *out)
{
    if (strcmp(path, "-") == 0)
        return add_stream(stdin, path, ix, out);
    FILE *in = fopen(path, "rb");
    if (!in)
        return ALB_ERR_IO;
    alb_status status = add_stream(in, path, ix, out);
    int saved = errno;
    fclose(in);
    errno = saved;
    return status;
}

static alb_status finish(alb_status status, log_index *ix, alb_report *out)
{
    int saved = errno;
    if (status == ALB_OK)
        status = alb_detect(ix, out);
    out->unique_ips = ix->host_count;
    alb_index_free(ix);
    if (status != ALB_OK)
        alb_report_free(out);
    errno = saved;
    return status;
}

alb_status alb_analyze_stream(FILE *in, const char *source,
                              const alb_config *cfg, alb_report *out)
{
    log_index ix;
    alb_status status = begin(cfg, in && source ? 1 : 0, out);
    if (status != ALB_OK)
        return status;
    alb_index_init(&ix);
    return finish(add_stream(in, source, &ix, out), &ix, out);
}

alb_status alb_analyze_files(const char *const *paths, size_t count,
                             const alb_config *cfg, alb_report *out,
                             size_t *failed)
{
    log_index ix;
    size_t i = 0;
    alb_status status = begin(cfg, paths ? count : 0, out);

    if (failed)
        *failed = 0;
    if (status != ALB_OK)
        return status;
    alb_index_init(&ix);
    for (; i < count && status == ALB_OK; i++)
        status = paths[i] ? add_path(paths[i], &ix, out) : ALB_ERR_ARG;
    if (failed && i > 0)
        *failed = i - 1;
    return finish(status, &ix, out);
}

alb_status alb_analyze_file(const char *path, const alb_config *cfg,
                            alb_report *out)
{
    return alb_analyze_files(&path, 1, cfg, out, NULL);
}

static void finding_free(alb_finding *f)
{
    for (size_t i = 0; i < f->user_count; i++)
        free(f->users[i]);
    for (size_t i = 0; i < f->evidence_count; i++)
        free(f->evidence[i].text);
    free(f->sources);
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
    for (size_t i = 0; i < report->file_count; i++)
        free(report->files[i]);
    free(report->files);
    free(report->typo_ips);
    memset(report, 0, sizeof *report);
}

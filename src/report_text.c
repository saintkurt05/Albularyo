/* report_text.c - the report for people, about 80 columns wide. */
#include "albularyo.h"
#include "internal.h"

#include <string.h>

#define WIDTH 80
#define USERS_SHOWN 12
#define BURSTS_SHOWN 6
#define SOURCES_SHOWN 10
#define FILES_SHOWN 8
#define CLEARED_SHOWN 10
#define LINES_SHOWN 3

#define RESET "\x1b[0m"
#define BOLD "\x1b[1m"
#define GREEN "\x1b[1;32m"
#define MAGENTA "\x1b[1;35m"
#define CYAN "\x1b[1;36m"

typedef struct {
    FILE *out;
    bool color;
} printer;

static void paint(const printer *p, const char *code)
{
    if (p->color)
        fputs(code, p->out);
}

static const char *severity_color(alb_severity sev)
{
    switch (sev) {
    case ALB_SEV_MEDIUM:   return "\x1b[1;33m";
    case ALB_SEV_HIGH:     return "\x1b[1;31m";
    case ALB_SEV_CRITICAL: return "\x1b[1;37;41m";
    }
    return BOLD;
}

/* ---- Untrusted text ---- */

/* C1 controls act like escape sequences on some terminals; the others can
 * reorder or split what the reader sees. */
static bool is_deceptive(uint32_t cp)
{
    return cp < 0x20 || (cp >= 0x7F && cp < 0xA0) || cp == 0x061C ||
           (cp >= 0x200B && cp <= 0x200F) || (cp >= 0x2028 && cp <= 0x202E) ||
           (cp >= 0x2060 && cp <= 0x2069) || cp == 0xFEFF;
}

/* Print log-derived text with anything a terminal might act on as \xNN.
 * Returns the approximate number of columns used. */
static int put_untrusted(FILE *out, const char *s)
{
    int columns = 0;
    while (*s) {
        uint32_t cp;
        size_t len = alb_utf8_decode(s, &cp);
        if (len > 0 && !is_deceptive(cp)) {
            fwrite(s, 1, len, out);
            columns++;
        } else {
            len = len ? len : 1;
            for (size_t i = 0; i < len; i++)
                columns += fprintf(out, "\\x%02x", (unsigned)(unsigned char)s[i]);
        }
        s += len;
    }
    return columns;
}

/* ---- Layout ---- */

static void put_repeated(FILE *out, char c, int count)
{
    while (count-- > 0)
        putc(c, out);
}

/* "+-- LABEL: title -----" */
static void put_heading(const printer *p, const char *code, const char *label,
                        const char *title)
{
    fputs("+-- ", p->out);
    paint(p, code);
    int used = 4 + fprintf(p->out, "%s: %s", label, title);
    paint(p, RESET);
    putc(' ', p->out);
    put_repeated(p->out, '-', WIDTH - used - 1);
    putc('\n', p->out);
}

/* Word-wrap trusted ASCII text; `rest` prefixes every line but the first. */
static void put_wrapped(FILE *out, const char *first, const char *rest,
                        const char *text)
{
    int column = fprintf(out, "%s", first);
    bool line_start = true;

    while (*text) {
        int word = (int)strcspn(text, " ");
        if (!line_start && column + 1 + word > WIDTH) {
            putc('\n', out);
            column = fprintf(out, "%s", rest);
            line_start = true;
        }
        column += fprintf(out, "%s%.*s", line_start ? "" : " ", word, text);
        line_start = false;
        text += word;
        text += strspn(text, " ");
    }
    putc('\n', out);
}

static void put_label(const printer *p, const char *label)
{
    fputs("|  ", p->out);
    paint(p, BOLD);
    fprintf(p->out, "%-12s", label);
    paint(p, RESET);
}

static const char *plural(uint64_t n, const char *one, const char *many)
{
    return n == 1 ? one : many;
}

/* "60 seconds", "24 hours": the largest unit that keeps the number whole. */
static void put_duration(FILE *out, unsigned seconds)
{
    if (seconds >= 7200 && seconds % 3600 == 0)
        fprintf(out, "%u hours", seconds / 3600);
    else if (seconds >= 120 && seconds % 60 == 0)
        fprintf(out, "%u minutes", seconds / 60);
    else
        fprintf(out, "%u %s", seconds, plural(seconds, "second", "seconds"));
}

/* ---- Finding ---- */

static void put_diagnosis(const printer *p, const alb_finding *f)
{
    put_heading(p, MAGENTA, "DIAGNOSIS", f->rule->creature);
    put_wrapped(p->out, "|  ", "|  ", f->rule->epithet);
    fputs("|\n", p->out);
    put_wrapped(p->out, "|  ", "|  ", f->rule->warning);
    fputs("|\n", p->out);
}

static void put_users(const printer *p, const alb_finding *f)
{
    int column = 15;

    put_label(p, "Usernames");
    for (size_t i = 0; i < f->user_count && i < USERS_SHOWN; i++) {
        if (i > 0) {
            fputs(",", p->out);
            /* Longest name is ALB_USER_MAX, so this keeps normal names tidy. */
            if (column + 2 + (int)strlen(f->users[i]) > WIDTH - 1) {
                fprintf(p->out, "\n|  %-12s", "");
                column = 15;
            } else {
                putc(' ', p->out);
                column += 2;
            }
        }
        column += f->users[i][0] ? put_untrusted(p->out, f->users[i])
                                 : fprintf(p->out, "(empty)");
    }
    if (f->user_count > USERS_SHOWN)
        fprintf(p->out, "\n|  %-12sand %zu more", "", f->user_count - USERS_SHOWN);
    putc('\n', p->out);
}

/* What the rule calls the periods it found. */
static const char *spans_name(alb_detection d)
{
    switch (d) {
    case ALB_DETECT_BURST: return "bursts";
    case ALB_DETECT_SLOW:  return "slow spans";
    case ALB_DETECT_SPRAY: return "the spray";
    }
    return "spans";
}

static void put_bursts(const printer *p, const alb_finding *f)
{
    char start[ALB_TIME_MAX], end[ALB_TIME_MAX];

    for (size_t i = 0; i < f->burst_count && i < BURSTS_SHOWN; i++) {
        const alb_burst *b = &f->bursts[i];
        alb_format_time(b->start, start, sizeof start);
        alb_format_time(b->end, end, sizeof end);
        put_label(p, i ? "" : f->detection == ALB_DETECT_BURST ? "Bursts" : "Periods");
        fprintf(p->out, "%s to %s, %u %s\n", start, end, b->failures,
                plural(b->failures, "failure", "failures"));
    }
    if (f->burst_count > BURSTS_SHOWN)
        fprintf(p->out, "|  %-12sand %zu more\n", "", f->burst_count - BURSTS_SHOWN);
}

static void put_compromise(const printer *p, const alb_finding *f)
{
    put_label(p, "Compromise");
    if (!f->compromise_suspected) {
        fputs(f->scope == ALB_SCOPE_DISTRIBUTED
                  ? "A source that got in is listed as its own Aswang finding\n"
                  : "No password login seen from this source after it began\n",
              p->out);
        return;
    }
    paint(p, severity_color(ALB_SEV_CRITICAL));
    fputs("SUSPECTED", p->out);
    paint(p, RESET);
    fputs(": this source then logged in as ", p->out);
    if (f->compromised_user[0])
        put_untrusted(p->out, f->compromised_user);
    else
        fputs("(empty)", p->out);
    putc('\n', p->out);
}

static void put_sources(const printer *p, const alb_finding *f)
{
    if (f->scope == ALB_SCOPE_ADDRESS) {
        put_label(p, "Source IP");
        fprintf(p->out, "%s\n", f->ip);
        return;
    }
    if (f->scope == ALB_SCOPE_PREFIX) {
        put_label(p, "Network");
        fprintf(p->out, "%s\n", f->ip);
    }
    put_label(p, "Sources");
    fprintf(p->out, "%zu %s\n", f->source_count,
            plural(f->source_count, "address", "addresses"));
    for (size_t i = 0; i < f->source_count && i < SOURCES_SHOWN; i++)
        fprintf(p->out, "|  %-12s%s, %u %s\n", "", f->sources[i].ip,
                f->sources[i].failures,
                plural(f->sources[i].failures, "failure", "failures"));
    if (f->source_count > SOURCES_SHOWN)
        fprintf(p->out, "|  %-12sand %zu more\n", "", f->source_count - SOURCES_SHOWN);
}

static void put_detection(const printer *p, const alb_finding *f)
{
    put_label(p, "Detected by");
    switch (f->detection) {
    case ALB_DETECT_BURST:
        fprintf(p->out, "burst rule, %u failures within ", f->threshold);
        break;
    case ALB_DETECT_SLOW:
        fprintf(p->out, "slow-burn rule, %u failures within ", f->threshold);
        break;
    case ALB_DETECT_SPRAY:
        fprintf(p->out, "spray rule, %u sources within ", f->threshold);
        break;
    }
    put_duration(p->out, f->window);
    putc('\n', p->out);
}

/* Where to start reading. The JSON report has the lines themselves. */
static void put_lines(const printer *p, const alb_report *r, const alb_finding *f)
{
    for (size_t i = 0; i < f->evidence_count && i < LINES_SHOWN; i++) {
        put_label(p, i ? "" : "First lines");
        put_untrusted(p->out, r->files[f->evidence[i].file]);
        fprintf(p->out, ":%lu\n", f->evidence[i].line_no);
    }
}

static void put_time(const printer *p, const char *label, int64_t t)
{
    char stamp[ALB_TIME_MAX];
    put_label(p, label);
    alb_format_time(t, stamp, sizeof stamp);
    fprintf(p->out, "%s\n", stamp);
}

static void put_facts(const printer *p, const alb_report *r, const alb_finding *f)
{
    put_sources(p, f);
    put_label(p, "Severity");
    fprintf(p->out, "%s\n", alb_severity_name(f->severity));
    put_detection(p, f);
    put_label(p, "Failures");
    fprintf(p->out, "%u in %s, %u in total\n", f->failures,
            spans_name(f->detection), f->total_failures);
    put_label(p, "Peak rate");
    fprintf(p->out, "%u within ", f->peak_in_window);
    put_duration(p->out, f->window);
    putc('\n', p->out);
    put_time(p, "First seen", f->first_seen);
    put_time(p, "Last seen", f->last_seen);
    put_users(p, f);
    put_bursts(p, f);
    put_lines(p, r, f);
    put_compromise(p, f);
}

static void put_technical(const printer *p, const alb_report *r, const alb_finding *f)
{
    char title[96];

    snprintf(title, sizeof title, "%s (MITRE ATT&CK %s)", f->rule->attack_name,
             f->rule->mitre_id);
    put_heading(p, CYAN, "TECHNICAL BREAKDOWN", title);
    put_wrapped(p->out, "|  ", "|  ", f->rule->explanation);
    fputs("|\n", p->out);
    put_facts(p, r, f);
    fputs("|\n", p->out);
    put_heading(p, GREEN, "REMEDY", "what to do");
    for (size_t i = 0; f->rule->mitigations[i]; i++) {
        char number[24];
        snprintf(number, sizeof number, "|  %zu. ", i + 1);
        put_wrapped(p->out, number, "|     ", f->rule->mitigations[i]);
    }
    putc('+', p->out);
    put_repeated(p->out, '-', WIDTH - 1);
    putc('\n', p->out);
}

static void put_finding(const printer *p, const alb_report *r, size_t index)
{
    const alb_finding *f = &r->findings[index];

    fprintf(p->out, "\n[%zu/%zu] ", index + 1, r->finding_count);
    paint(p, severity_color(f->severity));
    for (const char *s = alb_severity_name(f->severity); *s; s++)
        putc(*s - 'a' + 'A', p->out);
    paint(p, RESET);
    fprintf(p->out, "  %s from ", f->rule->creature);
    if (f->scope == ALB_SCOPE_DISTRIBUTED)
        fprintf(p->out, "%zu addresses\n", f->source_count);
    else
        fprintf(p->out, "%s\n", f->ip);
    put_diagnosis(p, f);
    put_technical(p, r, f);
}

/* ---- Report ---- */

/* "Logs     ", padded to the column the header values start in. */
static void put_header_label(const printer *p, const char *label)
{
    fprintf(p->out, "%-9s", label);
}

static void put_files(const printer *p, const alb_report *r)
{
    for (size_t i = 0; i < r->file_count && i < FILES_SHOWN; i++) {
        put_header_label(p, i ? "" : plural(r->file_count, "Log", "Logs"));
        put_untrusted(p->out, r->files[i]);
        putc('\n', p->out);
    }
    if (r->file_count > FILES_SHOWN)
        fprintf(p->out, "%-9sand %zu more\n", "", r->file_count - FILES_SHOWN);
}

static void put_rules(const printer *p, const alb_config *c)
{
    put_header_label(p, "Rules");
    fprintf(p->out, "burst: %u or more failures from one source within ", c->threshold);
    put_duration(p->out, c->window);
    putc('\n', p->out);

    put_header_label(p, "");
    if (c->slow_threshold > 0) {
        fprintf(p->out, "slow burn: %u or more that name %u or more users within ",
                c->slow_threshold, c->slow_users);
        put_duration(p->out, c->slow_window);
        putc('\n', p->out);
    } else {
        fputs("slow burn: off\n", p->out);
    }

    put_header_label(p, "");
    if (c->spray_sources > 0) {
        fprintf(p->out, "spray: %u or more sources sharing usernames within ",
                c->spray_sources);
        put_duration(p->out, c->spray_window);
        putc('\n', p->out);
    } else {
        fputs("spray: off\n", p->out);
    }

    put_header_label(p, "");
    if (c->typo_limit > 0)
        fprintf(p->out, "typos: up to %u failures forgiven if the login then succeeds\n",
                c->typo_limit);
    else
        fputs("typos: not forgiven\n", p->out);
}

/* Addresses that reached the limit but are not reported, so nothing is hidden. */
static void put_cleared(const printer *p, const alb_report *r)
{
    if (r->typo_ip_count == 0)
        return;
    put_header_label(p, "Cleared");
    fprintf(p->out, "%zu %s reached the burst limit with typos before a login:\n",
            r->typo_ip_count, plural(r->typo_ip_count, "IP", "IPs"));
    for (size_t i = 0; i < r->typo_ip_count && i < CLEARED_SHOWN; i++)
        fprintf(p->out, "%-9s%s\n", "", r->typo_ips[i]);
    if (r->typo_ip_count > CLEARED_SHOWN)
        fprintf(p->out, "%-9sand %zu more\n", "", r->typo_ip_count - CLEARED_SHOWN);
}

static void put_header(const printer *p, const alb_report *r)
{
    paint(p, BOLD);
    fprintf(p->out, "ALBULARYO %s", ALB_VERSION);
    paint(p, RESET);
    fputs("  security log diagnosis\n", p->out);
    put_repeated(p->out, '=', WIDTH);
    putc('\n', p->out);
    put_files(p, r);
    put_header_label(p, "Scanned");
    fprintf(p->out, "%lu %s, %zu unique %s\n", r->lines_total,
            plural(r->lines_total, "line", "lines"), r->unique_ips,
            plural(r->unique_ips, "IP", "IPs"));
    put_header_label(p, "Logins");
    fprintf(p->out, "%lu failed, %lu accepted", r->events_failed, r->events_accepted);
    if (r->events_ignored > 0)
        fprintf(p->out, ", %lu ignored (trusted networks)", r->events_ignored);
    putc('\n', p->out);
    put_rules(p, &r->config);
    put_cleared(p, r);
}

static const char *clean_message(const alb_report *r)
{
    if (r->events_failed + r->events_accepted + r->events_ignored == 0)
        return "No SSH login events were recognized, so check that this is an "
               "sshd auth log.";
    if (r->events_failed + r->events_accepted == 0)
        return "Every login came from a trusted network, so there was nothing "
               "to judge.";
    return "No source reached the limits above. Attacks that stay below them, "
           "such as slow guessing of one account, are not reported.";
}

static void put_clean(const printer *p, const alb_report *r)
{
    putc('\n', p->out);
    paint(p, GREEN);
    fputs("All quiet. No creature is sitting in your trees.", p->out);
    paint(p, RESET);
    putc('\n', p->out);
    put_wrapped(p->out, "", "", clean_message(r));
}

alb_status alb_report_write_text(const alb_report *r, FILE *out, bool color)
{
    if (!r || !out)
        return ALB_ERR_ARG;
    printer p = {out, color};

    put_header(&p, r);
    if (r->finding_count == 0)
        put_clean(&p, r);
    for (size_t i = 0; i < r->finding_count; i++)
        put_finding(&p, r, i);
    return fflush(out) != 0 || ferror(out) ? ALB_ERR_IO : ALB_OK;
}

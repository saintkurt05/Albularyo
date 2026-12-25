/* report_text.c - the report for people, about 80 columns wide. */
#include "albularyo.h"
#include "internal.h"

#include <string.h>

#define WIDTH 80
#define USERS_SHOWN 12
#define BURSTS_SHOWN 6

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

static void put_bursts(const printer *p, const alb_finding *f)
{
    char start[ALB_TIME_MAX], end[ALB_TIME_MAX];

    for (size_t i = 0; i < f->burst_count && i < BURSTS_SHOWN; i++) {
        const alb_burst *b = &f->bursts[i];
        alb_format_time(b->start, start, sizeof start);
        alb_format_time(b->end, end, sizeof end);
        put_label(p, i ? "" : "Bursts");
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
        fputs("No successful login seen from this IP after a burst began\n", p->out);
        return;
    }
    paint(p, severity_color(ALB_SEV_CRITICAL));
    fputs("SUSPECTED", p->out);
    paint(p, RESET);
    fputs(": this IP then logged in as ", p->out);
    put_untrusted(p->out, f->compromised_user);
    putc('\n', p->out);
}

static void put_facts(const printer *p, const alb_finding *f, unsigned window)
{
    char stamp[ALB_TIME_MAX];

    put_label(p, "Source IP");
    fprintf(p->out, "%s\n", f->ip);
    put_label(p, "Severity");
    fprintf(p->out, "%s\n", alb_severity_name(f->severity));
    put_label(p, "Failures");
    fprintf(p->out, "%u in bursts, %u in total\n", f->failures, f->total_failures);
    put_label(p, "Peak rate");
    fprintf(p->out, "%u within %u %s\n", f->peak_in_window, window,
            plural(window, "second", "seconds"));
    put_label(p, "First seen");
    alb_format_time(f->first_seen, stamp, sizeof stamp);
    fprintf(p->out, "%s\n", stamp);
    put_label(p, "Last seen");
    alb_format_time(f->last_seen, stamp, sizeof stamp);
    fprintf(p->out, "%s\n", stamp);
    put_users(p, f);
    put_bursts(p, f);
    put_compromise(p, f);
}

static void put_technical(const printer *p, const alb_finding *f, unsigned window)
{
    char title[96];

    snprintf(title, sizeof title, "%s (MITRE ATT&CK %s)", f->rule->attack_name,
             f->rule->mitre_id);
    put_heading(p, CYAN, "TECHNICAL BREAKDOWN", title);
    put_wrapped(p->out, "|  ", "|  ", f->rule->explanation);
    fputs("|\n", p->out);
    put_facts(p, f, window);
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
    fprintf(p->out, "  %s from %s\n", f->rule->creature, f->ip);
    put_diagnosis(p, f);
    put_technical(p, f, r->config.window);
}

/* ---- Report ---- */

static void put_header(const printer *p, const alb_report *r)
{
    paint(p, BOLD);
    fprintf(p->out, "ALBULARYO %s", ALB_VERSION);
    paint(p, RESET);
    fputs("  security log diagnosis\n", p->out);
    put_repeated(p->out, '=', WIDTH);
    fputs("\nLog      ", p->out);
    put_untrusted(p->out, r->source ? r->source : "");
    fprintf(p->out, "\nScanned  %lu %s, %zu unique %s\n", r->lines_total,
            plural(r->lines_total, "line", "lines"), r->unique_ips,
            plural(r->unique_ips, "IP", "IPs"));
    fprintf(p->out, "Logins   %lu failed, %lu accepted\n", r->events_failed,
            r->events_accepted);
    fprintf(p->out, "Rule     %u or more failures from one IP within %u %s\n",
            r->config.threshold, r->config.window,
            plural(r->config.window, "second", "seconds"));
}

static void put_clean(const printer *p, const alb_report *r)
{
    putc('\n', p->out);
    paint(p, GREEN);
    fputs("All quiet. No creature is sitting in your trees.", p->out);
    paint(p, RESET);
    putc('\n', p->out);
    if (r->events_failed + r->events_accepted == 0)
        put_wrapped(p->out, "", "",
                    "No SSH login events were recognized, so check that this is "
                    "an sshd auth log.");
    else
        put_wrapped(p->out, "", "",
                    "No IP reached the brute-force threshold. Slower attacks can "
                    "stay below it; try a larger --window to look for them.");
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

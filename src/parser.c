/* parser.c - turn one sshd log line into an event. */
#include "albularyo.h"
#include "internal.h"

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>

/* No real syslog daemon folds this many lines into one; larger counts are
 * corrupt or hostile and must not drown out the rest of the report. */
#define REPEAT_MAX 1000000U
#define SECONDS_PER_DAY 86400

/* ---- Small scanning helpers: advance *p only on success ---- */

static bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static bool skip_text(const char **p, const char *text)
{
    size_t len = strlen(text);
    if (strncmp(*p, text, len) != 0)
        return false;
    *p += len;
    return true;
}

/* Exactly `digits` decimal digits. */
static bool scan_fixed(const char **p, int digits, int *value)
{
    int v = 0;
    for (int i = 0; i < digits; i++) {
        if (!is_digit((*p)[i]))
            return false;
        v = v * 10 + ((*p)[i] - '0');
    }
    *p += digits;
    *value = v;
    return true;
}

/* One or more digits, saturating at max. */
static bool scan_number(const char **p, unsigned max, unsigned *value)
{
    uint64_t v = 0;
    if (!is_digit(**p))
        return false;
    for (; is_digit(**p); (*p)++) {
        v = v * 10 + (uint64_t)(**p - '0');
        if (v > max)
            v = max;
    }
    *value = (unsigned)v;
    return true;
}

/* ---- Dates (proleptic Gregorian, independent of locale and TZ) ---- */

static bool is_leap(int y)
{
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

static int days_in_month(int y, int m)
{
    static const int days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return m == 2 && is_leap(y) ? 29 : days[m - 1];
}

/* Years start in March here so the leap day comes last; 400-year eras make the
 * arithmetic exact. 719468 is the day number of 1970-01-01 from 0000-03-01. */
static int64_t days_from_civil(int64_t y, int m, int d)
{
    if (m <= 2)
        y--;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

int64_t alb_civil_time(int year, int month, int day, int seconds)
{
    return days_from_civil(year, month, day) * SECONDS_PER_DAY + seconds;
}

/* The inverse of days_from_civil. */
static void civil_from_days(int64_t days, int64_t *y, int64_t *m, int64_t *d)
{
    days += 719468;
    int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    int64_t doe = days - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = yoe + era * 400 + (*m <= 2 ? 1 : 0);
}

void alb_format_time(int64_t t, char *buf, size_t len)
{
    int64_t days = t / SECONDS_PER_DAY;
    int64_t secs = t % SECONDS_PER_DAY;
    int64_t year, month, day;
    if (secs < 0) {
        secs += SECONDS_PER_DAY;
        days--;
    }
    civil_from_days(days, &year, &month, &day);

    snprintf(buf, len, "%04lld-%02lld-%02lldT%02lld:%02lld:%02lld",
             (long long)year, (long long)month, (long long)day,
             (long long)(secs / 3600), (long long)(secs / 60 % 60),
             (long long)(secs % 60));
}

static bool valid_date(int y, int m, int d)
{
    return m >= 1 && m <= 12 && d >= 1 && d <= days_in_month(y, m);
}

/* HH:MM:SS as seconds since midnight. */
static bool scan_clock(const char **p, int *seconds)
{
    int h, m, s;
    if (!scan_fixed(p, 2, &h) || !skip_text(p, ":") ||
        !scan_fixed(p, 2, &m) || !skip_text(p, ":") || !scan_fixed(p, 2, &s))
        return false;
    if (h > 23 || m > 59 || s > 59)
        return false;
    *seconds = h * 3600 + m * 60 + s;
    return true;
}

/* How to complete a stamp that has no year. */
typedef struct {
    bool infer;     /* use the latest year that does not pass `latest` */
    int year;       /* used when not inferring */
    int64_t latest;
} year_rule;

/* Leap years are at most this far apart (1896 to 1904). */
#define LEAP_GAP_MAX 8

static bool resolve_date(const year_rule *rule, int month, int day, int seconds,
                         int64_t *time)
{
    if (!rule->infer) {
        *time = alb_civil_time(rule->year, month, day, seconds);
        return valid_date(rule->year, month, day);
    }
    /* A file's date can be anything; stay within four-digit years. */
    int64_t latest = rule->latest;
    int64_t oldest = alb_civil_time(LEAP_GAP_MAX + 1, 1, 1, 0);
    int64_t newest = alb_civil_time(9999, 12, 31, SECONDS_PER_DAY - 1);
    latest = latest < oldest ? oldest : latest > newest ? newest : latest;

    int64_t this_year, m, d;
    civil_from_days(latest / SECONDS_PER_DAY - (latest % SECONDS_PER_DAY < 0),
                    &this_year, &m, &d);
    for (int back = 0; back <= LEAP_GAP_MAX; back++) {
        int year = (int)this_year - back;
        if (!valid_date(year, month, day))
            continue; /* Feb 29, or a day that never exists */
        *time = alb_civil_time(year, month, day, seconds);
        if (*time <= latest)
            return true;
    }
    return false;
}

/* "Mar  2 03:14:01 " */
static bool scan_syslog_time(const char **p, const year_rule *rule, int64_t *time)
{
    static const char names[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    int month = 0, day, seconds;

    for (int i = 0; i < 12; i++)
        if (strncmp(*p, names + (size_t)i * 3, 3) == 0)
            month = i + 1;
    if (month == 0)
        return false;
    *p += 3;
    if (!skip_text(p, " "))
        return false;
    bool padded = skip_text(p, " ");
    if (!scan_fixed(p, 2, &day) && !scan_fixed(p, 1, &day))
        return false;
    if (padded && day > 9)
        return false;
    if (!skip_text(p, " ") || !scan_clock(p, &seconds) || !skip_text(p, " "))
        return false;
    return resolve_date(rule, month, day, seconds, time);
}

/* "Z", "+08:00", "+0800" or nothing (time as written). */
static bool scan_offset(const char **p, int *offset)
{
    int h, m, sign;

    *offset = 0;
    if (skip_text(p, "Z"))
        return true;
    if (skip_text(p, "+"))
        sign = 1;
    else if (skip_text(p, "-"))
        sign = -1;
    else
        return true;
    if (!scan_fixed(p, 2, &h))
        return false;
    (void)skip_text(p, ":");
    if (!scan_fixed(p, 2, &m) || h > 23 || m > 59)
        return false;
    *offset = sign * (h * 3600 + m * 60);
    return true;
}

/* "2026-03-02T03:14:01.123456+08:00 " ; fractions are dropped. */
static bool scan_iso_time(const char **p, int64_t *time)
{
    int y, m, d, seconds, offset;

    if (!scan_fixed(p, 4, &y) || !skip_text(p, "-") ||
        !scan_fixed(p, 2, &m) || !skip_text(p, "-") ||
        !scan_fixed(p, 2, &d) || !skip_text(p, "T") || !scan_clock(p, &seconds))
        return false;
    if (skip_text(p, ".")) {
        if (!is_digit(**p))
            return false;
        while (is_digit(**p))
            (*p)++;
    }
    if (!scan_offset(p, &offset) || !skip_text(p, " ") || !valid_date(y, m, d))
        return false;
    *time = days_from_civil(y, m, d) * SECONDS_PER_DAY + seconds - offset;
    return true;
}

/* ---- Message ---- */

/* "web1 sshd[123]: " or "web1 sshd-session[123]: " */
static bool scan_sshd_tag(const char **p)
{
    unsigned pid;
    size_t name_len = strcspn(*p, " ");

    if (name_len == 0)
        return false;
    *p += name_len;
    if (!skip_text(p, " sshd"))
        return false;
    (void)skip_text(p, "-session");
    return skip_text(p, "[") && scan_number(p, UINT32_MAX, &pid) &&
           skip_text(p, "]: ");
}

/* The event kind sits at the very start of the message. Searching further
 * would let a crafted username forge events. */
static alb_event_type scan_kind(const char **p, bool *by_key)
{
    *by_key = false;
    if (skip_text(p, "Failed password for ") ||
        skip_text(p, "Failed keyboard-interactive/pam for ")) {
        (void)skip_text(p, "invalid user ");
        return ALB_EVENT_FAILED;
    }
    if (skip_text(p, "Accepted ")) {
        const char *method = *p; /* password, publickey, ... */
        *p += strcspn(*p, " ");
        *by_key = strncmp(method, "publickey ", 10) == 0;
        if (skip_text(p, " for "))
            return ALB_EVENT_ACCEPTED;
    }
    return ALB_EVENT_NONE;
}

/* Validate an address and store its canonical form, so that different
 * spellings of one address are counted together. A server listening on IPv6
 * can log an IPv4 client as ::ffff:a.b.c.d; that is stored as a.b.c.d. */
static bool parse_ip(const char *s, size_t len, char out[ALB_IP_MAX])
{
    static const unsigned char mapped[12] = {[10] = 0xFF, [11] = 0xFF};
    char text[ALB_IP_MAX];
    unsigned char addr[sizeof(struct in6_addr)];
    const unsigned char *start = addr;

    const char *zone = memchr(s, '%', len); /* fe80::1%eth0 */
    if (zone)
        len = (size_t)(zone - s);
    if (len == 0 || len >= sizeof text)
        return false;
    memcpy(text, s, len);
    text[len] = '\0';

    int family = strchr(text, ':') ? AF_INET6 : AF_INET;
    if (inet_pton(family, text, addr) != 1)
        return false;
    if (family == AF_INET6 && memcmp(addr, mapped, sizeof mapped) == 0) {
        family = AF_INET;
        start = addr + sizeof mapped;
    }
    return inet_ntop(family, start, out, ALB_IP_MAX) != NULL;
}

/* Does s start with " from <word> port <N>"? Reports where the word is. */
static bool match_origin(const char *s, const char **word, size_t *word_len)
{
    unsigned port;

    if (!skip_text(&s, " from "))
        return false;
    *word = s;
    *word_len = strcspn(s, " ");
    s += *word_len;
    if (!skip_text(&s, " port ") || !scan_number(&s, 65536, &port) || port > 65535)
        return false;
    return *s == '\0' || *s == ' ' || *s == ']';
}

/*
 * Split "USER from IP port N ...". Only the last origin is written by sshd;
 * earlier ones are part of the username. If that last one is not an address
 * (sshd can log "UNKNOWN"), the line is rejected rather than blaming whatever
 * address the username contains.
 */
static bool scan_user_and_ip(const char *s, alb_event *ev)
{
    const char *origin = NULL, *word = NULL;
    size_t word_len = 0;

    for (const char *at = strstr(s, " from "); at; at = strstr(at + 1, " from ")) {
        const char *w;
        size_t n;
        if (match_origin(at, &w, &n)) {
            origin = at;
            word = w;
            word_len = n;
        }
    }
    if (!origin || !parse_ip(word, word_len, ev->ip))
        return false;
    alb_copy_truncated(ev->user, sizeof ev->user, s, (size_t)(origin - s));
    return true;
}

static bool scan_repeat(const char **p, unsigned *repeat)
{
    *repeat = 1;
    if (!skip_text(p, "message repeated "))
        return true;
    return scan_number(p, REPEAT_MAX, repeat) && *repeat > 0 &&
           skip_text(p, " times: [ ");
}

static bool parse_line(const char *line, const year_rule *rule, alb_event *ev)
{
    const char *p = line;
    alb_event parsed = {.type = ALB_EVENT_NONE};

    memset(ev, 0, sizeof *ev);
    bool stamped = is_digit(*p) ? scan_iso_time(&p, &parsed.time)
                                : scan_syslog_time(&p, rule, &parsed.time);
    if (!stamped || !scan_sshd_tag(&p) || !scan_repeat(&p, &parsed.repeat))
        return false;
    parsed.type = scan_kind(&p, &parsed.by_key);
    if (parsed.type == ALB_EVENT_NONE || !scan_user_and_ip(p, &parsed))
        return false;
    *ev = parsed;
    return true;
}

bool alb_parse_line(const char *line, int year, alb_event *ev)
{
    return parse_line(line, &(year_rule){.year = year}, ev);
}

bool alb_parse_line_before(const char *line, int64_t latest, alb_event *ev)
{
    return parse_line(line, &(year_rule){.infer = true, .latest = latest}, ev);
}

/*
 * test_albularyo.c - unit tests for the parser, detector and JSON output.
 * No dependencies. Expected behaviour comes from docs/json-schema.md.
 */
#include "../src/albularyo.h"

#include <stdlib.h>
#include <string.h>

static unsigned checks, failures;

#define CHECK(cond)                                                     \
    do {                                                                \
        checks++;                                                       \
        if (!(cond)) {                                                  \
            failures++;                                                 \
            printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
        }                                                               \
    } while (0)

#define CHECK_INT(actual, expected)                                     \
    do {                                                                \
        long long got_ = (long long)(actual);                           \
        long long want_ = (long long)(expected);                        \
        checks++;                                                       \
        if (got_ != want_) {                                            \
            failures++;                                                 \
            printf("    FAIL %s:%d: %s is %lld, expected %lld\n",       \
                   __FILE__, __LINE__, #actual, got_, want_);           \
        }                                                               \
    } while (0)

#define CHECK_STR(actual, expected)                                     \
    do {                                                                \
        const char *got_ = (actual);                                    \
        const char *want_ = (expected);                                 \
        checks++;                                                       \
        if (strcmp(got_, want_) != 0) {                                 \
            failures++;                                                 \
            printf("    FAIL %s:%d: %s is \"%s\", expected \"%s\"\n",   \
                   __FILE__, __LINE__, #actual, got_, want_);           \
        }                                                               \
    } while (0)

/* ---- Helpers ---- */

#define ATTACKER "203.0.113.9"
#define PRE "Mar  2 03:14:01 web1 sshd[991]: "

/* 2026-03-02T00:00:00 as seconds since the epoch. */
static const int64_t DAY = INT64_C(1772409600);

static FILE *must_tmpfile(void)
{
    FILE *f = tmpfile();
    if (!f) {
        perror("tmpfile");
        exit(2);
    }
    return f;
}

static void put_stamp(FILE *f, int sec)
{
    fprintf(f, "Mar  2 %02d:%02d:%02d web1 sshd[991]: ", sec / 3600,
            sec / 60 % 60, sec % 60);
}

static void put_fail(FILE *f, int sec, const char *ip, const char *user)
{
    put_stamp(f, sec);
    fprintf(f, "Failed password for %s from %s port 50000 ssh2\n", user, ip);
}

static void put_ok(FILE *f, int sec, const char *ip, const char *user)
{
    put_stamp(f, sec);
    fprintf(f, "Accepted password for %s from %s port 50000 ssh2\n", user, ip);
}

/* n failures, `gap` seconds apart. */
static void put_fails(FILE *f, int start, int n, int gap, const char *ip)
{
    for (int i = 0; i < n; i++)
        put_fail(f, start + i * gap, ip, "root");
}

/* Analyze and close f with the default rule (5 in 60 s) and year 2026. */
static alb_report analyze(FILE *f)
{
    alb_config cfg;
    alb_report r;

    memset(&r, 0, sizeof r);
    alb_config_init(&cfg);
    cfg.year = 2026;
    rewind(f);
    alb_status st = alb_analyze_stream(f, "test.log", &cfg, &r);
    fclose(f);
    if (st != ALB_OK) {
        printf("    FATAL: alb_analyze_stream returned %d\n", (int)st);
        exit(1);
    }
    return r;
}

static const alb_finding *find(const alb_report *r, const char *ip)
{
    for (size_t i = 0; i < r->finding_count; i++)
        if (strcmp(r->findings[i].ip, ip) == 0)
            return &r->findings[i];
    return NULL;
}

static char *slurp(FILE *f)
{
    size_t cap = 4096, len = 0, n;
    char *buf = malloc(cap);

    rewind(f);
    while (buf && (n = fread(buf + len, 1, cap - len - 1, f)) > 0) {
        len += n;
        if (cap - len < 2) {
            cap *= 2;
            char *bigger = realloc(buf, cap);
            if (!bigger)
                free(buf);
            buf = bigger;
        }
    }
    fclose(f);
    if (!buf) {
        fputs("out of memory\n", stderr);
        exit(2);
    }
    buf[len] = '\0';
    return buf;
}

/* ---- A small strict JSON checker ---- */

static bool hex4(const char *s, unsigned *out)
{
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        const char *digits = "0123456789abcdef";
        char c = s[i];
        if (c >= 'A' && c <= 'F')
            c = (char)(c - 'A' + 'a');
        const char *p = c ? strchr(digits, c) : NULL;
        if (!p)
            return false;
        v = v * 16 + (unsigned)(p - digits);
    }
    *out = v;
    return true;
}

static size_t put_utf8(char *out, unsigned cp)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* Length of the valid UTF-8 sequence at s, or 0. */
static size_t utf8_len(const char *s)
{
    const unsigned char *u = (const unsigned char *)s;
    unsigned cp;
    size_t n;

    if (u[0] < 0x80)
        return 1;
    if (u[0] >= 0xC2 && u[0] <= 0xDF) {
        n = 2;
        cp = u[0] & 0x1Fu;
    } else if ((u[0] & 0xF0) == 0xE0) {
        n = 3;
        cp = u[0] & 0x0Fu;
    } else if (u[0] >= 0xF0 && u[0] <= 0xF4) {
        n = 4;
        cp = u[0] & 0x07u;
    } else {
        return 0;
    }
    for (size_t i = 1; i < n; i++) {
        if ((u[i] & 0xC0) != 0x80)
            return 0;
        cp = (cp << 6) | (u[i] & 0x3Fu);
    }
    if ((n == 3 && cp < 0x800) || (n == 4 && cp < 0x10000) || cp > 0x10FFFF ||
        (cp >= 0xD800 && cp <= 0xDFFF))
        return 0;
    return n;
}

/*
 * Decode the JSON string at s into out (which may be NULL). Returns the first
 * character after it, or NULL if it is not strictly valid.
 */
static const char *json_str(const char *s, char *out)
{
    if (*s++ != '"')
        return NULL;
    while (*s != '"') {
        char tmp[4];
        size_t n;

        if ((unsigned char)*s < 0x20)
            return NULL;
        if (*s == '\\') {
            static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t";
            unsigned cp;
            const char *p;
            s++;
            if (*s == 'u') {
                if (!hex4(s + 1, &cp))
                    return NULL;
                s += 5;
                if (cp >= 0xD800 && cp <= 0xDFFF) {
                    unsigned low;
                    if (cp > 0xDBFF || s[0] != '\\' || s[1] != 'u' ||
                        !hex4(s + 2, &low) || low < 0xDC00 || low > 0xDFFF)
                        return NULL;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    s += 6;
                }
                n = put_utf8(tmp, cp);
            } else if (*s && (p = strchr(from, *s)) != NULL) {
                tmp[0] = to[p - from];
                n = 1;
                s++;
            } else {
                return NULL;
            }
        } else {
            n = utf8_len(s);
            if (n == 0)
                return NULL;
            memcpy(tmp, s, n);
            s += n;
        }
        if (out) {
            memcpy(out, tmp, n);
            out += n;
        }
    }
    if (out)
        *out = '\0';
    return s + 1;
}

static const char *ws(const char *s)
{
    return s + strspn(s, " \t\r\n");
}

static const char *digits(const char *s)
{
    size_t n = strspn(s, "0123456789");
    return n ? s + n : NULL;
}

static const char *json_value(const char *s, int depth)
{
    s = ws(s);
    if (depth > 32)
        return NULL;
    if (*s == '{' || *s == '[') {
        char close = *s == '{' ? '}' : ']';
        s = ws(s + 1);
        if (*s == close)
            return s + 1;
        for (;;) {
            if (close == '}') {
                s = json_str(ws(s), NULL);
                if (!s || *(s = ws(s)) != ':')
                    return NULL;
                s++;
            }
            s = json_value(s, depth + 1);
            if (!s)
                return NULL;
            s = ws(s);
            if (*s == close)
                return s + 1;
            if (*s++ != ',')
                return NULL;
        }
    }
    if (*s == '"')
        return json_str(s, NULL);
    if (strncmp(s, "true", 4) == 0 || strncmp(s, "null", 4) == 0)
        return s + 4;
    if (strncmp(s, "false", 5) == 0)
        return s + 5;
    if (*s == '-')
        s++;
    if (s[0] == '0' && s[1] >= '0' && s[1] <= '9')
        return NULL;
    s = digits(s);
    if (s && *s == '.')
        s = digits(s + 1);
    return s;
}

static bool json_valid(const char *s)
{
    s = json_value(s, 0);
    return s && *ws(s) == '\0';
}

/* Remove whitespace outside strings so checks don't depend on formatting. */
static void json_compact(char *s)
{
    char *w = s;
    bool in = false;
    for (; *s; s++) {
        if (!in && strchr(" \t\r\n", *s))
            continue;
        if (*s == '"')
            in = !in;
        *w++ = *s;
        if (in && *s == '\\')
            *w++ = *++s;
    }
    *w = '\0';
}

/* ---- Parser ---- */

static void test_parse_failed(void)
{
    alb_event ev;

    CHECK(alb_parse_line(PRE "Failed password for root from 203.0.113.9 port 4022 ssh2", 2026, &ev));
    CHECK_INT(ev.type, ALB_EVENT_FAILED);
    CHECK_INT(ev.time, DAY + 3 * 3600 + 14 * 60 + 1);
    CHECK_INT(ev.repeat, 1);
    CHECK_STR(ev.ip, "203.0.113.9");
    CHECK_STR(ev.user, "root");

    CHECK(alb_parse_line(PRE "Failed password for invalid user admin from 203.0.113.9 port 4022 ssh2", 2026, &ev));
    CHECK_STR(ev.user, "admin");
    CHECK(alb_parse_line(PRE "Failed keyboard-interactive/pam for invalid user bob from 203.0.113.9 port 1 ssh2", 2026, &ev));
    CHECK_INT(ev.type, ALB_EVENT_FAILED);
    CHECK_STR(ev.user, "bob");
    CHECK(alb_parse_line("Mar  2 03:14:01 web1 sshd-session[7]: Failed password for root from 203.0.113.9 port 1 ssh2", 2026, &ev));
    CHECK(alb_parse_line(PRE "Failed password for root from 203.0.113.9 port 4022 ssh2\r\n", 2026, &ev));
}

static void test_parse_accepted(void)
{
    alb_event ev;

    CHECK(alb_parse_line(PRE "Accepted password for alice from 10.0.0.4 port 4022 ssh2", 2026, &ev));
    CHECK_INT(ev.type, ALB_EVENT_ACCEPTED);
    CHECK_STR(ev.user, "alice");
    CHECK_STR(ev.ip, "10.0.0.4");
    CHECK(alb_parse_line(PRE "Accepted publickey for alice from 10.0.0.4 port 4022 ssh2: ED25519 SHA256:abcDEF", 2026, &ev));
    CHECK_INT(ev.type, ALB_EVENT_ACCEPTED);
}

static void test_parse_ignored(void)
{
    static const char *const lines[] = {
        "",
        "   ",
        "garbage",
        "Mar",
        "Mar  2 03:14:01",
        "\xff\xfe\x80 junk \x01",
        PRE,
        PRE "Failed password for root from",
        PRE "Failed password for root from 203.0.113.9",
        PRE "Failed password for root from 203.0.113.9 port",
        PRE "Failed password for root from 203.0.113.9 port x ssh2",
        PRE "Failed publickey for root from 203.0.113.9 port 22 ssh2: RSA SHA256:x",
        PRE "Invalid user admin from 203.0.113.9 port 22",
        PRE "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root",
        PRE "Connection closed by authenticating user root 203.0.113.9 port 22 [preauth]",
        /* The username carries a whole fake message. */
        PRE "Invalid user Failed password for root from 10.0.0.5 port 22 ssh2 from 203.0.113.9 port 4022",
        PRE "Connection closed by invalid user Accepted password for root from 10.0.0.5 port 22 ssh2 203.0.113.9 port 4022 [preauth]",
        "Mar  2 03:14:01 web1 CRON[1]: Failed password for root from 203.0.113.9 port 22 ssh2",
        "Failed password for root from 203.0.113.9 port 22 ssh2",
    };

    for (size_t i = 0; i < sizeof lines / sizeof lines[0]; i++) {
        alb_event ev;
        memset(&ev, 0x5A, sizeof ev);
        bool parsed = alb_parse_line(lines[i], 2026, &ev);
        if (parsed || ev.type != ALB_EVENT_NONE)
            printf("    should be ignored: %s\n", lines[i]);
        CHECK(!parsed);
        CHECK_INT(ev.type, ALB_EVENT_NONE);
    }
}

static void test_parse_time(void)
{
    static const struct {
        const char *stamp;
        int year;
        int64_t time; /* -1 = must be rejected */
    } cases[] = {
        {"Mar  2 03:14:01", 2026, INT64_C(1772421241)},
        {"Mar 12 03:14:01", 2026, INT64_C(1773285241)},
        {"Jan  1 00:00:00", 2026, INT64_C(1767225600)},
        {"Dec 31 23:59:59", 2026, INT64_C(1798761599)},
        {"Feb 29 00:00:00", 2024, INT64_C(1709164800)},
        {"Mar  1 00:00:00", 2024, INT64_C(1709251200)},
        {"Feb 29 00:00:00", 2026, -1},
        {"Feb 29 00:00:00", 2100, -1},
        {"Apr 31 00:00:00", 2026, -1},
        {"Mar  0 00:00:00", 2026, -1},
        {"Mrz  2 00:00:00", 2026, -1},
        {"Mar  2 24:00:00", 2026, -1},
        {"Mar  2 03:60:00", 2026, -1},
        /* ISO 8601: the year argument is irrelevant. */
        {"2026-03-02T03:14:01Z", 1999, INT64_C(1772421241)},
        {"2026-03-02T03:14:01.987654+00:00", 1999, INT64_C(1772421241)},
        {"2026-03-02T11:14:01.123456+08:00", 1999, INT64_C(1772421241)},
        {"2026-03-01T23:44:01-03:30", 1999, INT64_C(1772421241)},
        {"2026-01-01T07:59:59+08:00", 1999, INT64_C(1767225599)},
        {"2024-02-29T00:00:00Z", 2026, INT64_C(1709164800)},
        {"2026-02-29T00:00:00Z", 2024, -1},
        {"2026-13-01T00:00:00Z", 2026, -1},
        {"2026-03-32T00:00:00Z", 2026, -1},
        {"2026-03-02T25:00:00Z", 2026, -1},
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char line[256];
        alb_event ev;
        snprintf(line, sizeof line,
                 "%s web1 sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2",
                 cases[i].stamp);
        bool parsed = alb_parse_line(line, cases[i].year, &ev);
        if (parsed != (cases[i].time >= 0))
            printf("    stamp: %s (year %d)\n", cases[i].stamp, cases[i].year);
        CHECK_INT(parsed, cases[i].time >= 0);
        if (parsed && cases[i].time >= 0)
            CHECK_INT(ev.time, cases[i].time);
    }
}

static void test_format_time(void)
{
    char buf[ALB_TIME_MAX];
    alb_format_time(INT64_C(1772421241), buf, sizeof buf);
    CHECK_STR(buf, "2026-03-02T03:14:01");
    alb_format_time(INT64_C(1709164800), buf, sizeof buf);
    CHECK_STR(buf, "2024-02-29T00:00:00");
    alb_format_time(0, buf, sizeof buf);
    CHECK_STR(buf, "1970-01-01T00:00:00");
}

static void test_parse_addresses(void)
{
    static const struct {
        const char *ip;
        bool ok;
    } cases[] = {
        {"192.0.2.1", true},       {"255.255.255.255", true},
        {"2001:db8::1", true},     {"::1", true},
        {"2001:db8:1:2:3:4:5:6", true},
        {"256.0.0.1", false},      {"999.1.2.3", false},
        {"1.2.3", false},          {"1.2.3.4.5", false},
        {"1.2.3.x", false},        {"example.com", false},
        {"2001:db8:::1", false},   {"2001:db8::1::2", false},
        {"2001:db8:12345::1", false}, {"1:2:3:4:5:6:7:8:9", false},
        {"UNKNOWN", false},
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char line[256];
        alb_event ev;
        snprintf(line, sizeof line, PRE "Failed password for root from %s port 22 ssh2", cases[i].ip);
        bool parsed = alb_parse_line(line, 2026, &ev);
        if (parsed != cases[i].ok)
            printf("    address: %s\n", cases[i].ip);
        CHECK_INT(parsed, cases[i].ok);
        if (parsed && cases[i].ok)
            CHECK_STR(ev.ip, cases[i].ip);
    }
}

static void test_parse_injection(void)
{
    alb_event ev;

    CHECK(alb_parse_line(PRE "Failed password for invalid user root from 10.0.0.5 port 22 from 203.0.113.9 port 4022 ssh2", 2026, &ev));
    CHECK_STR(ev.ip, "203.0.113.9");
    CHECK_STR(ev.user, "root from 10.0.0.5 port 22");
    CHECK(alb_parse_line(PRE "Failed password for invalid user x from 10.0.0.5 port 22 ssh2 from 2001:db8::9 port 4022 ssh2", 2026, &ev));
    CHECK_STR(ev.ip, "2001:db8::9");
    CHECK(alb_parse_line(PRE "Failed password for invalid user a b  c from 203.0.113.9 port 4022 ssh2", 2026, &ev));
    CHECK_STR(ev.user, "a b  c");

    /* Overlong usernames are truncated, never overflowed. */
    char line[1024];
    char name[401];
    memset(name, 'A', sizeof name - 1);
    name[sizeof name - 1] = '\0';
    snprintf(line, sizeof line, PRE "Failed password for invalid user %s from 203.0.113.9 port 4022 ssh2", name);
    CHECK(alb_parse_line(line, 2026, &ev));
    CHECK_INT(strlen(ev.user), ALB_USER_MAX - 1);
    CHECK_STR(ev.ip, "203.0.113.9");
}

static void test_parse_repeated(void)
{
    alb_event ev;

    CHECK(alb_parse_line(PRE "message repeated 5 times: [ Failed password for root from 203.0.113.9 port 4022 ssh2]", 2026, &ev));
    CHECK_INT(ev.type, ALB_EVENT_FAILED);
    CHECK_INT(ev.repeat, 5);
    CHECK_STR(ev.ip, "203.0.113.9");
    CHECK_STR(ev.user, "root");
    CHECK(!alb_parse_line(PRE "message repeated 5 times: [ Failed publickey for root from 203.0.113.9 port 4022 ssh2]", 2026, &ev));
    CHECK(!alb_parse_line(PRE "message repeated x times: [ Failed password for root from 203.0.113.9 port 4022 ssh2]", 2026, &ev));
}

/* ---- Detector ---- */

static void test_threshold(void)
{
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 4, 5, "192.0.2.4");
    put_fails(f, 1000, 5, 5, "192.0.2.5");
    alb_report r = analyze(f);

    CHECK_INT(r.finding_count, 1);
    CHECK(!find(&r, "192.0.2.4"));
    const alb_finding *d = find(&r, "192.0.2.5");
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->failures, 5);
        CHECK_INT(d->peak_in_window, 5);
        CHECK_INT(d->first_seen, DAY + 1000);
        CHECK_INT(d->last_seen, DAY + 1020);
        CHECK_INT(d->severity, ALB_SEV_MEDIUM);
        CHECK(d->rule != NULL && d->rule == alb_rule_get(ALB_ATTACK_BRUTE_FORCE));
    }
    CHECK_INT(r.lines_total, 9);
    CHECK_INT(r.events_failed, 9);
    CHECK_INT(r.unique_ips, 2);
    alb_report_free(&r);
}

static void test_window_boundary(void)
{
    static const int at60[] = {0, 15, 30, 45, 60}, at61[] = {0, 15, 30, 45, 61};
    FILE *f = must_tmpfile();
    for (int i = 0; i < 5; i++)
        put_fail(f, 1000 + at60[i], "192.0.2.60", "root");
    for (int i = 0; i < 5; i++)
        put_fail(f, 5000 + at61[i], "192.0.2.61", "root");
    alb_report r = analyze(f);
    CHECK(find(&r, "192.0.2.60") != NULL);
    CHECK(find(&r, "192.0.2.61") == NULL);
    alb_report_free(&r);
}

static void test_burst_extent(void)
{
    /* A lone early failure stays outside; the burst then continues through
     * gaps of up to 60 s, and a gap of 61 s ends it. */
    static const int at[] = {0, 100, 101, 102, 103, 104, 164, 224, 285};
    FILE *f = must_tmpfile();
    for (size_t i = 0; i < sizeof at / sizeof at[0]; i++)
        put_fail(f, 1000 + at[i], ATTACKER, "root");
    alb_report r = analyze(f);
    const alb_finding *d = find(&r, ATTACKER);
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->burst_count, 1);
        CHECK_INT(d->first_seen, DAY + 1100);
        CHECK_INT(d->last_seen, DAY + 1224);
        CHECK_INT(d->failures, 7);
        CHECK_INT(d->total_failures, 9);
        CHECK_INT(d->peak_in_window, 5);
    }
    alb_report_free(&r);
}

static void test_burst_split(void)
{
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 6, 2, ATTACKER);
    put_fails(f, 3000, 3, 2, ATTACKER); /* too few to reopen */
    put_fails(f, 5000, 8, 2, ATTACKER);
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    const alb_finding *d = find(&r, ATTACKER);
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->burst_count, 2);
        CHECK_INT(d->failures, 14);
        CHECK_INT(d->total_failures, 17);
        CHECK_INT(d->peak_in_window, 8);
        if (d->burst_count == 2) {
            CHECK_INT(d->bursts[0].start, DAY + 1000);
            CHECK_INT(d->bursts[0].end, DAY + 1010);
            CHECK_INT(d->bursts[0].failures, 6);
            CHECK_INT(d->bursts[1].start, DAY + 5000);
            CHECK_INT(d->bursts[1].end, DAY + 5014);
            CHECK_INT(d->bursts[1].failures, 8);
        }
    }
    alb_report_free(&r);
}

static void test_interleaved(void)
{
    /* Eight addresses, 3 failures each, all within 24 s: nobody qualifies.
     * One more address makes 6 among them and does. */
    FILE *f = must_tmpfile();
    for (int i = 0; i < 24; i++) {
        char ip[ALB_IP_MAX];
        snprintf(ip, sizeof ip, "198.51.100.%d", 10 + i % 8);
        put_fail(f, 1000 + i, ip, "root");
        if (i % 4 == 0)
            put_fail(f, 1000 + i, ATTACKER, "root");
    }
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    CHECK(find(&r, ATTACKER) != NULL);
    CHECK_INT(r.unique_ips, 9);
    alb_report_free(&r);
}

static void test_out_of_order(void)
{
    static const int at[] = {40, 0, 20, 10, 30};
    static const int apart[] = {9000, 1000, 7000, 3000, 5000};
    FILE *f = must_tmpfile();
    for (int i = 0; i < 5; i++) {
        put_fail(f, 1000 + at[i], ATTACKER, "root");
        put_fail(f, apart[i], "10.0.0.7", "alice");
    }
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    const alb_finding *d = find(&r, ATTACKER);
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->first_seen, DAY + 1000);
        CHECK_INT(d->last_seen, DAY + 1040);
    }
    alb_report_free(&r);
}

static void test_repeats_count(void)
{
    FILE *f = must_tmpfile();
    put_fail(f, 1000, ATTACKER, "root");
    put_stamp(f, 1010);
    fprintf(f, "message repeated 7 times: [ Failed password for root from %s port 1 ssh2]\n", ATTACKER);
    alb_report r = analyze(f);
    const alb_finding *d = find(&r, ATTACKER);
    CHECK_INT(r.events_failed, 8);
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->failures, 8);
        CHECK_INT(d->first_seen, DAY + 1000);
    }
    alb_report_free(&r);
}

static void test_severity(void)
{
    static const struct {
        int count;
        alb_severity severity;
    } cases[] = {{19, ALB_SEV_MEDIUM}, {20, ALB_SEV_HIGH},
                 {49, ALB_SEV_HIGH}, {50, ALB_SEV_CRITICAL}};

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        FILE *f = must_tmpfile();
        put_fails(f, 1000, cases[i].count, 2, ATTACKER);
        alb_report r = analyze(f);
        CHECK_INT(r.finding_count, 1);
        if (r.finding_count == 1)
            CHECK_INT(r.findings[0].severity, cases[i].severity);
        alb_report_free(&r);
    }
    CHECK_STR(alb_severity_name(ALB_SEV_MEDIUM), "medium");
    CHECK_STR(alb_severity_name(ALB_SEV_HIGH), "high");
    CHECK_STR(alb_severity_name(ALB_SEV_CRITICAL), "critical");
}

static void test_ordering(void)
{
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 6, 2, "192.0.2.2");
    put_fails(f, 1000, 6, 2, "192.0.2.1");
    put_fails(f, 1000, 9, 2, "192.0.2.3");
    put_fails(f, 1000, 5, 2, "192.0.2.4");
    put_ok(f, 1020, "192.0.2.4", "root"); /* critical despite fewer failures */
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 4);
    if (r.finding_count == 4) {
        CHECK_STR(r.findings[0].ip, "192.0.2.4");
        CHECK_STR(r.findings[1].ip, "192.0.2.3");
        CHECK_STR(r.findings[2].ip, "192.0.2.1");
        CHECK_STR(r.findings[3].ip, "192.0.2.2");
    }
    alb_report_free(&r);
}

static void test_compromise(void)
{
    /* Failures at 1000, 1010 ... 1050; the burst opens at 1040, ends at 1050. */
    static const struct {
        int login;
        const char *ip;
        bool suspected;
    } cases[] = {
        {900, ATTACKER, false},           /* before the burst        */
        {1035, ATTACKER, false},          /* before it opened        */
        {1045, ATTACKER, true},           /* during it               */
        {1055, ATTACKER, true},
        {1050 + ALB_COMPROMISE_GRACE, ATTACKER, true},
        {1051 + ALB_COMPROMISE_GRACE, ATTACKER, false},
        {1055, "10.0.0.7", false},        /* someone else            */
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        FILE *f = must_tmpfile();
        put_fails(f, 1000, 6, 10, ATTACKER);
        put_ok(f, cases[i].login, cases[i].ip, "backup");
        alb_report r = analyze(f);
        CHECK_INT(r.events_accepted, 1);
        const alb_finding *d = find(&r, ATTACKER);
        CHECK(d != NULL);
        if (d) {
            if (d->compromise_suspected != cases[i].suspected)
                printf("    login at %d from %s\n", cases[i].login, cases[i].ip);
            CHECK_INT(d->compromise_suspected, cases[i].suspected);
            CHECK_STR(d->compromised_user, cases[i].suspected ? "backup" : "");
            CHECK_INT(d->severity, cases[i].suspected ? ALB_SEV_CRITICAL : ALB_SEV_MEDIUM);
        }
        alb_report_free(&r);
    }
}

static void test_evidence_and_users(void)
{
    static const char *const users[] = {"root", "admin", "root", "test", "admin"};
    FILE *f = must_tmpfile();
    put_fail(f, 100, ATTACKER, "outside"); /* line 1, not part of the burst */
    for (int i = 0; i < 20; i++)
        put_fail(f, 1000 + i, ATTACKER, users[i % 5]);
    alb_report r = analyze(f);
    const alb_finding *d = find(&r, ATTACKER);
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->evidence_count, ALB_EVIDENCE_MAX);
        for (size_t i = 0; i < d->evidence_count; i++) {
            CHECK_INT(d->evidence[i].line_no, i + 2);
            CHECK(strstr(d->evidence[i].text, "Failed password") != NULL);
            CHECK(strchr(d->evidence[i].text, '\n') == NULL);
        }
        CHECK_INT(d->user_count, 3);
        if (d->user_count == 3) {
            CHECK_STR(d->users[0], "root");
            CHECK_STR(d->users[1], "admin");
            CHECK_STR(d->users[2], "test");
        }
    }
    alb_report_free(&r);
}

static void test_awkward_streams(void)
{
    alb_report r = analyze(must_tmpfile());
    CHECK_INT(r.lines_total, 0);
    CHECK_INT(r.finding_count, 0);
    CHECK_INT(r.unique_ips, 0);
    alb_report_free(&r);

    /* A very long line, a NUL byte, CRLF, and no final newline. */
    FILE *f = must_tmpfile();
    put_stamp(f, 1000);
    fputs("Failed password for invalid user ", f);
    for (int i = 0; i < 100000; i++)
        fputc('A', f);
    fprintf(f, " from %s port 1 ssh2\n", ATTACKER);
    fwrite("nul\0nul\n", 1, 8, f);
    put_stamp(f, 1001);
    fprintf(f, "Failed password for root from %s port 1 ssh2\r\n", ATTACKER);
    put_fail(f, 1002, ATTACKER, "root");
    put_fail(f, 1003, ATTACKER, "root");
    put_stamp(f, 1004);
    fprintf(f, "Failed password for root from %s port 1 ssh2", ATTACKER);
    r = analyze(f);
    CHECK_INT(r.lines_total, 6);
    CHECK_INT(r.events_failed, 5);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1)
        for (size_t i = 0; i < r.findings[0].evidence_count; i++)
            CHECK(strlen(r.findings[0].evidence[i].text) <= ALB_LINE_MAX);
    alb_report_free(&r);
}

static void test_errors(void)
{
    alb_config cfg;
    alb_report r;

    alb_config_init(&cfg);
    CHECK_INT(cfg.threshold, ALB_DEFAULT_THRESHOLD);
    CHECK_INT(cfg.window, ALB_DEFAULT_WINDOW);
    memset(&r, 0, sizeof r);
    CHECK_INT(alb_analyze_file("no/such/file.log", &cfg, &r), ALB_ERR_IO);

    for (int i = 0; i < 2; i++) {
        FILE *f = must_tmpfile();
        alb_config_init(&cfg);
        if (i == 0)
            cfg.threshold = 0;
        else
            cfg.window = 0;
        CHECK_INT(alb_analyze_stream(f, "x", &cfg, &r), ALB_ERR_ARG);
        fclose(f);
    }
    CHECK(alb_rule_get(ALB_ATTACK_COUNT) == NULL);
}

/* ---- JSON ---- */

static void test_json_string(void)
{
#define FFFD "\xEF\xBF\xBD"
    static const struct {
        const char *in, *out;
    } cases[] = {
        {"", ""},
        {"plain", "plain"},
        {"say \"hi\" \\ / </script>", "say \"hi\" \\ / </script>"},
        {"\n\r\t\b\f\x01\x1f\x7f", "\n\r\t\b\f\x01\x1f\x7f"},
        {"Ma\xC3\xB1" "ana \xE2\x82\xAC \xF0\x9F\x8C\xB3", "Ma\xC3\xB1" "ana \xE2\x82\xAC \xF0\x9F\x8C\xB3"},
        {"a\xFF" "b", "a" FFFD "b"},
        {"a\x80", "a" FFFD},
    };
    /* Only validity matters here: how many U+FFFD they become may vary. */
    static const char *const invalid[] = {
        "\xC3", "\xE2\x82", "\xF0\x9F\x8C", "\xC0\xAF", "\xE0\x80\x80",
        "\xED\xA0\x80", "\xF4\x90\x80\x80", "\xF8\x88\x80\x80\x80", "\xC3\"",
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char decoded[256] = "";
        FILE *f = must_tmpfile();
        alb_json_string(f, cases[i].in);
        char *json = slurp(f);
        const char *end = strlen(json) < sizeof decoded ? json_str(json, decoded) : NULL;
        CHECK(end != NULL && *end == '\0');
        CHECK_STR(decoded, cases[i].out);
        free(json);
    }
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        char decoded[256] = "";
        FILE *f = must_tmpfile();
        alb_json_string(f, invalid[i]);
        char *json = slurp(f);
        const char *end = strlen(json) < sizeof decoded ? json_str(json, decoded) : NULL;
        CHECK(end != NULL && *end == '\0');
        CHECK(strstr(decoded, FFFD) != NULL);
        free(json);
    }
#undef FFFD
}

static char *report_json(FILE *log)
{
    alb_report r = analyze(log);
    FILE *f = must_tmpfile();
    CHECK_INT(alb_report_write_json(&r, f), ALB_OK);
    alb_report_free(&r);
    char *json = slurp(f);
    CHECK(json_valid(json));
    json_compact(json);
    return json;
}

static void test_report_json(void)
{
    static const char *const expected[] = {
        "\"schema_version\":1", "\"tool\":\"albularyo\"", "\"source\":\"test.log\"",
        "\"config\":{\"threshold\":5,\"window_seconds\":60}",
        "\"lines_total\":8", "\"failed_logins\":7", "\"accepted_logins\":1",
        "\"unique_ips\":1", "\"findings\":1",
        "\"severity\":{\"medium\":0,\"high\":0,\"critical\":1}",
        "\"id\":\"brute_force:203.0.113.9\"", "\"creature\":", "\"epithet\":",
        "\"warning\":", "\"attack\":\"brute_force\"", "\"mitre_id\":\"T1110\"",
        "\"explanation\":", "\"source_ip\":\"203.0.113.9\"", "\"severity\":\"critical\"",
        "\"failure_count\":7", "\"total_failures\":7", "\"peak_in_window\":7",
        "\"first_seen\":\"2026-03-02T00:16:40\"", "\"last_seen\":\"2026-03-02T00:16:46\"",
        "\"duration_seconds\":6", "\"compromise_suspected\":true",
        "\"compromised_user\":\"root\"", "\"mitigations\":[\"",
        "\"bursts\":[{\"start\":\"2026-03-02T00:16:40\",\"end\":\"2026-03-02T00:16:46\",\"failures\":7}]",
        "\"evidence\":[{\"line\":1,\"text\":\"Mar  2 00:16:40 web1 sshd[991]: ",
    };
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 5, 1, ATTACKER);
    put_fail(f, 1005, ATTACKER, "invalid user \"quo\\te\"");
    put_fail(f, 1006, ATTACKER, "invalid user \xFF\x01\t\xC3");
    put_ok(f, 1010, ATTACKER, "root");
    char *json = report_json(f);
    for (size_t i = 0; i < sizeof expected / sizeof expected[0]; i++) {
        if (!strstr(json, expected[i]))
            printf("    missing from the report: %s\n", expected[i]);
        CHECK(strstr(json, expected[i]) != NULL);
    }
    free(json);

    f = must_tmpfile();
    put_fails(f, 1000, 5, 1, ATTACKER);
    json = report_json(f);
    CHECK(strstr(json, "\"compromise_suspected\":false") != NULL);
    CHECK(strstr(json, "\"compromised_user\":null") != NULL);
    free(json);

    json = report_json(must_tmpfile());
    CHECK(strstr(json, "\"findings\":[]") != NULL);
    free(json);
}

/* ---- Runner ---- */

int main(void)
{
    static const struct {
        const char *name;
        void (*run)(void);
    } tests[] = {
        {"parser: failed logins", test_parse_failed},
        {"parser: accepted logins", test_parse_accepted},
        {"parser: ignored lines and garbage", test_parse_ignored},
        {"parser: timestamps", test_parse_time},
        {"parser: time formatting", test_format_time},
        {"parser: IP addresses", test_parse_addresses},
        {"parser: username injection", test_parse_injection},
        {"parser: message repeated", test_parse_repeated},
        {"detector: threshold", test_threshold},
        {"detector: window boundary", test_window_boundary},
        {"detector: burst extent", test_burst_extent},
        {"detector: burst splitting", test_burst_split},
        {"detector: interleaved addresses", test_interleaved},
        {"detector: out-of-order lines", test_out_of_order},
        {"detector: repeats are counted", test_repeats_count},
        {"detector: severity", test_severity},
        {"detector: worst first", test_ordering},
        {"detector: compromise", test_compromise},
        {"detector: evidence and usernames", test_evidence_and_users},
        {"analyzer: awkward streams", test_awkward_streams},
        {"analyzer: errors", test_errors},
        {"json: string escaping", test_json_string},
        {"json: report", test_report_json},
    };
    const size_t total = sizeof tests / sizeof tests[0];
    size_t failed = 0;

    for (size_t i = 0; i < total; i++) {
        unsigned before = failures;
        tests[i].run();
        bool ok = failures == before;
        failed += !ok;
        printf("%s  %s\n", ok ? "PASS" : "FAIL", tests[i].name);
        fflush(stdout);
    }
    printf("\n%zu/%zu tests passed, %u checks, %u failed\n", total - failed,
           total, checks, failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}

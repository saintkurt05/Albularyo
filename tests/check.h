/*
 * check.h - what the test programs share: CHECK macros, log builders, a strict
 * JSON checker and the runner. Each program includes it once.
 */
#ifndef ALB_CHECK_H
#define ALB_CHECK_H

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

static inline FILE *must_tmpfile(void)
{
    FILE *f = tmpfile();
    if (!f) {
        perror("tmpfile");
        exit(2);
    }
    return f;
}

/* `sec` counts from DAY and may run into the following days of March. */
static inline void put_stamp(FILE *f, int sec)
{
    fprintf(f, "Mar %2d %02d:%02d:%02d web1 sshd[991]: ", 2 + sec / 86400,
            sec / 3600 % 24, sec / 60 % 60, sec % 60);
}

static inline void put_fail(FILE *f, int sec, const char *ip, const char *user)
{
    put_stamp(f, sec);
    fprintf(f, "Failed password for %s from %s port 50000 ssh2\n", user, ip);
}

static inline void put_ok(FILE *f, int sec, const char *ip, const char *user)
{
    put_stamp(f, sec);
    fprintf(f, "Accepted password for %s from %s port 50000 ssh2\n", user, ip);
}

/* n failures, `gap` seconds apart. */
static inline void put_fails(FILE *f, int start, int n, int gap, const char *ip)
{
    for (int i = 0; i < n; i++)
        put_fail(f, start + i * gap, ip, "root");
}

/* Log in without a password. */
static inline void put_key(FILE *f, int sec, const char *ip, const char *user)
{
    put_stamp(f, sec);
    fprintf(f, "Accepted publickey for %s from %s port 50000 ssh2: ED25519 SHA256:x\n",
            user, ip);
}

/* The default rules, with the year pinned so results do not depend on today. */
static inline alb_config defaults(void)
{
    alb_config cfg;
    alb_config_init(&cfg);
    cfg.year = 2026;
    return cfg;
}

/* Analyze and close f. */
static inline alb_report analyze_with(FILE *f, const alb_config *cfg)
{
    alb_report r;

    memset(&r, 0, sizeof r);
    rewind(f);
    alb_status st = alb_analyze_stream(f, "test.log", cfg, &r);
    fclose(f);
    if (st != ALB_OK) {
        printf("    FATAL: alb_analyze_stream returned %d\n", (int)st);
        exit(1);
    }
    return r;
}

static inline alb_report analyze(FILE *f)
{
    alb_config cfg = defaults();
    return analyze_with(f, &cfg);
}

static inline const alb_finding *find(const alb_report *r, const char *ip)
{
    for (size_t i = 0; i < r->finding_count; i++)
        if (strcmp(r->findings[i].ip, ip) == 0)
            return &r->findings[i];
    return NULL;
}

static inline char *slurp(FILE *f)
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

static inline bool hex4(const char *s, unsigned *out)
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

static inline size_t put_utf8(char *out, unsigned cp)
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
static inline size_t utf8_len(const char *s)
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
static inline const char *json_str(const char *s, char *out)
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

static inline const char *ws(const char *s)
{
    return s + strspn(s, " \t\r\n");
}

static inline const char *digits(const char *s)
{
    size_t n = strspn(s, "0123456789");
    return n ? s + n : NULL;
}

static inline const char *json_value(const char *s, int depth)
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

static inline bool json_valid(const char *s)
{
    s = json_value(s, 0);
    return s && *ws(s) == '\0';
}

/* Remove whitespace outside strings so checks don't depend on formatting. */
static inline void json_compact(char *s)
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

/* ---- Runner ---- */

typedef struct {
    const char *name;
    void (*run)(void);
} test_entry;

static inline int run_tests(const test_entry *tests, size_t total)
{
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

#endif

/*
 * test_hostile.c - logs written by someone who wants to break the analyzer.
 * Seeded, so every run is the same. The sanitizer build makes it worth the
 * most: there, one bad read is a failure. Reports are checked for promises
 * that must hold for any input at all.
 */
#include "check.h"

#include <time.h>

#define ROUNDS 400
#define LINES 60
#define CROWD 150000 /* lines in each of the large logs */
#define CPU_LIMIT 30 /* seconds; a quadratic pass needs far more */

/* ---- Random numbers (splitmix64): the same on every system ---- */

static uint64_t rng_state;

static uint64_t next_random(void)
{
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static size_t below(size_t n)
{
    return (size_t)(next_random() % n);
}

/* ---- Promises that hold for every report ---- */

static void check_finding(const alb_report *r, const alb_finding *d)
{
    unsigned long in_sources = 0, in_bursts = 0;

    CHECK(d->rule != NULL);
    CHECK_INT(d->compromise_suspected, d->rule == alb_rule_get(ALB_ATTACK_COMPROMISE));
    CHECK(d->compromise_suspected || d->compromised_user[0] == '\0');
    CHECK(!d->compromise_suspected || d->severity == ALB_SEV_CRITICAL);
    CHECK(d->failures >= 1 && d->failures <= d->total_failures);
    CHECK(d->peak_in_window >= 1 && d->peak_in_window <= d->failures);
    CHECK(d->user_count >= 1);
    CHECK(d->evidence_count >= 1 && d->evidence_count <= ALB_EVIDENCE_MAX);

    CHECK(d->source_count >= 1);
    for (size_t i = 0; i < d->source_count; i++) {
        in_sources += d->sources[i].failures;
        CHECK(d->sources[i].failures >= 1);
        CHECK(i == 0 || d->sources[i - 1].failures >= d->sources[i].failures);
    }
    CHECK_INT(in_sources, d->failures);
    if (d->scope == ALB_SCOPE_ADDRESS) {
        CHECK_INT(d->source_count, 1);
        CHECK_STR(d->sources[0].ip, d->ip);
    } else {
        CHECK(d->source_count >= 2);
        CHECK_INT(d->ip[0] == '\0', d->scope == ALB_SCOPE_DISTRIBUTED);
    }

    CHECK(d->burst_count >= 1);
    for (size_t i = 0; i < d->burst_count; i++) {
        in_bursts += d->bursts[i].failures;
        CHECK(d->bursts[i].start <= d->bursts[i].end);
        CHECK(i == 0 || d->bursts[i - 1].end < d->bursts[i].start);
    }
    CHECK_INT(in_bursts, d->failures);
    CHECK_INT(d->first_seen, d->bursts[0].start);
    CHECK_INT(d->last_seen, d->bursts[d->burst_count - 1].end);

    for (size_t i = 0; i < d->evidence_count; i++) {
        CHECK(d->evidence[i].file < r->file_count);
        CHECK(d->evidence[i].line_no >= 1 && d->evidence[i].line_no <= r->lines_total);
        CHECK(strlen(d->evidence[i].text) <= ALB_LINE_MAX);
    }
}

/* Check r, write it both ways, and free it. */
static void check_report(alb_report *r)
{
    unsigned long failed = 0;

    for (size_t i = 0; i < r->finding_count; i++) {
        const alb_finding *d = &r->findings[i];
        check_finding(r, d);
        CHECK(i == 0 || r->findings[i - 1].severity >= d->severity);
        if (d->scope == ALB_SCOPE_ADDRESS && d->detection != ALB_DETECT_SPRAY)
            failed += d->total_failures;
        for (size_t t = 0; t < r->typo_ip_count; t++)
            CHECK(strcmp(r->typo_ips[t], d->ip) != 0);
    }
    CHECK(failed <= r->events_failed);

    FILE *f = must_tmpfile();
    CHECK_INT(alb_report_write_json(r, f), ALB_OK);
    char *json = slurp(f);
    CHECK(json_valid(json));
    free(json);
    f = must_tmpfile();
    CHECK_INT(alb_report_write_text(r, f, true), ALB_OK);
    fclose(f);
    alb_report_free(r);
}

/* ---- Mutated lines ---- */

static const char *const samples[] = {
    "Mar  2 03:14:01 web1 sshd[991]: Failed password for root from 203.0.113.9 port 4022 ssh2",
    "Mar  2 03:14:01 web1 sshd[991]: Failed password for invalid user admin from 203.0.113.9 port 4022 ssh2",
    "Mar  2 03:14:02 web1 sshd-session[7]: Failed keyboard-interactive/pam for bob from 2001:db8:1:2::9 port 1 ssh2",
    "Mar  2 03:14:03 web1 sshd[991]: message repeated 5 times: [ Failed password for root from ::ffff:203.0.113.9 port 4022 ssh2]",
    "Mar  2 03:14:09 web1 sshd[991]: Accepted password for root from 203.0.113.9 port 4022 ssh2",
    "Mar  2 03:14:09 web1 sshd[991]: Accepted publickey for alice from 2001:db8:1:2::9 port 4022 ssh2: ED25519 SHA256:abc",
    "2026-03-02T03:14:01.987654+08:00 web1 sshd[991]: Failed password for root from fe80::1%eth0 port 4022 ssh2",
    "Feb 29 23:59:59 web1 sshd[991]: Failed password for root from 203.0.113.9 port 4022 ssh2",
};

static const char *const tokens[] = {
    " from 10.0.0.5 port 22 ssh2", " from 10.0.0.5 port 22", "Failed password for ",
    "Accepted password for ", "message repeated 4294967295 times: [ ",
    "message repeated 18446744073709551616 times: [ ", "invalid user ", " port ",
    "::ffff:", ":::", "1:2:3:4:5:6:7:8:9", "%", "%%%s%n", "\x1b[2J", "\xff\xfe",
    "\xF0\x9F\x8C", "\"},{\"", "</script>", "9999-12-31T23:59:59Z ",
    "0000-01-01T00:00:00+23:59 ", "9999-12-31T23:59:59-23:59 ", "Dec 31 23:59:59 ",
    "Feb 29 00:00:00 ", "999999999999999999999999",
};

#define COUNT(a) (sizeof(a) / sizeof *(a))

/* Fill buf with a damaged sample line; it may hold NULs. Returns its length. */
static size_t mutate(char *buf, size_t cap)
{
    const char *sample = samples[below(COUNT(samples))];
    size_t len = strlen(sample);
    memcpy(buf, sample, len);

    for (size_t n = below(4); n > 0; n--) {
        const char *token = tokens[below(COUNT(tokens))];
        size_t extra = strlen(token), at = below(len + 1);
        switch (below(6)) {
        case 0: /* cut the end off */
            len = at;
            break;
        case 1: /* flip bits */
            if (at < len)
                buf[at] = (char)(buf[at] ^ (1 << below(8)));
            break;
        case 2:
            if (at < len)
                buf[at] = '\0';
            break;
        case 3: /* another digit keeps numbers and addresses plausible */
            at = 0;
            while (at < len && (buf[at] < '0' || buf[at] > '9' || below(5)))
                at++;
            if (at < len)
                buf[at] = (char)('0' + below(10));
            break;
        case 4: /* insert */
            if (len + extra <= cap) {
                memmove(buf + at + extra, buf + at, len - at);
                memcpy(buf + at, token, extra);
                len += extra;
            }
            break;
        default: /* overwrite */
            if (at + extra <= len)
                memcpy(buf + at, token, extra);
        }
    }
    return len;
}

static void test_mutated_lines(void)
{
    char buf[1024];

    rng_state = 1;
    for (unsigned round = 0; round < ROUNDS; round++) {
        alb_config cfg = defaults();
        FILE *f = must_tmpfile();

        /* Low limits, so that every rule gets to run on this. */
        cfg.year = round % 2 ? 2026 : 0;
        cfg.threshold = 1 + (unsigned)below(4);
        cfg.slow_threshold = (unsigned)below(4);
        cfg.slow_users = 1 + (unsigned)below(2);
        cfg.spray_sources = below(3) ? 2 + (unsigned)below(2) : 0;
        cfg.typo_limit = (unsigned)below(7);
        for (unsigned i = 0; i < LINES; i++) {
            size_t len = mutate(buf, sizeof buf - 1);
            fwrite(buf, 1, len, f);
            if (i + 1 < LINES || below(2))
                fputs(below(8) ? "\n" : "\r\n", f);

            /* The parser alone, in a block of the exact size. */
            char *line = malloc(len + 1);
            if (!line)
                exit(2);
            memcpy(line, buf, len);
            line[len] = '\0';
            alb_event ev;
            bool parsed = alb_parse_line(line, 2026, &ev);
            CHECK_INT(parsed, ev.type != ALB_EVENT_NONE);
            if (parsed) {
                CHECK(ev.repeat >= 1);
                CHECK(strlen(ev.ip) < sizeof ev.ip && strlen(ev.user) < sizeof ev.user);
                CHECK(strncmp(ev.ip, "::ffff:", 7) != 0 || !strchr(ev.ip, '.'));
            }
            int64_t latest = DAY + (int64_t)below(400) * 86400;
            if (alb_parse_line_before(line, latest, &ev) && line[0] >= 'A')
                CHECK(ev.time <= latest);
            free(line);
        }
        alb_report r = analyze_with(f, &cfg);
        check_report(&r);
    }
}

/* ---- Order and rotation must not matter ---- */

/* Everything about the findings except where their lines were. */
static char *describe(const alb_report *r)
{
    FILE *f = must_tmpfile();
    fprintf(f, "%lu %lu %zu %zu\n", r->events_failed, r->events_accepted,
            r->unique_ips, r->typo_ip_count);
    for (size_t i = 0; i < r->finding_count; i++) {
        const alb_finding *d = &r->findings[i];
        fprintf(f, "%s \"%s\" %s %d f%u t%u p%u u%zu \"%s\"", d->rule->id, d->ip,
                alb_detection_name(d->detection), (int)d->severity, d->failures,
                d->total_failures, d->peak_in_window, d->user_count, d->compromised_user);
        for (size_t s = 0; s < d->source_count; s++)
            fprintf(f, " %s=%u", d->sources[s].ip, d->sources[s].failures);
        for (size_t b = 0; b < d->burst_count; b++)
            fprintf(f, " [%lld %lld]", (long long)d->bursts[b].start,
                    (long long)d->bursts[b].end);
        fputc('\n', f);
    }
    return slurp(f);
}

static void test_shuffled_logs(void)
{
    enum { EVENTS = 300 };
    static const char *const users[] = {"root", "admin", "test", "alice"};
    static char line[EVENTS][160];

    rng_state = 2;
    for (int round = 0; round < 30; round++) {
        char *expected = NULL;
        int second = 0;

        /* Distinct seconds: with ties, the order in the file may matter. */
        for (int i = 0; i < EVENTS; i++) {
            second += 1 + (int)below(round % 3 == 0 ? 20 : 900);
            const char *user = users[below(COUNT(users))];
            char ip[ALB_IP_MAX];
            size_t host = 1 + below(12);
            snprintf(ip, sizeof ip, "%s%zu", below(3) ? "198.51.100." : "2001:db8:1:2::", host);
            snprintf(line[i], sizeof line[i],
                     "Mar %2d %02d:%02d:%02d web1 sshd[9]: %s password for %s from %s port 1 ssh2\n",
                     2 + second / 86400, second / 3600 % 24, second / 60 % 60, second % 60,
                     below(12) ? "Failed" : "Accepted", user, ip);
        }
        for (int pass = 0; pass < 3; pass++) {
            FILE *f = must_tmpfile();
            for (int i = 0; i < EVENTS; i++)
                fputs(line[i], f);
            alb_report r = analyze(f);
            char *got = describe(&r);
            check_report(&r);
            if (expected)
                CHECK_STR(got, expected);
            else
                expected = got;
            if (got != expected)
                free(got);
            for (int i = EVENTS - 1; i > 0; i--) {
                char swap[sizeof line[0]];
                size_t j = below((size_t)i + 1);
                memcpy(swap, line[i], sizeof swap);
                memmove(line[i], line[j], sizeof swap);
                memcpy(line[j], swap, sizeof swap);
            }
        }
        free(expected);
    }
}

/* ---- Large logs shaped to make a naive pass quadratic ---- */

typedef enum { ONE_NAME, NAME_PAIRS, OWN_NAMES, ONE_NETWORK, ONE_ADDRESS, TYPOS, SHAPES } shape;

static void put_crowd(FILE *f, shape s, int i)
{
    char ip[ALB_IP_MAX], user[ALB_USER_MAX];
    int sec = (int)((long)i * 20 * 86400 / CROWD);

    snprintf(ip, sizeof ip, "10.%d.%d.%d", i >> 16 & 255, i >> 8 & 255, i & 255);
    snprintf(user, sizeof user, "user%d", s == NAME_PAIRS ? i / 2 : i);
    if (s == ONE_NAME)
        snprintf(user, sizeof user, "root");
    else if (s == ONE_NETWORK)
        snprintf(ip, sizeof ip, "2001:db8:1:2::%x:%x", i >> 16 & 0xffff, i & 0xffff);
    else if (s == ONE_ADDRESS || s == TYPOS)
        snprintf(ip, sizeof ip, ATTACKER);
    if (s == TYPOS && i % 2) {
        snprintf(user, sizeof user, "user%d", i - 1);
        put_ok(f, sec, ip, user);
    } else {
        put_fail(f, sec, ip, user);
    }
}

static void test_large_logs(void)
{
    for (int s = 0; s < SHAPES; s++) {
        FILE *f = must_tmpfile();
        for (int i = 0; i < CROWD; i++)
            put_crowd(f, (shape)s, i);
        clock_t start = clock();
        alb_report r = analyze(f);
        double cpu = (double)(clock() - start) / CLOCKS_PER_SEC;
        if (cpu >= CPU_LIMIT)
            printf("    shape %d took %.1f s\n", s, cpu);
        CHECK(cpu < CPU_LIMIT);
        CHECK_INT(r.lines_total, CROWD);
        CHECK_INT(r.finding_count, s != OWN_NAMES && s != TYPOS);
        alb_report_free(&r);
    }
}

/* ---- Odd files ---- */

static void test_odd_files(void)
{
    static const struct {
        const char *text;
        size_t len;
        unsigned long lines;
    } cases[] = {
        {"", 0, 0}, {"\n", 1, 1}, {"\0", 1, 1}, {"\0\0\0\n\0", 5, 2},
        {"\r\n\r\n", 4, 2}, {"\r", 1, 1}, {"\xff\xfe\n\0\n", 5, 2},
    };

    for (size_t i = 0; i < COUNT(cases); i++) {
        FILE *f = must_tmpfile();
        fwrite(cases[i].text, 1, cases[i].len, f);
        alb_report r = analyze(f);
        CHECK_INT(r.lines_total, cases[i].lines);
        CHECK_INT(r.finding_count, 0);
        check_report(&r);
    }

    /* Megabytes without a newline, then a line that must still be read. Only
     * the start holds decoys: ASan's strstr measures the whole line each time. */
    FILE *f = must_tmpfile();
    put_stamp(f, 1000);
    fputs("Failed password for ", f);
    for (int i = 0; i < 400000; i++)
        fputs(i < 2000 ? " from 1.2" : "xxxxxxxxx", f);
    fputc('\n', f);
    put_fails(f, 1000, 5, 1, ATTACKER);
    alb_report r = analyze(f);
    CHECK_INT(r.lines_total, 6);
    CHECK_INT(r.events_failed, 5);
    CHECK_INT(r.finding_count, 1);
    check_report(&r);
}

static void test_extreme_dates(void)
{
    static const char *const stamps[] = {
        "0000-01-01T00:00:00+23:59", "0001-01-01T00:00:00Z", "1970-01-01T00:00:00Z",
        "9999-12-31T23:59:59-23:59", "2026-03-02T00:00:00Z",
    };

    /* Differences between these overflow 32 bits. Each is its own burst. */
    FILE *f = must_tmpfile();
    for (int i = 0; i < 5; i++)
        for (size_t s = 0; s < COUNT(stamps); s++)
            fprintf(f, "%s web1 sshd[1]: Failed password for root from %s port 1 ssh2\n",
                    stamps[s], ATTACKER);
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1)
        CHECK_INT(r.findings[0].burst_count, r.events_failed / 5);
    check_report(&r);

    /* The parser must return for any limit a file system can hand it. */
    static const int64_t limits[] = {
        0, -1, INT64_C(-2147483648), INT64_C(2147483648), INT64_C(-62135596800),
        INT64_C(-99999999999), INT64_C(253402300799), INT64_C(999999999999),
    };
    static const char *const yearless[] = {"Jan  1 00:00:00", "Feb 29 12:00:00", "Dec 31 23:59:59"};
    for (size_t i = 0; i < COUNT(limits); i++)
        for (size_t s = 0; s < COUNT(yearless); s++) {
            char line[160];
            alb_event ev;
            snprintf(line, sizeof line, "%s web1 sshd[1]: Failed password for root from "
                     ATTACKER " port 1 ssh2", yearless[s]);
            bool parsed = alb_parse_line_before(line, limits[i], &ev);
            /* Before the year 1000 there is no year left to step back to. */
            if (limits[i] > INT64_C(-30610224000)) {
                CHECK(parsed);
                CHECK(ev.time <= limits[i]);
            }
        }
}

static void test_huge_counts(void)
{
    /* Totals that would wrap 32 bits must not turn an attack into a small one. */
    FILE *f = must_tmpfile();
    for (int i = 0; i < 5000; i++) {
        put_stamp(f, 1000 + i);
        fprintf(f, "message repeated 4294967295 times: [ Failed password for root from %s "
                "port 1 ssh2]\n", ATTACKER);
    }
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1) {
        CHECK_INT(r.findings[0].severity, ALB_SEV_CRITICAL);
        CHECK(r.findings[0].failures >= 1000000);
        CHECK(r.findings[0].total_failures >= r.findings[0].failures);
        CHECK(r.findings[0].peak_in_window >= 1000000);
    }
    alb_report_free(&r);
}

int main(void)
{
    static const test_entry tests[] = {
        {"hostile: mutated lines", test_mutated_lines},
        {"hostile: shuffled logs give the same findings", test_shuffled_logs},
        {"hostile: large logs stay fast", test_large_logs},
        {"hostile: odd files", test_odd_files},
        {"hostile: extreme dates", test_extreme_dates},
        {"hostile: huge repeat counts", test_huge_counts},
    };
    return run_tests(tests, sizeof tests / sizeof tests[0]);
}

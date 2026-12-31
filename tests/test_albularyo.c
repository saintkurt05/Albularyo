/*
 * test_albularyo.c - unit tests for the parser, detector and JSON output.
 * No dependencies. Expected behaviour comes from docs/json-schema.md. The slow,
 * prefix, spray and typo rules are in test_detection.c.
 */
#include "check.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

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
    CHECK(!ev.by_key);
    CHECK(alb_parse_line(PRE "Accepted publickey for alice from 10.0.0.4 port 4022 ssh2: ED25519 SHA256:abcDEF", 2026, &ev));
    CHECK_INT(ev.type, ALB_EVENT_ACCEPTED);
    CHECK(ev.by_key);
    /* Every other method, known or not, could be a guessed secret. */
    static const char *const methods[] = {"keyboard-interactive/pam", "none",
                                          "gssapi-with-mic", "publickeyx", "Publickey"};
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; i++) {
        char line[256];
        snprintf(line, sizeof line, PRE "Accepted %s for alice from 10.0.0.4 port 1 ssh2", methods[i]);
        CHECK(alb_parse_line(line, 2026, &ev));
        CHECK(!ev.by_key);
    }
    /* A username cannot claim the method. */
    CHECK(alb_parse_line(PRE "Accepted password for publickey from 10.0.0.4 port 1 ssh2", 2026, &ev));
    CHECK(!ev.by_key);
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

static void test_parse_mapped(void)
{
    static const struct {
        const char *in, *out;
    } cases[] = {
        {"::ffff:192.0.2.1", "192.0.2.1"},
        {"::FFFF:192.0.2.1", "192.0.2.1"},
        {"::ffff:c000:201", "192.0.2.1"},
        {"0:0:0:0:0:ffff:192.0.2.1", "192.0.2.1"},
        /* Not mapped addresses, only similar. */
        {"1::ffff:c000:201", "1::ffff:c000:201"},
        {"2001:DB8:0:0::1", "2001:db8::1"},
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char line[256];
        alb_event ev;
        snprintf(line, sizeof line, PRE "Failed password for root from %s port 22 ssh2", cases[i].in);
        CHECK(alb_parse_line(line, 2026, &ev));
        CHECK_STR(ev.ip, cases[i].out);
    }
}

/* 00:00:00 on a date, from known day numbers, so the parser is not its own judge. */
#define Y2020_FEB29 INT64_C(1582934400)
#define Y2023_DEC31 INT64_C(1703980800)
#define Y2024_JAN01 INT64_C(1704067200)
#define Y2024_FEB29 INT64_C(1709164800)
#define Y2025_DEC31 INT64_C(1767139200)
#define Y2026_JAN01 INT64_C(1767225600)
#define Y2096_FEB29 INT64_C(3981312000)
#define Y2100_DEC31 INT64_C(4133894400)

static void test_parse_year(void)
{
    static const struct {
        const char *stamp;
        int64_t latest, time; /* time -1 = must be rejected */
    } cases[] = {
        {"Mar  2 00:00:00", INT64_C(1772409600), INT64_C(1772409600)}, /* latest is allowed */
        {"Mar  2 00:00:01", INT64_C(1772409600), INT64_C(1740873601)}, /* one second is not */
        {"Dec 31 00:00:00", Y2026_JAN01, Y2025_DEC31},
        {"Jan  1 00:00:00", Y2026_JAN01, Y2026_JAN01},
        {"Jan  1 00:00:00", Y2025_DEC31, INT64_C(1735689600)},
        {"Dec 31 00:00:00", Y2025_DEC31, Y2025_DEC31},
        {"Feb 29 00:00:00", Y2025_DEC31, Y2024_FEB29},
        {"Feb 29 00:00:00", Y2024_FEB29, Y2024_FEB29},
        {"Feb 29 00:00:00", Y2024_FEB29 - 1, Y2020_FEB29},
        {"Feb 29 00:00:00", Y2100_DEC31, Y2096_FEB29}, /* 2100 has no leap day */
        {"Feb 30 00:00:00", Y2026_JAN01, -1},
        {"Apr 31 00:00:00", Y2026_JAN01, -1},
        /* ISO stamps carry their year, even a late one. */
        {"2026-01-01T00:00:00Z", Y2024_JAN01, Y2026_JAN01},
        {"2023-12-31T00:00:00Z", Y2026_JAN01, Y2023_DEC31},
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char line[256];
        alb_event ev;
        snprintf(line, sizeof line, "%s web1 sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2",
                 cases[i].stamp);
        bool parsed = alb_parse_line_before(line, cases[i].latest, &ev);
        if (parsed != (cases[i].time >= 0) || (parsed && ev.time != cases[i].time))
            printf("    stamp %s, latest %lld\n", cases[i].stamp, (long long)cases[i].latest);
        CHECK_INT(parsed, cases[i].time >= 0);
        CHECK_INT(ev.type, parsed ? ALB_EVENT_FAILED : ALB_EVENT_NONE);
        if (parsed && cases[i].time >= 0)
            CHECK_INT(ev.time, cases[i].time);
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
        CHECK_INT(d->detection, ALB_DETECT_BURST);
        CHECK_INT(d->scope, ALB_SCOPE_ADDRESS);
        CHECK_INT(d->threshold, 5);
        CHECK_INT(d->window, 60);
        CHECK_INT(d->source_count, 1);
        if (d->source_count == 1) {
            CHECK_STR(d->sources[0].ip, "192.0.2.5");
            CHECK_INT(d->sources[0].failures, 5);
        }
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
    /* Seven addresses, 3 failures each, all within 21 s: nobody qualifies, and
     * they are one too few for a spray. One more address makes 6 among them
     * and does. */
    FILE *f = must_tmpfile();
    for (int i = 0; i < 21; i++) {
        char ip[ALB_IP_MAX];
        snprintf(ip, sizeof ip, "198.51.100.%d", 10 + i % 7);
        put_fail(f, 1000 + i, ip, "root");
        if (i % 4 == 0)
            put_fail(f, 1000 + i, ATTACKER, "root");
    }
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    CHECK(find(&r, ATTACKER) != NULL);
    CHECK_INT(r.unique_ips, 8);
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
    /* Critical despite fewer failures. Not "root": that would be a typo. */
    put_ok(f, 1020, "192.0.2.4", "backup");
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
            CHECK(d->rule == alb_rule_get(cases[i].suspected ? ALB_ATTACK_COMPROMISE
                                                             : ALB_ATTACK_BRUTE_FORCE));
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

    CHECK_INT(cfg.year, 0);
    CHECK_INT(cfg.slow_threshold, 15);
    CHECK_INT(cfg.slow_window, 86400);
    CHECK_INT(cfg.slow_users, 3);
    CHECK_INT(cfg.spray_sources, 8);
    CHECK_INT(cfg.spray_window, 21600);
    CHECK_INT(cfg.typo_limit, 6);
    CHECK(cfg.ignore == NULL);

    for (int i = 0; i < 3; i++) {
        FILE *f = must_tmpfile();
        alb_config_init(&cfg);
        if (i == 0)
            cfg.threshold = 0;
        else if (i == 1)
            cfg.window = 0;
        else
            cfg.spray_sources = 1; /* one source is not a spray */
        CHECK_INT(alb_analyze_stream(f, "x", &cfg, &r), ALB_ERR_ARG);
        fclose(f);
    }
    CHECK(alb_rule_get(ALB_ATTACK_COUNT) == NULL);
}

/* ---- Trusted networks ---- */

static void test_net_parse(void)
{
    static const struct {
        const char *text;
        int bits; /* -1 = must be rejected */
        bool v6;
    } cases[] = {
        {"10.0.0.0/8", 8, false},       {"0.0.0.0/0", 0, false},
        {"192.0.2.1/32", 32, false},    {"192.0.2.1", 32, false},
        {"2001:db8::/32", 32, true},    {"::/0", 0, true},
        {"2001:db8::1/128", 128, true}, {"::1", 128, true},
        {"", -1, false},                {"/", -1, false},
        {"/8", -1, false},              {"10.0.0.0/", -1, false},
        {"10.0.0.0/33", -1, false},     {"2001:db8::/129", -1, false},
        {"10.0.0.0/-1", -1, false},     {"10.0.0.0/+8", -1, false},
        {"10.0.0.0/ 8", -1, false},     {"10.0.0.0/8x", -1, false},
        {"10.0.0.0/8/8", -1, false},    {"10.0.0.0//8", -1, false},
        {"10.0.0.0/0x8", -1, false},    {"10.0.0.0/255.0.0.0", -1, false},
        {"10.0.0/8", -1, false},        {"256.0.0.0/8", -1, false},
        {"2001:db8:::/32", -1, false},  {"example.com", -1, false},
        {"example.com/8", -1, false},   {"10.0.0.1-10.0.0.9", -1, false},
        {" 10.0.0.0/8", -1, false},     {"fe80::1%en0/64", -1, false},
        /* Lengths that wrap around to 8 in 8, 32 and 64 bits. */
        {"10.0.0.0/264", -1, false},
        {"10.0.0.0/4294967304", -1, false},
        {"10.0.0.0/18446744073709551624", -1, false},
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        alb_net net;
        memset(&net, 0x5A, sizeof net);
        bool ok = alb_net_parse(cases[i].text, &net);
        if (ok != (cases[i].bits >= 0))
            printf("    network: \"%s\"\n", cases[i].text);
        CHECK_INT(ok, cases[i].bits >= 0);
        if (ok && cases[i].bits >= 0) {
            CHECK_INT(net.bits, cases[i].bits);
            CHECK_INT(net.v6, cases[i].v6);
        }
    }

    /* Nothing that long is an address, and it must not be copied blindly. */
    char longer[4096];
    alb_net net;
    memset(longer, '1', sizeof longer - 1);
    longer[sizeof longer - 1] = '\0';
    CHECK(!alb_net_parse(longer, &net));

    /* Host bits are allowed and cleared. */
    static const unsigned char masked[4] = {10, 128, 0, 0};
    CHECK(alb_net_parse("10.255.255.255/9", &net));
    CHECK(memcmp(net.addr, masked, sizeof masked) == 0);
}

static void test_net_contains(void)
{
    static const struct {
        const char *net, *ip;
        bool inside;
    } cases[] = {
        {"0.0.0.0/0", "255.255.255.255", true}, {"0.0.0.0/0", "0.0.0.0", true},
        {"0.0.0.0/0", "::1", false},            {"::/0", "2001:db8::1", true},
        {"::/0", "10.0.0.1", false},            {"::/0", "0.0.0.0", false},
        {"192.0.2.1/32", "192.0.2.1", true},    {"192.0.2.1/32", "192.0.2.0", false},
        {"192.0.2.1", "192.0.2.1", true},       {"192.0.2.1", "192.0.2.2", false},
        {"192.0.2.0/31", "192.0.2.1", true},    {"192.0.2.0/31", "192.0.2.2", false},
        {"10.0.0.0/9", "10.127.255.255", true}, {"10.0.0.0/9", "10.128.0.0", false},
        {"172.16.0.0/12", "172.31.255.255", true}, {"172.16.0.0/12", "172.32.0.0", false},
        {"10.9.8.7/8", "10.1.2.3", true},       {"10.9.8.7/8", "11.9.8.7", false},
        {"2001:db8:1:2::/64", "2001:db8:1:2:ffff:ffff:ffff:ffff", true},
        {"2001:db8:1:2::/64", "2001:db8:1:3::", false},
        {"2001:db8:1:2::9/64", "2001:db8:1:2::1", true},
        {"2001:db8::1/128", "2001:db8::1", true}, {"2001:db8::1/128", "2001:db8::", false},
        {"2001:db8::1", "2001:db8:0:0::1", true}, {"2001:db8::/33", "2001:db8:8000::1", false},
        /* The first bytes match, the family does not. */
        {"32.1.13.184/32", "2001:db8::1", false}, {"2001:db8::/32", "32.1.13.184", false},
        /* Mapped networks follow the parser, which stores IPv4. */
        {"::ffff:10.0.0.0/104", "10.1.2.3", true}, {"::ffff:10.0.0.5", "10.0.0.5", true},
        {"10.0.0.0/8", "", false},              {"10.0.0.0/8", "nonsense", false},
    };
    alb_netlist list = {0};

    CHECK(!alb_netlist_contains(&list, "10.0.0.1"));
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        alb_net net;
        CHECK(alb_net_parse(cases[i].net, &net));
        bool inside = alb_net_contains(&net, cases[i].ip);
        if (inside != cases[i].inside)
            printf("    %s in %s\n", cases[i].ip, cases[i].net);
        CHECK_INT(inside, cases[i].inside);

        /* A list of one must agree with the network itself. */
        alb_netlist one = {0};
        CHECK_INT(alb_netlist_add(&one, &net), ALB_OK);
        CHECK_INT(alb_netlist_contains(&one, cases[i].ip), cases[i].inside);
        alb_netlist_free(&one);
    }

    /* A list matches when any entry does; it has to grow for this many. The
     * even networks come last and lie inside each other. */
    for (int i = 199; i >= 0; i--) {
        char text[32];
        alb_net net;
        snprintf(text, sizeof text, "10.%d.0.0/%d", i, i % 2 ? 24 : 16);
        CHECK(alb_net_parse(text, &net));
        CHECK_INT(alb_netlist_add(&list, &net), ALB_OK);
        snprintf(text, sizeof text, "10.%d.7.0/24", i);
        CHECK(alb_net_parse(text, &net));
        CHECK_INT(alb_netlist_add(&list, &net), ALB_OK);
    }
    for (int i = 0; i < 200; i++) {
        char ip[ALB_IP_MAX];
        snprintf(ip, sizeof ip, "10.%d.0.255", i);
        CHECK(alb_netlist_contains(&list, ip));
        snprintf(ip, sizeof ip, "10.%d.7.1", i);
        CHECK(alb_netlist_contains(&list, ip));
        snprintf(ip, sizeof ip, "10.%d.255.255", i);
        CHECK_INT(alb_netlist_contains(&list, ip), i % 2 == 0);
    }
    CHECK(!alb_netlist_contains(&list, "10.200.0.1"));
    CHECK(!alb_netlist_contains(&list, "9.255.255.255"));
    CHECK(!alb_netlist_contains(&list, "2001:db8::1"));
    alb_netlist_free(&list);
}

/* ---- Files on disk ---- */

static char tmp_dir[256];

static const char *tmp_path(const char *name)
{
    static char paths[4][512];
    static unsigned next;
    char *path = paths[next++ % 4];

    if (!tmp_dir[0]) {
        const char *base = getenv("TMPDIR");
        /* mkdir refuses an existing path, so nobody can plant one. macOS hides
         * mkdtemp from strict POSIX programs. */
        snprintf(tmp_dir, sizeof tmp_dir, "%.200s/albularyo-test-%ld",
                 base && *base ? base : "/tmp", (long)getpid());
        if (mkdir(tmp_dir, 0700) != 0) {
            perror(tmp_dir);
            exit(2);
        }
    }
    snprintf(path, sizeof paths[0], "%s/%s", tmp_dir, name);
    return path;
}

static FILE *create(const char *name)
{
    FILE *f = fopen(tmp_path(name), "wb");
    if (!f) {
        perror(name);
        exit(2);
    }
    return f;
}

static void put_file(const char *name, const char *text)
{
    FILE *f = create(name);
    fputs(text, f);
    fclose(f);
}

/* Close f with this modification time. */
static void close_dated(FILE *f, int64_t mtime)
{
    struct timespec times[2] = {{.tv_sec = (time_t)mtime}, {.tv_sec = (time_t)mtime}};
    if (fflush(f) != 0 || futimens(fileno(f), times) != 0) {
        perror("futimens");
        exit(2);
    }
    fclose(f);
}

static void remove_files(void)
{
    static const char *const names[] = {"allow", "a.log", "b.log"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        unlink(tmp_path(names[i]));
    rmdir(tmp_dir);
    tmp_dir[0] = '\0';
}

static void test_allowlist_file(void)
{
    static const struct {
        const char *text;
        unsigned long bad_line; /* 0 = loads */
        const char *inside;     /* an address the list must contain */
    } cases[] = {
        {"", 0, NULL},
        {"# only a comment", 0, NULL},
        {"# office\n\n10.0.0.0/8\n   \n\t\n2001:db8::/32", 0, "2001:db8::1"},
        {"# office\r\n\r\n10.0.0.0/8\r\n2001:db8::/32\r\n", 0, "10.1.1.1"},
        {"  # indented\n  192.0.2.1  \n", 0, "192.0.2.1"},
        {"10.0.0.0/8   # office\n", 0, "10.1.1.1"},
        {"nonsense\n", 1, NULL},
        {"# comment\n\n10.0.0.0/8\n10.0.0.0/99\n10.0.0.0/8\n", 4, NULL},
        {"# comment\r\n\r\n10.0.0.0/99\r\n", 3, NULL},
        {"10.0.0.0/8\n10.0.0.0/8 192.0.2.0/24\n", 2, NULL},
        {"10.0.0.0/8\n10.0.0.0/8, 192.0.2.0/24", 2, NULL},
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        alb_netlist list = {0};
        unsigned long bad = 0;
        put_file("allow", cases[i].text);
        alb_status st = alb_netlist_load(&list, tmp_path("allow"), &bad);
        if (st != (cases[i].bad_line ? ALB_ERR_ARG : ALB_OK))
            printf("    allowlist: %s\n", cases[i].text);
        CHECK_INT(st, cases[i].bad_line ? ALB_ERR_ARG : ALB_OK);
        if (cases[i].bad_line)
            CHECK_INT(bad, cases[i].bad_line);
        else if (cases[i].inside)
            CHECK(alb_netlist_contains(&list, cases[i].inside));
        else
            CHECK_INT(list.count, 0);
        alb_netlist_free(&list);
    }

    /* A NUL must not hide the rest of an entry, nor a long line shift the count. */
    alb_netlist list = {0};
    unsigned long bad = 0;
    FILE *f = create("allow");
    fputs("#", f);
    for (int i = 0; i < 100000; i++)
        fputc('x', f);
    fwrite("\n10.0.0.0/8\0junk\n", 1, 17, f);
    fclose(f);
    CHECK_INT(alb_netlist_load(&list, tmp_path("allow"), &bad), ALB_ERR_ARG);
    CHECK_INT(bad, 2);
    alb_netlist_free(&list);

    /* Two files add up, and an unreadable one is an I/O error. */
    put_file("allow", "10.0.0.0/8\n");
    CHECK_INT(alb_netlist_load(&list, tmp_path("allow"), &bad), ALB_OK);
    put_file("allow", "192.0.2.0/24\n");
    CHECK_INT(alb_netlist_load(&list, tmp_path("allow"), &bad), ALB_OK);
    CHECK(alb_netlist_contains(&list, "10.1.1.1"));
    CHECK(alb_netlist_contains(&list, "192.0.2.77"));
    CHECK_INT(alb_netlist_load(&list, tmp_path("missing"), &bad), ALB_ERR_IO);
    alb_netlist_free(&list);
    remove_files();
}

static void test_allowlist_applied(void)
{
    alb_net net;
    alb_netlist list = {0};
    alb_config cfg = defaults();

    CHECK(alb_net_parse("10.0.0.0/8", &net));
    CHECK_INT(alb_netlist_add(&list, &net), ALB_OK);
    cfg.ignore = &list;

    FILE *f = must_tmpfile();
    put_fails(f, 1000, 20, 1, "10.0.0.7");
    put_fails(f, 1000, 5, 1, "::ffff:10.0.0.8"); /* the same network, mapped */
    put_stamp(f, 1100);
    fputs("message repeated 9 times: [ Failed password for root from 10.0.0.7 port 1 ssh2]\n", f);
    put_ok(f, 1101, "10.0.0.7", "root");
    put_fails(f, 1000, 5, 1, ATTACKER);
    put_fail(f, 2000, "2001:db8::1", "root");
    alb_report r = analyze_with(f, &cfg);
    CHECK_INT(r.lines_total, 33);
    CHECK_INT(r.events_ignored, 20 + 5 + 9 + 1);
    CHECK_INT(r.events_failed, 6);
    CHECK_INT(r.events_accepted, 0);
    CHECK_INT(r.unique_ips, 2);
    CHECK_INT(r.finding_count, 1);
    CHECK_INT(r.typo_ip_count, 0);
    CHECK(find(&r, ATTACKER) != NULL);
    alb_report_free(&r);
    alb_netlist_free(&list);
}

/* A burst cut in two by log rotation. */
static void test_rotated_files(void)
{
    alb_config cfg = defaults();
    FILE *f = create("a.log"); /* the older file */
    put_fail(f, 10, "10.0.0.7", "alice");
    put_fails(f, 1000, 3, 10, ATTACKER);
    fclose(f);
    f = create("b.log");
    put_fails(f, 1030, 3, 10, ATTACKER);
    put_fail(f, 5000, "10.0.0.8", "bruno");
    fclose(f);

    for (unsigned order = 0; order < 2; order++) {
        const char *paths[2] = {tmp_path(order ? "b.log" : "a.log"),
                                tmp_path(order ? "a.log" : "b.log")};
        alb_report r;
        size_t bad = 99;
        CHECK_INT(alb_analyze_files(paths, 2, &cfg, &r, &bad), ALB_OK);
        CHECK_INT(r.file_count, 2);
        if (r.file_count == 2) {
            CHECK_STR(r.files[0], paths[0]);
            CHECK_STR(r.files[1], paths[1]);
        }
        CHECK_INT(r.lines_total, 8);
        CHECK_INT(r.events_failed, 8);
        CHECK_INT(r.unique_ips, 3);
        CHECK_INT(r.finding_count, 1);
        const alb_finding *d = find(&r, ATTACKER);
        CHECK(d != NULL);
        if (d) {
            CHECK_INT(d->burst_count, 1);
            CHECK_INT(d->failures, 6);
            CHECK_INT(d->first_seen, DAY + 1000);
            CHECK_INT(d->last_seen, DAY + 1050);
            CHECK_INT(d->evidence_count, 6);
            for (unsigned i = 0; i < d->evidence_count && i < 6; i++) {
                CHECK_INT(d->evidence[i].file, i < 3 ? order : 1 - order);
                CHECK_INT(d->evidence[i].line_no, i < 3 ? i + 2 : i - 2);
            }
        }
        alb_report_free(&r);
    }

    /* Neither half is a burst by itself. */
    alb_report r;
    CHECK_INT(alb_analyze_file(tmp_path("a.log"), &cfg, &r), ALB_OK);
    CHECK_INT(r.finding_count, 0);
    alb_report_free(&r);

    /* One unreadable file fails the run, and is named. */
    const char *paths[3] = {tmp_path("a.log"), tmp_path("missing"), tmp_path("b.log")};
    size_t bad = 99;
    CHECK_INT(alb_analyze_files(paths, 3, &cfg, &r, &bad), ALB_ERR_IO);
    CHECK_INT(bad, 1);
    CHECK_INT(alb_analyze_files(paths, 0, &cfg, &r, &bad), ALB_ERR_ARG);
    remove_files();
}

static void put_dated(FILE *f, const char *stamp, int sec, const char *ip)
{
    fprintf(f, "%s:%02d web1 sshd[1]: Failed password for root from %s port 1 ssh2\n",
            stamp, sec, ip);
}

static void check_new_year(const alb_report *r)
{
    CHECK_INT(r->finding_count, 1);
    if (r->finding_count == 1) {
        CHECK_INT(r->findings[0].first_seen, Y2024_JAN01 - 10);
        CHECK_INT(r->findings[0].last_seen, Y2024_JAN01 + 2);
        CHECK_INT(r->findings[0].burst_count, 1);
    }
}

/* Without --year the file's own date decides, not today's. */
static void test_year_from_mtime(void)
{
    alb_config cfg;
    alb_report r;

    alb_config_init(&cfg);
    setenv("TZ", "UTC0", 1);
    tzset();

    /* New Year inside one file. */
    FILE *f = create("a.log");
    for (int i = 0; i < 3; i++)
        put_dated(f, "Dec 31 23:59", 50 + i, ATTACKER);
    for (int i = 0; i < 3; i++)
        put_dated(f, "Jan  1 00:00", i, ATTACKER);
    close_dated(f, Y2024_JAN01 + 600);
    CHECK_INT(alb_analyze_file(tmp_path("a.log"), &cfg, &r), ALB_OK);
    check_new_year(&r);
    alb_report_free(&r);

    /* The same with shuffled lines: the reading order carries no meaning. */
    f = create("a.log");
    put_dated(f, "Jan  1 00:00", 2, ATTACKER);
    put_dated(f, "Dec 31 23:59", 52, ATTACKER);
    put_dated(f, "Jan  1 00:00", 0, ATTACKER);
    put_dated(f, "Dec 31 23:59", 50, ATTACKER);
    put_dated(f, "Jan  1 00:00", 1, ATTACKER);
    close_dated(f, Y2024_JAN01 + 600);
    CHECK_INT(alb_analyze_file(tmp_path("a.log"), &cfg, &r), ALB_OK);
    check_new_year(&r);
    alb_report_free(&r);

    /* New Year between two rotated files, given in either order. */
    f = create("a.log");
    for (int i = 0; i < 3; i++)
        put_dated(f, "Dec 31 23:59", 50 + i, ATTACKER);
    close_dated(f, Y2024_JAN01 - 8);
    f = create("b.log");
    for (int i = 0; i < 3; i++)
        put_dated(f, "Jan  1 00:00", i, ATTACKER);
    close_dated(f, Y2024_JAN01 + 90 * 86400);
    for (int order = 0; order < 2; order++) {
        const char *paths[2] = {tmp_path(order ? "b.log" : "a.log"),
                                tmp_path(order ? "a.log" : "b.log")};
        CHECK_INT(alb_analyze_files(paths, 2, &cfg, &r, NULL), ALB_OK);
        check_new_year(&r);
        alb_report_free(&r);
    }

    /* A stamp up to one day past the mtime still belongs to that year. With
     * the earlier mtime the last line alone falls in 2023. */
    for (int late = 0; late < 2; late++) {
        f = create("a.log");
        for (int i = 0; i < 5; i++)
            put_dated(f, "Jan  2 12:00", i, ATTACKER);
        close_dated(f, Y2024_JAN01 + 12 * 3600 + (late ? 4 : 3));
        CHECK_INT(alb_analyze_file(tmp_path("a.log"), &cfg, &r), ALB_OK);
        CHECK_INT(r.finding_count, late);
        alb_report_free(&r);
    }

    /* "Local wall clock": 20:00 UTC on Jan 1 is 10:00 on Jan 2 in Kiritimati. */
    setenv("TZ", "LINT-14", 1);
    tzset();
    f = create("a.log");
    for (int i = 0; i < 5; i++)
        put_dated(f, "Jan  3 09:00", i, ATTACKER);
    close_dated(f, Y2024_JAN01 + 20 * 3600);
    CHECK_INT(alb_analyze_file(tmp_path("a.log"), &cfg, &r), ALB_OK);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1)
        CHECK_INT(r.findings[0].first_seen, Y2024_JAN01 + 2 * 86400 + 9 * 3600);
    alb_report_free(&r);
    setenv("TZ", "UTC0", 1);
    tzset();

    /* A given year wins over the file's date, and every line gets it. */
    cfg.year = 2026;
    CHECK_INT(alb_analyze_file(tmp_path("a.log"), &cfg, &r), ALB_OK);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1)
        CHECK_INT(r.findings[0].first_seen, Y2026_JAN01 + 2 * 86400 + 9 * 3600);
    alb_report_free(&r);
    remove_files();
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

static void expect(const char *json, const char *const *parts, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (!strstr(json, parts[i]))
            printf("    missing from the report: %s\n", parts[i]);
        CHECK(strstr(json, parts[i]) != NULL);
    }
}

#define EXPECT(json, parts) expect(json, parts, sizeof(parts) / sizeof *(parts))
#define CONFIG_JSON                                                          \
    "\"config\":{\"threshold\":5,\"window_seconds\":60,\"slow_threshold\":15," \
    "\"slow_window_seconds\":86400,\"slow_users\":3,\"spray_sources\":8,"    \
    "\"spray_window_seconds\":21600,\"typo_limit\":6}"

static void test_report_json(void)
{
    static const char *const attack[] = {
        "\"schema_version\":2", "\"tool\":\"albularyo\"", "\"files\":[\"test.log\"]",
        CONFIG_JSON,
        "\"lines_total\":15", "\"failed_logins\":13", "\"accepted_logins\":2",
        "\"ignored_logins\":0", "\"cleared_as_typos\":[\"10.8.0.22\"]",
        "\"unique_ips\":2", "\"findings\":1",
        "\"severity\":{\"medium\":0,\"high\":0,\"critical\":1}",
        "\"id\":\"compromised_account:203.0.113.9\"", "\"creature\":\"Aswang\"",
        "\"epithet\":", "\"warning\":", "\"attack\":\"compromised_account\"",
        "\"mitre_id\":\"T1078\",\"detection\":\"burst\",\"scope\":\"address\"",
        "\"explanation\":", "\"source_ip\":\"203.0.113.9\"", "\"source_prefix\":null",
        "\"sources\":[{\"ip\":\"203.0.113.9\",\"failures\":7}]",
        "\"severity\":\"critical\"", "\"threshold\":5", "\"window_seconds\":60",
        "\"failure_count\":7", "\"total_failures\":7", "\"peak_in_window\":7",
        "\"first_seen\":\"2026-03-02T00:16:40\"", "\"last_seen\":\"2026-03-02T00:16:46\"",
        "\"duration_seconds\":6", "\"compromise_suspected\":true",
        "\"compromised_user\":\"root\"", "\"mitigations\":[\"",
        "\"bursts\":[{\"start\":\"2026-03-02T00:16:40\",\"end\":\"2026-03-02T00:16:46\",\"failures\":7}]",
        "\"evidence\":[{\"file\":\"test.log\",\"line\":1,\"text\":\"Mar  2 00:16:40 web1 sshd[991]: ",
    };
    /* Two odd usernames keep the burst from being someone's typos. */
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 5, 1, ATTACKER);
    put_fail(f, 1005, ATTACKER, "invalid user \"quo\\te\"");
    put_fail(f, 1006, ATTACKER, "invalid user \xFF\x01\t\xC3");
    put_ok(f, 1010, ATTACKER, "root");
    put_fails(f, 9000, 6, 1, "10.8.0.22");
    put_ok(f, 9010, "10.8.0.22", "root");
    char *json = report_json(f);
    EXPECT(json, attack);
    CHECK(strstr(json, "\"source\":") == NULL); /* replaced by "files" */
    free(json);

    static const char *const plain[] = {
        "\"id\":\"brute_force:203.0.113.9\"", "\"creature\":\"Kapre\"",
        "\"attack\":\"brute_force\"", "\"mitre_id\":\"T1110\"",
        "\"compromise_suspected\":false", "\"compromised_user\":null",
        "\"cleared_as_typos\":[]",
    };
    f = must_tmpfile();
    put_fails(f, 1000, 5, 1, ATTACKER);
    json = report_json(f);
    EXPECT(json, plain);
    free(json);

    static const char *const empty[] = {"\"findings\":[]", "\"files\":[\"test.log\"]",
                                        CONFIG_JSON, "\"cleared_as_typos\":[]"};
    json = report_json(must_tmpfile());
    EXPECT(json, empty);
    free(json);
}

static void test_report_json_scopes(void)
{
    static const char *const prefix[] = {
        "\"id\":\"brute_force:2001:db8:1:2::/64\"", "\"scope\":\"prefix\"",
        "\"source_ip\":null", "\"source_prefix\":\"2001:db8:1:2::/64\"",
        "\"sources\":[{\"ip\":\"2001:db8:1:2::2\",\"failures\":4},{\"ip\":\"2001:db8:1:2::1\",\"failures\":3}]",
    };
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 3, 1, "2001:db8:1:2::1");
    put_fails(f, 1010, 4, 1, "2001:db8:1:2::2");
    char *json = report_json(f);
    EXPECT(json, prefix);
    free(json);

    static const char *const spray[] = {
        "\"id\":\"password_spray:2026-03-02T00:16:40\"", "\"creature\":\"Mambabarang\"",
        "\"attack\":\"password_spray\"",
        "\"mitre_id\":\"T1110.003\",\"detection\":\"spray\",\"scope\":\"distributed\"",
        "\"source_ip\":null", "\"source_prefix\":null",
        "\"threshold\":8", "\"window_seconds\":21600",
        "{\"ip\":\"198.51.100.1\",\"failures\":1}", "{\"ip\":\"198.51.100.8\",\"failures\":1}",
    };
    f = must_tmpfile();
    for (int i = 1; i <= 8; i++) {
        char ip[ALB_IP_MAX];
        snprintf(ip, sizeof ip, "198.51.100.%d", i);
        put_fail(f, 1000 + 600 * (i - 1), ip, "root");
    }
    json = report_json(f);
    EXPECT(json, spray);
    free(json);

    static const char *const slow[] = {
        "\"id\":\"brute_force:203.0.113.9\"", "\"detection\":\"slow_burn\",\"scope\":\"address\"",
        "\"threshold\":15", "\"window_seconds\":86400",
    };
    static const char *const users[] = {"root", "admin", "test"};
    f = must_tmpfile();
    for (int i = 0; i < 15; i++)
        put_fail(f, 1000 + 600 * i, ATTACKER, users[i % 3]);
    json = report_json(f);
    EXPECT(json, slow);
    free(json);
}

static void test_report_text(void)
{
    /* Control bytes from a log must never reach the terminal. */
    FILE *f = must_tmpfile();
    for (int i = 0; i < 6; i++)
        put_fail(f, 1000 + i, ATTACKER, "invalid user \x1b[2J\x07" "root");
    alb_report r = analyze(f);
    FILE *out = must_tmpfile();
    CHECK_INT(alb_report_write_text(&r, out, false), ALB_OK);
    alb_report_free(&r);
    char *text = slurp(out);
    CHECK(strstr(text, ATTACKER) != NULL);
    CHECK(strchr(text, '\x1b') == NULL);
    CHECK(strchr(text, '\x07') == NULL);
    free(text);

    /* A cleared address is mentioned: nothing is hidden silently. */
    f = must_tmpfile();
    put_fails(f, 9000, 6, 1, "10.8.0.22");
    put_ok(f, 9010, "10.8.0.22", "root");
    r = analyze(f);
    out = must_tmpfile();
    CHECK_INT(alb_report_write_text(&r, out, false), ALB_OK);
    alb_report_free(&r);
    text = slurp(out);
    CHECK(strstr(text, "10.8.0.22") != NULL);
    free(text);
}

int main(void)
{
    static const test_entry tests[] = {
        {"parser: failed logins", test_parse_failed},
        {"parser: accepted logins", test_parse_accepted},
        {"parser: ignored lines and garbage", test_parse_ignored},
        {"parser: timestamps", test_parse_time},
        {"parser: time formatting", test_format_time},
        {"parser: IP addresses", test_parse_addresses},
        {"parser: IPv4-mapped addresses", test_parse_mapped},
        {"parser: inferred year", test_parse_year},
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
        {"networks: parsing", test_net_parse},
        {"networks: matching", test_net_contains},
        {"networks: allowlist files", test_allowlist_file},
        {"networks: ignored logins", test_allowlist_applied},
        {"files: a burst across a rotation", test_rotated_files},
        {"files: year from the modification time", test_year_from_mtime},
        {"json: string escaping", test_json_string},
        {"json: report", test_report_json},
        {"json: prefix, spray and slow findings", test_report_json_scopes},
        {"text: report", test_report_text},
    };
    return run_tests(tests, sizeof tests / sizeof tests[0]);
}

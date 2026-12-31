/*
 * test_detection.c - the rules that look past one address and one minute: slow
 * guessing, IPv6 /64 rotation, password spraying, forgiven typos and
 * compromised accounts. Each limit is tried at, below and above its value.
 */
#include "check.h"

#define HOUR 3600
#define DAY_LEN 86400
#define NET "2001:db8:1:2::/64"

static const char *const names[] = {"root", "admin", "test"};

/* n failures, `gap` seconds apart, walking through the first `users` names. */
static void put_guesses(FILE *f, int start, int n, int gap, const char *ip, int users)
{
    for (int i = 0; i < n; i++)
        put_fail(f, start + i * gap, ip, names[i % users]);
}

/* One failure from each of n addresses 198.51.100.<first>..., `gap` apart. */
static void put_spray(FILE *f, int start, int n, int gap, int first, const char *user)
{
    for (int i = 0; i < n; i++) {
        char ip[ALB_IP_MAX];
        snprintf(ip, sizeof ip, "198.51.100.%d", first + i);
        put_fail(f, start + i * gap, ip, user);
    }
}

static const alb_finding *find_scope(const alb_report *r, alb_scope scope)
{
    for (size_t i = 0; i < r->finding_count; i++)
        if (r->findings[i].scope == scope)
            return &r->findings[i];
    return NULL;
}

/* Failures attributed to ip in d->sources, or -1 if it is not one of them. */
static long source_failures(const alb_finding *d, const char *ip)
{
    for (size_t i = 0; i < d->source_count; i++)
        if (strcmp(d->sources[i].ip, ip) == 0)
            return (long)d->sources[i].failures;
    return -1;
}

static bool cleared(const alb_report *r, const char *ip)
{
    size_t seen = 0;
    for (size_t i = 0; i < r->typo_ip_count; i++)
        seen += strcmp(r->typo_ips[i], ip) == 0;
    CHECK(seen <= 1);
    return seen > 0;
}

/* Findings in f under cfg (NULL = defaults). Closes f. */
static size_t count_findings(FILE *f, const alb_config *cfg)
{
    alb_report r = cfg ? analyze_with(f, cfg) : analyze(f);
    size_t n = r.finding_count;
    alb_report_free(&r);
    return n;
}

/* ---- Slow guessing ---- */

static void test_slow_limits(void)
{
    static const struct {
        int failures, users;
        bool found;
    } cases[] = {{14, 3, false}, {15, 3, true}, {15, 2, false},
                 {60, 1, false}, {60, 2, false}};

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        FILE *f = must_tmpfile();
        put_guesses(f, 1000, cases[i].failures, 120, ATTACKER, cases[i].users);
        alb_report r = analyze(f);
        if (r.finding_count != cases[i].found)
            printf("    %d failures, %d users\n", cases[i].failures, cases[i].users);
        CHECK_INT(r.finding_count, cases[i].found);
        const alb_finding *d = find(&r, ATTACKER);
        if (d) {
            CHECK_INT(d->detection, ALB_DETECT_SLOW);
            CHECK_INT(d->scope, ALB_SCOPE_ADDRESS);
            CHECK(d->rule == alb_rule_get(ALB_ATTACK_BRUTE_FORCE));
            CHECK_INT(d->threshold, 15);
            CHECK_INT(d->window, DAY_LEN);
            CHECK_INT(d->failures, 15);
            CHECK_INT(d->total_failures, 15);
            CHECK_INT(d->peak_in_window, 15);
            CHECK_INT(d->burst_count, 1);
            CHECK_INT(d->first_seen, DAY + 1000);
            CHECK_INT(d->last_seen, DAY + 1000 + 14 * 120);
            CHECK_INT(d->user_count, 3);
            CHECK_INT(d->severity, ALB_SEV_MEDIUM);
        }
        alb_report_free(&r);
    }
}

static void test_slow_window(void)
{
    /* Fourteen failures, then a fifteenth exactly at the edge or just past it. */
    for (int late = 0; late < 2; late++) {
        FILE *f = must_tmpfile();
        put_guesses(f, 1000, 14, 300, ATTACKER, 3);
        put_fail(f, 1000 + DAY_LEN + late, ATTACKER, "admin");
        CHECK_INT(count_findings(f, NULL), 1 - late);
    }

    /* An open span goes on through gaps of up to a day. */
    for (int late = 0; late < 2; late++) {
        FILE *f = must_tmpfile();
        int last = 1000 + 14 * 300;
        put_guesses(f, 1000, 15, 300, ATTACKER, 3);
        put_fail(f, last + DAY_LEN + late, ATTACKER, "root");
        alb_report r = analyze(f);
        const alb_finding *d = find(&r, ATTACKER);
        CHECK(d != NULL);
        if (d) {
            CHECK_INT(d->burst_count, 1);
            CHECK_INT(d->failures, 16 - late);
            CHECK_INT(d->total_failures, 16);
            CHECK_INT(d->last_seen, DAY + last + (late ? 0 : DAY_LEN));
            CHECK_INT(d->peak_in_window, 15);
        }
        alb_report_free(&r);
    }
}

static void test_slow_users(void)
{
    /* The third name arrives after the count is already high enough. */
    FILE *f = must_tmpfile();
    put_guesses(f, 1000, 20, 120, ATTACKER, 2);
    put_fail(f, 1000 + 20 * 120, ATTACKER, "test");
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1) {
        CHECK_INT(r.findings[0].failures, 21);
        CHECK_INT(r.findings[0].first_seen, DAY + 1000);
    }
    alb_report_free(&r);

    /* It does not count when it lies more than a window away. */
    f = must_tmpfile();
    put_fail(f, 0, ATTACKER, "test");
    put_guesses(f, 2 * DAY_LEN, 20, 120, ATTACKER, 2);
    CHECK_INT(count_findings(f, NULL), 0);

    /* The stale password in a cron job: one account, for days. */
    f = must_tmpfile();
    put_guesses(f, 0, 400, 600, "192.168.1.20", 1);
    CHECK_INT(count_findings(f, NULL), 0);

    alb_config cfg = defaults();
    cfg.slow_users = 1;
    f = must_tmpfile();
    put_guesses(f, 1000, 15, 600, ATTACKER, 1);
    CHECK_INT(count_findings(f, &cfg), 1);
}

static void test_slow_needs_unforgiven(void)
{
    /* Three colleagues behind one router who mistype twice every hour or so. */
    FILE *f = must_tmpfile();
    for (int i = 0; i < 18; i++) {
        put_fail(f, 1000 + i * 1800, "192.168.50.1", names[i % 3]);
        put_fail(f, 1010 + i * 1800, "192.168.50.1", names[i % 3]);
        put_ok(f, 1020 + i * 1800, "192.168.50.1", names[i % 3]);
    }
    CHECK_INT(count_findings(f, NULL), 0);
}

static void test_burst_before_slow(void)
{
    /* Both rules would match. The burst wins, and only it is described. */
    FILE *f = must_tmpfile();
    put_guesses(f, 1000, 20, 600, ATTACKER, 3);
    put_fails(f, 50000, 6, 1, ATTACKER);
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1) {
        const alb_finding *d = &r.findings[0];
        CHECK_INT(d->detection, ALB_DETECT_BURST);
        CHECK_INT(d->threshold, 5);
        CHECK_INT(d->window, 60);
        CHECK_INT(d->failures, 6);
        CHECK_INT(d->total_failures, 26);
    }
    alb_report_free(&r);
}

/* ---- IPv6 rotation ---- */

static void test_prefix_rotation(void)
{
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 3, 1, "2001:db8:1:2::1");
    put_fails(f, 1010, 2, 1, "2001:db8:1:2:aaaa::2");
    put_fails(f, 1020, 4, 1, "2001:db8:1:2:ffff:ffff:ffff:ffff");
    put_fail(f, 9000, "2001:db8:1:2::77", "alice"); /* a neighbour, hours later */
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    const alb_finding *d = find(&r, NET);
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->scope, ALB_SCOPE_PREFIX);
        CHECK_INT(d->detection, ALB_DETECT_BURST);
        CHECK_INT(d->failures, 9);
        CHECK_INT(d->total_failures, 9);
        CHECK_INT(d->source_count, 3);
        if (d->source_count == 3) { /* most failures first */
            CHECK_STR(d->sources[0].ip, "2001:db8:1:2:ffff:ffff:ffff:ffff");
            CHECK_INT(d->sources[0].failures, 4);
            CHECK_INT(d->sources[1].failures, 3);
            CHECK_INT(d->sources[2].failures, 2);
        }
        CHECK_INT(source_failures(d, "2001:db8:1:2::77"), -1);
    }
    alb_report_free(&r);

    /* Slow rotation: one try per address, minutes apart. */
    f = must_tmpfile();
    for (int i = 0; i < 15; i++) {
        char ip[ALB_IP_MAX];
        snprintf(ip, sizeof ip, "2001:db8:1:2::%x", i + 1);
        put_fail(f, 1000 + i * 600, ip, names[i % 3]);
    }
    r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    d = find(&r, NET);
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->detection, ALB_DETECT_SLOW);
        CHECK_INT(d->threshold, 15);
        CHECK_INT(d->source_count, 15);
    }
    alb_report_free(&r);
}

static void test_prefix_separation(void)
{
    /* Three failures in each of two neighbouring /64s are not six in one. */
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 3, 1, "2001:db8:1:2:ffff::1");
    put_fails(f, 1003, 3, 1, "2001:db8:1:3::1");
    CHECK_INT(count_findings(f, NULL), 0);

    /* Two rotating networks are two findings. */
    f = must_tmpfile();
    put_fails(f, 1000, 3, 1, "2001:db8:1:2::1");
    put_fails(f, 1003, 3, 1, "2001:db8:1:2::2");
    put_fails(f, 1000, 3, 1, "2001:db8:1:3::1");
    put_fails(f, 1003, 3, 1, "2001:db8:1:3::2");
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 2);
    CHECK(find(&r, NET) != NULL);
    CHECK(find(&r, "2001:db8:1:3::/64") != NULL);
    alb_report_free(&r);

    /* One address alone is an address, not a prefix. */
    f = must_tmpfile();
    put_fails(f, 1000, 6, 1, "2001:db8:1:2::1");
    r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1) {
        CHECK_STR(r.findings[0].ip, "2001:db8:1:2::1");
        CHECK_INT(r.findings[0].scope, ALB_SCOPE_ADDRESS);
    }
    alb_report_free(&r);

    /* So are two bursts hours apart: neither holds two addresses. */
    f = must_tmpfile();
    put_fails(f, 1000, 6, 1, "2001:db8:1:2::1");
    put_fails(f, 9000, 6, 1, "2001:db8:1:2::2");
    r = analyze(f);
    CHECK_INT(r.finding_count, 2);
    CHECK(find_scope(&r, ALB_SCOPE_PREFIX) == NULL);
    alb_report_free(&r);

    /* IPv4 is never grouped, however it is written. */
    f = must_tmpfile();
    for (int i = 0; i < 4; i++) {
        char ip[ALB_IP_MAX];
        snprintf(ip, sizeof ip, "%s198.51.100.%d", i % 2 ? "::ffff:" : "", i + 1);
        put_fails(f, 1000 + i * 3, 3, 1, ip);
    }
    CHECK_INT(count_findings(f, NULL), 0);
}

static void test_prefix_folding(void)
{
    /* Two addresses are bursts by themselves, a third is not. One report. */
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 7, 1, "2001:db8:1:2::1");
    put_fails(f, 1010, 5, 1, "2001:db8:1:2::2");
    put_fail(f, 1020, "2001:db8:1:2::3", "root");
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    const alb_finding *d = find(&r, NET);
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->failures, 13);
        CHECK_INT(d->source_count, 3);
        CHECK_INT(source_failures(d, "2001:db8:1:2::1"), 7);
        CHECK_INT(source_failures(d, "2001:db8:1:2::3"), 1);
    }
    alb_report_free(&r);

    /* People who share a /64 at the office and all get in. */
    f = must_tmpfile();
    for (int i = 0; i < 3; i++) {
        char ip[ALB_IP_MAX];
        snprintf(ip, sizeof ip, "2001:db8:1:2::%d", i + 1);
        put_fail(f, 1000 + i, ip, names[i]);
        put_fail(f, 1010 + i, ip, names[i]);
        put_ok(f, 1020 + i, ip, names[i]);
    }
    CHECK_INT(count_findings(f, NULL), 0);
}

/* ---- Password spraying ---- */

static void test_spray_limits(void)
{
    static const struct {
        int sources;
        bool found;
        alb_severity severity;
    } cases[] = {{7, false, ALB_SEV_MEDIUM}, {8, true, ALB_SEV_MEDIUM},
                 {31, true, ALB_SEV_MEDIUM}, {32, true, ALB_SEV_HIGH},
                 {79, true, ALB_SEV_HIGH},   {80, true, ALB_SEV_CRITICAL}};

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        FILE *f = must_tmpfile();
        put_spray(f, 1000, cases[i].sources, 200, 1, "root");
        alb_report r = analyze(f);
        CHECK_INT(r.finding_count, cases[i].found);
        if (r.finding_count == 1) {
            const alb_finding *d = &r.findings[0];
            CHECK_STR(d->ip, "");
            CHECK_INT(d->scope, ALB_SCOPE_DISTRIBUTED);
            CHECK_INT(d->detection, ALB_DETECT_SPRAY);
            CHECK(d->rule == alb_rule_get(ALB_ATTACK_SPRAY));
            CHECK_INT(d->threshold, 8);
            CHECK_INT(d->window, 21600);
            CHECK_INT(d->source_count, cases[i].sources);
            CHECK_INT(d->failures, cases[i].sources);
            CHECK_INT(d->severity, cases[i].severity);
            CHECK_INT(d->first_seen, DAY + 1000);
            CHECK_INT(d->last_seen, DAY + 1000 + (cases[i].sources - 1) * 200);
            CHECK(!d->compromise_suspected);
        }
        alb_report_free(&r);
    }
}

static void test_spray_window(void)
{
    /* Seven sources, then an eighth at the edge of the window or past it. */
    for (int late = 0; late < 2; late++) {
        FILE *f = must_tmpfile();
        put_spray(f, 1000, 7, 60, 1, "root");
        put_spray(f, 1000 + 21600 + late, 1, 1, 8, "root");
        CHECK_INT(count_findings(f, NULL), 1 - late);
    }

    /* One campaign that never pauses is one finding, however long. */
    FILE *f = must_tmpfile();
    put_spray(f, 1000, 100, 1200, 1, "root");
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1)
        CHECK_INT(r.findings[0].source_count, 100);
    alb_report_free(&r);

    /* Two campaigns, days apart, are two. */
    f = must_tmpfile();
    put_spray(f, 1000, 8, 60, 1, "root");
    put_spray(f, 1000 + 4 * DAY_LEN, 9, 60, 101, "admin");
    r = analyze(f);
    CHECK_INT(r.finding_count, 2);
    if (r.finding_count == 2)
        CHECK_INT(r.findings[0].source_count + r.findings[1].source_count, 17);
    alb_report_free(&r);
}

static void test_spray_corroboration(void)
{
    /* Twenty people, each failing on their own name, are not a campaign. */
    FILE *f = must_tmpfile();
    for (int i = 0; i < 20; i++) {
        char user[ALB_USER_MAX];
        snprintf(user, sizeof user, "user%d", i);
        put_spray(f, 1000 + i * 60, 1, 1, i + 1, user);
        put_spray(f, 1030 + i * 60, 1, 1, i + 1, user);
    }
    CHECK_INT(count_findings(f, NULL), 0);

    /* Seven plus one bystander is still seven. */
    f = must_tmpfile();
    put_spray(f, 1000, 7, 60, 1, "root");
    put_fail(f, 1100, "10.0.0.7", "alice");
    CHECK_INT(count_findings(f, NULL), 0);

    /* The bystander is not pulled into a real campaign either. */
    f = must_tmpfile();
    put_spray(f, 1000, 8, 60, 1, "root");
    put_fail(f, 1100, "10.0.0.7", "alice");
    put_fail(f, 1110, "10.0.0.7", "alice");
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1) {
        CHECK_INT(r.findings[0].source_count, 8);
        CHECK_INT(source_failures(&r.findings[0], "10.0.0.7"), -1);
    }
    alb_report_free(&r);

    /* Different names in pairs corroborate each other. */
    f = must_tmpfile();
    put_spray(f, 1000, 4, 60, 1, "root");
    put_spray(f, 1010, 4, 60, 11, "admin");
    r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    if (r.finding_count == 1)
        CHECK_INT(r.findings[0].source_count, 8);
    alb_report_free(&r);

    /* The second source must be there within the window. */
    f = must_tmpfile();
    put_spray(f, 1000, 7, 60, 1, "root");
    put_fail(f, 1100, "10.0.0.7", "alice");
    put_fail(f, 1100 + 21600 + 1, "10.0.0.8", "alice");
    CHECK_INT(count_findings(f, NULL), 0);
}

static void test_spray_excludes(void)
{
    /* A source with a finding of its own does not count towards a spray. */
    FILE *f = must_tmpfile();
    put_spray(f, 1000, 7, 60, 1, "root");
    put_fails(f, 1000, 10, 1, ATTACKER);
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    CHECK(find(&r, ATTACKER) != NULL);
    alb_report_free(&r);

    /* Nor do people who share an account, mistype once and get in. */
    f = must_tmpfile();
    for (int i = 0; i < 12; i++) {
        char ip[ALB_IP_MAX];
        snprintf(ip, sizeof ip, "10.0.0.%d", i + 1);
        put_fail(f, 1000 + i * 100, ip, "deploy");
        put_ok(f, 1010 + i * 100, ip, "deploy");
    }
    CHECK_INT(count_findings(f, NULL), 0);
}

static void test_spray_member_login(void)
{
    static const struct {
        int login;   /* seconds after the member's only failure */
        bool by_key;
        bool aswang;
    } cases[] = {
        {-1, false, false},
        {61, false, true},
        {HOUR, false, true},
        {HOUR + 1, false, false},
        {61, true, false},
    };

    /* The member fails last, so its failure is also the campaign's end. */
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        const int last = 1000 + 7 * 60;
        FILE *f = must_tmpfile();
        put_spray(f, 1000, 7, 60, 1, "root");
        put_fail(f, last, ATTACKER, "root");
        (cases[i].by_key ? put_key : put_ok)(f, last + cases[i].login, ATTACKER, "backup");
        alb_report r = analyze(f);
        if (r.finding_count != 1u + cases[i].aswang)
            printf("    login %d s after the failure\n", cases[i].login);
        CHECK_INT(r.finding_count, 1 + cases[i].aswang);
        const alb_finding *campaign = find_scope(&r, ALB_SCOPE_DISTRIBUTED);
        CHECK(campaign != NULL);
        if (campaign) {
            CHECK_INT(campaign->source_count, 8);
            CHECK_INT(source_failures(campaign, ATTACKER), 1);
            CHECK(campaign->rule == alb_rule_get(ALB_ATTACK_SPRAY));
        }
        const alb_finding *d = find(&r, ATTACKER);
        CHECK_INT(d != NULL, cases[i].aswang);
        if (d) {
            CHECK(d == &r.findings[0]); /* critical, so first */
            CHECK(d->rule == alb_rule_get(ALB_ATTACK_COMPROMISE));
            CHECK_INT(d->scope, ALB_SCOPE_ADDRESS);
            CHECK_INT(d->detection, ALB_DETECT_SPRAY);
            CHECK_INT(d->severity, ALB_SEV_CRITICAL);
            CHECK_INT(d->source_count, 1);
            CHECK(d->compromise_suspected);
            CHECK_STR(d->compromised_user, "backup");
        }
        alb_report_free(&r);
    }

    /* A login that ended someone's typos is not the campaign's success. */
    FILE *f = must_tmpfile();
    put_spray(f, 1000, 8, 60, 1, "root");
    put_fail(f, 2000, "198.51.100.8", "alice");
    put_ok(f, 2010, "198.51.100.8", "alice");
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    CHECK(find(&r, "198.51.100.8") == NULL);
    alb_report_free(&r);
}

/*
 * The rule once more, written the slow and obvious way, against random logs.
 * Whoever has a corroborated failure in a window that holds enough such
 * sources is part of a campaign; nobody else is.
 */
static void test_spray_against_oracle(void)
{
    enum { EVENTS = 80, HOSTS = 14, WINDOW = 200, SOURCES = 5 };
    unsigned state = 12345, campaigns = 0;

    for (int round = 0; round < 400; round++) {
        int at[EVENTS], who[EVENTS], name[EVENTS], now = 1000;
        unsigned names_used = 3 + (unsigned)round % 60;
        bool member[HOSTS] = {false}, reported[HOSTS] = {false};
        FILE *f = must_tmpfile();

        for (int i = 0; i < EVENTS; i++) {
            char user[ALB_USER_MAX];
            unsigned r[3];
            for (int k = 0; k < 3; k++) {
                state = state * 1103515245u + 12345u;
                r[k] = state >> 16;
            }
            now += 1 + (int)(r[0] % 60);
            at[i] = now;
            who[i] = (int)(r[1] % HOSTS);
            name[i] = (int)(r[2] % names_used);
            snprintf(user, sizeof user, "user%d", name[i]);
            put_spray(f, now, 1, 1, who[i], user);
        }
        for (int last = 0; last < EVENTS; last++) {
            bool counted[HOSTS] = {false};
            int sources = 0;
            for (int i = 0; i <= last; i++)
                for (int j = 0; j <= last; j++)
                    if (at[i] >= at[last] - WINDOW && at[j] >= at[last] - WINDOW &&
                        name[i] == name[j] && who[i] != who[j])
                        counted[who[i]] = true;
            for (int h = 0; h < HOSTS; h++)
                sources += counted[h];
            for (int h = 0; h < HOSTS; h++)
                member[h] = member[h] || (sources >= SOURCES && counted[h]);
        }

        alb_config cfg = defaults();
        cfg.threshold = 1000;
        cfg.slow_threshold = 0;
        cfg.spray_sources = SOURCES;
        cfg.spray_window = WINDOW;
        alb_report r = analyze_with(f, &cfg);
        campaigns += r.finding_count > 0;
        for (size_t i = 0; i < r.finding_count; i++)
            for (int h = 0; h < HOSTS; h++) {
                char ip[ALB_IP_MAX];
                snprintf(ip, sizeof ip, "198.51.100.%d", h);
                if (source_failures(&r.findings[i], ip) > 0)
                    reported[h] = true;
            }
        for (int h = 0; h < HOSTS; h++) {
            if (member[h] != reported[h])
                printf("    round %d, host %d\n", round, h);
            CHECK_INT(reported[h], member[h]);
        }
        alb_report_free(&r);
    }
    CHECK(campaigns > 50 && campaigns < 350); /* the logs try both answers */
}

/* ---- Forgiven typos ---- */

static void test_typos_one_user(void)
{
    static const struct {
        int failures, login; /* seconds after the last failure */
        const char *user;
        bool by_key;
        bool forgiven;
    } cases[] = {
        {5, 10, "root", false, true},
        {6, 10, "root", false, true},
        {7, 10, "root", false, false},     /* too many tries      */
        {5, 60, "root", false, true},
        {5, 61, "root", false, false},     /* too late            */
        {5, 10, "alice", false, false},    /* somebody else       */
        {5, 10, "root", true, false},      /* proves no password  */
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        const int last = 1000 + (cases[i].failures - 1) * 5;
        FILE *f = must_tmpfile();
        put_fails(f, 1000, cases[i].failures, 5, "10.8.0.22");
        (cases[i].by_key ? put_key : put_ok)(f, last + cases[i].login, "10.8.0.22",
                                             cases[i].user);
        alb_report r = analyze(f);
        if (r.finding_count == cases[i].forgiven)
            printf("    %d failures, login %d s later as %s\n", cases[i].failures,
                   cases[i].login, cases[i].user);
        CHECK_INT(r.finding_count, !cases[i].forgiven);
        CHECK_INT(cleared(&r, "10.8.0.22"), cases[i].forgiven);
        CHECK_INT(r.typo_ip_count, cases[i].forgiven);
        CHECK_INT(r.events_failed, cases[i].failures); /* still counted */
        if (r.finding_count == 1) {
            CHECK_INT(r.findings[0].failures, cases[i].failures);
            CHECK_INT(r.findings[0].compromise_suspected, !cases[i].by_key);
        }
        alb_report_free(&r);
    }

    /* No login at all, and a login from another address. */
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 5, 5, "10.8.0.22");
    put_ok(f, 1030, "10.8.0.23", "root");
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    CHECK_INT(r.typo_ip_count, 0);
    alb_report_free(&r);

    /* A folded line weighs as much as the lines it stands for. */
    for (int times = 5; times <= 6; times++) {
        f = must_tmpfile();
        put_fail(f, 1000, "10.8.0.22", "root");
        put_stamp(f, 1005);
        fprintf(f, "message repeated %d times: [ Failed password for root from "
                "10.8.0.22 port 1 ssh2]\n", times);
        put_ok(f, 1010, "10.8.0.22", "root");
        CHECK_INT(count_findings(f, NULL), times == 6);
    }
}

static void test_typos_runs(void)
{
    /* Two runs in one burst, each within the limit. */
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 4, 2, "10.8.0.22");
    put_ok(f, 1010, "10.8.0.22", "root");
    put_fails(f, 1020, 4, 2, "10.8.0.22");
    put_ok(f, 1030, "10.8.0.22", "root");
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 0);
    CHECK_INT(r.typo_ip_count, 1);
    CHECK(cleared(&r, "10.8.0.22"));
    alb_report_free(&r);

    /* One forgiven burst does not excuse another. */
    f = must_tmpfile();
    put_fails(f, 1000, 5, 2, "10.8.0.22");
    put_ok(f, 1010, "10.8.0.22", "root");
    put_fails(f, 20000, 8, 2, "10.8.0.22");
    r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    CHECK_INT(r.typo_ip_count, 0);
    if (r.finding_count == 1) {
        CHECK_INT(r.findings[0].burst_count, 1);
        CHECK_INT(r.findings[0].failures, 8);
        CHECK_INT(r.findings[0].total_failures, 13);
        CHECK(!r.findings[0].compromise_suspected);
    }
    alb_report_free(&r);

    /* The lines may come in any order. */
    f = must_tmpfile();
    put_ok(f, 1030, "10.8.0.22", "root");
    put_fails(f, 1020, 5, -5, "10.8.0.22");
    CHECK_INT(count_findings(f, NULL), 0);
}

static void test_typos_behind_nat(void)
{
    /* Four people, two tries each, interleaved. In the second round one of
     * them never gets in, which leaves guesses nobody can explain. */
    static const char *const staff[] = {"alice", "bruno", "carla", "dante"};
    for (int quitter = 0; quitter < 2; quitter++) {
        FILE *f = must_tmpfile();
        for (int i = 0; i < 8; i++)
            put_fail(f, 1000 + i * 3, "192.168.50.1", staff[i % 4]);
        for (int i = 0; i < 4 - quitter; i++)
            put_ok(f, 1030 + i, "192.168.50.1", staff[i]);
        alb_report r = analyze(f);
        CHECK_INT(r.finding_count, quitter);
        CHECK_INT(cleared(&r, "192.168.50.1"), !quitter);
        alb_report_free(&r);
    }
}

static void test_attacker_with_one_account(void)
{
    /* Owning one login must not excuse the guesses at the others. */
    FILE *f = must_tmpfile();
    put_fails(f, 1000, 4, 2, ATTACKER);
    put_fail(f, 1008, ATTACKER, "mallory");
    put_fail(f, 1010, ATTACKER, "mallory");
    put_ok(f, 1012, ATTACKER, "mallory");
    alb_report r = analyze(f);
    CHECK_INT(r.finding_count, 1);
    CHECK_INT(r.typo_ip_count, 0);
    const alb_finding *d = find(&r, ATTACKER);
    CHECK(d != NULL);
    if (d) {
        CHECK_INT(d->failures, 6);
        /* Once the finding stands, even a forgiven login counts. */
        CHECK(d->compromise_suspected);
        CHECK_STR(d->compromised_user, "mallory");
    }
    alb_report_free(&r);
}

/* ---- Compromised accounts ---- */

static void test_compromise_method(void)
{
    static const struct {
        const char *method;
        bool aswang;
    } cases[] = {{"password", true}, {"keyboard-interactive/pam", true},
                 {"publickey", false}};

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        FILE *f = must_tmpfile();
        put_fails(f, 1000, 8, 1, ATTACKER);
        put_stamp(f, 1010);
        fprintf(f, "Accepted %s for backup from %s port 1 ssh2\n", cases[i].method, ATTACKER);
        alb_report r = analyze(f);
        CHECK_INT(r.finding_count, 1);
        if (r.finding_count == 1) {
            const alb_finding *d = &r.findings[0];
            CHECK(d->rule == alb_rule_get(cases[i].aswang ? ALB_ATTACK_COMPROMISE
                                                          : ALB_ATTACK_BRUTE_FORCE));
            CHECK_INT(d->compromise_suspected, cases[i].aswang);
            CHECK_INT(d->severity, cases[i].aswang ? ALB_SEV_CRITICAL : ALB_SEV_MEDIUM);
            CHECK_STR(d->compromised_user, cases[i].aswang ? "backup" : "");
        }
        alb_report_free(&r);
    }
}

static void test_compromise_other_scopes(void)
{
    /* After a slow span: from the moment it opened, not from its start. */
    static const struct {
        int login;
        bool aswang;
    } slow[] = {{1000 + 10 * 600 + 1, false}, {1000 + 14 * 600 + 1, true},
                {1000 + 14 * 600 + HOUR, true}, {1000 + 14 * 600 + HOUR + 1, false}};

    for (size_t i = 0; i < sizeof slow / sizeof slow[0]; i++) {
        FILE *f = must_tmpfile();
        put_guesses(f, 1000, 15, 600, ATTACKER, 3);
        put_ok(f, slow[i].login, ATTACKER, "backup");
        alb_report r = analyze(f);
        CHECK_INT(r.finding_count, 1);
        if (r.finding_count == 1) {
            CHECK_INT(r.findings[0].detection, ALB_DETECT_SLOW);
            CHECK_INT(r.findings[0].compromise_suspected, slow[i].aswang);
        }
        alb_report_free(&r);
    }

    /* A prefix: any of its sources counts, an uninvolved neighbour does not. */
    for (int neighbour = 0; neighbour < 2; neighbour++) {
        FILE *f = must_tmpfile();
        put_fails(f, 1000, 3, 1, "2001:db8:1:2::1");
        put_fails(f, 1010, 3, 1, "2001:db8:1:2::2");
        put_ok(f, 1100, neighbour ? "2001:db8:1:2::9" : "2001:db8:1:2::1", "backup");
        alb_report r = analyze(f);
        CHECK_INT(r.finding_count, 1);
        const alb_finding *d = find(&r, NET);
        CHECK(d != NULL);
        if (d) {
            CHECK_INT(d->compromise_suspected, !neighbour);
            CHECK(d->rule == alb_rule_get(neighbour ? ALB_ATTACK_BRUTE_FORCE
                                                    : ALB_ATTACK_COMPROMISE));
        }
        alb_report_free(&r);
    }
}

/* ---- Severity, switches, names ---- */

static void test_slow_severity(void)
{
    static const struct {
        int count;
        alb_severity severity;
    } cases[] = {{59, ALB_SEV_MEDIUM}, {60, ALB_SEV_HIGH},
                 {149, ALB_SEV_HIGH}, {150, ALB_SEV_CRITICAL}};

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        FILE *f = must_tmpfile();
        put_guesses(f, 1000, cases[i].count, 120, ATTACKER, 3);
        alb_report r = analyze(f);
        CHECK_INT(r.finding_count, 1);
        if (r.finding_count == 1)
            CHECK_INT(r.findings[0].severity, cases[i].severity);
        alb_report_free(&r);
    }
}

static void test_switches(void)
{
    alb_config cfg = defaults();
    FILE *f = must_tmpfile();
    cfg.slow_threshold = 0;
    put_guesses(f, 1000, 100, 120, ATTACKER, 3);
    CHECK_INT(count_findings(f, &cfg), 0);

    cfg = defaults();
    cfg.spray_sources = 0;
    f = must_tmpfile();
    put_spray(f, 1000, 100, 60, 1, "root");
    CHECK_INT(count_findings(f, &cfg), 0);

    cfg = defaults();
    cfg.typo_limit = 0;
    f = must_tmpfile();
    put_fails(f, 1000, 5, 5, "10.8.0.22");
    put_ok(f, 1025, "10.8.0.22", "root");
    alb_report r = analyze_with(f, &cfg);
    CHECK_INT(r.finding_count, 1);
    CHECK_INT(r.typo_ip_count, 0);
    alb_report_free(&r);

    /* Everything off leaves the burst rule of v1. */
    cfg.slow_threshold = cfg.spray_sources = 0;
    f = must_tmpfile();
    put_fails(f, 1000, 5, 1, ATTACKER);
    CHECK_INT(count_findings(f, &cfg), 1);

    /* Other limits are honoured, not just the defaults. */
    cfg = defaults();
    cfg.slow_threshold = 4;
    cfg.slow_window = 1000;
    cfg.slow_users = 2;
    f = must_tmpfile();
    put_guesses(f, 1000, 4, 300, ATTACKER, 2);
    CHECK_INT(count_findings(f, &cfg), 1);
    f = must_tmpfile();
    put_guesses(f, 1000, 4, 334, ATTACKER, 2);
    CHECK_INT(count_findings(f, &cfg), 0);
    cfg = defaults();
    cfg.spray_sources = 2;
    cfg.spray_window = 10;
    f = must_tmpfile();
    put_spray(f, 1000, 2, 10, 1, "root");
    CHECK_INT(count_findings(f, &cfg), 1);
    f = must_tmpfile();
    put_spray(f, 1000, 2, 11, 1, "root");
    CHECK_INT(count_findings(f, &cfg), 0);
}

static void test_names(void)
{
    static const struct {
        alb_attack attack;
        const char *id, *creature, *mitre;
    } rules[] = {
        {ALB_ATTACK_BRUTE_FORCE, "brute_force", "Kapre", "T1110"},
        {ALB_ATTACK_COMPROMISE, "compromised_account", "Aswang", "T1078"},
        {ALB_ATTACK_SPRAY, "password_spray", "Mambabarang", "T1110.003"},
    };

    for (size_t i = 0; i < sizeof rules / sizeof rules[0]; i++) {
        const alb_rule *rule = alb_rule_get(rules[i].attack);
        CHECK(rule != NULL);
        if (!rule)
            continue;
        CHECK_INT(rule->attack, rules[i].attack);
        CHECK_STR(rule->id, rules[i].id);
        CHECK_STR(rule->creature, rules[i].creature);
        CHECK_STR(rule->mitre_id, rules[i].mitre);
        CHECK(rule->mitigations && rule->mitigations[0]);
    }
    CHECK_STR(alb_detection_name(ALB_DETECT_BURST), "burst");
    CHECK_STR(alb_detection_name(ALB_DETECT_SLOW), "slow_burn");
    CHECK_STR(alb_detection_name(ALB_DETECT_SPRAY), "spray");
    CHECK_STR(alb_scope_name(ALB_SCOPE_ADDRESS), "address");
    CHECK_STR(alb_scope_name(ALB_SCOPE_PREFIX), "prefix");
    CHECK_STR(alb_scope_name(ALB_SCOPE_DISTRIBUTED), "distributed");
}

int main(void)
{
    static const test_entry tests[] = {
        {"slow: count and usernames", test_slow_limits},
        {"slow: window", test_slow_window},
        {"slow: usernames that arrive late, or never", test_slow_users},
        {"slow: typos do not add up", test_slow_needs_unforgiven},
        {"slow: a burst comes first", test_burst_before_slow},
        {"prefix: address rotation", test_prefix_rotation},
        {"prefix: networks stay apart", test_prefix_separation},
        {"prefix: one finding per network", test_prefix_folding},
        {"spray: sources and severity", test_spray_limits},
        {"spray: window and campaigns", test_spray_window},
        {"spray: corroborated usernames", test_spray_corroboration},
        {"spray: who does not count", test_spray_excludes},
        {"spray: agrees with a naive version", test_spray_against_oracle},
        {"spray: a member gets in", test_spray_member_login},
        {"typos: one person", test_typos_one_user},
        {"typos: several runs", test_typos_runs},
        {"typos: several people behind one NAT", test_typos_behind_nat},
        {"typos: an attacker with one valid login", test_attacker_with_one_account},
        {"compromise: password or key", test_compromise_method},
        {"compromise: slow and prefix findings", test_compromise_other_scopes},
        {"severity: slow findings", test_slow_severity},
        {"config: switches and limits", test_switches},
        {"rules: names", test_names},
    };
    return run_tests(tests, sizeof tests / sizeof tests[0]);
}

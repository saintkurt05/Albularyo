/*
 * albularyo.h - public API of the Albularyo log analyzer.
 *
 * Pipeline: alb_analyze_files() -> alb_parse_line() per line -> alb_report
 *           -> alb_report_write_text() / alb_report_write_json()
 */
#ifndef ALBULARYO_H
#define ALBULARYO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define ALB_VERSION "2.0.0"
#define ALB_SCHEMA_VERSION 2

#define ALB_IP_MAX 46    /* longest textual IPv6 address + NUL */
#define ALB_SUBJECT_MAX 64 /* an address, or a prefix such as 2001:db8::/64 */
#define ALB_USER_MAX 64  /* longer usernames are truncated     */
#define ALB_LINE_MAX 1024 /* evidence excerpts are truncated   */
#define ALB_EVIDENCE_MAX 12
#define ALB_TIME_MAX 32

#define ALB_DEFAULT_THRESHOLD 5
#define ALB_DEFAULT_WINDOW 60
#define ALB_DEFAULT_SLOW_THRESHOLD 15
#define ALB_DEFAULT_SLOW_WINDOW 86400
#define ALB_DEFAULT_SLOW_USERS 3
#define ALB_DEFAULT_SPRAY_SOURCES 8
#define ALB_DEFAULT_SPRAY_WINDOW 21600
/* As many tries as one connection gets by default (sshd MaxAuthTries). */
#define ALB_DEFAULT_TYPO_LIMIT 6
/* A successful login this soon after a burst marks a possible compromise. */
#define ALB_COMPROMISE_GRACE 3600

typedef enum { ALB_OK = 0, ALB_ERR_NOMEM, ALB_ERR_IO, ALB_ERR_ARG } alb_status;

/* ---- Rules: the mythology-to-security mapping (src/rules.c) ---- */

typedef enum {
    ALB_ATTACK_BRUTE_FORCE = 0, /* Kapre                               */
    ALB_ATTACK_COMPROMISE,      /* Aswang: guessing, then a way in     */
    ALB_ATTACK_SPRAY,           /* Mambabarang: many sources, few tries */
    ALB_ATTACK_COUNT
} alb_attack;

typedef enum {
    ALB_SEV_MEDIUM = 0,
    ALB_SEV_HIGH,
    ALB_SEV_CRITICAL
} alb_severity;

typedef struct {
    alb_attack attack;
    const char *id;           /* "brute_force"                       */
    const char *creature;     /* "Kapre"                             */
    const char *epithet;      /* one line describing the creature    */
    const char *warning;      /* short folklore-style warning        */
    const char *attack_name;  /* "SSH brute-force login"             */
    const char *explanation;  /* plain technical explanation         */
    const char *mitre_id;     /* "T1110"                             */
    const char *const *mitigations; /* NULL-terminated              */
} alb_rule;

const alb_rule *alb_rule_get(alb_attack attack); /* NULL if unknown */
const char *alb_severity_name(alb_severity sev); /* "medium" ...    */

/* Which rule fired. */
typedef enum { ALB_DETECT_BURST = 0, ALB_DETECT_SLOW, ALB_DETECT_SPRAY } alb_detection;
/* What the finding is about. */
typedef enum { ALB_SCOPE_ADDRESS = 0, ALB_SCOPE_PREFIX, ALB_SCOPE_DISTRIBUTED } alb_scope;

const char *alb_detection_name(alb_detection d); /* "burst" "slow_burn" "spray" */
const char *alb_scope_name(alb_scope s); /* "address" "prefix" "distributed" */

/* ---- Parser (src/parser.c) ---- */

typedef enum {
    ALB_EVENT_NONE = 0, /* valid log line we do not count, or garbage */
    ALB_EVENT_FAILED,
    ALB_EVENT_ACCEPTED
} alb_event_type;

typedef struct {
    alb_event_type type;
    int64_t time;  /* seconds since the epoch, see docs/json-schema.md */
    unsigned repeat; /* 1, or N for "message repeated N times"       */
    bool by_key;   /* accepted with a public key, not a password      */
    char ip[ALB_IP_MAX]; /* canonical; ::ffff:a.b.c.d becomes a.b.c.d  */
    char user[ALB_USER_MAX];
} alb_event;

/*
 * Parse one line (no trailing newline needed). `year` is used for classic
 * syslog stamps, which carry none. Returns true and fills *ev only for
 * FAILED/ACCEPTED events; otherwise returns false with ev->type NONE.
 */
bool alb_parse_line(const char *line, int year, alb_event *ev);

/*
 * The same without a known year: a yearless stamp gets the latest year that
 * does not put it after `latest`. A log that runs from December into January
 * therefore comes out in order, whatever order its lines are read in.
 */
bool alb_parse_line_before(const char *line, int64_t latest, alb_event *ev);

/* "2026-12-25T21:44:01" ; buf must hold ALB_TIME_MAX bytes. */
void alb_format_time(int64_t t, char *buf, size_t len);

/* ---- Trusted networks (src/cidr.c) ---- */

typedef struct {
    unsigned char addr[16]; /* network order, host bits cleared */
    unsigned char bits;     /* prefix length: 0-32 or 0-128     */
    bool v6;
} alb_net;

typedef struct {
    alb_net *items; /* start with {0} */
    size_t count, cap;
} alb_netlist;

/* "10.0.0.0/8", "2001:db8::/32" or a bare address. Host bits are cleared. */
bool alb_net_parse(const char *text, alb_net *net);
bool alb_net_contains(const alb_net *net, const char *ip);
alb_status alb_netlist_add(alb_netlist *list, const alb_net *net);
bool alb_netlist_contains(const alb_netlist *list, const char *ip);
/*
 * One address or CIDR per line; blank lines and # comments are skipped. A bad
 * entry returns ALB_ERR_ARG with its line number in *bad_line.
 */
alb_status alb_netlist_load(alb_netlist *list, const char *path,
                            unsigned long *bad_line);
void alb_netlist_free(alb_netlist *list);

/* ---- Analyzer (src/analyzer.c, src/ingest.c, src/detect.c) ---- */

typedef struct {
    unsigned threshold;  /* >= 1 failures ...                    */
    unsigned window;     /* ... within this many seconds (>= 1)  */
    int year;            /* 0 = infer from the file, see alb_parse_line_before */
    unsigned slow_threshold; /* failures in slow_window; 0 = off      */
    unsigned slow_window;
    unsigned slow_users;     /* ... that name at least this many users */
    unsigned spray_sources;  /* sources in spray_window; 0 = off, never 1 */
    unsigned spray_window;
    unsigned typo_limit;     /* failures forgiven before a login; 0 = off */
    const alb_netlist *ignore; /* borrowed; may be NULL              */
} alb_config;

void alb_config_init(alb_config *cfg);

typedef struct {
    int64_t start, end;     /* first and last failure of the burst */
    unsigned failures;
} alb_burst;

typedef struct {
    unsigned file;          /* index into alb_report.files        */
    unsigned long line_no;  /* 1-based within that file           */
    char *text;
} alb_evidence;

typedef struct {
    char ip[ALB_IP_MAX];
    unsigned failures;      /* failures that are part of the finding */
} alb_source;

typedef struct {
    const alb_rule *rule;
    alb_detection detection;
    alb_scope scope;
    char ip[ALB_SUBJECT_MAX];   /* address, "prefix/64", or "" if distributed */
    alb_source *sources;        /* every address involved, most failures first */
    size_t source_count;        /* 1 for ALB_SCOPE_ADDRESS             */
    unsigned threshold, window; /* the limits of the rule that fired   */
    alb_severity severity;
    unsigned failures;          /* failures inside bursts (or spans)   */
    unsigned total_failures;    /* every failure from these sources    */
    unsigned peak_in_window;    /* most failures in any one window     */
    int64_t first_seen, last_seen; /* first burst start, last burst end */
    char **users;               /* distinct usernames, in-burst, first-seen order */
    size_t user_count;
    alb_burst *bursts;          /* chronological                       */
    size_t burst_count;
    bool compromise_suspected;  /* exactly when the rule is COMPROMISE  */
    char compromised_user[ALB_USER_MAX]; /* "" when not suspected      */
    alb_evidence *evidence;     /* first ALB_EVIDENCE_MAX in-burst lines */
    size_t evidence_count;
} alb_finding;

typedef struct {
    alb_config config;          /* year resolved                       */
    char **files;               /* names as given, or "-"              */
    size_t file_count;
    unsigned long lines_total;
    unsigned long events_failed;   /* counts repeats                   */
    unsigned long events_accepted;
    unsigned long events_ignored;  /* from config.ignore; counted nowhere else */
    size_t unique_ips;          /* IPs seen in any parsed event        */
    alb_finding *findings;      /* worst first: severity, failures, ip */
    size_t finding_count;
    /* Addresses that reached a limit but were cleared as people mistyping. */
    char (*typo_ips)[ALB_IP_MAX];
    size_t typo_ip_count;
} alb_report;

/* Analyze a whole stream. On success the caller frees with alb_report_free. */
alb_status alb_analyze_stream(FILE *in, const char *source,
                              const alb_config *cfg, alb_report *out);
/* Analyze several logs as one. On error *failed (may be NULL) is the index of
 * the path that could not be read. */
alb_status alb_analyze_files(const char *const *paths, size_t count,
                             const alb_config *cfg, alb_report *out,
                             size_t *failed);
alb_status alb_analyze_file(const char *path, const alb_config *cfg,
                            alb_report *out);
void alb_report_free(alb_report *report);

/* ---- Output (src/report_text.c, src/report_json.c) ---- */

alb_status alb_report_write_text(const alb_report *r, FILE *out, bool color);
alb_status alb_report_write_json(const alb_report *r, FILE *out);
/* Write s as a quoted, always-valid UTF-8 JSON string. */
void alb_json_string(FILE *out, const char *s);

#endif

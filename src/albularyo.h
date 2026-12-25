/*
 * albularyo.h - public API of the Albularyo log analyzer.
 *
 * Pipeline: alb_analyze_file() -> alb_parse_line() per line -> alb_report
 *           -> alb_report_write_text() / alb_report_write_json()
 */
#ifndef ALBULARYO_H
#define ALBULARYO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define ALB_VERSION "1.0.0"
#define ALB_SCHEMA_VERSION 1

#define ALB_IP_MAX 46    /* longest textual IPv6 address + NUL */
#define ALB_USER_MAX 64  /* longer usernames are truncated     */
#define ALB_LINE_MAX 1024 /* evidence excerpts are truncated   */
#define ALB_EVIDENCE_MAX 12
#define ALB_TIME_MAX 32

#define ALB_DEFAULT_THRESHOLD 5
#define ALB_DEFAULT_WINDOW 60
/* A successful login this soon after a burst marks a possible compromise. */
#define ALB_COMPROMISE_GRACE 3600

typedef enum { ALB_OK = 0, ALB_ERR_NOMEM, ALB_ERR_IO, ALB_ERR_ARG } alb_status;

/* ---- Rules: the mythology-to-security mapping (src/rules.c) ---- */

typedef enum { ALB_ATTACK_BRUTE_FORCE = 0, ALB_ATTACK_COUNT } alb_attack;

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
    char ip[ALB_IP_MAX];
    char user[ALB_USER_MAX];
} alb_event;

/*
 * Parse one line (no trailing newline needed). `year` is used for classic
 * syslog stamps, which carry none. Returns true and fills *ev only for
 * FAILED/ACCEPTED events; otherwise returns false with ev->type NONE.
 */
bool alb_parse_line(const char *line, int year, alb_event *ev);

/* "2026-12-25T21:44:01" ; buf must hold ALB_TIME_MAX bytes. */
void alb_format_time(int64_t t, char *buf, size_t len);

/* ---- Analyzer (src/analyzer.c) ---- */

typedef struct {
    unsigned threshold;  /* >= 1 failures ...                    */
    unsigned window;     /* ... within this many seconds (>= 1)  */
    int year;            /* 0 = current year                     */
} alb_config;

void alb_config_init(alb_config *cfg);

typedef struct {
    int64_t start, end;     /* first and last failure of the burst */
    unsigned failures;
} alb_burst;

typedef struct {
    unsigned long line_no;
    char *text;
} alb_evidence;

typedef struct {
    const alb_rule *rule;
    char ip[ALB_IP_MAX];
    alb_severity severity;
    unsigned failures;          /* failures inside bursts              */
    unsigned total_failures;    /* every failure from this IP          */
    unsigned peak_in_window;    /* most failures in any one window     */
    int64_t first_seen, last_seen; /* first burst start, last burst end */
    char **users;               /* distinct usernames, in-burst, first-seen order */
    size_t user_count;
    alb_burst *bursts;          /* chronological                       */
    size_t burst_count;
    bool compromise_suspected;
    char compromised_user[ALB_USER_MAX]; /* "" when not suspected      */
    alb_evidence *evidence;     /* first ALB_EVIDENCE_MAX in-burst lines */
    size_t evidence_count;
} alb_finding;

typedef struct {
    alb_config config;          /* year resolved                       */
    char *source;               /* file name as given, or "-"          */
    unsigned long lines_total;
    unsigned long events_failed;   /* counts repeats                   */
    unsigned long events_accepted;
    size_t unique_ips;          /* IPs seen in any parsed event        */
    alb_finding *findings;      /* worst first: severity, failures, ip */
    size_t finding_count;
} alb_report;

/* Analyze a whole stream. On success the caller frees with alb_report_free. */
alb_status alb_analyze_stream(FILE *in, const char *source,
                              const alb_config *cfg, alb_report *out);
alb_status alb_analyze_file(const char *path, const alb_config *cfg,
                            alb_report *out);
void alb_report_free(alb_report *report);

/* ---- Output (src/report_text.c, src/report_json.c) ---- */

alb_status alb_report_write_text(const alb_report *r, FILE *out, bool color);
alb_status alb_report_write_json(const alb_report *r, FILE *out);
/* Write s as a quoted, always-valid UTF-8 JSON string. */
void alb_json_string(FILE *out, const char *s);

#endif

/* report_json.c - the report as JSON; format in docs/json-schema.md. */
#include "albularyo.h"
#include "internal.h"

#include <inttypes.h>
#include <string.h>

static void write_codepoint(FILE *out, const char *bytes, size_t len, uint32_t cp)
{
    if (cp == '"' || cp == '\\')
        fprintf(out, "\\%c", (int)cp);
    else if (cp == '\n')
        fputs("\\n", out);
    else if (cp == '\t')
        fputs("\\t", out);
    /* U+2028/9 end a line in older JavaScript, and demo.js embeds this. */
    else if (cp < 0x20 || cp == 0x7F || cp == 0x2028 || cp == 0x2029)
        fprintf(out, "\\u%04" PRIx32, cp);
    else
        fwrite(bytes, 1, len, out);
}

void alb_json_string(FILE *out, const char *s)
{
    putc('"', out);
    while (*s) {
        uint32_t cp;
        size_t len = alb_utf8_decode(s, &cp);
        if (len == 0) {
            fputs("\xEF\xBF\xBD", out); /* U+FFFD */
            s++;
            continue;
        }
        write_codepoint(out, s, len, cp);
        s += len;
    }
    putc('"', out);
}

/* `name` is always a literal from this file, so it needs no escaping. */
static void string_field(FILE *out, const char *indent, const char *name,
                         const char *value, const char *end)
{
    fprintf(out, "%s\"%s\": ", indent, name);
    alb_json_string(out, value);
    fputs(end, out);
}

static void time_field(FILE *out, const char *indent, const char *name,
                       int64_t t, const char *end)
{
    char stamp[ALB_TIME_MAX];
    alb_format_time(t, stamp, sizeof stamp);
    string_field(out, indent, name, stamp, end);
}

static void write_technical(FILE *out, const alb_finding *f, unsigned window)
{
    static const char in[] = "        ";
    const alb_rule *rule = f->rule;

    fputs("      \"technical\": {\n", out);
    string_field(out, in, "attack", rule->id, ",\n");
    string_field(out, in, "attack_name", rule->attack_name, ",\n");
    string_field(out, in, "mitre_id", rule->mitre_id, ",\n");
    string_field(out, in, "explanation", rule->explanation, ",\n");
    string_field(out, in, "source_ip", f->ip, ",\n");
    string_field(out, in, "severity", alb_severity_name(f->severity), ",\n");
    fprintf(out, "%s\"failure_count\": %u,\n", in, f->failures);
    fprintf(out, "%s\"total_failures\": %u,\n", in, f->total_failures);
    fprintf(out, "%s\"peak_in_window\": %u,\n", in, f->peak_in_window);
    fprintf(out, "%s\"window_seconds\": %u,\n", in, window);
    time_field(out, in, "first_seen", f->first_seen, ",\n");
    time_field(out, in, "last_seen", f->last_seen, ",\n");
    fprintf(out, "%s\"duration_seconds\": %" PRId64 ",\n", in,
            f->last_seen - f->first_seen);

    fprintf(out, "%s\"usernames\": [", in);
    for (size_t i = 0; i < f->user_count; i++) {
        fputs(i ? ", " : "", out);
        alb_json_string(out, f->users[i]);
    }
    fprintf(out, "],\n%s\"compromise_suspected\": %s,\n", in,
            f->compromise_suspected ? "true" : "false");
    if (f->compromise_suspected)
        string_field(out, in, "compromised_user", f->compromised_user, ",\n");
    else
        fprintf(out, "%s\"compromised_user\": null,\n", in);

    fprintf(out, "%s\"mitigations\": [", in);
    for (size_t i = 0; rule->mitigations[i]; i++) {
        fprintf(out, "%s\n%s  ", i ? "," : "", in);
        alb_json_string(out, rule->mitigations[i]);
    }
    fprintf(out, "\n%s]\n      },\n", in);
}

static void write_bursts(FILE *out, const alb_finding *f)
{
    fputs("      \"bursts\": [", out);
    for (size_t i = 0; i < f->burst_count; i++) {
        const alb_burst *b = &f->bursts[i];
        fprintf(out, "%s\n        { ", i ? "," : "");
        time_field(out, "", "start", b->start, ", ");
        time_field(out, "", "end", b->end, ", ");
        fprintf(out, "\"failures\": %u }", b->failures);
    }
    fputs("\n      ],\n", out);
}

static void write_evidence(FILE *out, const alb_finding *f)
{
    fputs("      \"evidence\": [", out);
    for (size_t i = 0; i < f->evidence_count; i++) {
        fprintf(out, "%s\n        { \"line\": %lu, ", i ? "," : "",
                f->evidence[i].line_no);
        string_field(out, "", "text", f->evidence[i].text, " }");
    }
    fputs("\n      ]\n", out);
}

static void write_finding(FILE *out, const alb_finding *f, unsigned window)
{
    /* Both parts are plain ASCII: a rule id and a validated address. */
    fprintf(out, "    {\n      \"id\": \"%s:%s\",\n", f->rule->id, f->ip);
    fputs("      \"diagnosis\": {\n", out);
    string_field(out, "        ", "creature", f->rule->creature, ",\n");
    string_field(out, "        ", "epithet", f->rule->epithet, ",\n");
    string_field(out, "        ", "warning", f->rule->warning, "\n      },\n");
    write_technical(out, f, window);
    write_bursts(out, f);
    write_evidence(out, f);
    fputs("    }", out);
}

static void write_summary(FILE *out, const alb_report *r)
{
    size_t by_severity[ALB_SEV_CRITICAL + 1] = {0};
    for (size_t i = 0; i < r->finding_count; i++)
        by_severity[r->findings[i].severity]++;

    fprintf(out,
            "  \"summary\": {\n"
            "    \"lines_total\": %lu,\n"
            "    \"failed_logins\": %lu,\n"
            "    \"accepted_logins\": %lu,\n"
            "    \"unique_ips\": %zu,\n"
            "    \"findings\": %zu,\n"
            "    \"severity\": { \"medium\": %zu, \"high\": %zu, "
            "\"critical\": %zu }\n"
            "  },\n",
            r->lines_total, r->events_failed, r->events_accepted, r->unique_ips,
            r->finding_count, by_severity[ALB_SEV_MEDIUM],
            by_severity[ALB_SEV_HIGH], by_severity[ALB_SEV_CRITICAL]);
}

alb_status alb_report_write_json(const alb_report *r, FILE *out)
{
    if (!r || !out)
        return ALB_ERR_ARG;
    fprintf(out, "{\n  \"schema_version\": %d,\n", ALB_SCHEMA_VERSION);
    string_field(out, "  ", "tool", "albularyo", ",\n");
    string_field(out, "  ", "version", ALB_VERSION, ",\n");
    string_field(out, "  ", "source", r->source ? r->source : "", ",\n");
    fprintf(out, "  \"config\": { \"threshold\": %u, \"window_seconds\": %u },\n",
            r->config.threshold, r->config.window);
    write_summary(out, r);
    fputs("  \"findings\": [", out);
    for (size_t i = 0; i < r->finding_count; i++) {
        fputs(i ? ",\n" : "\n", out);
        write_finding(out, &r->findings[i], r->config.window);
    }
    fputs(r->finding_count ? "\n  ]\n}\n" : "]\n}\n", out);
    return fflush(out) != 0 || ferror(out) ? ALB_ERR_IO : ALB_OK;
}

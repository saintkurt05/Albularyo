/*
 * benchmark.c - score Albularyo against the labeled logs in samples/.
 *
 * One case is one (file, IP) row of labels.csv. A case is "flagged" when any
 * finding, be it for an address, a /64 or a distributed spray, lists that IP
 * among its sources. Misses and false alarms are results, not
 * errors: the exit status is nonzero only when the benchmark could not run.
 */
#include "../src/albularyo.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define YEAR 2026
#define HEADER "file,ip,label,category,failures,note"
#define FIELDS 6

typedef struct {
    char *row; /* owns the text the other fields point into */
    const char *file, *ip, *category, *note;
    bool attack, flagged;
    unsigned long failures;
} test_case;

typedef struct {
    test_case *v;
    size_t len, cap;
} case_list;

typedef struct {
    unsigned tp, fn, fp, tn;
} score;

static void die(const char *fmt, ...)
{
    va_list ap;
    fputs("benchmark: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(EXIT_FAILURE);
}

static void *must(void *p)
{
    if (!p)
        die("out of memory");
    return p;
}

static char *join(const char *dir, const char *name)
{
    size_t n = strlen(dir) + strlen(name) + 2;
    char *path = must(malloc(n));
    snprintf(path, n, "%s/%s", dir, name);
    return path;
}

/* ---- labels.csv ---- */

static bool only(const char *s, const char *allowed)
{
    return *s && s[strspn(s, allowed)] == '\0';
}

static void parse_row(case_list *list, const char *line, unsigned long no)
{
#define LOWER "abcdefghijklmnopqrstuvwxyz"
#define DIGIT "0123456789"
    char *field[FIELDS];
    size_t n = 0;
    test_case c = {0};

    size_t size = strlen(line) + 1;
    c.row = must(malloc(size));
    memcpy(c.row, line, size);
    for (char *p = c.row; p; n++) {
        char *comma = strchr(p, ',');
        if (n == FIELDS)
            die("labels.csv:%lu: more than %d fields", no, FIELDS);
        field[n] = p;
        if (comma)
            *comma++ = '\0';
        p = comma;
    }
    if (n != FIELDS)
        die("labels.csv:%lu: %zu fields, expected %d", no, n, FIELDS);

    c.file = field[0];
    c.ip = field[1];
    c.category = field[3];
    c.note = field[5];
    if (!only(c.file, LOWER DIGIT "_-.") || c.file[0] == '.')
        die("labels.csv:%lu: bad file name \"%s\"", no, c.file);
    if (!only(c.ip, "abcdef" DIGIT ":.") || strlen(c.ip) >= ALB_IP_MAX)
        die("labels.csv:%lu: bad address \"%s\"", no, c.ip);
    if (strcmp(field[2], "attack") == 0)
        c.attack = true;
    else if (strcmp(field[2], "benign") != 0)
        die("labels.csv:%lu: bad label \"%s\"", no, field[2]);
    if (!only(c.category, LOWER DIGIT "_"))
        die("labels.csv:%lu: bad category \"%s\"", no, c.category);
    if (!only(field[4], DIGIT) || strlen(field[4]) > 9)
        die("labels.csv:%lu: bad failure count \"%s\"", no, field[4]);
    c.failures = strtoul(field[4], NULL, 10);
    if (!*c.note)
        die("labels.csv:%lu: empty note", no);

    for (size_t i = 0; i < list->len; i++) {
        const test_case *o = &list->v[i];
        if (strcmp(o->file, c.file) == 0 && strcmp(o->ip, c.ip) == 0)
            die("labels.csv:%lu: duplicate case %s %s", no, c.file, c.ip);
        if (strcmp(o->category, c.category) == 0 && o->attack != c.attack)
            die("labels.csv:%lu: category \"%s\" has both labels", no, c.category);
    }
    if (list->len == list->cap) {
        list->cap = list->cap ? list->cap * 2 : 64;
        list->v = must(realloc(list->v, list->cap * sizeof *list->v));
    }
    list->v[list->len++] = c;
#undef LOWER
#undef DIGIT
}

static case_list load_labels(const char *dir)
{
    case_list list = {0};
    char *path = join(dir, "labels.csv");
    char line[1024];
    unsigned long no = 0;
    FILE *f = fopen(path, "r");

    if (!f)
        die("cannot open %s: %s", path, strerror(errno));
    while (fgets(line, sizeof line, f)) {
        size_t len = strcspn(line, "\n");
        no++;
        if (line[len] != '\n' && !feof(f))
            die("labels.csv:%lu: line too long", no);
        line[len] = '\0';
        if (no > 1)
            parse_row(&list, line, no);
        else if (strcmp(line, HEADER) != 0)
            die("labels.csv:1: expected header \"%s\"", HEADER);
    }
    if (ferror(f))
        die("cannot read %s", path);
    if (list.len == 0)
        die("%s has no cases", path);
    fclose(f);
    free(path);
    return list;
}

/* ---- Running the detector ---- */

/* True for the first case of each file, or of each category. */
static bool first_of(const case_list *l, size_t i, bool by_category)
{
    for (size_t j = 0; j < i; j++)
        if (by_category ? strcmp(l->v[j].category, l->v[i].category) == 0
                        : strcmp(l->v[j].file, l->v[i].file) == 0)
            return false;
    return true;
}

static test_case *lookup(case_list *l, const char *file, const char *ip)
{
    for (size_t i = 0; i < l->len; i++)
        if (strcmp(l->v[i].file, file) == 0 && strcmp(l->v[i].ip, ip) == 0)
            return &l->v[i];
    return NULL;
}

/* Mark every source of one finding. */
static void flag_sources(case_list *l, const char *file, const alb_finding *d)
{
    unsigned long expected = 0;

    for (size_t i = 0; i < d->source_count; i++) {
        test_case *c = lookup(l, file, d->sources[i].ip);
        if (!c)
            die("%s: flagged address %s has no label", file, d->sources[i].ip);
        c->flagged = true;
        expected += c->failures;
    }
    /* A detection built on miscounted lines is not a clean result. */
    if (d->total_failures != expected)
        fprintf(stderr, "benchmark: warning: %s %s: counted %u failures, "
                "dataset has %lu\n", file, *d->ip ? d->ip : "(distributed)",
                d->total_failures, expected);
}

/* Fill in `flagged` for every case. Returns the number of files analyzed. */
static unsigned run(case_list *l, const char *dir, const alb_config *cfg)
{
    unsigned files = 0;

    for (size_t i = 0; i < l->len; i++)
        l->v[i].flagged = false;
    for (size_t i = 0; i < l->len; i++) {
        const char *file = l->v[i].file;
        alb_report r;

        if (!first_of(l, i, false))
            continue;
        char *path = join(dir, file);
        alb_status st = alb_analyze_file(path, cfg, &r);
        if (st != ALB_OK)
            die("cannot analyze %s (status %d)", path, (int)st);
        for (size_t k = 0; k < r.finding_count; k++)
            flag_sources(l, file, &r.findings[k]);
        alb_report_free(&r);
        free(path);
        files++;
    }
    return files;
}

static score tally(const case_list *l)
{
    score s = {0};
    for (size_t i = 0; i < l->len; i++) {
        const test_case *c = &l->v[i];
        if (c->attack)
            c->flagged ? s.tp++ : s.fn++;
        else
            c->flagged ? s.fp++ : s.tn++;
    }
    return s;
}

static void tally_category(const case_list *l, const char *category,
                           unsigned *cases, unsigned *flagged)
{
    *cases = *flagged = 0;
    for (size_t i = 0; i < l->len; i++)
        if (strcmp(l->v[i].category, category) == 0) {
            ++*cases;
            *flagged += l->v[i].flagged;
        }
}

/* ---- Output ---- */

/* num/den as text, or `none` when undefined. */
static const char *ratio(char buf[32], unsigned num, unsigned den, bool percent,
                         const char *none)
{
    if (den == 0)
        return none;
    double v = (double)num / (double)den;
    snprintf(buf, 32, percent ? "%.1f%%" : "%.4f", percent ? v * 100 : v);
    return buf;
}

#define PRECISION(s) (s).tp, (s).tp + (s).fp
#define RECALL(s) (s).tp, (s).tp + (s).fn
#define F1(s) 2 * (s).tp, 2 * (s).tp + (s).fp + (s).fn

static void print_errors(const case_list *l, bool misses)
{
    for (size_t i = 0; i < l->len; i++) {
        const test_case *c = &l->v[i];
        if (c->attack == misses && c->flagged != misses)
            printf("  %-22s %-20s %-26s %s\n", c->file, c->ip, c->category, c->note);
    }
}

/* The rules in words, one per line. A rule that is off is said to be off: its
 * absence explains the numbers too. */
static void write_rules(FILE *f, const alb_config *cfg, const char *before)
{
    fprintf(f, "%sBurst: %u failures in %u seconds from one address or IPv6 /64\n",
            before, cfg->threshold, cfg->window);
    if (cfg->slow_threshold)
        fprintf(f, "%sSlow: %u failures in %u seconds that name at least %u usernames\n",
                before, cfg->slow_threshold, cfg->slow_window, cfg->slow_users);
    else
        fprintf(f, "%sSlow: off\n", before);
    if (cfg->spray_sources)
        fprintf(f, "%sSpray: %u addresses in %u seconds that try the same usernames\n",
                before, cfg->spray_sources, cfg->spray_window);
    else
        fprintf(f, "%sSpray: off\n", before);
    if (cfg->typo_limit)
        fprintf(f, "%sForgiven: up to %u failures that end in a login by the same user "
                "within %u seconds\n", before, cfg->typo_limit, cfg->window);
    else
        fprintf(f, "%sForgiven: nothing\n", before);
}

static void print_table(const case_list *l, const alb_config *cfg,
                        unsigned files, score s)
{
    char a[32], b[32], c[32];

    puts("Albularyo benchmark");
    write_rules(stdout, cfg, "  ");
    printf("%zu labeled (file, IP) cases in %u files: %u attack, %u benign\n\n",
           l->len, files, s.tp + s.fn, s.fp + s.tn);
    printf("  Caught  (TP) %4u    Missed        (FN) %4u\n", s.tp, s.fn);
    printf("  Cleared (TN) %4u    False alarms  (FP) %4u\n\n", s.tn, s.fp);
    printf("  Precision %s   Recall %s   F1 %s\n\n",
           ratio(a, PRECISION(s), true, "n/a"), ratio(b, RECALL(s), true, "n/a"),
           ratio(c, F1(s), true, "n/a"));

    printf("  %-28s %-7s %5s %8s %8s\n", "Category", "Label", "Cases", "Flagged", "Correct");
    for (int attack = 1; attack >= 0; attack--)
        for (size_t i = 0; i < l->len; i++) {
            unsigned cases, flagged;
            if (l->v[i].attack != (attack == 1) || !first_of(l, i, true))
                continue;
            tally_category(l, l->v[i].category, &cases, &flagged);
            printf("  %-28s %-7s %5u %8u %8u\n", l->v[i].category,
                   attack ? "attack" : "benign", cases, flagged,
                   attack ? flagged : cases - flagged);
        }
    printf("\nMissed attacks (%u)\n", s.fn);
    print_errors(l, true);
    printf("\nFalse alarms (%u)\n", s.fp);
    print_errors(l, false);
}

static FILE *open_out(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f)
        die("cannot write %s: %s", path, strerror(errno));
    return f;
}

static void close_out(FILE *f, const char *path)
{
    bool bad = ferror(f) != 0;
    if (fclose(f) != 0 || bad)
        die("cannot write %s", path);
}

static void write_json(const char *path, const case_list *l,
                       const alb_config *cfg, unsigned files, score s)
{
    char a[32], b[32], c[32];
    const char *sep = "";
    FILE *f = open_out(path);

    fprintf(f, "{\n  \"schema_version\": %d,\n  \"threshold\": %u,\n"
            "  \"window_seconds\": %u,\n",
            ALB_SCHEMA_VERSION, cfg->threshold, cfg->window);
    fprintf(f, "  \"config\": {\n    \"threshold\": %u,\n    \"window_seconds\": %u,\n"
            "    \"slow_threshold\": %u,\n    \"slow_window_seconds\": %u,\n"
            "    \"slow_users\": %u,\n    \"spray_sources\": %u,\n"
            "    \"spray_window_seconds\": %u,\n    \"typo_limit\": %u\n  },\n",
            cfg->threshold, cfg->window, cfg->slow_threshold, cfg->slow_window,
            cfg->slow_users, cfg->spray_sources, cfg->spray_window, cfg->typo_limit);
    fprintf(f, "  \"files\": %u,\n  \"cases\": %zu,\n", files, l->len);
    fprintf(f, "  \"tp\": %u,\n  \"fn\": %u,\n  \"fp\": %u,\n  \"tn\": %u,\n",
            s.tp, s.fn, s.fp, s.tn);
    fprintf(f, "  \"precision\": %s,\n  \"recall\": %s,\n  \"f1\": %s,\n",
            ratio(a, PRECISION(s), false, "null"), ratio(b, RECALL(s), false, "null"),
            ratio(c, F1(s), false, "null"));

    /* Categories and file names are restricted to [a-z0-9_.-] on load. */
    fputs("  \"categories\": [", f);
    for (size_t i = 0; i < l->len; i++) {
        const test_case *t = &l->v[i];
        unsigned cases, flagged;
        if (!first_of(l, i, true))
            continue;
        tally_category(l, t->category, &cases, &flagged);
        fprintf(f, "%s\n    { \"category\": \"%s\", \"label\": \"%s\", \"cases\": %u, "
                "\"flagged\": %u, \"correct\": %u }", sep, t->category,
                t->attack ? "attack" : "benign", cases, flagged,
                t->attack ? flagged : cases - flagged);
        sep = ",";
    }
    fputs("\n  ],\n  \"errors\": [", f);
    sep = "";
    for (size_t i = 0; i < l->len; i++) {
        const test_case *t = &l->v[i];
        if (t->attack == t->flagged)
            continue;
        fprintf(f, "%s\n    { \"file\": \"%s\", \"ip\": \"%s\", \"kind\": \"%s\", "
                "\"category\": \"%s\", \"note\": ", sep, t->file, t->ip,
                t->attack ? "missed" : "false_alarm", t->category);
        alb_json_string(f, t->note);
        fputs(" }", f);
        sep = ",";
    }
    fprintf(f, "%s]\n}\n", *sep ? "\n  " : "");
    close_out(f, path);
}

/* ---- Sweeps: what other limits would have done ---- */

typedef struct {
    const char *title, *first, *second;
    size_t a, b; /* the two limits that vary, as offsets into alb_config */
    unsigned combos[12][2]; /* ends at the first zero */
} sweep_table;

#define FIELD(name) offsetof(alb_config, name)

static const sweep_table sweeps[] = {
    {"Burst rule", "Threshold", "Window", FIELD(threshold), FIELD(window),
     {{3, 60}, {4, 60}, {5, 60}, {8, 60}, {10, 60},
      {5, 30}, {5, 120}, {5, 300}, {5, 600}, {5, 1800}, {10, 1800}}},
    {"Slow rule: failures", "Failures", "Window", FIELD(slow_threshold), FIELD(slow_window),
     {{10, 86400}, {15, 86400}, {20, 86400}, {30, 86400}, {15, 3600}, {15, 21600}}},
    {"Slow rule: usernames", "Failures", "Usernames", FIELD(slow_threshold), FIELD(slow_users),
     {{15, 1}, {15, 2}, {15, 3}, {15, 5}, {15, 8}}},
    {"Spray rule", "Sources", "Window", FIELD(spray_sources), FIELD(spray_window),
     {{3, 21600}, {5, 21600}, {8, 21600}, {12, 21600}, {20, 21600}, {8, 3600}, {8, 86400}}},
};

static void set_limit(alb_config *cfg, size_t offset, unsigned value)
{
    memcpy((char *)cfg + offset, &value, sizeof value);
}

/* Leaves the results of the last combination in l. */
static void write_sweeps(FILE *f, case_list *l, const char *dir,
                         const alb_config *base, bool markdown)
{
    for (size_t t = 0; t < sizeof sweeps / sizeof sweeps[0]; t++) {
        const sweep_table *w = &sweeps[t];
        fprintf(f, markdown ? "\n%s\n\n" : "\n  %s\n", w->title);
        fprintf(f, markdown ? "| %s | %s | %s | %s | %s | %s | %s | %s |\n"
                              "|---:|---:|---:|---:|---:|---:|---:|---:|\n"
                            : "  %9s %9s %5s %5s %5s %5s %10s %8s\n",
                w->first, w->second, "TP", "FN", "FP", "TN", "Precision", "Recall");
        for (size_t i = 0; i < 12 && w->combos[i][0]; i++) {
            char a[32], b[32];
            alb_config cfg = *base;
            set_limit(&cfg, w->a, w->combos[i][0]);
            set_limit(&cfg, w->b, w->combos[i][1]);
            run(l, dir, &cfg);
            score s = tally(l);
            fprintf(f, markdown ? "| %u | %u | %u | %u | %u | %u | %s | %s |\n"
                                : "  %9u %9u %5u %5u %5u %5u %10s %8s\n",
                    w->combos[i][0], w->combos[i][1], s.tp, s.fn, s.fp, s.tn,
                    ratio(a, PRECISION(s), true, "n/a"),
                    ratio(b, RECALL(s), true, "n/a"));
        }
    }
}

static void write_markdown(const char *path, case_list *l, const char *dir,
                           const alb_config *cfg, unsigned files, score s)
{
    char a[32], b[32], c[32];
    FILE *f = open_out(path);

    fprintf(f, "%zu labeled (file, IP) cases in %u synthetic logs: %u attack, %u benign.\n\n",
            l->len, files, s.tp + s.fn, s.fp + s.tn);
    write_rules(f, cfg, "- ");
    fputc('\n', f);
    fputs("| Caught (TP) | Missed (FN) | False alarms (FP) | Cleared (TN) | Precision | Recall | F1 |\n"
          "|---:|---:|---:|---:|---:|---:|---:|\n", f);
    fprintf(f, "| %u | %u | %u | %u | %s | %s | %s |\n\n", s.tp, s.fn, s.fp, s.tn,
            ratio(a, PRECISION(s), true, "n/a"), ratio(b, RECALL(s), true, "n/a"),
            ratio(c, F1(s), true, "n/a"));

    fputs("| Category | Label | Cases | Flagged | Correct |\n|---|---|---:|---:|---:|\n", f);
    for (int attack = 1; attack >= 0; attack--)
        for (size_t i = 0; i < l->len; i++) {
            unsigned cases, flagged;
            if (l->v[i].attack != (attack == 1) || !first_of(l, i, true))
                continue;
            tally_category(l, l->v[i].category, &cases, &flagged);
            fprintf(f, "| `%s` | %s | %u | %u | %u |\n", l->v[i].category,
                    attack ? "attack" : "benign", cases, flagged,
                    attack ? flagged : cases - flagged);
        }

    if (s.fn + s.fp > 0) {
        fprintf(f, "\n<details>\n<summary>Every miss (%u) and false alarm (%u)</summary>\n\n",
                s.fn, s.fp);
        fputs("| Result | File | IP | Category | What happened |\n|---|---|---|---|---|\n", f);
        for (int misses = 1; misses >= 0; misses--)
            for (size_t i = 0; i < l->len; i++) {
                const test_case *t = &l->v[i];
                if (t->attack != (misses == 1) || t->attack == t->flagged)
                    continue;
                fprintf(f, "| %s | `%s` | `%s` | `%s` | ",
                        misses ? "missed" : "false alarm", t->file, t->ip, t->category);
                for (const char *p = t->note; *p; p++) {
                    if (strchr("|<\\`*_", *p))
                        fputc('\\', f);
                    fputc(*p, f);
                }
                fputs(" |\n", f);
            }
        fputs("\n</details>\n", f);
    }

    /* Last, because it overwrites the results in l. */
    fputs("\n<details>\n<summary>What other limits would have done</summary>\n\n"
          "Windows are in seconds. For information: the defaults were set before these "
          "tables existed\nand are not chosen from them.\n", f);
    write_sweeps(f, l, dir, cfg, true);
    fputs("\n</details>\n", f);
    close_out(f, path);
}

/* ---- Command line ---- */

static void usage(void)
{
    fputs("usage: benchmark <samples_dir> [--threshold N] [--window N]\n"
          "                 [--json PATH] [--markdown PATH] [--sweep]\n", stderr);
    exit(2);
}

static unsigned number(const char *s)
{
    char *end;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (*s < '0' || *s > '9' || *end || errno || v == 0 || v > INT_MAX)
        die("\"%s\" is not a positive number", s);
    return (unsigned)v;
}

int main(int argc, char **argv)
{
    const char *dir = NULL, *json = NULL, *markdown = NULL;
    bool want_sweep = false;
    alb_config cfg;

    alb_config_init(&cfg);
    cfg.year = YEAR;
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--sweep") == 0) {
            want_sweep = true;
        } else if (strncmp(arg, "--", 2) == 0) {
            if (++i == argc)
                usage();
            if (strcmp(arg, "--threshold") == 0)
                cfg.threshold = number(argv[i]);
            else if (strcmp(arg, "--window") == 0)
                cfg.window = number(argv[i]);
            else if (strcmp(arg, "--json") == 0)
                json = argv[i];
            else if (strcmp(arg, "--markdown") == 0)
                markdown = argv[i];
            else
                usage();
        } else if (!dir) {
            dir = arg;
        } else {
            usage();
        }
    }
    if (!dir)
        usage();

    case_list cases = load_labels(dir);
    unsigned files = run(&cases, dir, &cfg);
    score s = tally(&cases);
    print_table(&cases, &cfg, files, s);
    if (json)
        write_json(json, &cases, &cfg, files, s);
    if (markdown)
        write_markdown(markdown, &cases, dir, &cfg, files, s);
    if (want_sweep) {
        puts("\nSweeps (for information; the defaults are not chosen from them)");
        write_sweeps(stdout, &cases, dir, &cfg, false);
    }

    for (size_t i = 0; i < cases.len; i++)
        free(cases.v[i].row);
    free(cases.v);
    return EXIT_SUCCESS;
}

/* main.c - command line interface. */
#include "albularyo.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { EXIT_ANALYZED = 0, EXIT_FINDINGS = 1, EXIT_USAGE = 2, EXIT_FAILED = 3 };

#define COUNT_MAX 1000000U
#define WINDOW_MAX (30U * 24 * 60 * 60)

typedef struct {
    const char **items; /* borrowed from argv */
    size_t count;
} path_list;

typedef struct {
    alb_config config;
    alb_netlist ignore;
    path_list logs, allowlists;
    const char *json_path;
    unsigned year; /* 0 = infer */
    bool fail_on_findings, quiet, no_color, help, version;
} options;

static const char usage_text[] =
    "Usage: albularyo [options] <logfile|->...\n"
    "\n"
    "Diagnose attacks on SSH logins in one or more auth logs. Several files, such\n"
    "as rotated logs, are read as one log and may come in any order. Use - to read\n"
    "stdin.\n"
    "\n"
    "Bursts from one address:\n"
    "  --threshold N           failures that open a burst (default 5)\n"
    "  --window SECONDS        time window for those failures (default 60)\n"
    "  --typo-limit N          failures forgiven when the same user then logs in\n"
    "                          (default 6, 0 = off)\n"
    "\n"
    "Slow guessing from one address:\n"
    "  --slow-threshold N      failures that open a slow finding (default 15,\n"
    "                          0 = off)\n"
    "  --slow-window SECONDS   time window for those failures (default 86400)\n"
    "  --slow-users N          usernames they must name at least (default 3)\n"
    "\n"
    "Password spraying from many addresses:\n"
    "  --spray-sources N       addresses that make a campaign (default 8, 0 = off)\n"
    "  --spray-window SECONDS  time window for them (default 21600)\n"
    "\n"
    "Trusted networks:\n"
    "  --ignore-cidr CIDR      ignore logins from this address or network, such as\n"
    "                          10.0.0.0/8; may be repeated\n"
    "  --allowlist PATH        the same for each line of a file; # starts a comment;\n"
    "                          may be repeated\n"
    "\n"
    "Input and output:\n"
    "  --year YYYY             year for syslog stamps, which have none (default:\n"
    "                          inferred from the date of each file)\n"
    "  --json PATH             write a JSON report; - writes it to stdout and\n"
    "                          replaces the text report\n"
    "  --fail-on-findings      exit with status 1 if anything was found\n"
    "  --quiet                 no text report\n"
    "  --no-color              plain text (also set by NO_COLOR or a non-terminal)\n"
    "  --version               print the version\n"
    "  --help                  print this help\n"
    "\n"
    "Exit status: 0 analyzed; 1 findings, only with --fail-on-findings; 2 usage\n"
    "error; 3 I/O or memory error.\n";

/* ---- Options ---- */

static bool parse_number(const char *name, const char *text, unsigned min,
                         unsigned max, unsigned *value)
{
    char *end = NULL;
    unsigned long n = 0;
    bool ok = text[0] >= '0' && text[0] <= '9'; /* strtoul allows " -5" */

    if (ok) {
        errno = 0;
        n = strtoul(text, &end, 10);
        ok = errno == 0 && *end == '\0' && n >= min && n <= max;
    }
    if (!ok) {
        fprintf(stderr, "albularyo: %s needs a whole number from %u to %u\n",
                name, min, max);
        return false;
    }
    *value = (unsigned)n;
    return true;
}

static int ignore_network(options *opt, const char *text)
{
    alb_net net;

    if (!alb_net_parse(text, &net)) {
        fprintf(stderr, "albularyo: --ignore-cidr %s is not an address or CIDR\n",
                text);
        return EXIT_USAGE;
    }
    if (alb_netlist_add(&opt->ignore, &net) != ALB_OK) {
        fputs("albularyo: out of memory\n", stderr);
        return EXIT_FAILED;
    }
    return EXIT_ANALYZED;
}

/* An option that takes a value. Exactly one of the targets is set, or none for
 * --ignore-cidr. */
typedef struct {
    const char *name;
    unsigned *number;
    unsigned min, max;
    const char **path;
    path_list *paths;
} value_option;

static int set_value(options *opt, const value_option *option, const char *value)
{
    if (option->number)
        return parse_number(option->name, value, option->min, option->max,
                            option->number) ? EXIT_ANALYZED : EXIT_USAGE;
    if (!option->path && !option->paths)
        return ignore_network(opt, value);
    if (value[0] == '\0') {
        fprintf(stderr, "albularyo: %s needs a path\n", option->name);
        return EXIT_USAGE;
    }
    if (option->path)
        *option->path = value;
    else
        option->paths->items[option->paths->count++] = value;
    return EXIT_ANALYZED;
}

static bool set_flag(options *opt, const char *arg)
{
    const struct {
        const char *name;
        bool *flag;
    } flags[] = {
        {"--fail-on-findings", &opt->fail_on_findings},
        {"--quiet", &opt->quiet},
        {"--no-color", &opt->no_color},
        {"--version", &opt->version},
        {"--help", &opt->help},
        {"-h", &opt->help},
    };
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++) {
        if (strcmp(arg, flags[i].name) == 0) {
            *flags[i].flag = true;
            return true;
        }
    }
    return false;
}

/* If arg is `name` or `name=value`, set *inline_value (NULL without '='). */
static bool is_option(const char *arg, const char *name, const char **inline_value)
{
    size_t len = strlen(name);
    if (strncmp(arg, name, len) != 0 || (arg[len] != '\0' && arg[len] != '='))
        return false;
    *inline_value = arg[len] == '=' ? arg + len + 1 : NULL;
    return true;
}

/* Handle argv[*i], consuming the next argument too if it is the value. */
static int parse_option(options *opt, int argc, char **argv, int *i)
{
    alb_config *cfg = &opt->config;
    const value_option table[] = {
        {"--threshold", &cfg->threshold, 1, COUNT_MAX, NULL, NULL},
        {"--window", &cfg->window, 1, WINDOW_MAX, NULL, NULL},
        {"--slow-threshold", &cfg->slow_threshold, 0, COUNT_MAX, NULL, NULL},
        {"--slow-window", &cfg->slow_window, 1, WINDOW_MAX, NULL, NULL},
        {"--slow-users", &cfg->slow_users, 1, COUNT_MAX, NULL, NULL},
        {"--spray-sources", &cfg->spray_sources, 0, COUNT_MAX, NULL, NULL},
        {"--spray-window", &cfg->spray_window, 1, WINDOW_MAX, NULL, NULL},
        {"--typo-limit", &cfg->typo_limit, 0, COUNT_MAX, NULL, NULL},
        {"--year", &opt->year, 1970, 9999, NULL, NULL},
        {"--json", NULL, 0, 0, &opt->json_path, NULL},
        {"--allowlist", NULL, 0, 0, NULL, &opt->allowlists},
        {"--ignore-cidr", NULL, 0, 0, NULL, NULL},
    };
    const char *arg = argv[*i];

    if (set_flag(opt, arg))
        return EXIT_ANALYZED;
    for (size_t n = 0; n < sizeof table / sizeof table[0]; n++) {
        const char *value;
        if (!is_option(arg, table[n].name, &value))
            continue;
        if (!value && *i + 1 < argc)
            value = argv[++*i];
        if (!value) {
            fprintf(stderr, "albularyo: %s needs a value\n", table[n].name);
            return EXIT_USAGE;
        }
        return set_value(opt, &table[n], value);
    }
    fprintf(stderr, "albularyo: unknown option %s\n", arg);
    return EXIT_USAGE;
}

static bool init_options(options *opt, int argc)
{
    size_t most = (size_t)argc + 1; /* no list can outgrow argv */

    memset(opt, 0, sizeof *opt);
    alb_config_init(&opt->config);
    opt->logs.items = calloc(most, sizeof *opt->logs.items);
    opt->allowlists.items = calloc(most, sizeof *opt->allowlists.items);
    return opt->logs.items && opt->allowlists.items;
}

static void free_options(options *opt)
{
    free(opt->logs.items);
    free(opt->allowlists.items);
    alb_netlist_free(&opt->ignore);
}

/* Returns EXIT_ANALYZED if the run can go on, or the status to exit with. */
static int parse_args(options *opt, int argc, char **argv)
{
    bool only_paths = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!only_paths && strcmp(arg, "--") == 0) {
            only_paths = true;
        } else if (!only_paths && arg[0] == '-' && arg[1] != '\0') {
            int code = parse_option(opt, argc, argv, &i);
            if (code != EXIT_ANALYZED)
                return code;
        } else {
            opt->logs.items[opt->logs.count++] = arg;
        }
    }
    if (opt->config.spray_sources == 1) {
        fputs("albularyo: --spray-sources needs 0 (off) or at least 2\n", stderr);
        return EXIT_USAGE;
    }
    if (opt->logs.count == 0 && !opt->help && !opt->version) {
        fputs("albularyo: no log file given\n", stderr);
        return EXIT_USAGE;
    }
    opt->config.year = (int)opt->year;
    return EXIT_ANALYZED;
}

/* ---- Input checks ---- */

static bool is_stdio(const char *path)
{
    return strcmp(path, "-") == 0;
}

/* Which file a path leads to. Only regular files can be read twice or
 * overwritten, so nothing else is known. */
typedef struct {
    bool known;
    dev_t dev;
    ino_t ino;
} file_id;

static file_id identify(const char *path, bool allow_stdin)
{
    struct stat st;
    int result = allow_stdin && is_stdio(path) ? fstat(STDIN_FILENO, &st)
                                               : stat(path, &st);
    if (result != 0 || !S_ISREG(st.st_mode))
        return (file_id){.known = false};
    return (file_id){.known = true, .dev = st.st_dev, .ino = st.st_ino};
}

static bool same_file(const file_id *a, const file_id *b)
{
    return a->known && b->known && a->dev == b->dev && a->ino == b->ino;
}

/* A log given twice would count every failure twice. */
static bool check_repeats(const path_list *logs, const file_id *ids)
{
    for (size_t i = 1; i < logs->count; i++) {
        for (size_t j = 0; j < i; j++) {
            bool both_stdin = is_stdio(logs->items[i]) && is_stdio(logs->items[j]);
            if (!both_stdin && !same_file(&ids[i], &ids[j]))
                continue;
            fprintf(stderr, "albularyo: %s and %s are the same log\n",
                    logs->items[j], logs->items[i]);
            return false;
        }
    }
    return true;
}

/* Never let a typo overwrite the evidence. */
static bool check_overwrite(const options *opt, const file_id *ids)
{
    if (!opt->json_path || is_stdio(opt->json_path))
        return true;
    file_id json = identify(opt->json_path, false);
    for (size_t i = 0; i < opt->logs.count; i++) {
        if (same_file(&json, &ids[i])) {
            fprintf(stderr, "albularyo: --json would overwrite the log file %s\n",
                    opt->logs.items[i]);
            return false;
        }
    }
    for (size_t i = 0; i < opt->allowlists.count; i++) {
        file_id list = identify(opt->allowlists.items[i], false);
        if (same_file(&json, &list)) {
            fprintf(stderr, "albularyo: --json would overwrite the allowlist %s\n",
                    opt->allowlists.items[i]);
            return false;
        }
    }
    return true;
}

static int check_files(const options *opt)
{
    file_id *ids = calloc(opt->logs.count, sizeof *ids);
    if (!ids) {
        fputs("albularyo: out of memory\n", stderr);
        return EXIT_FAILED;
    }
    for (size_t i = 0; i < opt->logs.count; i++)
        ids[i] = identify(opt->logs.items[i], true);
    bool ok = check_repeats(&opt->logs, ids) && check_overwrite(opt, ids);
    free(ids);
    return ok ? EXIT_ANALYZED : EXIT_USAGE;
}

/* ---- Output ---- */

static alb_status save_json(const alb_report *report, const char *path)
{
    if (is_stdio(path))
        return alb_report_write_json(report, stdout);

    FILE *out = fopen(path, "wb");
    if (!out)
        return ALB_ERR_IO;
    alb_status status = alb_report_write_json(report, out);
    int saved = errno;
    if (fclose(out) != 0 && status == ALB_OK)
        return ALB_ERR_IO;
    errno = saved;
    return status;
}

static bool want_color(const options *opt)
{
    const char *no_color = getenv("NO_COLOR");
    return !opt->no_color && !(no_color && no_color[0]) && isatty(STDOUT_FILENO);
}

static int fail(const char *action, const char *path, alb_status status)
{
    const char *reason = "invalid argument";
    if (status == ALB_ERR_NOMEM)
        reason = "out of memory";
    else if (status == ALB_ERR_IO)
        reason = errno ? strerror(errno) : "I/O error";
    fprintf(stderr, "albularyo: cannot %s %s: %s\n", action, path, reason);
    return EXIT_FAILED;
}

static int write_reports(const options *opt, const alb_report *report)
{
    bool json_on_stdout = opt->json_path && is_stdio(opt->json_path);
    alb_status status;

    errno = 0;
    if (opt->json_path) {
        status = save_json(report, opt->json_path);
        if (status != ALB_OK)
            return fail("write", opt->json_path, status);
    }
    if (!opt->quiet && !json_on_stdout) {
        status = alb_report_write_text(report, stdout, want_color(opt));
        if (status != ALB_OK)
            return fail("write", "the report", status);
    }
    return EXIT_ANALYZED;
}

static int print_and_exit(const char *text)
{
    errno = 0;
    fputs(text, stdout);
    if (fflush(stdout) != 0 || ferror(stdout))
        return fail("write", "to stdout", ALB_ERR_IO);
    return EXIT_ANALYZED;
}

/* ---- Steps ---- */

static int load_allowlists(options *opt)
{
    for (size_t i = 0; i < opt->allowlists.count; i++) {
        const char *path = opt->allowlists.items[i];
        unsigned long line;

        errno = 0;
        alb_status status = alb_netlist_load(&opt->ignore, path, &line);
        if (status == ALB_ERR_ARG) {
            fprintf(stderr, "albularyo: %s:%lu: not an address or CIDR\n", path,
                    line);
            return EXIT_USAGE;
        }
        if (status != ALB_OK)
            return fail("read", path, status);
    }
    opt->config.ignore = &opt->ignore;
    return EXIT_ANALYZED;
}

static int analyze(const options *opt)
{
    alb_report report;
    size_t failed = 0;

    errno = 0;
    alb_status status = alb_analyze_files(opt->logs.items, opt->logs.count,
                                          &opt->config, &report, &failed);
    if (status != ALB_OK)
        return fail("read", opt->logs.items[failed], status);
    int code = write_reports(opt, &report);
    if (code == EXIT_ANALYZED && opt->fail_on_findings && report.finding_count > 0)
        code = EXIT_FINDINGS;
    alb_report_free(&report);
    return code;
}

static int run(options *opt, int argc, char **argv)
{
    int code = parse_args(opt, argc, argv);
    if (code == EXIT_ANALYZED && opt->help)
        return print_and_exit(usage_text);
    if (code == EXIT_ANALYZED && opt->version)
        return print_and_exit("albularyo " ALB_VERSION "\n");
    if (code == EXIT_ANALYZED)
        code = check_files(opt);
    if (code == EXIT_ANALYZED)
        code = load_allowlists(opt);
    if (code == EXIT_USAGE)
        fputs("Try: albularyo --help\n", stderr);
    return code == EXIT_ANALYZED ? analyze(opt) : code;
}

int main(int argc, char **argv)
{
    options opt;
    int code = EXIT_FAILED;

    if (init_options(&opt, argc))
        code = run(&opt, argc, argv);
    else
        fputs("albularyo: out of memory\n", stderr);
    free_options(&opt);
    return code;
}

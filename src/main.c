/* main.c - command line interface. */
#include "albularyo.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { EXIT_ANALYZED = 0, EXIT_USAGE = 2, EXIT_FAILED = 3 };

#define THRESHOLD_MAX 1000000UL
#define WINDOW_MAX (30UL * 24 * 60 * 60)

typedef struct {
    alb_config config;
    const char *log_path;
    const char *json_path;
    bool quiet, no_color, help, version;
} options;

static const char usage_text[] =
    "Usage: albularyo [options] <logfile|->\n"
    "\n"
    "Diagnose SSH brute-force attacks in an auth log. Use - to read stdin.\n"
    "\n"
    "Options:\n"
    "  --threshold N     failures that open a burst (default 5)\n"
    "  --window SECONDS  time window for those failures (default 60)\n"
    "  --year YYYY       year for syslog stamps, which have none (default: now)\n"
    "  --json PATH       write a JSON report; - writes it to stdout and\n"
    "                    replaces the text report\n"
    "  --quiet           no text report\n"
    "  --no-color        plain text (also set by NO_COLOR or a non-terminal)\n"
    "  --version         print the version\n"
    "  --help            print this help\n"
    "\n"
    "Exit status: 0 analyzed, with or without findings; 2 usage error;\n"
    "3 I/O or memory error.\n";

/* ---- Options ---- */

static bool parse_number(const char *name, const char *text, unsigned long min,
                         unsigned long max, unsigned long *value)
{
    char *end = NULL;
    bool ok = text[0] >= '0' && text[0] <= '9'; /* strtoul allows " -5" */

    if (ok) {
        errno = 0;
        *value = strtoul(text, &end, 10);
        ok = errno == 0 && *end == '\0' && *value >= min && *value <= max;
    }
    if (!ok)
        fprintf(stderr, "albularyo: %s needs a whole number from %lu to %lu\n",
                name, min, max);
    return ok;
}

static bool *find_flag(options *opt, const char *arg)
{
    if (strcmp(arg, "--quiet") == 0)
        return &opt->quiet;
    if (strcmp(arg, "--no-color") == 0)
        return &opt->no_color;
    if (strcmp(arg, "--version") == 0)
        return &opt->version;
    if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0)
        return &opt->help;
    return NULL;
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

static bool set_value(options *opt, const char *name, const char *value)
{
    unsigned long n;

    if (strcmp(name, "--json") == 0) {
        if (value[0] == '\0') {
            fputs("albularyo: --json needs a path\n", stderr);
            return false;
        }
        opt->json_path = value;
    } else if (strcmp(name, "--threshold") == 0) {
        if (!parse_number(name, value, 1, THRESHOLD_MAX, &n))
            return false;
        opt->config.threshold = (unsigned)n;
    } else if (strcmp(name, "--window") == 0) {
        if (!parse_number(name, value, 1, WINDOW_MAX, &n))
            return false;
        opt->config.window = (unsigned)n;
    } else {
        if (!parse_number(name, value, 1970, 9999, &n))
            return false;
        opt->config.year = (int)n;
    }
    return true;
}

/* Handle argv[*i], consuming the next argument too if it is the value. */
static bool parse_option(options *opt, int argc, char **argv, int *i)
{
    static const char *const names[] = {"--threshold", "--window", "--year",
                                        "--json"};
    const char *arg = argv[*i];
    bool *flag = find_flag(opt, arg);

    if (flag) {
        *flag = true;
        return true;
    }
    for (size_t n = 0; n < sizeof names / sizeof names[0]; n++) {
        const char *value;
        if (!is_option(arg, names[n], &value))
            continue;
        if (!value && *i + 1 < argc)
            value = argv[++*i];
        if (!value) {
            fprintf(stderr, "albularyo: %s needs a value\n", names[n]);
            return false;
        }
        return set_value(opt, names[n], value);
    }
    fprintf(stderr, "albularyo: unknown option %s\n", arg);
    return false;
}

static bool parse_args(options *opt, int argc, char **argv)
{
    bool only_paths = false;

    memset(opt, 0, sizeof *opt);
    alb_config_init(&opt->config);
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!only_paths && strcmp(arg, "--") == 0) {
            only_paths = true;
        } else if (!only_paths && arg[0] == '-' && arg[1] != '\0') {
            if (!parse_option(opt, argc, argv, &i))
                return false;
        } else if (opt->log_path) {
            fputs("albularyo: only one log file can be analyzed at a time\n",
                  stderr);
            return false;
        } else {
            opt->log_path = arg;
        }
    }
    if (!opt->log_path && !opt->help && !opt->version) {
        fputs("albularyo: no log file given\n", stderr);
        return false;
    }
    return true;
}

/* ---- Output ---- */

static bool is_stdio(const char *path)
{
    return strcmp(path, "-") == 0;
}

static bool same_file(const char *a, const char *b)
{
    struct stat x, y;
    return stat(a, &x) == 0 && stat(b, &y) == 0 && S_ISREG(x.st_mode) &&
           x.st_dev == y.st_dev && x.st_ino == y.st_ino;
}

static alb_status save_json(const alb_report *report, const char *path)
{
    if (is_stdio(path))
        return alb_report_write_json(report, stdout);

    FILE *out = fopen(path, "wb");
    if (!out)
        return ALB_ERR_IO;
    alb_status status = alb_report_write_json(report, out);
    if (fclose(out) != 0 && status == ALB_OK)
        status = ALB_ERR_IO;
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

int main(int argc, char **argv)
{
    options opt;
    alb_report report;

    if (!parse_args(&opt, argc, argv)) {
        fputs("Try: albularyo --help\n", stderr);
        return EXIT_USAGE;
    }
    if (opt.help)
        return print_and_exit(usage_text);
    if (opt.version)
        return print_and_exit("albularyo " ALB_VERSION "\n");
    /* Never let a typo overwrite the evidence. */
    if (opt.json_path && !is_stdio(opt.json_path) &&
        same_file(opt.log_path, opt.json_path)) {
        fputs("albularyo: --json would overwrite the log file\n", stderr);
        return EXIT_USAGE;
    }

    errno = 0;
    alb_status status = alb_analyze_file(opt.log_path, &opt.config, &report);
    if (status != ALB_OK)
        return fail("read", opt.log_path, status);
    int code = write_reports(&opt, &report);
    alb_report_free(&report);
    return code;
}

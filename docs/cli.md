# CLI reference

```text
albularyo [options] <logfile|->...
```

Give one or more log files, or `-` to read standard input.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--threshold N` | `5` | Failures from one address that open a burst |
| `--window SECONDS` | `60` | Time span those failures must fall within |
| `--slow-threshold N` | `15` | Failures that open a slow burn. `0` turns the rule off |
| `--slow-window SECONDS` | `86400` | Time span for the slow burn, one day |
| `--slow-users N` | `3` | Different usernames a slow burn must try |
| `--spray-sources N` | `8` | Addresses that make a spray campaign. `0` turns the rule off; `1` is an error |
| `--spray-window SECONDS` | `21600` | Time span for the campaign, six hours |
| `--typo-limit N` | `6` | Failures forgiven when the same user then logs in. `0` forgives none |
| `--ignore-cidr CIDR` | none | Ignore a trusted address or network. Can be repeated |
| `--allowlist PATH` | none | Read trusted networks from a file. Can be repeated |
| `--year YYYY` | inferred | Year for classic syslog lines, which do not contain one |
| `--json PATH` | off | Write the JSON report to `PATH`. `-` writes it to standard output and suppresses the text report |
| `--fail-on-findings` | off | Exit with `1` when there is at least one finding |
| `--quiet` | off | Do not print the text report |
| `--no-color` | off | Print the text report without color |
| `--version` | | Print the version and exit |
| `--help` | | Print usage and exit |

A value can also be written as `--threshold=5`. Windows can be at most 30 days. After `--`, everything
is a file name. Color is also off when `NO_COLOR` is set or the output is not a terminal.

The rules behind these limits are described in [json-schema.md](json-schema.md#rules).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The logs were analyzed. Without `--fail-on-findings`, findings do not change this |
| `1` | Only with `--fail-on-findings`: the logs were analyzed and something was found |
| `2` | Usage error, such as an unknown option, an invalid number or a malformed network |
| `3` | A file could not be read or written, or memory ran out |

The reports are still written before exiting with `1`. If writing one fails, the code is `3`.

## Several files

Rotated logs can be read as one, in any order. Events are merged by time, so an attack that crosses
a rotation is one finding.

```sh
./albularyo /var/log/auth.log.1 /var/log/auth.log
```

- Line numbers in the evidence count from 1 within each file.
- If one file cannot be opened, the whole run fails with `3` and names it. A partial answer would
  look like a clean log.
- Giving the same file twice, under any name, is a usage error because it would count every failure
  twice. So is giving `-` twice.
- `--json` refuses to overwrite an input log or an allowlist.

Compressed logs go through standard input:

```sh
gzip -dc /var/log/auth.log.*.gz | ./albularyo - /var/log/auth.log.1 /var/log/auth.log
```

## Years in classic syslog

A line such as `Mar  2 03:14:01 web1 sshd[991]: ...` has no year. Without `--year`, each line gets the
latest year that does not place it more than one day after the file was last changed. For standard
input, that is one day after now. The spare day covers logs written in another time zone.

A log that runs from December into January therefore comes out in order, and so do rotated files.
February 29 goes to the latest leap year that fits.

Two cases need `--year`, both only when the log is about a year old or older:

- its modification time was lost, for example by copying it without `cp -p`
- it is read through a pipe

With `--year YYYY`, every classic line gets that year. ISO 8601 lines carry their own year and are not
affected.

## Allowlist

Networks you trust, such as an office, a VPN or a monitoring host, can be left out:

```sh
./albularyo --ignore-cidr 10.8.0.0/16 --ignore-cidr 2001:db8:5::/48 /var/log/auth.log
./albularyo --allowlist trusted.txt /var/log/auth.log
```

The file has one address or network per line. Blank lines are skipped, and `#` starts a
comment:

```text
# office
192.0.2.0/24
# monitoring probe
198.51.100.7
2001:db8:5::/48
```

- An address without a prefix length means that address only.
- Host bits are allowed and ignored: `10.8.3.1/16` is the same as `10.8.0.0/16`.
- IPv4 networks never match IPv6 addresses, and the other way around. `/0` matches its whole family.
- A malformed entry stops the run with exit code `2` and names the file and line.

Ignored logins are counted once, in `ignored_logins`, and are in no other number. An attack from a
trusted network is not reported either, so keep the list short.

## Examples

```sh
# Text report with the defaults
./albularyo --year 2026 samples/demo.log

# Text report on screen and JSON on disk
./albularyo --year 2026 --json report.json samples/demo.log

# JSON only, to standard output
./albularyo --year 2026 --json - samples/demo.log
```

Reading `/var/log/auth.log` usually needs root or membership in the `adm` group.

### From journalctl

On systems that log only to the journal, use ISO timestamps. They include the year and the offset, so
`--year` is not needed.

```sh
journalctl -u ssh -o short-iso | ./albularyo -
journalctl -u ssh -o short-iso --since "24 hours ago" | ./albularyo --json report.json -
```

The unit is `ssh` on Debian and Ubuntu, and `sshd` on Fedora, RHEL and Arch.

### From cron or CI

`--fail-on-findings` turns the result into an exit code. This script is silent on a clean log and
prints the report when something is found. Cron mails whatever a job prints.

```sh
#!/bin/sh
# /etc/cron.daily/albularyo
report=$(mktemp) || exit 3
trap 'rm -f "$report"' EXIT
/usr/local/bin/albularyo --no-color --fail-on-findings \
  --allowlist /etc/albularyo.allow /var/log/auth.log.1 /var/log/auth.log > "$report"
status=$?
[ "$status" -eq 0 ] || cat "$report"
exit "$status"
```

Codes `2` and `3` mean the check itself did not run, so treat them as failures too. As a CI step, the
command alone is enough, because any code other than `0` fails the step:

```sh
./albularyo --fail-on-findings --json report.json collected-auth.log
```

### With jq

```sh
# What, where, severity and failure count
./albularyo --year 2026 --json - samples/demo.log | jq -r '.findings[].technical |
  [.attack, .source_ip // .source_prefix // "\(.sources | length) addresses", .severity, .failure_count] | @tsv'

# Every address involved, one per line, for a firewall list
./albularyo --year 2026 --json - samples/demo.log |
  jq -r '.findings[].technical.sources[].ip' | sort -u

# Accounts to lock first
./albularyo --year 2026 --json - samples/demo.log |
  jq '.findings[].technical | select(.compromise_suspected) | {user: .compromised_user, from: .source_ip}'

# Addresses cleared as people mistyping
./albularyo --year 2026 --json - samples/demo.log | jq -r '.summary.cleared_as_typos[]'
```

Usernames come from attackers. `jq -r` prints them raw, so leave out `-r` when a terminal will show
them. All fields are described in [json-schema.md](json-schema.md).

## Tuning

| Situation | Try | Cost |
| --- | --- | --- |
| An office, VPN or bastion you trust | `--ignore-cidr` with its network | Attacks from inside it are not reported |
| Many people share an address you do not control | `--threshold 15` | Short bursts are missed |
| A script retries an old password | Fix the script, or `--ignore-cidr` its address | As above |
| Attackers wait longer than a day between guesses | `--slow-window 604800` with a week of logs | More false alarms |
| A small botnet | `--spray-sources 4` | Unrelated scanners that share usernames can look like one campaign |
| Small server with key-only login | `--threshold 3 --typo-limit 0` | One person mistyping three times is flagged |

Effects to keep in mind:

- Severity scales with the limit of the rule that fired: `high` starts at 4 times and `critical` at 10
  times. Changing a limit moves those levels too.
- The window also decides when a burst ends. A longer window joins separate bursts into one.
- `--window` is also how soon a login must follow for mistakes to be forgiven.
- `--typo-limit 0` alerts on every burst, including the ones people cause by mistyping.
- `--slow-users 1` also reports slow failures on a single account. It catches patient guessing of
  one user, and every cron job with an old password.

Compare settings on a log you already understand before relying on them.

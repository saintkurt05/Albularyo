# CLI reference

```text
albularyo [options] <logfile|->
```

Give one log file, or `-` to read standard input.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--threshold N` | `5` | Failures needed to open a burst |
| `--window SECONDS` | `60` | Time span those failures must fall within |
| `--year YYYY` | current year | Year for classic syslog lines, which do not contain one |
| `--json PATH` | off | Write the JSON report to `PATH`. `-` writes it to standard output and suppresses the text report |
| `--quiet` | off | Do not print the text report |
| `--no-color` | off | Print the text report without color |
| `--version` | | Print the version and exit |
| `--help` | | Print usage and exit |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The log was analyzed, whether or not anything was found |
| `2` | Usage error, such as an unknown option or an invalid number |
| `3` | The file could not be read or written, or memory ran out |

Findings do not change the exit code. To act on findings in a script, read the JSON:

```sh
./albularyo --json report.json --quiet samples/demo.log
jq -e '.summary.findings == 0' report.json > /dev/null || echo "Findings present"
```

## Examples

```sh
# Text report with the defaults
./albularyo samples/demo.log

# Text report on screen and JSON on disk
./albularyo --json report.json samples/demo.log

# JSON only, to standard output
./albularyo --json - samples/demo.log

# A log from an earlier year
./albularyo --year 2025 samples/demo.log

# Compressed, rotated logs
gzip -dc /var/log/auth.log.2.gz | ./albularyo -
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

### With jq

```sh
# IP, severity and failure count
./albularyo --json - samples/demo.log |
  jq -r '.findings[].technical | [.source_ip, .severity, .failure_count] | @tsv'

# Only IPs with a suspected compromise
./albularyo --json - samples/demo.log |
  jq -r '.findings[].technical | select(.compromise_suspected) | "\(.source_ip) \(.compromised_user)"'

# Most targeted usernames, by number of attacking IPs
./albularyo --json - samples/demo.log |
  jq -r '.findings[].technical.usernames[]' | sort | uniq -c | sort -rn
```

Usernames come from attackers. `jq -r` prints them raw, so leave out `-r` when a terminal will show
them. All fields are described in [json-schema.md](json-schema.md).

## Tuning threshold and window

The defaults flag 5 failures within 60 seconds.

| Situation | Try | Cost |
| --- | --- | --- |
| Many people share one address (office NAT, VPN, bastion) | `--threshold 15` | Short bursts are missed |
| Attackers pace themselves | `--threshold 10 --window 3600` | More false alarms, longer merged bursts |
| Small server with key-only login | `--threshold 3` | One person mistyping three times is flagged |

Three effects to keep in mind:

- Severity scales with the threshold: `high` starts at 4 times the threshold and `critical` at 10
  times. Changing `--threshold` moves those levels too.
- The window also decides when a burst ends. A longer window joins separate bursts into one.
- No setting catches password spraying from many addresses, because each address is counted alone.

Compare settings on a log you already understand before relying on them.

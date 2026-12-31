# Albularyo

[![CI](https://github.com/saintkurt05/Albularyo/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/saintkurt05/Albularyo/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A small C11 command line tool that finds SSH password attacks in an auth log and reports each one as a
diagnosis: a creature from Philippine folklore beside the real technical breakdown.

An *albularyo* is a folk healer, the person you visit to learn what is causing your trouble and what
to do about it. This one diagnoses three things: the **Kapre** (brute force), the **Aswang** (an
account that was broken into) and the **Mambabarang** (one attack spread over many addresses). It
also publishes how often it gets them right and wrong.

![The command line report of a finding beside the same finding in the web viewer](docs/assets/showcase.svg)

**[Scan a log in your browser](https://saintkurt05.github.io/Albularyo/)**, no install needed. The log
is never uploaded.

- No dependencies beyond a C11 compiler, `make` and a POSIX system (Linux or macOS)
- Text report for people, JSON report for scripts, exit codes for cron and CI
- Reads rotated logs together and skips networks you trust
- Static web viewer and scanner that open from disk
- Labeled test logs and a repeatable accuracy benchmark

## Quick start

```sh
git clone https://github.com/saintkurt05/Albularyo.git
cd Albularyo
make
./albularyo --year 2026 samples/demo.log
```

To check your own server:

```sh
sudo cat /var/log/auth.log | ./albularyo -
journalctl -u ssh -o short-iso | ./albularyo -
```

Tagged [releases](https://github.com/saintkurt05/Albularyo/releases) come with prebuilt archives and
SHA256 checksums. The binaries are not signed, so macOS may ask you to confirm the first run.

## Scan in the browser

Drop an `auth.log` on [the page](https://saintkurt05.github.io/Albularyo/) and it is scanned in your
browser and never uploaded. Several files are read as one rotated log.

- The scanner is the same C code as the command line tool, compiled to WebAssembly.
- The page makes zero external requests. It loads no fonts, scripts or trackers from other sites.
- It reads log files that you give it. It does not connect to servers or scan ports.
- It also opens a `report.json` written by the command line tool.

To run it from your own copy, open `web/index.html`, or run `make serve` and visit
<http://localhost:8000>. For large logs, use the command line.

## Accuracy

<!-- BENCHMARK:START -->
| Precision | Recall | F1 |
|---:|---:|---:|
| **98.1%** | **94.5%** | **96.3%** |

157 labeled (file, IP) cases in 8 synthetic logs written for this project: 55 attack, 102 benign.
Caught 52, missed 3, false alarms 1, cleared 101.

<details>
<summary>Results per category</summary>

| Category | Label | Cases | Flagged | Correct |
|---|---|---:|---:|---:|
| `normal_login` | benign | 34 | 0 | 34 |
| `automation` | benign | 1 | 0 | 1 |
| `agent_keys` | benign | 1 | 0 | 1 |
| `typo` | benign | 23 | 0 | 23 |
| `scattered_typos` | benign | 26 | 0 | 26 |
| `banner_scan` | benign | 4 | 0 | 4 |
| `fast_brute_force` | attack | 14 | 14 | 14 |
| `paced_brute_force` | attack | 4 | 4 | 4 |
| `compromise` | attack | 1 | 1 | 1 |
| `threshold_boundary_attack` | attack | 2 | 1 | 1 |
| `window_boundary_attack` | attack | 2 | 1 | 1 |
| `threshold_boundary_benign` | benign | 2 | 0 | 2 |
| `message_repeated_attack` | attack | 1 | 1 | 1 |
| `message_repeated_benign` | benign | 1 | 0 | 1 |
| `ipv6_attack` | attack | 1 | 1 | 1 |
| `ipv6_benign` | benign | 1 | 0 | 1 |
| `username_injection` | attack | 1 | 1 | 1 |
| `injection_victim` | benign | 1 | 0 | 1 |
| `sshd_session_tag` | attack | 1 | 1 | 1 |
| `out_of_order_attack` | attack | 1 | 1 | 1 |
| `out_of_order_benign` | benign | 1 | 0 | 1 |
| `truncated_lines` | attack | 1 | 1 | 1 |
| `mixed_offsets` | attack | 1 | 1 | 1 |
| `low_and_slow` | attack | 5 | 5 | 5 |
| `threshold_evasion` | attack | 2 | 2 | 2 |
| `distributed_spray` | attack | 14 | 13 | 13 |
| `ipv6_rotation` | attack | 4 | 4 | 4 |
| `nat_gateway` | benign | 2 | 0 | 2 |
| `misconfigured_script` | benign | 3 | 1 | 2 |
| `forgetful_user` | benign | 2 | 0 | 2 |

</details>

<details>
<summary>Every miss (3) and false alarm (1)</summary>

| Result | File | IP | Category | What happened |
|---|---|---|---|---|
| missed | `edge_cases.log` | `203.0.113.11` | `threshold_boundary_attack` | 4 guesses then moved on |
| missed | `edge_cases.log` | `203.0.113.14` | `window_boundary_attack` | 5 guesses spanning 61s |
| missed | `hard_cases.log` | `203.0.113.101` | `distributed_spray` | botnet member with 1 try |
| false alarm | `hard_cases.log` | `192.168.1.20` | `misconfigured_script` | backup job retries an expired password every 5s |

</details>
<!-- BENCHMARK:END -->

**What these numbers mean.** The logs are synthetic and were made by this project, so the same people
wrote the test and the detector. One case is one IP address in one file. Labels follow what the actor
was doing, not what the rules can see, and the set includes cases they should get wrong. The score
depends heavily on how many of those are included. It is useful for catching regressions and showing
where the method fails. It is not evidence of real-world performance.

## Example diagnosis

One of the findings in `samples/demo.log`, trimmed:

```text
[2/8] CRITICAL  Aswang from 198.51.100.23
+-- DIAGNOSIS: Aswang ----------------------------------------------------------
|  The night creature that passes for a neighbor by day
|
|  An Aswang does not break the door. It comes in wearing a face you know.
|  Something tried your locks again and again, then walked in under a trusted
|  name. Do not greet it as a neighbor until you have made sure.
|
+-- TECHNICAL BREAKDOWN: Suspected account compromise (MITRE ATT&CK T1078) -----
|  A source that was guessing SSH passwords then logged in with a password. The
|  likely reason is that a guess was right, so the account is now used by
|  someone else. It can also be the real owner after many mistakes, so ask them,
|  but act first.
|
|  Source IP   198.51.100.23
|  Severity    critical
|  Detected by burst rule, 5 failures within 60 seconds
|  Failures    24 in bursts, 24 in total
|  Peak rate   17 within 60 seconds
|  First seen  2026-03-16T04:47:00
|  Last seen   2026-03-16T04:48:24
|  Usernames   backup, root, admin
|  Bursts      2026-03-16T04:47:00 to 2026-03-16T04:48:24, 24 failures
|  First lines samples/demo.log:142
|              samples/demo.log:145
|              samples/demo.log:149
|  Compromise  SUSPECTED: this source then logged in as backup
|
+-- REMEDY: what to do ---------------------------------------------------------
|  1. Lock the account now (usermod -L -e 1 NAME) and end its sessions (loginctl
|     terminate-user NAME, or pkill -KILL -u NAME).
|  2. Block the source addresses at the firewall.
|  ...
```

The folklore names the problem. The values in the technical section come from the log.

## How detection works

1. Read each sshd line and keep failed password logins, failed keyboard-interactive logins, and
   successful logins. Group them by address and sort them by time.
2. **Burst.** Five failures from one address within 60 seconds open a burst. It lasts while each next
   failure follows within 60 seconds.
3. **Slow burn.** Fifteen failures within a day that try at least three usernames are reported too,
   however far apart they are.
4. **IPv6 networks.** Addresses in one /64 are also counted together, because one attacker can use
   all of them.
5. **Spray.** Eight addresses that try each other's usernames within six hours are one campaign, even
   if each made a single guess.
6. **Compromise.** If a password login from the same source follows the guessing within an hour, the
   finding becomes critical: someone probably got in.
7. **Mistakes.** Up to six failures followed by a login of the same user are treated as a person
   mistyping. If they were fast enough to look like a burst, the address is listed as cleared.

Every number can be changed. The exact rules are in
[docs/json-schema.md](docs/json-schema.md#detection-semantics).

## Architecture

```mermaid
flowchart LR
    log["SSH logs<br/>files or stdin"] --> parser["Parser"]
    allow["Trusted networks"] --> ingest
    parser --> ingest["Ingest<br/>group by address"]
    ingest --> detect["Detection<br/>burst, slow, /64, spray"]
    rules["Rules<br/>creature and remedies"] --> detect
    detect --> cli["Text report"]
    detect --> json["JSON report"]
    json --> web["Web viewer"]
    samples["Labeled samples"] --> bench["Benchmark"]
    detect --> bench
    bench --> metrics["Accuracy metrics"]
    metrics --> web
```

The browser scanner runs the same parser and detection as WebAssembly. More detail, including how
hostile log lines are handled, is in [docs/architecture.md](docs/architecture.md).

## Mythology-to-security mapping

| Creature | In the stories | Security meaning | Status |
| --- | --- | --- | --- |
| **Kapre** | A giant who camps in a tree and keeps watch | SSH brute-force login | **Active** |
| **Aswang** | Often lives as an ordinary neighbor by day | Compromised account | **Active** |
| **Mambabarang** | A sorcerer who sends swarms of insects at a victim | Distributed password spraying | **Active** |
| **Tikbalang** | Leads travelers astray | Suspicious redirects | Planned, not detected |
| **Tiyanak** | Takes the form of a crying baby to be picked up | Trojans | Planned, not detected |

**Why the Kapre?** The kapre camps in the tree outside a home, watches, and will not leave, much like
one IP hammering one door. The *aswang* hides among people, so it fits an account that someone else is
now using. The *mambabarang* stays out of sight while many tiny attackers each do a little.

These stories are living culture and vary by region. "Aswang" and "mambabarang" have also been used to
accuse real people, sometimes with deadly results. Here they name patterns of traffic, never a
person. The [bestiary](docs/bestiary.md) has more on each one, with sources. The security mapping is
this project's own analogy.

## Limitations

- **Slow guessing of a single account is missed.** The slow rule needs several usernames, because a
  forgotten password in a cron job also fails forever on one account.
- **A script with an old password still looks like an attack** when it retries quickly. Fix it, or
  leave its address out with `--ignore-cidr`.
- **A changed password on a shared account can look like a spray.** Eight or more customers who still
  use the old one hit the same username from many addresses. Raise `--spray-sources` or allowlist them.
- **A very forgetful person can look like a break-in.** Seven or more wrong tries and then a login is
  reported as an Aswang. Ask the owner of the account first.
- **A lucky guess can look like a typo.** An attacker who gets in within six tries is listed as
  cleared at most, not alerted. Check that list for addresses you do not know.
- **A careful botnet can stay under the limits,** with fewer than eight addresses in six hours or
  with different usernames for every address.
- **A stolen password that works on the first try is invisible.**
- **sshd only.** Other services, web logs and Windows events are not read.
- **No real-time mode and no blocking.** It analyzes logs and exits. Use fail2ban or a similar tool to
  ban addresses.
- **Years are inferred for classic syslog,** from the time the file was last changed. Pass `--year`
  for a log over a year old that was copied or piped.

## Command line

```text
albularyo [options] <logfile|->...

--threshold N          failures that open a burst (default 5)
--window SECONDS       time window for those failures (default 60)
--slow-threshold N     failures that open a slow burn (default 15, 0 = off)
--slow-window SECONDS  time window for the slow burn (default 86400)
--slow-users N         usernames a slow burn must try (default 3)
--spray-sources N      addresses that make a campaign (default 8, 0 = off)
--spray-window SECONDS time window for the campaign (default 21600)
--typo-limit N         failures forgiven before a login (default 6, 0 = off)
--ignore-cidr CIDR     ignore a trusted network (repeatable)
--allowlist PATH       read trusted networks from a file (repeatable)
--year YYYY            year for syslog lines (default: inferred)
--json PATH            write JSON to PATH, or - for standard output only
--fail-on-findings     exit with 1 when something is found
--quiet                no text report
--no-color             plain text
--version, --help
```

Exit codes: `0` analyzed; `1` findings, only with `--fail-on-findings`; `2` usage error; `3` I/O or
memory error. The [CLI reference](docs/cli.md) covers rotated logs, allowlists, tuning, cron,
journalctl and jq.

## Project layout

```text
src/        C11 library and command line tool
samples/    synthetic logs and labels.csv
tests/      unit tests, benchmark and dataset generator
web/        static report viewer and browser scanner
docs/       architecture, bestiary, CLI reference, JSON format, benchmark results
```

## Testing

```sh
make test       # unit tests
make bench      # accuracy on the labeled logs
make check      # both
make sanitize   # tests and samples under AddressSanitizer and UBSan
```

`make dataset` regenerates the sample logs, and `make help` lists every target. Python 3 is needed
only for `make dataset`, `make readme` and `make serve`.

## Contributing

Bug reports, synthetic samples and folklore corrections are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md), and
[adding a creature](docs/bestiary.md#adding-a-creature) if you want to build the next detector.

## License

[MIT](LICENSE)

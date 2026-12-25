# Albularyo

A small C11 command line tool that finds SSH brute-force attacks in an auth log and reports each one
as a diagnosis: a creature from Philippine folklore beside the real technical breakdown.

An *albularyo* is a folk healer, the person you visit to learn what is causing your trouble and what
to do about it. Version 1 diagnoses one thing, the **Kapre**, and publishes how often it gets that
right and wrong.

**[Try the web viewer](https://saintkurt05.github.io/Albularyo/)** with the demo report, no install needed.

- No dependencies beyond a C11 compiler, `make` and a POSIX system (Linux or macOS)
- Text report for people, JSON report for scripts
- Static web viewer that opens from disk
- Labeled test logs and a repeatable accuracy benchmark

## Quick start

```sh
git clone https://github.com/saintkurt05/albularyo.git
cd albularyo
make
./albularyo --year 2026 samples/demo.log
```

To see the same log in the web viewer:

```sh
make demo
open web/index.html        # Linux: xdg-open web/index.html
```

To check your own server:

```sh
sudo cat /var/log/auth.log | ./albularyo -
journalctl -u ssh -o short-iso | ./albularyo -
```

## Example diagnosis

One of the findings in `samples/demo.log`, trimmed:

```text
[2/6] CRITICAL  Kapre from 198.51.100.23
+-- DIAGNOSIS: Kapre -----------------------------------------------------------
|  The cigar-smoking giant in the tree outside your home
|
|  A Kapre has settled in the tree outside your gate, cigar glowing in the dark,
|  watching your door. He is patient and stubborn, and he will keep trying the
|  latch until you make him leave.
|
+-- TECHNICAL BREAKDOWN: SSH brute-force login (MITRE ATT&CK T1110) ------------
|  One IP address failed to log in over SSH many times in a short period. This
|  is the usual pattern of an automated tool guessing passwords, either many
|  passwords against one account or a list of common usernames. A single weak or
|  reused password is enough for it to get in.
|
|  Source IP   198.51.100.23
|  Severity    critical
|  Failures    24 in bursts, 24 in total
|  Peak rate   17 within 60 seconds
|  First seen  2026-03-16T04:47:00
|  Last seen   2026-03-16T04:48:24
|  Usernames   backup, root, admin
|  Bursts      2026-03-16T04:47:00 to 2026-03-16T04:48:24, 24 failures
|  Compromise  SUSPECTED: this IP then logged in as backup
|
+-- REMEDY: what to do ---------------------------------------------------------
|  1. Block the source IP now, and let fail2ban or sshguard ban repeat offenders
|     automatically.
|  ...
```

The folklore names the problem. The values in the technical section come from the log.

## How detection works

1. Read each sshd line and keep failed password logins, failed keyboard-interactive logins, and
   successful logins.
2. Group them by IP address and sort them by time.
3. Slide a 60 second window over the failures. Five failures inside it open a burst.
4. Keep the burst going while each next failure arrives within 60 seconds of the last.
5. Raise the severity with the number of failures. If the same IP then logs in successfully within an
   hour, mark it critical as a suspected compromise.

Both numbers can be changed with `--threshold` and `--window`. The full rules are in
[docs/json-schema.md](docs/json-schema.md).

## Architecture

```mermaid
flowchart LR
    log["SSH log<br/>file or stdin"] --> parser["Parser"]
    parser --> analyzer["Analyzer<br/>sliding window per IP"]
    rules["Rules<br/>creature and remedies"] --> analyzer
    analyzer --> cli["Text report"]
    analyzer --> json["JSON report"]
    json --> web["Web viewer"]
    samples["Labeled samples"] --> bench["Benchmark"]
    analyzer --> bench
    bench --> metrics["Accuracy metrics"]
    metrics --> web
```

More detail, including how hostile log lines are handled, is in
[docs/architecture.md](docs/architecture.md).

## Mythology-to-security mapping

| Creature | In the stories | Security meaning | Status |
| --- | --- | --- | --- |
| **Kapre** | A giant who camps in a tree and keeps watch | SSH brute-force login | **Active** |
| **Tikbalang** | Leads travelers astray | Suspicious redirects | Planned, not detected in v1 |
| **Tiyanak** | Takes the form of a crying baby to be picked up | Trojans | Planned, not detected in v1 |
| **Aswang** | Often lives as an ordinary neighbor by day | Compromised accounts | Planned, not detected in v1 |

**Why the Kapre?** The kapre camps in the tree outside a home, watches, and will not leave, much like
one IP hammering one door. A *duwende* usually acts when disturbed, but brute force is unprovoked. An
*aswang* hides among people, so it fits a compromised account better.

These stories are living culture and vary by region. The [bestiary](docs/bestiary.md) has more on
each one. The security mapping is this project's own analogy.

## Accuracy

<!-- BENCHMARK:START -->
Rule: 5 failures in 60 seconds. 157 labeled (file, IP) cases in 8 synthetic logs: 55 attack, 102 benign.

| Caught (TP) | Missed (FN) | False alarms (FP) | Cleared (TN) | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|---:|
| 26 | 29 | 4 | 98 | 86.7% | 47.3% | 61.2% |

| Category | Label | Cases | Flagged | Correct |
|---|---|---:|---:|---:|
| `fast_brute_force` | attack | 14 | 14 | 14 |
| `paced_brute_force` | attack | 4 | 2 | 2 |
| `compromise` | attack | 1 | 1 | 1 |
| `threshold_boundary_attack` | attack | 2 | 1 | 1 |
| `window_boundary_attack` | attack | 2 | 1 | 1 |
| `message_repeated_attack` | attack | 1 | 1 | 1 |
| `ipv6_attack` | attack | 1 | 1 | 1 |
| `username_injection` | attack | 1 | 1 | 1 |
| `sshd_session_tag` | attack | 1 | 1 | 1 |
| `out_of_order_attack` | attack | 1 | 1 | 1 |
| `truncated_lines` | attack | 1 | 1 | 1 |
| `mixed_offsets` | attack | 1 | 1 | 1 |
| `low_and_slow` | attack | 5 | 0 | 0 |
| `threshold_evasion` | attack | 2 | 0 | 0 |
| `distributed_spray` | attack | 14 | 0 | 0 |
| `ipv6_rotation` | attack | 4 | 0 | 0 |
| `normal_login` | benign | 34 | 0 | 34 |
| `automation` | benign | 1 | 0 | 1 |
| `agent_keys` | benign | 1 | 0 | 1 |
| `typo` | benign | 23 | 0 | 23 |
| `scattered_typos` | benign | 26 | 0 | 26 |
| `banner_scan` | benign | 4 | 0 | 4 |
| `threshold_boundary_benign` | benign | 2 | 1 | 1 |
| `message_repeated_benign` | benign | 1 | 0 | 1 |
| `ipv6_benign` | benign | 1 | 0 | 1 |
| `injection_victim` | benign | 1 | 0 | 1 |
| `out_of_order_benign` | benign | 1 | 0 | 1 |
| `nat_gateway` | benign | 2 | 1 | 1 |
| `misconfigured_script` | benign | 3 | 1 | 2 |
| `forgetful_user` | benign | 2 | 1 | 1 |

<details>
<summary>Every miss (29) and false alarm (4)</summary>

| Result | File | IP | Category | What happened |
|---|---|---|---|---|
| missed | `bruteforce_mixed.log` | `192.0.2.9` | `paced_brute_force` | 40 guesses about 20s apart |
| missed | `bruteforce_mixed.log` | `192.0.2.101` | `paced_brute_force` | 40 guesses about 30s apart |
| missed | `edge_cases.log` | `203.0.113.11` | `threshold_boundary_attack` | 4 guesses then moved on |
| missed | `edge_cases.log` | `203.0.113.14` | `window_boundary_attack` | 5 guesses spanning 61s |
| missed | `hard_cases.log` | `203.0.113.19` | `low_and_slow` | 60 guesses about 90s apart |
| missed | `hard_cases.log` | `203.0.113.83` | `low_and_slow` | 50 guesses about 120s apart |
| missed | `hard_cases.log` | `198.51.100.42` | `low_and_slow` | 40 guesses about 180s apart |
| missed | `hard_cases.log` | `192.0.2.17` | `low_and_slow` | 40 guesses about 240s apart |
| missed | `hard_cases.log` | `192.0.2.230` | `low_and_slow` | 70 guesses about 300s apart |
| missed | `hard_cases.log` | `198.51.100.119` | `threshold_evasion` | 6 rounds of 4 guesses with a long pause between |
| missed | `hard_cases.log` | `203.0.113.173` | `threshold_evasion` | 6 rounds of 4 guesses with a long pause between |
| missed | `hard_cases.log` | `192.0.2.168` | `distributed_spray` | botnet member with 2 tries |
| missed | `hard_cases.log` | `198.51.100.192` | `distributed_spray` | botnet member with 4 tries |
| missed | `hard_cases.log` | `203.0.113.97` | `distributed_spray` | botnet member with 1 try |
| missed | `hard_cases.log` | `192.0.2.68` | `distributed_spray` | botnet member with 3 tries |
| missed | `hard_cases.log` | `198.51.100.47` | `distributed_spray` | botnet member with 2 tries |
| missed | `hard_cases.log` | `203.0.113.152` | `distributed_spray` | botnet member with 4 tries |
| missed | `hard_cases.log` | `192.0.2.209` | `distributed_spray` | botnet member with 2 tries |
| missed | `hard_cases.log` | `198.51.100.105` | `distributed_spray` | botnet member with 4 tries |
| missed | `hard_cases.log` | `203.0.113.219` | `distributed_spray` | botnet member with 3 tries |
| missed | `hard_cases.log` | `192.0.2.69` | `distributed_spray` | botnet member with 2 tries |
| missed | `hard_cases.log` | `198.51.100.120` | `distributed_spray` | botnet member with 3 tries |
| missed | `hard_cases.log` | `203.0.113.101` | `distributed_spray` | botnet member with 1 try |
| missed | `hard_cases.log` | `192.0.2.134` | `distributed_spray` | botnet member with 4 tries |
| missed | `hard_cases.log` | `198.51.100.216` | `distributed_spray` | botnet member with 3 tries |
| missed | `hard_cases.log` | `2001:db8:bad:1::1` | `ipv6_rotation` | 3 tries before hopping to the next address |
| missed | `hard_cases.log` | `2001:db8:bad:1::2` | `ipv6_rotation` | 3 tries before hopping to the next address |
| missed | `hard_cases.log` | `2001:db8:bad:1::3` | `ipv6_rotation` | 3 tries before hopping to the next address |
| missed | `hard_cases.log` | `2001:db8:bad:1::4` | `ipv6_rotation` | 3 tries before hopping to the next address |
| false alarm | `edge_cases.log` | `10.8.0.22` | `threshold_boundary_benign` | caps lock: 5 quick typos then success |
| false alarm | `hard_cases.log` | `192.168.50.1` | `nat_gateway` | 4 employees behind one NAT after a password change |
| false alarm | `hard_cases.log` | `192.168.1.20` | `misconfigured_script` | backup job retries an expired password every 5s |
| false alarm | `hard_cases.log` | `10.8.0.61` | `forgetful_user` | 6 hurried tries then success |

</details>
<!-- BENCHMARK:END -->

**What these numbers mean.** The logs are synthetic and were made by this project, so the same people
wrote the test and the detector. One case is one IP address in one file. Labels follow what the actor
was doing, not what a threshold rule can see. The set therefore includes cases this rule should get
wrong, such as slow attacks, password spraying and an office behind one address. The score depends
heavily on how many of those cases are included. It is useful for catching regressions and showing
where the method fails. It is not evidence of real-world performance.

## Limitations

- **Low-and-slow attacks are missed.** With the defaults, an attacker who waits more than 15 seconds
  between guesses never opens a burst.
- **Distributed attacks are missed.** Each IP is counted alone, so password spraying from many
  addresses can go unseen.
- **Shared addresses can cause false alarms.** Several people behind one NAT or VPN, or a script with
  an old password, can look like one attacker.
- **sshd only.** Other services, web logs and Windows events are not read.
- **No real-time mode and no blocking.** It analyzes a log and exits. Use fail2ban or a similar tool
  to ban addresses.
- **Classic syslog has no year.** The current year is assumed unless you pass `--year`. A log that
  runs from December into January is not split correctly.

## Web viewer

Use the [hosted viewer](https://saintkurt05.github.io/Albularyo/), open `web/index.html` directly, or run `make serve` and visit <http://localhost:8000>. It starts with
the demo report. To view your own:

```sh
./albularyo --json report.json /path/to/auth.log
```

Then drag `report.json` onto the page. The page reads it in your browser and never uploads it. It does load its fonts from Google Fonts, so Google receives an ordinary font request.

## Command line

```text
albularyo [options] <logfile|->

--threshold N       failures that open a burst (default 5)
--window SECONDS    time window for those failures (default 60)
--year YYYY         year for syslog lines (default: current year)
--json PATH         write JSON to PATH, or - for standard output only
--quiet             no text report
--no-color          plain text
--version, --help
```

Exit codes: `0` analyzed, with or without findings; `2` usage error; `3` I/O or memory error. The
[CLI reference](docs/cli.md) covers tuning, journalctl and jq.

## Project layout

```text
src/        C11 library and command line tool
samples/    synthetic logs and labels.csv
tests/      unit tests, benchmark and dataset generator
web/        static report viewer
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

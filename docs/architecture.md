# Architecture

Albularyo is a single-pass, offline analyzer. It reads one log, builds one report in memory, and
writes that report as text, as JSON, or both. The web viewer is separate and only reads JSON.

## Data flow

```mermaid
flowchart LR
    log["auth.log or stdin"] --> parser["parser.c<br/>line to event"]
    parser --> analyzer["analyzer.c<br/>sliding window per IP"]
    rules["rules.c<br/>creature and mitigations"] --> analyzer
    analyzer --> report[("alb_report")]
    report --> text["report_text.c<br/>terminal"]
    report --> json["report_json.c<br/>report.json"]
    json --> web["web/<br/>static viewer"]
```

## Modules

| File | Responsibility |
| --- | --- |
| `src/albularyo.h` | Public API, limits and defaults |
| `src/parser.c` | Turns one line into a failed or accepted login event, or nothing |
| `src/analyzer.c` | Reads the stream, groups events by IP, finds bursts, builds findings |
| `src/rules.c` | Maps an attack to its creature, explanation, MITRE ID and mitigations |
| `src/report_text.c` | Terminal report |
| `src/report_json.c` | JSON report and string escaping |
| `src/support.c`, `src/internal.h` | UTF-8, growable arrays, arena and hash map helpers |
| `src/main.c` | Command line options and exit codes |
| `web/` | Static HTML, CSS and JavaScript viewer |

The folklore lives in `rules.c` as data. The detector does not depend on it, so the wording can
change without touching detection.

## Algorithm

1. Parse each line. Keep failed and accepted logins with time, IP, username and repeat count.
2. Group events by IP and sort each group by time, so out-of-order lines are safe.
3. Slide a window over the failures of one IP. Each new failure adds its weight at the right edge,
   and failures older than `window` seconds leave at the left edge.
4. When the weight inside the window reaches `threshold`, a burst opens. It starts at the first
   failure of that window.
5. The burst continues while each next failure is at most `window` seconds after the previous one.
6. Look for a successful login from the same IP between the moment the burst opened and one hour
   after it ended. If there is one, mark a suspected compromise.
7. Set the severity, then sort findings worst first.

**Weighted repeats.** syslog may collapse identical lines into
`message repeated 5 times: [ Failed password ... ]`. That line is one event with weight 5, so it can
open a burst by itself.

The exact semantics, including severity levels, are in [json-schema.md](json-schema.md).

### Complexity

For `n` parsed login events, the window scan is linear, because each failure enters and leaves the
window at most once. A log already in time order skips sorting. Otherwise sorting dominates, typically
at `O(n log n)`. Memory grows with the number of login events, not with the size of the file: other
lines are dropped after parsing. An excerpt of every failed login is kept until the report is built,
since the evidence lines are only known after sorting.

## Security considerations

A log analyzer reads text that attackers write. Anyone who can reach port 22 can choose a username,
and sshd copies it into the log.

- **Address spoofing.** A username can contain spaces and a fake ` from 192.0.2.1 port 22`. Reading
  the first match would let an attacker frame another host or hide their own. The parser takes the
  address from the last ` from <IP> port <N>` on the line, which sshd itself writes.
- **Terminal escapes.** Control characters in usernames or evidence could recolor, clear or rewrite
  the terminal. The text report neutralizes them before printing.
- **JSON injection.** Every string goes through one writer that escapes quotes, backslashes and
  control characters. Invalid UTF-8 becomes U+FFFD, so the output is always valid JSON.
- **HTML injection.** The viewer inserts report values with `textContent`, never as HTML. A Content
  Security Policy is a second layer that restricts what the page can load and run.
- **Memory safety.** Copies into fixed-size fields are bounded, and long usernames and evidence are
  truncated. `make sanitize` builds and runs the tests with sanitizers.
- **Privacy.** Reports contain IP addresses and usernames. Treat `report.json` like the log it came
  from.

## Benchmark

The benchmark runs the analyzer over the labeled logs in `samples/`, compares flagged IPs with
`samples/labels.csv`, and counts each (file, IP) pair as caught, missed, false alarm or correctly
ignored. Results go to `docs/benchmark.md` and to the metrics JSON used by the viewer.

# Architecture

Albularyo is an offline analyzer. It reads one or more logs, builds one report in memory, and writes
that report as text, as JSON, or both. The web viewer is separate and only reads JSON. Its scanner is
the same C library compiled to WebAssembly.

## Data flow

```mermaid
flowchart LR
    log["auth.log files<br/>or stdin"] --> parser["parser.c<br/>line to event"]
    parser --> ingest["ingest.c<br/>group by address"]
    cidr["cidr.c<br/>trusted networks"] --> ingest
    ingest --> detect["detect.c<br/>burst, slow, /64, spray"]
    rules["rules.c<br/>creature and mitigations"] --> detect
    detect --> report[("alb_report")]
    report --> text["report_text.c<br/>terminal"]
    report --> json["report_json.c<br/>report.json"]
    json --> web["web/<br/>static viewer"]
```

## Modules

| File | Responsibility |
| --- | --- |
| `src/albularyo.h` | Public API, limits and defaults |
| `src/analyzer.c` | The analysis API: opens the logs, runs ingest and detection, frees the report |
| `src/parser.c` | Turns one line into a failed or accepted login event, or nothing |
| `src/cidr.c` | Parses networks and allowlist files, and matches addresses against them |
| `src/ingest.c` | Reads a stream, drops trusted addresses, groups events by address |
| `src/detect.c`, `src/detect.h` | Runs the rules in order: typos, IPv6 networks, single addresses, sprays |
| `src/detect_spans.c` | Sliding windows over failures in time order |
| `src/detect_spray.c` | Finds campaigns that share usernames across many addresses |
| `src/detect_finding.c` | Describes what a rule found: sources, usernames, evidence, compromise |
| `src/rules.c` | Maps an attack to its creature, explanation, MITRE ID and mitigations |
| `src/report_text.c` | Terminal report |
| `src/report_json.c` | JSON report and string escaping |
| `src/support.c`, `src/internal.h` | UTF-8, growable arrays, arena and hash map helpers |
| `src/main.c` | Command line options and exit codes |
| `wasm/scan.js` | Runs the compiled tool in the page; `make wasm` builds it into `web/js/engine.js` |
| `web/` | Static HTML, CSS and JavaScript viewer |

The folklore lives in `rules.c` as data. The wording can change without touching detection.

## Algorithm

1. Read every log line by line. Keep failed and accepted logins with time, address, username and
   repeat count. Count and drop the ones from trusted networks.
2. Sort the events of each address by time, so out-of-order lines and files are safe.
3. Mark failures that look like a person mistyping: a short run on one username that ends in a
   password login for it.
4. Look at each IPv6 /64 as a whole, with the same rules as in steps 5 and 6. A network where two or
   more addresses took part gets one finding in place of theirs.
5. Slide a window over the failures of each remaining address. When `threshold` of them fit in
   `window` seconds a burst opens, and it lasts while each next failure follows closely enough.
   Bursts made only of mistyping are dropped.
6. For an address without a burst, do the same with the slow limits, over failures that are not
   mistyping, and require several usernames.
7. Merge the failures of every address still unexplained, in time order, and slide the spray window
   over them. Count the addresses that share a username with another address in the window.
8. For each finding, look for a password login that followed the guessing. If there is one, the
   finding becomes a compromise.
9. Set the severity, then sort findings worst first.

**Weighted repeats.** syslog may collapse identical lines into
`message repeated 5 times: [ Failed password ... ]`. That line is one event with weight 5, so it can
open a burst by itself.

**Years.** Classic syslog lines have none. `ingest.c` gives each line the latest year that does not
place it after the file was last changed. This needs no memory of earlier lines, so it works on
shuffled and rotated logs.

The exact semantics are in [json-schema.md](json-schema.md#detection-semantics).

### Complexity

For `n` parsed login events, every window scan is linear, because each failure enters and leaves the
window at most once. The spray rule keeps running counts per username, per address and per pair of
them, so each step costs constant time however many addresses share a name. A log already in time
order skips sorting its addresses; the merges for networks and sprays still sort, so the total is
typically `O(n log n)`. Allowlist matching is a binary search per
event.

Memory grows with the number of login events, not with the size of the logs: other lines are dropped
after parsing. An excerpt of every failed login is kept until the report is built, since the evidence
lines are only known after sorting.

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
- **The browser scanner.** Logs dropped on the page are analyzed in WebAssembly memory inside the
  page. Nothing is uploaded, and the page makes no request to any other site.
- **Slow input.** Attackers choose the usernames and the number of addresses. Hash maps are seeded and
  every window scan is linear, so a crafted log should not stall the analysis.
- **Trusted networks.** The allowlist is read only from the command line and the files named there,
  never from a log. A malformed entry stops the run instead of being skipped, because a skipped entry
  would change results silently.
- **Cleared addresses.** Everything the typo rule clears after reaching the burst limit is listed in
  the report, so an attacker who guesses quickly and gets in is at least visible there.
- **Overwriting.** `--json` refuses to write over an input log or an allowlist.
- **Memory safety.** Copies into fixed-size fields are bounded, and long usernames and evidence are
  truncated. `make sanitize` builds and runs the tests with sanitizers.
- **Privacy.** Reports contain IP addresses and usernames. Treat `report.json` like the log it came
  from.

## Benchmark

The benchmark runs the analyzer over the labeled logs in `samples/`, compares the `sources` of every
finding with `samples/labels.csv`, and counts each (file, IP) pair as caught, missed, false alarm or
correctly ignored. Results go to `docs/benchmark.md` and to the metrics JSON used by the viewer.
`make readme` copies them into the README. The logs are synthetic and were written for this project,
so the result shows regressions and known weak spots, not real-world accuracy.

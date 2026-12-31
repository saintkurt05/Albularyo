# Report and metrics formats

## Detection semantics

- **Counted as a failure:** sshd `Failed password for [invalid user] U from IP port N` and
  `Failed keyboard-interactive/pam for ...`. `message repeated N times: [ ... ]` counts N times.
- **Not counted:** `Failed publickey` (SSH agents offer several keys during a normal login), and the
  companion `Invalid user U from IP` / `pam_unix ... authentication failure` lines, which would count
  the same attempt twice.
- Usernames are attacker-controlled and may contain spaces or a fake ` from 1.2.3.4 port 22`. The
  address is therefore taken from the **last** ` from <IP> port <N>` on the line.
- `::ffff:a.b.c.d` is the IPv4 address `a.b.c.d` and is counted as one.
- Events are sorted by time per address before detection, so out-of-order lines and files are safe.
- **Ignored networks:** a login event from an address on the allowlist only adds to `ignored_logins`.
  It is in no other count and no rule sees it.

### Rules

An address explained by one rule is not reported again by another, so one attack is one finding.

1. **Forgiven failures.** For one address and one username, take a run of consecutive failures that
   ends with a successful password login. The run is forgiven when it has at most `typo_limit`
   failures and the login came within `window` seconds of the last one. Several people behind one
   address are judged separately, by username.
2. **Burst.** A burst opens when `threshold` failures from one address fall within `window` seconds
   (inclusive: last - first <= window). It starts at the first failure of that window and continues
   while each next failure is at most `window` seconds after the previous one. A burst is dropped
   when every failure in it is forgiven. An address left with no finding for that reason is listed in
   `cleared_as_typos`.
3. **Slow burn.** Only for an address without a burst, and only over failures that were not forgiven.
   It opens when `slow_threshold` failures that name at least `slow_users` different usernames fall
   within `slow_window` seconds, and continues while each next failure is at most `slow_window`
   seconds after the previous one.
4. **IPv6 /64 network.** One subscriber usually controls a whole /64, so changing the last half of
   the address costs an attacker nothing. The burst and slow rules also run over the unforgiven
   failures of each /64 together. If two or more addresses share a burst or span, the network gets
   one finding, which replaces the findings of those addresses.
5. **Spray.** Over addresses that still have no finding, and failures that were not forgiven. A
   failure counts only if another such address tries the same username within `spray_window` seconds.
   A campaign opens when `spray_sources` different addresses have a counted failure in one window,
   and continues while that stays true. If a later window opens one that still reaches back into the
   campaign, it is the same campaign. It is one finding, however many addresses take part.
6. **Compromise.** A successful password login from a source of the finding, between the moment its
   burst or span opened and one hour after it ended, turns the finding into `compromised_account`.
   Public key logins do not count, because guessing passwords cannot produce one. A spray campaign
   stays one finding, and an address that got in after its first counted failure gets a second
   finding of its own, unless its login only ended a run of forgiven failures.

### Severity

`medium` by default, `high` at 4 times the limit, `critical` at 10 times. The limit is `threshold`
failures for a burst, `slow_threshold` failures for a slow burn and `spray_sources` addresses for a
spray. A network finding is at least as severe as its worst address would be alone. A compromise is
always `critical`.

### Time

Classic syslog stamps have no year or zone. Without `--year`, each line gets the latest year that
does not place it in the future, as described in [cli.md](cli.md#years-in-classic-syslog). The time
is reported as written. ISO 8601 stamps with an offset are converted to UTC.

### What these rules miss

- **Slow guessing of a single account.** The slow rule needs `slow_users` different usernames. A
  stale password in a cron job fails forever on one account, and from the log alone a patient attacker
  on one account looks the same.
- **A script with an old password** that retries quickly still looks like an attack and is reported.
- **A guess that succeeds within the typo limit.** Few failures and then a login is what a person
  mistyping looks like. If the failures reached the burst threshold, the address is listed in
  `cleared_as_typos`, but nothing is alerted. Read that list, and check any address you do not know.
- **A spray where every address tries different usernames,** or one with fewer than `spray_sources`
  addresses in the window.
- **A stolen password** that works on the first try.

## `report.json` (schema_version 2)

This is one finding from `samples/demo.log`, with the long texts and the other findings left out:

```json
{
  "schema_version": 2, "tool": "albularyo", "version": "2.0.0", "files": ["samples/demo.log"],
  "config": {
    "threshold": 5, "window_seconds": 60, "slow_threshold": 15, "slow_window_seconds": 86400,
    "slow_users": 3, "spray_sources": 8, "spray_window_seconds": 21600, "typo_limit": 6
  },
  "summary": {
    "lines_total": 921, "failed_logins": 222, "accepted_logins": 16, "unique_ips": 30,
    "findings": 8, "severity": {"medium": 4, "high": 2, "critical": 2}, "ignored_logins": 0,
    "cleared_as_typos": []
  },
  "findings": [
    {
      "id": "compromised_account:198.51.100.23",
      "diagnosis": {"creature": "Aswang", "epithet": "...", "warning": "..."},
      "technical": {
        "attack": "compromised_account", "attack_name": "Suspected account compromise",
        "mitre_id": "T1078", "detection": "burst", "scope": "address", "explanation": "...",
        "source_ip": "198.51.100.23", "source_prefix": null,
        "sources": [{"ip": "198.51.100.23", "failures": 24}], "severity": "critical",
        "failure_count": 24, "total_failures": 24, "peak_in_window": 17, "threshold": 5,
        "window_seconds": 60, "first_seen": "2026-03-16T04:47:00",
        "last_seen": "2026-03-16T04:48:24", "duration_seconds": 84,
        "usernames": ["backup", "root", "admin"], "compromise_suspected": true,
        "compromised_user": "backup", "mitigations": ["..."]
      },
      "bursts": [{"start": "2026-03-16T04:47:00", "end": "2026-03-16T04:48:24", "failures": 24}],
      "evidence": [
        {"file": "samples/demo.log", "line": 142, "text": "Mar 16 04:47:00 web1 sshd[8029]: Failed password for backup from 198.51.100.23 port 36882 ssh2"}
      ]
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `files` | The logs read, in the order given. `-` is standard input |
| `summary.unique_ips` | Addresses with at least one counted login event |
| `summary.ignored_logins` | Login events from allowlisted networks |
| `summary.cleared_as_typos` | Addresses that reached the burst limit but were judged to be people mistyping |
| `id` | `<rule>:<address or network>`, or `password_spray:<first_seen>` for a campaign |
| `attack` | `brute_force`, `compromised_account` or `password_spray` |
| `detection` | The rule that fired: `burst`, `slow_burn` or `spray` |
| `scope` | What the finding is about: `address`, `prefix` or `distributed` |
| `source_ip` | The address, or `null` unless `scope` is `address` |
| `source_prefix` | The /64 network, or `null` unless `scope` is `prefix` |
| `sources` | Every address involved, with its failures inside the finding, most failures first |
| `failure_count` | Failures inside the bursts or spans |
| `total_failures` | Every failure from the sources, inside or outside them |
| `peak_in_window` | Most failures in any one window |
| `threshold`, `window_seconds` | The limits of the rule that fired. For a spray, `threshold` counts addresses |
| `bursts` | The bursts or spans, in time order |
| `evidence` | The first lines of the finding. `line` counts from 1 within `file` |

`compromised_user` is `null` when no compromise is suspected, and `compromise_suspected` is `true`
exactly when `attack` is `compromised_account`. Findings are ordered worst first. All strings are
valid UTF-8; invalid bytes in the log become U+FFFD.

### Changes from schema_version 1

- `source` is now `files`, a list.
- `config` holds the limits of every rule, not only `threshold` and `window_seconds`.
- `summary` gained `ignored_logins` and `cleared_as_typos`.
- `technical` gained `detection`, `scope`, `source_prefix`, `sources` and `threshold`.
- `source_ip` can be `null`. Code that reads it should check `scope` first, or read `sources`.
- `attack` can be `compromised_account` or `password_spray`. In version 1 a burst followed by a login
  was a `brute_force` finding with `compromise_suspected` set.
- `evidence` entries gained `file`.

## `metrics.json` (schema_version 2, from the benchmark)

One labeled case is one (file, IP) pair. Positive means "this IP was attacking". An IP is flagged
when it is among the `sources` of any finding.

```json
{
  "schema_version": 2, "threshold": 5, "window_seconds": 60,
  "config": { "threshold": 5, "window_seconds": 60, "slow_threshold": 15, "...": 0 },
  "files": 7, "cases": 100,
  "tp": 0, "fn": 0, "fp": 0, "tn": 0,
  "precision": 0.0, "recall": 0.0, "f1": 0.0,
  "categories": [ { "category": "low_and_slow", "label": "attack", "cases": 3, "flagged": 0, "correct": 0 } ],
  "errors": [ { "file": "slow.log", "ip": "203.0.113.9", "kind": "missed", "category": "low_and_slow", "note": "..." } ]
}
```

`config` has the same keys as `config` in the report. The figures above are placeholders. `kind` is
`missed` or `false_alarm`. A ratio with a zero denominator is `null`.

## `samples/labels.csv`

`file,ip,label,category,failures,note` - `label` is `attack` or `benign`; `note` has no commas.

## `web/data/demo.js`

Generated by `make demo` so the UI works from `file://` without a server:
`window.ALBULARYO_DEMO = { "report": <report.json>, "metrics": <metrics.json> };`

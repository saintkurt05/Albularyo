157 labeled (file, IP) cases in 8 synthetic logs: 55 attack, 102 benign.

- Burst: 5 failures in 60 seconds from one address or IPv6 /64
- Slow: 15 failures in 86400 seconds that name at least 3 usernames
- Spray: 8 addresses in 21600 seconds that try the same usernames
- Forgiven: up to 6 failures that end in a login by the same user within 60 seconds

| Caught (TP) | Missed (FN) | False alarms (FP) | Cleared (TN) | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|---:|
| 52 | 3 | 1 | 101 | 98.1% | 94.5% | 96.3% |

| Category | Label | Cases | Flagged | Correct |
|---|---|---:|---:|---:|
| `fast_brute_force` | attack | 14 | 14 | 14 |
| `paced_brute_force` | attack | 4 | 4 | 4 |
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
| `low_and_slow` | attack | 5 | 5 | 5 |
| `threshold_evasion` | attack | 2 | 2 | 2 |
| `distributed_spray` | attack | 14 | 13 | 13 |
| `ipv6_rotation` | attack | 4 | 4 | 4 |
| `normal_login` | benign | 34 | 0 | 34 |
| `automation` | benign | 1 | 0 | 1 |
| `agent_keys` | benign | 1 | 0 | 1 |
| `typo` | benign | 23 | 0 | 23 |
| `scattered_typos` | benign | 26 | 0 | 26 |
| `banner_scan` | benign | 4 | 0 | 4 |
| `threshold_boundary_benign` | benign | 2 | 0 | 2 |
| `message_repeated_benign` | benign | 1 | 0 | 1 |
| `ipv6_benign` | benign | 1 | 0 | 1 |
| `injection_victim` | benign | 1 | 0 | 1 |
| `out_of_order_benign` | benign | 1 | 0 | 1 |
| `nat_gateway` | benign | 2 | 0 | 2 |
| `misconfigured_script` | benign | 3 | 1 | 2 |
| `forgetful_user` | benign | 2 | 0 | 2 |

<details>
<summary>Every miss (3) and false alarm (1)</summary>

| Result | File | IP | Category | What happened |
|---|---|---|---|---|
| missed | `edge_cases.log` | `203.0.113.11` | `threshold_boundary_attack` | 4 guesses then moved on |
| missed | `edge_cases.log` | `203.0.113.14` | `window_boundary_attack` | 5 guesses spanning 61s |
| missed | `hard_cases.log` | `203.0.113.101` | `distributed_spray` | botnet member with 1 try |
| false alarm | `hard_cases.log` | `192.168.1.20` | `misconfigured_script` | backup job retries an expired password every 5s |

</details>

<details>
<summary>What other limits would have done</summary>

Windows are in seconds. For information: the defaults were set before these tables existed
and are not chosen from them.

Burst rule

| Threshold | Window | TP | FN | FP | TN | Precision | Recall |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 3 | 60 | 54 | 1 | 4 | 98 | 93.1% | 98.2% |
| 4 | 60 | 54 | 1 | 1 | 101 | 98.2% | 98.2% |
| 5 | 60 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 8 | 60 | 48 | 7 | 1 | 101 | 98.0% | 87.3% |
| 10 | 60 | 45 | 10 | 1 | 101 | 97.8% | 81.8% |
| 5 | 30 | 48 | 7 | 2 | 100 | 96.0% | 87.3% |
| 5 | 120 | 53 | 2 | 1 | 101 | 98.1% | 96.4% |
| 5 | 300 | 53 | 2 | 1 | 101 | 98.1% | 96.4% |
| 5 | 600 | 53 | 2 | 1 | 101 | 98.1% | 96.4% |
| 5 | 1800 | 53 | 2 | 2 | 100 | 96.4% | 96.4% |
| 10 | 1800 | 45 | 10 | 1 | 101 | 97.8% | 81.8% |

Slow rule: failures

| Failures | Window | TP | FN | FP | TN | Precision | Recall |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 86400 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 15 | 86400 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 20 | 86400 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 30 | 86400 | 50 | 5 | 1 | 101 | 98.0% | 90.9% |
| 15 | 3600 | 51 | 4 | 1 | 101 | 98.1% | 92.7% |
| 15 | 21600 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |

Slow rule: usernames

| Failures | Usernames | TP | FN | FP | TN | Precision | Recall |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 15 | 1 | 52 | 3 | 3 | 99 | 94.5% | 94.5% |
| 15 | 2 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 15 | 3 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 15 | 5 | 50 | 5 | 1 | 101 | 98.0% | 90.9% |
| 15 | 8 | 50 | 5 | 1 | 101 | 98.0% | 90.9% |

Spray rule

| Sources | Window | TP | FN | FP | TN | Precision | Recall |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 3 | 21600 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 5 | 21600 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 8 | 21600 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 12 | 21600 | 52 | 3 | 1 | 101 | 98.1% | 94.5% |
| 20 | 21600 | 39 | 16 | 1 | 101 | 97.5% | 70.9% |
| 8 | 3600 | 51 | 4 | 1 | 101 | 98.1% | 92.7% |
| 8 | 86400 | 52 | 3 | 2 | 100 | 96.3% | 94.5% |

</details>

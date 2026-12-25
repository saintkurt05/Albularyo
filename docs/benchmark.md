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

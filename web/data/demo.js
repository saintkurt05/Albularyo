window.ALBULARYO_DEMO = { "report": {
  "schema_version": 1,
  "tool": "albularyo",
  "version": "1.0.0",
  "source": "samples/demo.log",
  "config": { "threshold": 5, "window_seconds": 60 },
  "summary": {
    "lines_total": 834,
    "failed_logins": 193,
    "accepted_logins": 16,
    "unique_ips": 18,
    "findings": 6,
    "severity": { "medium": 2, "high": 2, "critical": 2 }
  },
  "findings": [
    {
      "id": "brute_force:203.0.113.77",
      "diagnosis": {
        "creature": "Kapre",
        "epithet": "The cigar-smoking giant in the tree outside your home",
        "warning": "A Kapre has settled in the tree outside your gate, cigar glowing in the dark, watching your door. He is patient and stubborn, and he will keep trying the latch until you make him leave."
      },
      "technical": {
        "attack": "brute_force",
        "attack_name": "SSH brute-force login",
        "mitre_id": "T1110",
        "explanation": "One IP address failed to log in over SSH many times in a short period. This is the usual pattern of an automated tool guessing passwords, either many passwords against one account or a list of common usernames. A single weak or reused password is enough for it to get in.",
        "source_ip": "203.0.113.77",
        "severity": "critical",
        "failure_count": 76,
        "total_failures": 76,
        "peak_in_window": 22,
        "window_seconds": 60,
        "first_seen": "2026-03-16T02:11:00",
        "last_seen": "2026-03-16T22:07:04",
        "duration_seconds": 71764,
        "usernames": ["root", "admin", "test", "oracle", "postgres", "user", "ubuntu", "git", "ftpuser", "guest", "pi", "mysql", "jenkins", "support", "nagios"],
        "compromise_suspected": false,
        "compromised_user": null,
        "mitigations": [
          "Block the source IP now, and let fail2ban or sshguard ban repeat offenders automatically.",
          "Turn off password logins (PasswordAuthentication no and KbdInteractiveAuthentication no) and use SSH keys.",
          "Set PermitRootLogin no so the best-known account cannot be guessed.",
          "Require multi-factor authentication for accounts that must keep passwords.",
          "Limit port 22 to trusted networks with a firewall or a VPN.",
          "Audit the targeted accounts: check for successful logins, reset weak passwords and remove unused users."
        ]
      },
      "bursts": [
        { "start": "2026-03-16T02:11:00", "end": "2026-03-16T02:12:50", "failures": 38 },
        { "start": "2026-03-16T14:32:00", "end": "2026-03-16T14:32:46", "failures": 16 },
        { "start": "2026-03-16T22:06:00", "end": "2026-03-16T22:07:04", "failures": 22 }
      ],
      "evidence": [
        { "line": 10, "text": "Mar 16 02:11:00 web1 sshd[4751]: Failed password for root from 203.0.113.77 port 60662 ssh2" },
        { "line": 11, "text": "Mar 16 02:11:03 web1 sshd[4756]: Failed password for invalid user admin from 203.0.113.77 port 40323 ssh2" },
        { "line": 12, "text": "Mar 16 02:11:05 web1 sshd[4753]: Failed password for invalid user test from 203.0.113.77 port 37756 ssh2" },
        { "line": 16, "text": "Mar 16 02:11:09 web1 sshd[4756]: Failed password for invalid user oracle from 203.0.113.77 port 59161 ssh2" },
        { "line": 21, "text": "Mar 16 02:11:12 web1 sshd[4757]: Failed password for invalid user postgres from 203.0.113.77 port 41285 ssh2" },
        { "line": 23, "text": "Mar 16 02:11:15 web1 sshd[4756]: Failed password for invalid user user from 203.0.113.77 port 46683 ssh2" },
        { "line": 27, "text": "Mar 16 02:11:18 web1 sshd[4761]: Failed password for invalid user ubuntu from 203.0.113.77 port 35928 ssh2" },
        { "line": 29, "text": "Mar 16 02:11:20 web1 sshd[4761]: Failed password for invalid user git from 203.0.113.77 port 41175 ssh2" },
        { "line": 33, "text": "Mar 16 02:11:24 web1 sshd[4761]: Failed password for invalid user ftpuser from 203.0.113.77 port 49290 ssh2" },
        { "line": 35, "text": "Mar 16 02:11:26 web1 sshd[4760]: Failed password for invalid user guest from 203.0.113.77 port 46831 ssh2" },
        { "line": 39, "text": "Mar 16 02:11:29 web1 sshd[4764]: Failed password for invalid user pi from 203.0.113.77 port 51700 ssh2" },
        { "line": 41, "text": "Mar 16 02:11:32 web1 sshd[4765]: Failed password for invalid user mysql from 203.0.113.77 port 39684 ssh2" }
      ]
    },
    {
      "id": "brute_force:198.51.100.23",
      "diagnosis": {
        "creature": "Kapre",
        "epithet": "The cigar-smoking giant in the tree outside your home",
        "warning": "A Kapre has settled in the tree outside your gate, cigar glowing in the dark, watching your door. He is patient and stubborn, and he will keep trying the latch until you make him leave."
      },
      "technical": {
        "attack": "brute_force",
        "attack_name": "SSH brute-force login",
        "mitre_id": "T1110",
        "explanation": "One IP address failed to log in over SSH many times in a short period. This is the usual pattern of an automated tool guessing passwords, either many passwords against one account or a list of common usernames. A single weak or reused password is enough for it to get in.",
        "source_ip": "198.51.100.23",
        "severity": "critical",
        "failure_count": 24,
        "total_failures": 24,
        "peak_in_window": 17,
        "window_seconds": 60,
        "first_seen": "2026-03-16T04:47:00",
        "last_seen": "2026-03-16T04:48:24",
        "duration_seconds": 84,
        "usernames": ["backup", "root", "admin"],
        "compromise_suspected": true,
        "compromised_user": "backup",
        "mitigations": [
          "Block the source IP now, and let fail2ban or sshguard ban repeat offenders automatically.",
          "Turn off password logins (PasswordAuthentication no and KbdInteractiveAuthentication no) and use SSH keys.",
          "Set PermitRootLogin no so the best-known account cannot be guessed.",
          "Require multi-factor authentication for accounts that must keep passwords.",
          "Limit port 22 to trusted networks with a firewall or a VPN.",
          "Audit the targeted accounts: check for successful logins, reset weak passwords and remove unused users."
        ]
      },
      "bursts": [
        { "start": "2026-03-16T04:47:00", "end": "2026-03-16T04:48:24", "failures": 24 }
      ],
      "evidence": [
        { "line": 142, "text": "Mar 16 04:47:00 web1 sshd[8029]: Failed password for backup from 198.51.100.23 port 36882 ssh2" },
        { "line": 145, "text": "Mar 16 04:47:04 web1 sshd[8029]: Failed password for root from 198.51.100.23 port 57625 ssh2" },
        { "line": 149, "text": "Mar 16 04:47:08 web1 sshd[8030]: Failed password for invalid user admin from 198.51.100.23 port 32903 ssh2" },
        { "line": 152, "text": "Mar 16 04:47:11 web1 sshd[8034]: Failed password for backup from 198.51.100.23 port 44008 ssh2" },
        { "line": 154, "text": "Mar 16 04:47:15 web1 sshd[8034]: Failed password for root from 198.51.100.23 port 38541 ssh2" },
        { "line": 155, "text": "Mar 16 04:47:18 web1 sshd[8038]: Failed password for invalid user admin from 198.51.100.23 port 36964 ssh2" },
        { "line": 157, "text": "Mar 16 04:47:21 web1 sshd[8034]: Failed password for backup from 198.51.100.23 port 34426 ssh2" },
        { "line": 160, "text": "Mar 16 04:47:25 web1 sshd[8037]: Failed password for root from 198.51.100.23 port 43324 ssh2" },
        { "line": 162, "text": "Mar 16 04:47:28 web1 sshd[8039]: Failed password for invalid user admin from 198.51.100.23 port 51724 ssh2" },
        { "line": 164, "text": "Mar 16 04:47:30 web1 sshd[8042]: Failed password for backup from 198.51.100.23 port 46195 ssh2" },
        { "line": 166, "text": "Mar 16 04:47:35 web1 sshd[8044]: Failed password for root from 198.51.100.23 port 32862 ssh2" },
        { "line": 170, "text": "Mar 16 04:47:38 web1 sshd[8042]: Failed password for invalid user admin from 198.51.100.23 port 33856 ssh2" }
      ]
    },
    {
      "id": "brute_force:192.0.2.146",
      "diagnosis": {
        "creature": "Kapre",
        "epithet": "The cigar-smoking giant in the tree outside your home",
        "warning": "A Kapre has settled in the tree outside your gate, cigar glowing in the dark, watching your door. He is patient and stubborn, and he will keep trying the latch until you make him leave."
      },
      "technical": {
        "attack": "brute_force",
        "attack_name": "SSH brute-force login",
        "mitre_id": "T1110",
        "explanation": "One IP address failed to log in over SSH many times in a short period. This is the usual pattern of an automated tool guessing passwords, either many passwords against one account or a list of common usernames. A single weak or reused password is enough for it to get in.",
        "source_ip": "192.0.2.146",
        "severity": "high",
        "failure_count": 27,
        "total_failures": 27,
        "peak_in_window": 14,
        "window_seconds": 60,
        "first_seen": "2026-03-16T09:21:00",
        "last_seen": "2026-03-16T09:23:08",
        "duration_seconds": 128,
        "usernames": ["root", "admin", "test", "oracle", "postgres", "user", "ubuntu", "git", "ftpuser", "guest", "pi", "mysql", "jenkins", "support", "nagios"],
        "compromise_suspected": false,
        "compromised_user": null,
        "mitigations": [
          "Block the source IP now, and let fail2ban or sshguard ban repeat offenders automatically.",
          "Turn off password logins (PasswordAuthentication no and KbdInteractiveAuthentication no) and use SSH keys.",
          "Set PermitRootLogin no so the best-known account cannot be guessed.",
          "Require multi-factor authentication for accounts that must keep passwords.",
          "Limit port 22 to trusted networks with a firewall or a VPN.",
          "Audit the targeted accounts: check for successful logins, reset weak passwords and remove unused users."
        ]
      },
      "bursts": [
        { "start": "2026-03-16T09:21:00", "end": "2026-03-16T09:23:08", "failures": 27 }
      ],
      "evidence": [
        { "line": 330, "text": "Mar 16 09:21:00 web1 sshd[13781]: Failed password for root from 192.0.2.146 port 33825 ssh2" },
        { "line": 331, "text": "Mar 16 09:21:06 web1 sshd[13784]: Failed password for invalid user admin from 192.0.2.146 port 48422 ssh2" },
        { "line": 335, "text": "Mar 16 09:21:11 web1 sshd[13789]: Failed password for invalid user test from 192.0.2.146 port 35574 ssh2" },
        { "line": 340, "text": "Mar 16 09:21:16 web1 sshd[13787]: Failed password for invalid user oracle from 192.0.2.146 port 50362 ssh2" },
        { "line": 342, "text": "Mar 16 09:21:20 web1 sshd[13789]: Failed password for invalid user postgres from 192.0.2.146 port 53898 ssh2" },
        { "line": 346, "text": "Mar 16 09:21:24 web1 sshd[13794]: Failed password for invalid user user from 192.0.2.146 port 47878 ssh2" },
        { "line": 351, "text": "Mar 16 09:21:30 web1 sshd[13795]: Failed password for invalid user ubuntu from 192.0.2.146 port 35916 ssh2" },
        { "line": 356, "text": "Mar 16 09:21:36 web1 sshd[13798]: Failed password for invalid user git from 192.0.2.146 port 44285 ssh2" },
        { "line": 361, "text": "Mar 16 09:21:42 web1 sshd[13795]: Failed password for invalid user ftpuser from 192.0.2.146 port 57472 ssh2" },
        { "line": 366, "text": "Mar 16 09:21:46 web1 sshd[13798]: Failed password for invalid user guest from 192.0.2.146 port 34317 ssh2" },
        { "line": 371, "text": "Mar 16 09:21:52 web1 sshd[13801]: Failed password for invalid user pi from 192.0.2.146 port 35383 ssh2" },
        { "line": 373, "text": "Mar 16 09:21:59 web1 sshd[13804]: Failed password for invalid user mysql from 192.0.2.146 port 39187 ssh2" }
      ]
    },
    {
      "id": "brute_force:2001:db8:bad::1337",
      "diagnosis": {
        "creature": "Kapre",
        "epithet": "The cigar-smoking giant in the tree outside your home",
        "warning": "A Kapre has settled in the tree outside your gate, cigar glowing in the dark, watching your door. He is patient and stubborn, and he will keep trying the latch until you make him leave."
      },
      "technical": {
        "attack": "brute_force",
        "attack_name": "SSH brute-force login",
        "mitre_id": "T1110",
        "explanation": "One IP address failed to log in over SSH many times in a short period. This is the usual pattern of an automated tool guessing passwords, either many passwords against one account or a list of common usernames. A single weak or reused password is enough for it to get in.",
        "source_ip": "2001:db8:bad::1337",
        "severity": "high",
        "failure_count": 21,
        "total_failures": 21,
        "peak_in_window": 11,
        "window_seconds": 60,
        "first_seen": "2026-03-16T12:58:00",
        "last_seen": "2026-03-16T13:00:01",
        "duration_seconds": 121,
        "usernames": ["root", "git", "deploy"],
        "compromise_suspected": false,
        "compromised_user": null,
        "mitigations": [
          "Block the source IP now, and let fail2ban or sshguard ban repeat offenders automatically.",
          "Turn off password logins (PasswordAuthentication no and KbdInteractiveAuthentication no) and use SSH keys.",
          "Set PermitRootLogin no so the best-known account cannot be guessed.",
          "Require multi-factor authentication for accounts that must keep passwords.",
          "Limit port 22 to trusted networks with a firewall or a VPN.",
          "Audit the targeted accounts: check for successful logins, reset weak passwords and remove unused users."
        ]
      },
      "bursts": [
        { "start": "2026-03-16T12:58:00", "end": "2026-03-16T13:00:01", "failures": 21 }
      ],
      "evidence": [
        { "line": 482, "text": "Mar 16 12:58:00 web1 sshd[18342]: Failed password for root from 2001:db8:bad::1337 port 60078 ssh2" },
        { "line": 486, "text": "Mar 16 12:58:06 web1 sshd[18345]: Failed password for invalid user git from 2001:db8:bad::1337 port 41274 ssh2" },
        { "line": 488, "text": "Mar 16 12:58:12 web1 sshd[18347]: Failed password for deploy from 2001:db8:bad::1337 port 36305 ssh2" },
        { "line": 490, "text": "Mar 16 12:58:19 web1 sshd[18348]: Failed password for root from 2001:db8:bad::1337 port 39226 ssh2" },
        { "line": 492, "text": "Mar 16 12:58:27 web1 sshd[18352]: Failed password for invalid user git from 2001:db8:bad::1337 port 54118 ssh2" },
        { "line": 493, "text": "Mar 16 12:58:32 web1 sshd[18352]: Failed password for deploy from 2001:db8:bad::1337 port 52578 ssh2" },
        { "line": 494, "text": "Mar 16 12:58:36 web1 sshd[18350]: Failed password for root from 2001:db8:bad::1337 port 60041 ssh2" },
        { "line": 498, "text": "Mar 16 12:58:41 web1 sshd[18354]: Failed password for invalid user git from 2001:db8:bad::1337 port 50191 ssh2" },
        { "line": 501, "text": "Mar 16 12:58:47 web1 sshd[18356]: Failed password for deploy from 2001:db8:bad::1337 port 44615 ssh2" },
        { "line": 504, "text": "Mar 16 12:58:53 web1 sshd[18361]: Failed password for root from 2001:db8:bad::1337 port 33065 ssh2" },
        { "line": 509, "text": "Mar 16 12:59:00 web1 sshd[18359]: Failed password for invalid user git from 2001:db8:bad::1337 port 50121 ssh2" },
        { "line": 511, "text": "Mar 16 12:59:05 web1 sshd[18363]: Failed password for deploy from 2001:db8:bad::1337 port 45241 ssh2" }
      ]
    },
    {
      "id": "brute_force:198.51.100.180",
      "diagnosis": {
        "creature": "Kapre",
        "epithet": "The cigar-smoking giant in the tree outside your home",
        "warning": "A Kapre has settled in the tree outside your gate, cigar glowing in the dark, watching your door. He is patient and stubborn, and he will keep trying the latch until you make him leave."
      },
      "technical": {
        "attack": "brute_force",
        "attack_name": "SSH brute-force login",
        "mitre_id": "T1110",
        "explanation": "One IP address failed to log in over SSH many times in a short period. This is the usual pattern of an automated tool guessing passwords, either many passwords against one account or a list of common usernames. A single weak or reused password is enough for it to get in.",
        "source_ip": "198.51.100.180",
        "severity": "medium",
        "failure_count": 11,
        "total_failures": 11,
        "peak_in_window": 10,
        "window_seconds": 60,
        "first_seen": "2026-03-16T20:15:00",
        "last_seen": "2026-03-16T20:16:02",
        "duration_seconds": 62,
        "usernames": ["postgres", "oracle", "mysql"],
        "compromise_suspected": false,
        "compromised_user": null,
        "mitigations": [
          "Block the source IP now, and let fail2ban or sshguard ban repeat offenders automatically.",
          "Turn off password logins (PasswordAuthentication no and KbdInteractiveAuthentication no) and use SSH keys.",
          "Set PermitRootLogin no so the best-known account cannot be guessed.",
          "Require multi-factor authentication for accounts that must keep passwords.",
          "Limit port 22 to trusted networks with a firewall or a VPN.",
          "Audit the targeted accounts: check for successful logins, reset weak passwords and remove unused users."
        ]
      },
      "bursts": [
        { "start": "2026-03-16T20:15:00", "end": "2026-03-16T20:16:02", "failures": 11 }
      ],
      "evidence": [
        { "line": 708, "text": "Mar 16 20:15:00 web1 sshd[27517]: Failed password for invalid user postgres from 198.51.100.180 port 53551 ssh2" },
        { "line": 712, "text": "Mar 16 20:15:05 web1 sshd[27516]: Failed password for invalid user oracle from 198.51.100.180 port 45416 ssh2" },
        { "line": 717, "text": "Mar 16 20:15:12 web1 sshd[27522]: Failed password for invalid user mysql from 198.51.100.180 port 54822 ssh2" },
        { "line": 719, "text": "Mar 16 20:15:18 web1 sshd[27526]: Failed password for invalid user postgres from 198.51.100.180 port 38161 ssh2" },
        { "line": 720, "text": "Mar 16 20:15:25 web1 sshd[27524]: Failed password for invalid user oracle from 198.51.100.180 port 60089 ssh2" },
        { "line": 724, "text": "Mar 16 20:15:32 web1 sshd[27527]: Failed password for invalid user mysql from 198.51.100.180 port 60858 ssh2" },
        { "line": 729, "text": "Mar 16 20:15:38 web1 sshd[27531]: Failed password for invalid user postgres from 198.51.100.180 port 39765 ssh2" },
        { "line": 731, "text": "Mar 16 20:15:43 web1 sshd[27534]: Failed password for invalid user oracle from 198.51.100.180 port 34966 ssh2" },
        { "line": 732, "text": "Mar 16 20:15:50 web1 sshd[27534]: Failed password for invalid user mysql from 198.51.100.180 port 37277 ssh2" },
        { "line": 736, "text": "Mar 16 20:15:56 web1 sshd[27538]: Failed password for invalid user postgres from 198.51.100.180 port 36077 ssh2" },
        { "line": 741, "text": "Mar 16 20:16:02 web1 sshd[27536]: Failed password for invalid user oracle from 198.51.100.180 port 43628 ssh2" }
      ]
    },
    {
      "id": "brute_force:203.0.113.201",
      "diagnosis": {
        "creature": "Kapre",
        "epithet": "The cigar-smoking giant in the tree outside your home",
        "warning": "A Kapre has settled in the tree outside your gate, cigar glowing in the dark, watching your door. He is patient and stubborn, and he will keep trying the latch until you make him leave."
      },
      "technical": {
        "attack": "brute_force",
        "attack_name": "SSH brute-force login",
        "mitre_id": "T1110",
        "explanation": "One IP address failed to log in over SSH many times in a short period. This is the usual pattern of an automated tool guessing passwords, either many passwords against one account or a list of common usernames. A single weak or reused password is enough for it to get in.",
        "source_ip": "203.0.113.201",
        "severity": "medium",
        "failure_count": 8,
        "total_failures": 8,
        "peak_in_window": 8,
        "window_seconds": 60,
        "first_seen": "2026-03-16T18:41:00",
        "last_seen": "2026-03-16T18:41:49",
        "duration_seconds": 49,
        "usernames": ["pi", "admin"],
        "compromise_suspected": false,
        "compromised_user": null,
        "mitigations": [
          "Block the source IP now, and let fail2ban or sshguard ban repeat offenders automatically.",
          "Turn off password logins (PasswordAuthentication no and KbdInteractiveAuthentication no) and use SSH keys.",
          "Set PermitRootLogin no so the best-known account cannot be guessed.",
          "Require multi-factor authentication for accounts that must keep passwords.",
          "Limit port 22 to trusted networks with a firewall or a VPN.",
          "Audit the targeted accounts: check for successful logins, reset weak passwords and remove unused users."
        ]
      },
      "bursts": [
        { "start": "2026-03-16T18:41:00", "end": "2026-03-16T18:41:49", "failures": 8 }
      ],
      "evidence": [
        { "line": 682, "text": "Mar 16 18:41:00 web1 sshd[25542]: Failed password for invalid user pi from 203.0.113.201 port 36948 ssh2" },
        { "line": 683, "text": "Mar 16 18:41:07 web1 sshd[25544]: Failed password for invalid user admin from 203.0.113.201 port 38092 ssh2" },
        { "line": 687, "text": "Mar 16 18:41:14 web1 sshd[25549]: Failed password for invalid user pi from 203.0.113.201 port 56737 ssh2" },
        { "line": 689, "text": "Mar 16 18:41:19 web1 sshd[25551]: Failed password for invalid user admin from 203.0.113.201 port 51363 ssh2" },
        { "line": 693, "text": "Mar 16 18:41:28 web1 sshd[25554]: Failed password for invalid user pi from 203.0.113.201 port 60235 ssh2" },
        { "line": 698, "text": "Mar 16 18:41:34 web1 sshd[25555]: Failed password for invalid user admin from 203.0.113.201 port 53430 ssh2" },
        { "line": 700, "text": "Mar 16 18:41:40 web1 sshd[25558]: Failed password for invalid user pi from 203.0.113.201 port 46831 ssh2" },
        { "line": 701, "text": "Mar 16 18:41:49 web1 sshd[25560]: Failed password for invalid user admin from 203.0.113.201 port 39293 ssh2" }
      ]
    }
  ]
}
, "metrics": {
  "schema_version": 1,
  "threshold": 5,
  "window_seconds": 60,
  "files": 8,
  "cases": 157,
  "tp": 26,
  "fn": 29,
  "fp": 4,
  "tn": 98,
  "precision": 0.8667,
  "recall": 0.4727,
  "f1": 0.6118,
  "categories": [
    { "category": "normal_login", "label": "benign", "cases": 34, "flagged": 0, "correct": 34 },
    { "category": "automation", "label": "benign", "cases": 1, "flagged": 0, "correct": 1 },
    { "category": "agent_keys", "label": "benign", "cases": 1, "flagged": 0, "correct": 1 },
    { "category": "typo", "label": "benign", "cases": 23, "flagged": 0, "correct": 23 },
    { "category": "scattered_typos", "label": "benign", "cases": 26, "flagged": 0, "correct": 26 },
    { "category": "banner_scan", "label": "benign", "cases": 4, "flagged": 0, "correct": 4 },
    { "category": "fast_brute_force", "label": "attack", "cases": 14, "flagged": 14, "correct": 14 },
    { "category": "paced_brute_force", "label": "attack", "cases": 4, "flagged": 2, "correct": 2 },
    { "category": "compromise", "label": "attack", "cases": 1, "flagged": 1, "correct": 1 },
    { "category": "threshold_boundary_attack", "label": "attack", "cases": 2, "flagged": 1, "correct": 1 },
    { "category": "window_boundary_attack", "label": "attack", "cases": 2, "flagged": 1, "correct": 1 },
    { "category": "threshold_boundary_benign", "label": "benign", "cases": 2, "flagged": 1, "correct": 1 },
    { "category": "message_repeated_attack", "label": "attack", "cases": 1, "flagged": 1, "correct": 1 },
    { "category": "message_repeated_benign", "label": "benign", "cases": 1, "flagged": 0, "correct": 1 },
    { "category": "ipv6_attack", "label": "attack", "cases": 1, "flagged": 1, "correct": 1 },
    { "category": "ipv6_benign", "label": "benign", "cases": 1, "flagged": 0, "correct": 1 },
    { "category": "username_injection", "label": "attack", "cases": 1, "flagged": 1, "correct": 1 },
    { "category": "injection_victim", "label": "benign", "cases": 1, "flagged": 0, "correct": 1 },
    { "category": "sshd_session_tag", "label": "attack", "cases": 1, "flagged": 1, "correct": 1 },
    { "category": "out_of_order_attack", "label": "attack", "cases": 1, "flagged": 1, "correct": 1 },
    { "category": "out_of_order_benign", "label": "benign", "cases": 1, "flagged": 0, "correct": 1 },
    { "category": "truncated_lines", "label": "attack", "cases": 1, "flagged": 1, "correct": 1 },
    { "category": "mixed_offsets", "label": "attack", "cases": 1, "flagged": 1, "correct": 1 },
    { "category": "low_and_slow", "label": "attack", "cases": 5, "flagged": 0, "correct": 0 },
    { "category": "threshold_evasion", "label": "attack", "cases": 2, "flagged": 0, "correct": 0 },
    { "category": "distributed_spray", "label": "attack", "cases": 14, "flagged": 0, "correct": 0 },
    { "category": "ipv6_rotation", "label": "attack", "cases": 4, "flagged": 0, "correct": 0 },
    { "category": "nat_gateway", "label": "benign", "cases": 2, "flagged": 1, "correct": 1 },
    { "category": "misconfigured_script", "label": "benign", "cases": 3, "flagged": 1, "correct": 2 },
    { "category": "forgetful_user", "label": "benign", "cases": 2, "flagged": 1, "correct": 1 }
  ],
  "errors": [
    { "file": "bruteforce_mixed.log", "ip": "192.0.2.9", "kind": "missed", "category": "paced_brute_force", "note": "40 guesses about 20s apart" },
    { "file": "bruteforce_mixed.log", "ip": "192.0.2.101", "kind": "missed", "category": "paced_brute_force", "note": "40 guesses about 30s apart" },
    { "file": "edge_cases.log", "ip": "203.0.113.11", "kind": "missed", "category": "threshold_boundary_attack", "note": "4 guesses then moved on" },
    { "file": "edge_cases.log", "ip": "203.0.113.14", "kind": "missed", "category": "window_boundary_attack", "note": "5 guesses spanning 61s" },
    { "file": "edge_cases.log", "ip": "10.8.0.22", "kind": "false_alarm", "category": "threshold_boundary_benign", "note": "caps lock: 5 quick typos then success" },
    { "file": "hard_cases.log", "ip": "203.0.113.19", "kind": "missed", "category": "low_and_slow", "note": "60 guesses about 90s apart" },
    { "file": "hard_cases.log", "ip": "203.0.113.83", "kind": "missed", "category": "low_and_slow", "note": "50 guesses about 120s apart" },
    { "file": "hard_cases.log", "ip": "198.51.100.42", "kind": "missed", "category": "low_and_slow", "note": "40 guesses about 180s apart" },
    { "file": "hard_cases.log", "ip": "192.0.2.17", "kind": "missed", "category": "low_and_slow", "note": "40 guesses about 240s apart" },
    { "file": "hard_cases.log", "ip": "192.0.2.230", "kind": "missed", "category": "low_and_slow", "note": "70 guesses about 300s apart" },
    { "file": "hard_cases.log", "ip": "198.51.100.119", "kind": "missed", "category": "threshold_evasion", "note": "6 rounds of 4 guesses with a long pause between" },
    { "file": "hard_cases.log", "ip": "203.0.113.173", "kind": "missed", "category": "threshold_evasion", "note": "6 rounds of 4 guesses with a long pause between" },
    { "file": "hard_cases.log", "ip": "192.0.2.168", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 2 tries" },
    { "file": "hard_cases.log", "ip": "198.51.100.192", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 4 tries" },
    { "file": "hard_cases.log", "ip": "203.0.113.97", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 1 try" },
    { "file": "hard_cases.log", "ip": "192.0.2.68", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 3 tries" },
    { "file": "hard_cases.log", "ip": "198.51.100.47", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 2 tries" },
    { "file": "hard_cases.log", "ip": "203.0.113.152", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 4 tries" },
    { "file": "hard_cases.log", "ip": "192.0.2.209", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 2 tries" },
    { "file": "hard_cases.log", "ip": "198.51.100.105", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 4 tries" },
    { "file": "hard_cases.log", "ip": "203.0.113.219", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 3 tries" },
    { "file": "hard_cases.log", "ip": "192.0.2.69", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 2 tries" },
    { "file": "hard_cases.log", "ip": "198.51.100.120", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 3 tries" },
    { "file": "hard_cases.log", "ip": "203.0.113.101", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 1 try" },
    { "file": "hard_cases.log", "ip": "192.0.2.134", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 4 tries" },
    { "file": "hard_cases.log", "ip": "198.51.100.216", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 3 tries" },
    { "file": "hard_cases.log", "ip": "2001:db8:bad:1::1", "kind": "missed", "category": "ipv6_rotation", "note": "3 tries before hopping to the next address" },
    { "file": "hard_cases.log", "ip": "2001:db8:bad:1::2", "kind": "missed", "category": "ipv6_rotation", "note": "3 tries before hopping to the next address" },
    { "file": "hard_cases.log", "ip": "2001:db8:bad:1::3", "kind": "missed", "category": "ipv6_rotation", "note": "3 tries before hopping to the next address" },
    { "file": "hard_cases.log", "ip": "2001:db8:bad:1::4", "kind": "missed", "category": "ipv6_rotation", "note": "3 tries before hopping to the next address" },
    { "file": "hard_cases.log", "ip": "192.168.50.1", "kind": "false_alarm", "category": "nat_gateway", "note": "4 employees behind one NAT after a password change" },
    { "file": "hard_cases.log", "ip": "192.168.1.20", "kind": "false_alarm", "category": "misconfigured_script", "note": "backup job retries an expired password every 5s" },
    { "file": "hard_cases.log", "ip": "10.8.0.61", "kind": "false_alarm", "category": "forgetful_user", "note": "6 hurried tries then success" }
  ]
}
 };

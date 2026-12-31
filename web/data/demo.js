window.ALBULARYO_DEMO = { "report": {
  "schema_version": 2,
  "tool": "albularyo",
  "version": "2.0.0",
  "files": ["samples/demo.log"],
  "config": {
    "threshold": 5,
    "window_seconds": 60,
    "slow_threshold": 15,
    "slow_window_seconds": 86400,
    "slow_users": 3,
    "spray_sources": 8,
    "spray_window_seconds": 21600,
    "typo_limit": 6
  },
  "summary": {
    "lines_total": 921,
    "failed_logins": 222,
    "accepted_logins": 16,
    "unique_ips": 30,
    "findings": 8,
    "severity": { "medium": 4, "high": 2, "critical": 2 },
    "ignored_logins": 0,
    "cleared_as_typos": []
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
        "detection": "burst",
        "scope": "address",
        "explanation": "One source, either a single IP address or several addresses in one IPv6 network, failed to log in over SSH many times. This is the usual pattern of an automated tool guessing passwords, whether it rushes through them in seconds or spreads them over hours to stay unnoticed. A single weak or reused password is enough for it to get in.",
        "source_ip": "203.0.113.77",
        "source_prefix": null,
        "sources": [
          { "ip": "203.0.113.77", "failures": 76 }
        ],
        "severity": "critical",
        "failure_count": 76,
        "total_failures": 76,
        "peak_in_window": 22,
        "threshold": 5,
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
        { "file": "samples/demo.log", "line": 10, "text": "Mar 16 02:11:00 web1 sshd[4751]: Failed password for root from 203.0.113.77 port 60662 ssh2" },
        { "file": "samples/demo.log", "line": 11, "text": "Mar 16 02:11:03 web1 sshd[4756]: Failed password for invalid user admin from 203.0.113.77 port 40323 ssh2" },
        { "file": "samples/demo.log", "line": 12, "text": "Mar 16 02:11:05 web1 sshd[4753]: Failed password for invalid user test from 203.0.113.77 port 37756 ssh2" },
        { "file": "samples/demo.log", "line": 16, "text": "Mar 16 02:11:09 web1 sshd[4756]: Failed password for invalid user oracle from 203.0.113.77 port 59161 ssh2" },
        { "file": "samples/demo.log", "line": 21, "text": "Mar 16 02:11:12 web1 sshd[4757]: Failed password for invalid user postgres from 203.0.113.77 port 41285 ssh2" },
        { "file": "samples/demo.log", "line": 23, "text": "Mar 16 02:11:15 web1 sshd[4756]: Failed password for invalid user user from 203.0.113.77 port 46683 ssh2" },
        { "file": "samples/demo.log", "line": 27, "text": "Mar 16 02:11:18 web1 sshd[4761]: Failed password for invalid user ubuntu from 203.0.113.77 port 35928 ssh2" },
        { "file": "samples/demo.log", "line": 29, "text": "Mar 16 02:11:20 web1 sshd[4761]: Failed password for invalid user git from 203.0.113.77 port 41175 ssh2" },
        { "file": "samples/demo.log", "line": 33, "text": "Mar 16 02:11:24 web1 sshd[4761]: Failed password for invalid user ftpuser from 203.0.113.77 port 49290 ssh2" },
        { "file": "samples/demo.log", "line": 35, "text": "Mar 16 02:11:26 web1 sshd[4760]: Failed password for invalid user guest from 203.0.113.77 port 46831 ssh2" },
        { "file": "samples/demo.log", "line": 39, "text": "Mar 16 02:11:29 web1 sshd[4764]: Failed password for invalid user pi from 203.0.113.77 port 51700 ssh2" },
        { "file": "samples/demo.log", "line": 41, "text": "Mar 16 02:11:32 web1 sshd[4765]: Failed password for invalid user mysql from 203.0.113.77 port 39684 ssh2" }
      ]
    },
    {
      "id": "compromised_account:198.51.100.23",
      "diagnosis": {
        "creature": "Aswang",
        "epithet": "The night creature that passes for a neighbor by day",
        "warning": "An Aswang does not break the door. It comes in wearing a face you know. Something tried your locks again and again, then walked in under a trusted name. Do not greet it as a neighbor until you have made sure."
      },
      "technical": {
        "attack": "compromised_account",
        "attack_name": "Suspected account compromise",
        "mitre_id": "T1078",
        "detection": "burst",
        "scope": "address",
        "explanation": "A source that was guessing SSH passwords then logged in with a password. The likely reason is that a guess was right, so the account is now used by someone else. It can also be the real owner after many mistakes, so ask them, but act first.",
        "source_ip": "198.51.100.23",
        "source_prefix": null,
        "sources": [
          { "ip": "198.51.100.23", "failures": 24 }
        ],
        "severity": "critical",
        "failure_count": 24,
        "total_failures": 24,
        "peak_in_window": 17,
        "threshold": 5,
        "window_seconds": 60,
        "first_seen": "2026-03-16T04:47:00",
        "last_seen": "2026-03-16T04:48:24",
        "duration_seconds": 84,
        "usernames": ["backup", "root", "admin"],
        "compromise_suspected": true,
        "compromised_user": "backup",
        "mitigations": [
          "Lock the account now (usermod -L -e 1 NAME) and end its sessions (loginctl terminate-user NAME, or pkill -KILL -u NAME).",
          "Block the source addresses at the firewall.",
          "Replace the account's password and SSH keys, and every other secret the account could read.",
          "Check ~/.ssh/authorized_keys, cron jobs, systemd units, shell startup files and new user accounts for ways back in.",
          "Review what the account did after the login: sudo use, new processes, outbound connections and logins to other machines.",
          "If the account could become root, treat the whole machine as compromised: keep a copy as evidence and rebuild it from a clean image."
        ]
      },
      "bursts": [
        { "start": "2026-03-16T04:47:00", "end": "2026-03-16T04:48:24", "failures": 24 }
      ],
      "evidence": [
        { "file": "samples/demo.log", "line": 142, "text": "Mar 16 04:47:00 web1 sshd[8029]: Failed password for backup from 198.51.100.23 port 36882 ssh2" },
        { "file": "samples/demo.log", "line": 145, "text": "Mar 16 04:47:04 web1 sshd[8029]: Failed password for root from 198.51.100.23 port 57625 ssh2" },
        { "file": "samples/demo.log", "line": 149, "text": "Mar 16 04:47:08 web1 sshd[8030]: Failed password for invalid user admin from 198.51.100.23 port 32903 ssh2" },
        { "file": "samples/demo.log", "line": 152, "text": "Mar 16 04:47:11 web1 sshd[8034]: Failed password for backup from 198.51.100.23 port 44008 ssh2" },
        { "file": "samples/demo.log", "line": 154, "text": "Mar 16 04:47:15 web1 sshd[8034]: Failed password for root from 198.51.100.23 port 38541 ssh2" },
        { "file": "samples/demo.log", "line": 155, "text": "Mar 16 04:47:18 web1 sshd[8038]: Failed password for invalid user admin from 198.51.100.23 port 36964 ssh2" },
        { "file": "samples/demo.log", "line": 157, "text": "Mar 16 04:47:21 web1 sshd[8034]: Failed password for backup from 198.51.100.23 port 34426 ssh2" },
        { "file": "samples/demo.log", "line": 160, "text": "Mar 16 04:47:25 web1 sshd[8037]: Failed password for root from 198.51.100.23 port 43324 ssh2" },
        { "file": "samples/demo.log", "line": 162, "text": "Mar 16 04:47:28 web1 sshd[8039]: Failed password for invalid user admin from 198.51.100.23 port 51724 ssh2" },
        { "file": "samples/demo.log", "line": 164, "text": "Mar 16 04:47:30 web1 sshd[8042]: Failed password for backup from 198.51.100.23 port 46195 ssh2" },
        { "file": "samples/demo.log", "line": 166, "text": "Mar 16 04:47:35 web1 sshd[8044]: Failed password for root from 198.51.100.23 port 32862 ssh2" },
        { "file": "samples/demo.log", "line": 170, "text": "Mar 16 04:47:38 web1 sshd[8042]: Failed password for invalid user admin from 198.51.100.23 port 33856 ssh2" }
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
        "detection": "burst",
        "scope": "address",
        "explanation": "One source, either a single IP address or several addresses in one IPv6 network, failed to log in over SSH many times. This is the usual pattern of an automated tool guessing passwords, whether it rushes through them in seconds or spreads them over hours to stay unnoticed. A single weak or reused password is enough for it to get in.",
        "source_ip": "192.0.2.146",
        "source_prefix": null,
        "sources": [
          { "ip": "192.0.2.146", "failures": 27 }
        ],
        "severity": "high",
        "failure_count": 27,
        "total_failures": 27,
        "peak_in_window": 14,
        "threshold": 5,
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
        { "file": "samples/demo.log", "line": 330, "text": "Mar 16 09:21:00 web1 sshd[13781]: Failed password for root from 192.0.2.146 port 33825 ssh2" },
        { "file": "samples/demo.log", "line": 331, "text": "Mar 16 09:21:06 web1 sshd[13784]: Failed password for invalid user admin from 192.0.2.146 port 48422 ssh2" },
        { "file": "samples/demo.log", "line": 335, "text": "Mar 16 09:21:11 web1 sshd[13789]: Failed password for invalid user test from 192.0.2.146 port 35574 ssh2" },
        { "file": "samples/demo.log", "line": 340, "text": "Mar 16 09:21:16 web1 sshd[13787]: Failed password for invalid user oracle from 192.0.2.146 port 50362 ssh2" },
        { "file": "samples/demo.log", "line": 342, "text": "Mar 16 09:21:20 web1 sshd[13789]: Failed password for invalid user postgres from 192.0.2.146 port 53898 ssh2" },
        { "file": "samples/demo.log", "line": 346, "text": "Mar 16 09:21:24 web1 sshd[13794]: Failed password for invalid user user from 192.0.2.146 port 47878 ssh2" },
        { "file": "samples/demo.log", "line": 351, "text": "Mar 16 09:21:30 web1 sshd[13795]: Failed password for invalid user ubuntu from 192.0.2.146 port 35916 ssh2" },
        { "file": "samples/demo.log", "line": 356, "text": "Mar 16 09:21:36 web1 sshd[13798]: Failed password for invalid user git from 192.0.2.146 port 44285 ssh2" },
        { "file": "samples/demo.log", "line": 361, "text": "Mar 16 09:21:42 web1 sshd[13795]: Failed password for invalid user ftpuser from 192.0.2.146 port 57472 ssh2" },
        { "file": "samples/demo.log", "line": 366, "text": "Mar 16 09:21:46 web1 sshd[13798]: Failed password for invalid user guest from 192.0.2.146 port 34317 ssh2" },
        { "file": "samples/demo.log", "line": 371, "text": "Mar 16 09:21:52 web1 sshd[13801]: Failed password for invalid user pi from 192.0.2.146 port 35383 ssh2" },
        { "file": "samples/demo.log", "line": 373, "text": "Mar 16 09:21:59 web1 sshd[13804]: Failed password for invalid user mysql from 192.0.2.146 port 39187 ssh2" }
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
        "detection": "burst",
        "scope": "address",
        "explanation": "One source, either a single IP address or several addresses in one IPv6 network, failed to log in over SSH many times. This is the usual pattern of an automated tool guessing passwords, whether it rushes through them in seconds or spreads them over hours to stay unnoticed. A single weak or reused password is enough for it to get in.",
        "source_ip": "2001:db8:bad::1337",
        "source_prefix": null,
        "sources": [
          { "ip": "2001:db8:bad::1337", "failures": 21 }
        ],
        "severity": "high",
        "failure_count": 21,
        "total_failures": 21,
        "peak_in_window": 11,
        "threshold": 5,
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
        { "file": "samples/demo.log", "line": 482, "text": "Mar 16 12:58:00 web1 sshd[18342]: Failed password for root from 2001:db8:bad::1337 port 60078 ssh2" },
        { "file": "samples/demo.log", "line": 486, "text": "Mar 16 12:58:06 web1 sshd[18345]: Failed password for invalid user git from 2001:db8:bad::1337 port 41274 ssh2" },
        { "file": "samples/demo.log", "line": 488, "text": "Mar 16 12:58:12 web1 sshd[18347]: Failed password for deploy from 2001:db8:bad::1337 port 36305 ssh2" },
        { "file": "samples/demo.log", "line": 490, "text": "Mar 16 12:58:19 web1 sshd[18348]: Failed password for root from 2001:db8:bad::1337 port 39226 ssh2" },
        { "file": "samples/demo.log", "line": 492, "text": "Mar 16 12:58:27 web1 sshd[18352]: Failed password for invalid user git from 2001:db8:bad::1337 port 54118 ssh2" },
        { "file": "samples/demo.log", "line": 493, "text": "Mar 16 12:58:32 web1 sshd[18352]: Failed password for deploy from 2001:db8:bad::1337 port 52578 ssh2" },
        { "file": "samples/demo.log", "line": 494, "text": "Mar 16 12:58:36 web1 sshd[18350]: Failed password for root from 2001:db8:bad::1337 port 60041 ssh2" },
        { "file": "samples/demo.log", "line": 498, "text": "Mar 16 12:58:41 web1 sshd[18354]: Failed password for invalid user git from 2001:db8:bad::1337 port 50191 ssh2" },
        { "file": "samples/demo.log", "line": 501, "text": "Mar 16 12:58:47 web1 sshd[18356]: Failed password for deploy from 2001:db8:bad::1337 port 44615 ssh2" },
        { "file": "samples/demo.log", "line": 504, "text": "Mar 16 12:58:53 web1 sshd[18361]: Failed password for root from 2001:db8:bad::1337 port 33065 ssh2" },
        { "file": "samples/demo.log", "line": 509, "text": "Mar 16 12:59:00 web1 sshd[18359]: Failed password for invalid user git from 2001:db8:bad::1337 port 50121 ssh2" },
        { "file": "samples/demo.log", "line": 511, "text": "Mar 16 12:59:05 web1 sshd[18363]: Failed password for deploy from 2001:db8:bad::1337 port 45241 ssh2" }
      ]
    },
    {
      "id": "password_spray:2026-03-16T15:15:55",
      "diagnosis": {
        "creature": "Mambabarang",
        "epithet": "The unseen sorcerer who sends swarms of insects",
        "warning": "A Mambabarang never comes to your gate. Small insects do, one from here and one from there, each too small to fear. Do not count the insects one by one. Look at the swarm, and close every gap it could crawl through."
      },
      "technical": {
        "attack": "password_spray",
        "attack_name": "SSH password spraying",
        "mitre_id": "T1110.003",
        "detection": "spray",
        "scope": "distributed",
        "explanation": "Many addresses each failed only a few SSH logins, but they tried the same usernames in the same period. That is the usual pattern of a botnet sharing one list, so that no single address reaches a limit.",
        "source_ip": null,
        "source_prefix": null,
        "sources": [
          { "ip": "192.0.2.122", "failures": 3 },
          { "ip": "198.51.100.50", "failures": 3 },
          { "ip": "198.51.100.77", "failures": 3 },
          { "ip": "203.0.113.140", "failures": 3 },
          { "ip": "203.0.113.86", "failures": 3 },
          { "ip": "192.0.2.41", "failures": 2 },
          { "ip": "192.0.2.68", "failures": 2 },
          { "ip": "192.0.2.95", "failures": 2 },
          { "ip": "198.51.100.104", "failures": 2 },
          { "ip": "198.51.100.131", "failures": 2 },
          { "ip": "203.0.113.113", "failures": 2 },
          { "ip": "203.0.113.59", "failures": 2 }
        ],
        "severity": "medium",
        "failure_count": 29,
        "total_failures": 29,
        "peak_in_window": 29,
        "threshold": 8,
        "window_seconds": 21600,
        "first_seen": "2026-03-16T15:15:55",
        "last_seen": "2026-03-16T17:56:29",
        "duration_seconds": 9634,
        "usernames": ["bruno", "dante", "elena", "alice", "felix", "carla"],
        "compromise_suspected": false,
        "compromised_user": null,
        "mitigations": [
          "Turn off password logins (PasswordAuthentication no and KbdInteractiveAuthentication no) and use SSH keys. Blocking addresses one by one does not stop a spray.",
          "Require multi-factor authentication for accounts that must keep passwords.",
          "Limit port 22 to trusted networks with a firewall or a VPN.",
          "Watch for failures per username across all addresses, since limits per address do not see this attack.",
          "Check the targeted accounts for weak or reused passwords and for logins you do not recognize.",
          "Block the listed sources, but expect new ones to take their place."
        ]
      },
      "bursts": [
        { "start": "2026-03-16T15:15:55", "end": "2026-03-16T17:56:29", "failures": 29 }
      ],
      "evidence": [
        { "file": "samples/demo.log", "line": 623, "text": "Mar 16 15:15:55 web1 sshd[21235]: Failed password for bruno from 203.0.113.113 port 47533 ssh2" },
        { "file": "samples/demo.log", "line": 631, "text": "Mar 16 15:17:45 web1 sshd[21272]: Failed password for dante from 198.51.100.104 port 53074 ssh2" },
        { "file": "samples/demo.log", "line": 634, "text": "Mar 16 15:21:32 web1 sshd[21356]: Failed password for bruno from 203.0.113.86 port 57819 ssh2" },
        { "file": "samples/demo.log", "line": 641, "text": "Mar 16 15:32:32 web1 sshd[21587]: Failed password for elena from 198.51.100.77 port 43978 ssh2" },
        { "file": "samples/demo.log", "line": 644, "text": "Mar 16 15:37:04 web1 sshd[21681]: Failed password for alice from 192.0.2.68 port 48465 ssh2" },
        { "file": "samples/demo.log", "line": 649, "text": "Mar 16 15:49:16 web1 sshd[21939]: Failed password for dante from 192.0.2.122 port 57977 ssh2" },
        { "file": "samples/demo.log", "line": 652, "text": "Mar 16 15:52:33 web1 sshd[22005]: Failed password for bruno from 192.0.2.95 port 49588 ssh2" },
        { "file": "samples/demo.log", "line": 655, "text": "Mar 16 15:55:30 web1 sshd[22066]: Failed password for alice from 203.0.113.140 port 56547 ssh2" },
        { "file": "samples/demo.log", "line": 668, "text": "Mar 16 16:11:09 web1 sshd[22396]: Failed password for elena from 198.51.100.50 port 36930 ssh2" },
        { "file": "samples/demo.log", "line": 675, "text": "Mar 16 16:16:47 web1 sshd[22513]: Failed password for elena from 192.0.2.95 port 36636 ssh2" },
        { "file": "samples/demo.log", "line": 684, "text": "Mar 16 16:18:38 web1 sshd[22552]: Failed password for bruno from 203.0.113.59 port 39825 ssh2" },
        { "file": "samples/demo.log", "line": 687, "text": "Mar 16 16:23:38 web1 sshd[22661]: Failed password for dante from 203.0.113.140 port 39781 ssh2" }
      ]
    },
    {
      "id": "brute_force:192.0.2.90",
      "diagnosis": {
        "creature": "Kapre",
        "epithet": "The cigar-smoking giant in the tree outside your home",
        "warning": "A Kapre has settled in the tree outside your gate, cigar glowing in the dark, watching your door. He is patient and stubborn, and he will keep trying the latch until you make him leave."
      },
      "technical": {
        "attack": "brute_force",
        "attack_name": "SSH brute-force login",
        "mitre_id": "T1110",
        "detection": "slow_burn",
        "scope": "address",
        "explanation": "One source, either a single IP address or several addresses in one IPv6 network, failed to log in over SSH many times. This is the usual pattern of an automated tool guessing passwords, whether it rushes through them in seconds or spreads them over hours to stay unnoticed. A single weak or reused password is enough for it to get in.",
        "source_ip": "192.0.2.90",
        "source_prefix": null,
        "sources": [
          { "ip": "192.0.2.90", "failures": 20 }
        ],
        "severity": "medium",
        "failure_count": 20,
        "total_failures": 20,
        "peak_in_window": 20,
        "threshold": 15,
        "window_seconds": 86400,
        "first_seen": "2026-03-16T05:00:00",
        "last_seen": "2026-03-16T08:12:29",
        "duration_seconds": 11549,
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
        { "start": "2026-03-16T05:00:00", "end": "2026-03-16T08:12:29", "failures": 20 }
      ],
      "evidence": [
        { "file": "samples/demo.log", "line": 211, "text": "Mar 16 05:00:00 web1 sshd[8301]: Failed password for root from 192.0.2.90 port 59635 ssh2" },
        { "file": "samples/demo.log", "line": 212, "text": "Mar 16 05:12:22 web1 sshd[8559]: Failed password for invalid user admin from 192.0.2.90 port 40455 ssh2" },
        { "file": "samples/demo.log", "line": 218, "text": "Mar 16 05:22:05 web1 sshd[8765]: Failed password for invalid user test from 192.0.2.90 port 50801 ssh2" },
        { "file": "samples/demo.log", "line": 223, "text": "Mar 16 05:29:41 web1 sshd[8928]: Failed password for invalid user oracle from 192.0.2.90 port 36878 ssh2" },
        { "file": "samples/demo.log", "line": 228, "text": "Mar 16 05:40:24 web1 sshd[9148]: Failed password for invalid user postgres from 192.0.2.90 port 38448 ssh2" },
        { "file": "samples/demo.log", "line": 235, "text": "Mar 16 05:50:34 web1 sshd[9365]: Failed password for invalid user user from 192.0.2.90 port 41022 ssh2" },
        { "file": "samples/demo.log", "line": 240, "text": "Mar 16 06:02:55 web1 sshd[9626]: Failed password for invalid user ubuntu from 192.0.2.90 port 59403 ssh2" },
        { "file": "samples/demo.log", "line": 245, "text": "Mar 16 06:12:44 web1 sshd[9831]: Failed password for invalid user git from 192.0.2.90 port 45421 ssh2" },
        { "file": "samples/demo.log", "line": 252, "text": "Mar 16 06:21:30 web1 sshd[10014]: Failed password for invalid user ftpuser from 192.0.2.90 port 37062 ssh2" },
        { "file": "samples/demo.log", "line": 257, "text": "Mar 16 06:31:47 web1 sshd[10231]: Failed password for invalid user guest from 192.0.2.90 port 51157 ssh2" },
        { "file": "samples/demo.log", "line": 262, "text": "Mar 16 06:40:58 web1 sshd[10420]: Failed password for invalid user pi from 192.0.2.90 port 36975 ssh2" },
        { "file": "samples/demo.log", "line": 266, "text": "Mar 16 06:48:36 web1 sshd[10582]: Failed password for invalid user mysql from 192.0.2.90 port 45199 ssh2" }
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
        "detection": "burst",
        "scope": "address",
        "explanation": "One source, either a single IP address or several addresses in one IPv6 network, failed to log in over SSH many times. This is the usual pattern of an automated tool guessing passwords, whether it rushes through them in seconds or spreads them over hours to stay unnoticed. A single weak or reused password is enough for it to get in.",
        "source_ip": "198.51.100.180",
        "source_prefix": null,
        "sources": [
          { "ip": "198.51.100.180", "failures": 11 }
        ],
        "severity": "medium",
        "failure_count": 11,
        "total_failures": 11,
        "peak_in_window": 10,
        "threshold": 5,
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
        { "file": "samples/demo.log", "line": 795, "text": "Mar 16 20:15:00 web1 sshd[27517]: Failed password for invalid user postgres from 198.51.100.180 port 53551 ssh2" },
        { "file": "samples/demo.log", "line": 799, "text": "Mar 16 20:15:05 web1 sshd[27516]: Failed password for invalid user oracle from 198.51.100.180 port 45416 ssh2" },
        { "file": "samples/demo.log", "line": 804, "text": "Mar 16 20:15:12 web1 sshd[27522]: Failed password for invalid user mysql from 198.51.100.180 port 54822 ssh2" },
        { "file": "samples/demo.log", "line": 806, "text": "Mar 16 20:15:18 web1 sshd[27526]: Failed password for invalid user postgres from 198.51.100.180 port 38161 ssh2" },
        { "file": "samples/demo.log", "line": 807, "text": "Mar 16 20:15:25 web1 sshd[27524]: Failed password for invalid user oracle from 198.51.100.180 port 60089 ssh2" },
        { "file": "samples/demo.log", "line": 811, "text": "Mar 16 20:15:32 web1 sshd[27527]: Failed password for invalid user mysql from 198.51.100.180 port 60858 ssh2" },
        { "file": "samples/demo.log", "line": 816, "text": "Mar 16 20:15:38 web1 sshd[27531]: Failed password for invalid user postgres from 198.51.100.180 port 39765 ssh2" },
        { "file": "samples/demo.log", "line": 818, "text": "Mar 16 20:15:43 web1 sshd[27534]: Failed password for invalid user oracle from 198.51.100.180 port 34966 ssh2" },
        { "file": "samples/demo.log", "line": 819, "text": "Mar 16 20:15:50 web1 sshd[27534]: Failed password for invalid user mysql from 198.51.100.180 port 37277 ssh2" },
        { "file": "samples/demo.log", "line": 823, "text": "Mar 16 20:15:56 web1 sshd[27538]: Failed password for invalid user postgres from 198.51.100.180 port 36077 ssh2" },
        { "file": "samples/demo.log", "line": 828, "text": "Mar 16 20:16:02 web1 sshd[27536]: Failed password for invalid user oracle from 198.51.100.180 port 43628 ssh2" }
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
        "detection": "burst",
        "scope": "address",
        "explanation": "One source, either a single IP address or several addresses in one IPv6 network, failed to log in over SSH many times. This is the usual pattern of an automated tool guessing passwords, whether it rushes through them in seconds or spreads them over hours to stay unnoticed. A single weak or reused password is enough for it to get in.",
        "source_ip": "203.0.113.201",
        "source_prefix": null,
        "sources": [
          { "ip": "203.0.113.201", "failures": 8 }
        ],
        "severity": "medium",
        "failure_count": 8,
        "total_failures": 8,
        "peak_in_window": 8,
        "threshold": 5,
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
        { "file": "samples/demo.log", "line": 769, "text": "Mar 16 18:41:00 web1 sshd[25542]: Failed password for invalid user pi from 203.0.113.201 port 36948 ssh2" },
        { "file": "samples/demo.log", "line": 770, "text": "Mar 16 18:41:07 web1 sshd[25544]: Failed password for invalid user admin from 203.0.113.201 port 38092 ssh2" },
        { "file": "samples/demo.log", "line": 774, "text": "Mar 16 18:41:14 web1 sshd[25549]: Failed password for invalid user pi from 203.0.113.201 port 56737 ssh2" },
        { "file": "samples/demo.log", "line": 776, "text": "Mar 16 18:41:19 web1 sshd[25551]: Failed password for invalid user admin from 203.0.113.201 port 51363 ssh2" },
        { "file": "samples/demo.log", "line": 780, "text": "Mar 16 18:41:28 web1 sshd[25554]: Failed password for invalid user pi from 203.0.113.201 port 60235 ssh2" },
        { "file": "samples/demo.log", "line": 785, "text": "Mar 16 18:41:34 web1 sshd[25555]: Failed password for invalid user admin from 203.0.113.201 port 53430 ssh2" },
        { "file": "samples/demo.log", "line": 787, "text": "Mar 16 18:41:40 web1 sshd[25558]: Failed password for invalid user pi from 203.0.113.201 port 46831 ssh2" },
        { "file": "samples/demo.log", "line": 788, "text": "Mar 16 18:41:49 web1 sshd[25560]: Failed password for invalid user admin from 203.0.113.201 port 39293 ssh2" }
      ]
    }
  ]
}
, "metrics": {
  "schema_version": 2,
  "threshold": 5,
  "window_seconds": 60,
  "config": {
    "threshold": 5,
    "window_seconds": 60,
    "slow_threshold": 15,
    "slow_window_seconds": 86400,
    "slow_users": 3,
    "spray_sources": 8,
    "spray_window_seconds": 21600,
    "typo_limit": 6
  },
  "files": 8,
  "cases": 157,
  "tp": 52,
  "fn": 3,
  "fp": 1,
  "tn": 101,
  "precision": 0.9811,
  "recall": 0.9455,
  "f1": 0.9630,
  "categories": [
    { "category": "normal_login", "label": "benign", "cases": 34, "flagged": 0, "correct": 34 },
    { "category": "automation", "label": "benign", "cases": 1, "flagged": 0, "correct": 1 },
    { "category": "agent_keys", "label": "benign", "cases": 1, "flagged": 0, "correct": 1 },
    { "category": "typo", "label": "benign", "cases": 23, "flagged": 0, "correct": 23 },
    { "category": "scattered_typos", "label": "benign", "cases": 26, "flagged": 0, "correct": 26 },
    { "category": "banner_scan", "label": "benign", "cases": 4, "flagged": 0, "correct": 4 },
    { "category": "fast_brute_force", "label": "attack", "cases": 14, "flagged": 14, "correct": 14 },
    { "category": "paced_brute_force", "label": "attack", "cases": 4, "flagged": 4, "correct": 4 },
    { "category": "compromise", "label": "attack", "cases": 1, "flagged": 1, "correct": 1 },
    { "category": "threshold_boundary_attack", "label": "attack", "cases": 2, "flagged": 1, "correct": 1 },
    { "category": "window_boundary_attack", "label": "attack", "cases": 2, "flagged": 1, "correct": 1 },
    { "category": "threshold_boundary_benign", "label": "benign", "cases": 2, "flagged": 0, "correct": 2 },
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
    { "category": "low_and_slow", "label": "attack", "cases": 5, "flagged": 5, "correct": 5 },
    { "category": "threshold_evasion", "label": "attack", "cases": 2, "flagged": 2, "correct": 2 },
    { "category": "distributed_spray", "label": "attack", "cases": 14, "flagged": 13, "correct": 13 },
    { "category": "ipv6_rotation", "label": "attack", "cases": 4, "flagged": 4, "correct": 4 },
    { "category": "nat_gateway", "label": "benign", "cases": 2, "flagged": 0, "correct": 2 },
    { "category": "misconfigured_script", "label": "benign", "cases": 3, "flagged": 1, "correct": 2 },
    { "category": "forgetful_user", "label": "benign", "cases": 2, "flagged": 0, "correct": 2 }
  ],
  "errors": [
    { "file": "edge_cases.log", "ip": "203.0.113.11", "kind": "missed", "category": "threshold_boundary_attack", "note": "4 guesses then moved on" },
    { "file": "edge_cases.log", "ip": "203.0.113.14", "kind": "missed", "category": "window_boundary_attack", "note": "5 guesses spanning 61s" },
    { "file": "hard_cases.log", "ip": "203.0.113.101", "kind": "missed", "category": "distributed_spray", "note": "botnet member with 1 try" },
    { "file": "hard_cases.log", "ip": "192.168.1.20", "kind": "false_alarm", "category": "misconfigured_script", "note": "backup job retries an expired password every 5s" }
  ]
}
 };

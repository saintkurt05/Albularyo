#!/usr/bin/env python3
"""Generate Albularyo's synthetic, labeled auth logs.

Usage: python3 tests/generate_dataset.py [output_dir]     (default: samples/)

Output is byte-for-byte deterministic. Labels record the INTENT of the actor in
the scenario ("attack" = this address was guessing passwords), never what the
detection rule would say about it. Scenario sizes are fixed by the story being
told; do not adjust them to move the benchmark.

All addresses come from documentation or private ranges. demo.log exists for
the web UI and is deliberately absent from labels.csv: it was staged to be
detected, so scoring it would inflate the results.
"""
import ipaddress
import random
import re
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

SEED = "albularyo-v1"
ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
    "10.0.0.0/8", "192.168.0.0/16")]
STAFF = ["alice", "bruno", "carla", "dante", "elena", "felix", "gia", "hugo",
         "ines", "jomar", "karina", "liza", "marco", "nina", "oscar", "paolo"]
GUESSES = ["admin", "test", "oracle", "postgres", "user", "ubuntu", "git",
           "ftpuser", "guest", "pi", "mysql", "jenkins", "support", "nagios"]
VALID = set(STAFF) | {"root", "deploy", "backup", "sftpclient", "monitor"}


def hms(h, m=0, s=0):
    return h * 3600 + m * 60 + s


class Log:
    """One log file. Times are seconds after midnight of `day`."""

    def __init__(self, name, day, host="web1", iso_offset=None):
        self.name, self.host, self.iso = name, host, iso_offset
        self.day = datetime(2026, *day)
        self.rng = random.Random(f"{SEED}:{name}")
        self.entries = []
        self.failures = Counter()
        self.labels = {}
        self.session = 100
        self.tag = "sshd"

    # -- raw lines ---------------------------------------------------------
    def stamp(self, t):
        when = self.day + timedelta(seconds=int(t))
        if self.iso is None:
            return f"{when:%b} {when.day:2d} {when:%H:%M:%S}"
        return f"{when:%Y-%m-%dT%H:%M:%S}.{self.rng.randrange(10**6):06d}{self.iso}"

    def pid(self, t):
        return 2000 + int(t * 0.35) + self.rng.randrange(6)

    def add(self, t, proc, msg, order=None):
        self.text(t if order is None else order,
                  f"{self.stamp(t)} {self.host} {proc}: {msg}")

    def text(self, order, line):
        self.entries.append((order, len(self.entries), line))

    def port(self):
        return self.rng.randrange(32768, 61000)

    # -- sshd events -------------------------------------------------------
    def fail(self, t, ip, user, noise=True, order=None, repeat=1,
             method="password"):
        """One failed attempt; its "Failed ..." line is stamped exactly t."""
        proc = f"{self.tag}[{self.pid(t)}]"
        port = self.port()
        known = user in VALID
        who = user if known else f"invalid user {user}"
        if noise:
            if not known:
                self.add(t - 2, proc, f"Invalid user {user} from {ip} port {port}")
                self.add(t - 2, proc, "pam_unix(sshd:auth): check pass; user unknown")
            tail = f"  user={user}" if known else ""
            self.add(t - 2, proc, "pam_unix(sshd:auth): authentication failure; "
                     f"logname= uid=0 euid=0 tty=ssh ruser= rhost={ip}{tail}")
        msg = f"Failed {method} for {who} from {ip} port {port} ssh2"
        if repeat > 1:
            msg = f"message repeated {repeat} times: [ {msg}]"
        self.add(t, proc, msg, order)
        if noise:
            kind = "authenticating" if known else "invalid"
            self.add(t + 1, proc, f"Connection closed by {kind} user {user} "
                     f"{ip} port {port} [preauth]")
        self.failures[ip] += repeat

    def login(self, t, ip, user, method="publickey", length=None):
        pid, port = self.pid(t), self.port()
        proc = f"{self.tag}[{pid}]"
        tail = ""
        if method == "publickey":
            alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789"
            tail = ": ED25519 SHA256:" + "".join(
                self.rng.choice(alphabet) for _ in range(43))
        uid = 1000 + sorted(VALID).index(user)
        self.session += 1
        sid = self.session
        self.add(t, proc, f"Accepted {method} for {user} from {ip} port {port} ssh2{tail}")
        self.add(t, proc, "pam_unix(sshd:session): session opened for user "
                 f"{user}(uid={uid}) by (uid=0)")
        self.add(t, "systemd-logind[702]", f"New session {sid} of user {user}.")
        end = t + (length or self.rng.randrange(120, 5400))
        self.add(end, proc, f"Received disconnect from {ip} port {port}:11: "
                 "disconnected by user")
        self.add(end, proc, f"Disconnected from user {user} {ip} port {port}")
        self.add(end, proc, f"pam_unix(sshd:session): session closed for user {user}")
        self.add(end, "systemd-logind[702]", f"Removed session {sid}.")

    def failed_key(self, t, ip, user):
        self.add(t, f"{self.tag}[{self.pid(t)}]", f"Failed publickey for {user} from "
                 f"{ip} port {self.port()} ssh2: RSA SHA256:{self.rng.getrandbits(128):032x}")

    # -- actors ------------------------------------------------------------
    def label(self, ip, label, category, note):
        assert ip not in self.labels, (self.name, ip)
        assert "," not in note
        self.labels[ip] = (label, category, note)

    def benign(self, ip, category, note):
        self.label(ip, "benign", category, note)

    def attack(self, ip, category, note):
        self.label(ip, "attack", category, note)

    def guess(self, start, ip, count, gap, users=None, jitter=0.3):
        """count password guesses, about `gap` seconds apart. Returns the end."""
        users = users or ["root"] + GUESSES
        t = start
        for i in range(count):
            self.fail(int(t), ip, users[i % len(users)], noise=self.rng.random() < 0.6)
            t += gap * self.rng.uniform(1 - jitter, 1 + jitter)
        return int(t)

    def typo_then_login(self, start, ip, user, wrong, gap=(6, 25)):
        t = start
        for _ in range(wrong):
            self.fail(t, ip, user)
            t += self.rng.randrange(*gap)
        self.login(t, ip, user, "password")

    def staff_day(self, users, net="10.8.0.", first=11, logins=(1, 4)):
        """Ordinary key-based logins during working hours."""
        for i, user in enumerate(users):
            ip = f"{net}{first + i}"
            for _ in range(self.rng.randrange(*logins)):
                self.login(self.rng.randrange(hms(8), hms(18)), ip, user)
            self.benign(ip, "normal_login", f"{user} working normally")

    def system_noise(self, step=1800):
        self.add(3, "sshd[811]", "Server listening on 0.0.0.0 port 22.")
        for t in range(hms(0, 17), hms(24), step):
            proc = f"CRON[{self.pid(t)}]"
            self.add(t, proc, "pam_unix(cron:session): session opened for user "
                     "root(uid=0) by (uid=0)")
            self.add(t + 1, proc, "pam_unix(cron:session): session closed for user root")
        for _ in range(8):
            t = self.rng.randrange(hms(8), hms(18))
            user = self.rng.choice(STAFF)
            cmd = self.rng.choice(["/usr/bin/apt update", "/usr/bin/systemctl reload nginx",
                                   "/usr/bin/journalctl -u nginx", "/usr/bin/tail /var/log/syslog"])
            self.add(t, "sudo", f"   {user} : TTY=pts/{self.rng.randrange(4)} ; "
                     f"PWD=/home/{user} ; USER=root ; COMMAND={cmd}")
            self.add(t, "sudo", "pam_unix(sudo:session): session opened for user "
                     f"root(uid=0) by {user}(uid=1000)")
            self.add(t + 2, "sudo", "pam_unix(sudo:session): session closed for user root")

    # -- output ------------------------------------------------------------
    def data(self):
        lines = [line for _, _, line in sorted(self.entries, key=lambda e: e[:2])]
        return ("\n".join(lines) + "\n").encode("utf-8", "surrogateescape")


# ---- Scenarios -------------------------------------------------------------

def normal_day():
    log = Log("normal_day.log", (3, 2))
    log.system_noise()
    log.staff_day(STAFF[:9])
    for h in range(24):
        log.login(hms(h, 5, 12), "192.168.1.10", "deploy", length=9)
    log.benign("192.168.1.10", "automation", "hourly deploy job with a key")
    # An SSH agent offering six keys: noisy but a perfectly normal login.
    for i in range(6):
        log.failed_key(hms(9, 30, i // 3), "10.8.0.40", "oscar")
    log.login(hms(9, 30, 3), "10.8.0.40", "oscar")
    log.benign("10.8.0.40", "agent_keys", "ssh agent offered six keys before the right one")
    log.typo_then_login(hms(13, 2, 10), "10.8.0.41", "nina", 1)
    log.benign("10.8.0.41", "typo", "one typo then success")
    return log


def typos():
    log = Log("typos.log", (3, 3))
    log.system_noise()
    counts = [1, 1, 2, 1, 3, 2, 1, 4, 1, 2, 3, 1, 4]
    for i, wrong in enumerate(counts):
        ip = f"192.168.20.{31 + i}"
        log.typo_then_login(log.rng.randrange(hms(8), hms(17)), ip, STAFF[i], wrong)
        log.benign(ip, "typo", f"{wrong} wrong then success")
    for t in (hms(17, 40), hms(17, 40, 14), hms(17, 40, 31)):
        log.fail(t, "192.168.20.60", "paolo")
    log.login(hms(18, 25), "192.168.20.60", "paolo", "password")
    log.benign("192.168.20.60", "typo", "gave up after 3 and came back later")
    return log


def distributed_noise():
    log = Log("distributed_noise.log", (3, 4), host="sftp1")
    log.system_noise()
    hosts = log.rng.sample(range(2, 250), 26)
    for i, h in enumerate(hosts):
        ip = f"{('198.51.100', '203.0.113')[i % 2]}.{h}"
        wrong = log.rng.choice([1, 1, 2])
        log.typo_then_login(log.rng.randrange(hms(6), hms(22)), ip, "sftpclient", wrong)
        log.benign(ip, "scattered_typos", f"sftp customer mistyped {wrong} then logged in")
    for i in range(4):
        ip = f"192.0.2.{20 + 37 * i}"
        t = log.rng.randrange(0, hms(23))
        log.add(t, f"sshd[{log.pid(t)}]", f"Connection closed by {ip} port {log.port()}")
        log.benign(ip, "banner_scan", "read the ssh banner and never tried a password")
    return log


def bruteforce_basic():
    log = Log("bruteforce_basic.log", (3, 5))
    log.system_noise()
    log.staff_day(STAFF[:4])
    log.typo_then_login(hms(10, 12), "10.8.0.30", "hugo", 2)
    log.benign("10.8.0.30", "typo", "2 wrong then success")
    for ip, start, count, gap in (
            ("203.0.113.10", hms(1, 14), 40, 2), ("203.0.113.44", hms(4, 2), 15, 3),
            ("198.51.100.7", hms(7, 50), 120, 1), ("198.51.100.91", hms(12, 31), 25, 4),
            ("192.0.2.33", hms(16, 9), 10, 5), ("192.0.2.180", hms(21, 45), 60, 2)):
        log.guess(start, ip, count, gap)
        log.attack(ip, "fast_brute_force", f"{count} guesses about {gap}s apart")
    return log


def bruteforce_mixed():
    log = Log("bruteforce_mixed.log", (3, 9))
    log.system_noise(900)
    log.staff_day(STAFF[:10], logins=(3, 7))
    for i, wrong in enumerate((1, 2, 3, 1)):
        ip = f"10.8.0.{50 + i}"
        log.typo_then_login(log.rng.randrange(hms(8), hms(17)), ip, STAFF[10 + i], wrong)
        log.benign(ip, "typo", f"{wrong} wrong then success")
    for ip, start, count, gap in (
            ("203.0.113.5", hms(0, 40), 80, 1), ("203.0.113.61", hms(9, 5), 45, 2),
            ("198.51.100.14", hms(9, 6), 30, 3), ("198.51.100.77", hms(14, 20), 22, 5),
            ("192.0.2.71", hms(23, 58), 30, 6)):
        log.guess(start, ip, count, gap)
        log.attack(ip, "fast_brute_force", f"{count} guesses about {gap}s apart")
    # Tools with a built-in delay between tries.
    for ip, start, count, gap in (
            ("203.0.113.120", hms(2, 10), 40, 12), ("198.51.100.200", hms(5, 30), 40, 15),
            ("192.0.2.9", hms(11, 0), 40, 20), ("192.0.2.101", hms(15, 45), 40, 30)):
        log.guess(start, ip, count, gap)
        log.attack(ip, "paced_brute_force", f"{count} guesses about {gap}s apart")
    end = log.guess(hms(19, 22), "203.0.113.222", 34, 3, users=["backup", "root", "admin"])
    log.login(end + 4, "203.0.113.222", "backup", "password", length=340)
    log.attack("203.0.113.222", "compromise", "34 guesses then a successful login")
    return log


def edge_cases():
    log = Log("edge_cases.log", (3, 10))
    log.system_noise()

    def at(start, ip, offsets, users=("root", "admin", "test"), **kw):
        for i, off in enumerate(offsets):
            log.fail(start + off, ip, users[i % len(users)], **kw)

    # Threshold and window boundaries, from both sides of the intent line.
    at(hms(1), "203.0.113.11", (0, 8, 16, 24))
    log.attack("203.0.113.11", "threshold_boundary_attack", "4 guesses then moved on")
    at(hms(1, 30), "203.0.113.12", (0, 8, 16, 24, 32))
    log.attack("203.0.113.12", "threshold_boundary_attack", "exactly 5 guesses in 32s")
    at(hms(2), "203.0.113.13", (0, 15, 30, 45, 60))
    log.attack("203.0.113.13", "window_boundary_attack", "5 guesses spanning exactly 60s")
    at(hms(2, 30), "203.0.113.14", (0, 15, 30, 45, 61))
    log.attack("203.0.113.14", "window_boundary_attack", "5 guesses spanning 61s")
    log.typo_then_login(hms(9), "10.8.0.21", "carla", 4, gap=(9, 12))
    log.benign("10.8.0.21", "threshold_boundary_benign", "4 quick typos then success")
    log.typo_then_login(hms(9, 30), "10.8.0.22", "dante", 5, gap=(9, 12))
    log.benign("10.8.0.22", "threshold_boundary_benign", "caps lock: 5 quick typos then success")

    # rsyslog collapses identical lines.
    log.fail(hms(3), "198.51.100.31", "root")
    log.fail(hms(3, 0, 11), "198.51.100.31", "root", noise=False, repeat=7)
    log.attack("198.51.100.31", "message_repeated_attack", "1 + 7 collapsed guesses")
    log.fail(hms(10), "10.8.0.23", "elena")
    log.fail(hms(10, 0, 9), "10.8.0.23", "elena", noise=False, repeat=2)
    log.login(hms(10, 0, 20), "10.8.0.23", "elena", "password")
    log.benign("10.8.0.23", "message_repeated_benign", "1 + 2 collapsed typos then success")

    log.guess(hms(4), "2001:db8:dead::42", 14, 3)
    log.attack("2001:db8:dead::42", "ipv6_attack", "14 guesses over IPv6")
    log.typo_then_login(hms(11), "2001:db8:10::7", "felix", 1)
    log.benign("2001:db8:10::7", "ipv6_benign", "one typo over IPv6")

    # Usernames crafted to frame an innocent address.
    at(hms(5), "198.51.100.66", range(0, 45, 5),
       users=("root from 10.0.0.5 port 22", "x from 10.0.0.5 port 22 ssh2"))
    log.attack("198.51.100.66", "username_injection", "9 guesses with a forged source in the username")
    log.login(hms(5, 20), "10.0.0.5", "gia")
    log.benign("10.0.0.5", "injection_victim", "framed by 198.51.100.66 and only logged in")

    log.tag = "sshd-session"  # OpenSSH 9.8+
    log.guess(hms(6), "192.0.2.55", 12, 4)
    log.attack("192.0.2.55", "sshd_session_tag", "12 guesses logged by sshd-session")
    log.tag = "sshd"

    # A relay delivered these lines late and shuffled.
    offsets = [40, 0, 50, 20, 10, 30]
    for i, off in enumerate(offsets):
        log.fail(hms(7) + off, "192.0.2.88", "root", noise=False, order=hms(7, 2) + i)
    log.attack("192.0.2.88", "out_of_order_attack", "6 guesses in 50s with shuffled lines")
    for i, hour in enumerate((8, 11, 9, 13, 10)):
        log.fail(hms(hour, 7), "10.8.0.24", "hugo", noise=False, order=hms(13, 30) + i)
    log.benign("10.8.0.24", "out_of_order_benign", "5 typos hours apart delivered together")

    # Damaged log: two of eight guesses are cut off before the address.
    for i in range(8):
        t = hms(8) + 6 * i
        if i in (2, 5):
            log.text(t, f"{log.stamp(t)} web1 sshd[9{i}21]: Failed password for ro")
        else:
            log.fail(t, "192.0.2.140", "root", noise=False)
    log.attack("192.0.2.140", "truncated_lines", "8 guesses of which 2 lines are truncated")
    for i, junk in enumerate((
            "", "Mar 10 12:0", "\udcff\udcfe\udc80 binary junk \x01\x02",
            "Mar 10 12:00:01 web1 sshd[1]: Failed password for root from 999.1.2.3 port 22 ssh2",
            "Mar 10 12:00:02 web1 sshd[1]: Failed password for root from",
            "Mrz 10 12:00:03 web1 sshd[1]: kex_exchange_identification: read: Connection reset",
            "Feb 30 12:00:04 web1 sshd[1]: error: maximum authentication attempts exceeded")):
        log.text(hms(12) + i, junk)
    return log


def iso8601():
    log = Log("iso8601.log", (3, 11), host="app1", iso_offset="+08:00")
    log.system_noise()
    log.staff_day(STAFF[:5], first=71)
    for i, wrong in enumerate((1, 2, 3)):
        ip = f"10.8.0.{81 + i}"
        log.typo_then_login(log.rng.randrange(hms(9), hms(17)), ip, STAFF[8 + i], wrong)
        log.benign(ip, "typo", f"{wrong} wrong then success")
    for ip, start, count, gap in (
            ("203.0.113.151", hms(0, 2), 35, 2), ("198.51.100.160", hms(6, 11), 18, 4),
            ("2001:db8:f00d::9", hms(20, 3), 26, 3)):
        log.guess(start, ip, count, gap)
        log.attack(ip, "fast_brute_force", f"{count} guesses about {gap}s apart")
    # One attacker alternating between two servers whose clocks use other zones.
    for i in range(8):
        t = hms(15) + 7 * i
        if i % 2:
            log.host, log.iso = "app2", "Z"
            log.fail(t - hms(8), "192.0.2.205", "root", noise=False, order=t)
            log.host, log.iso = "app1", "+08:00"
        else:
            log.fail(t, "192.0.2.205", "root", noise=False)
    log.attack("192.0.2.205", "mixed_offsets", "8 guesses across two servers with different UTC offsets")
    return log


def hard_cases():
    log = Log("hard_cases.log", (3, 12))
    log.system_noise()
    log.staff_day(STAFF[:6])

    # Attacks shaped to stay under simple rate limits.
    for ip, start, gap, count in (
            ("203.0.113.19", hms(0, 10), 90, 60), ("203.0.113.83", hms(3, 0), 120, 50),
            ("198.51.100.42", hms(6, 30), 180, 40), ("192.0.2.17", hms(12, 0), 240, 40),
            ("192.0.2.230", hms(1, 0), 300, 70)):
        log.guess(start, ip, count, gap, jitter=0.1)
        log.attack(ip, "low_and_slow", f"{count} guesses about {gap}s apart")
    for ip, start in (("198.51.100.119", hms(2, 15)), ("203.0.113.173", hms(17, 5))):
        for r in range(6):
            log.guess(start + 150 * r, ip, 4, 3)
        log.attack(ip, "threshold_evasion", "6 rounds of 4 guesses with a long pause between")
    # A botnet sprays the staff list: a few tries per address over three hours.
    for i, h in enumerate(log.rng.sample(range(2, 250), 14)):
        ip = f"{('192.0.2', '198.51.100', '203.0.113')[i % 3]}.{h}"
        while ip in log.labels:
            h += 1
            ip = ip.rsplit(".", 1)[0] + f".{h}"
        tries = log.rng.randrange(1, 5)
        for _ in range(tries):
            log.fail(log.rng.randrange(hms(20), hms(23)), ip, log.rng.choice(STAFF))
        log.attack(ip, "distributed_spray", f"botnet member with {tries} {'try' if tries == 1 else 'tries'}")
    # One host hopping through its own IPv6 prefix.
    for i in range(4):
        ip = f"2001:db8:bad:1::{i + 1:x}"
        log.guess(hms(4, 40) + 12 * i, ip, 3, 4)
        log.attack(ip, "ipv6_rotation", "3 tries before hopping to the next address")

    # Harmless activity that looks like an attack.
    for off, user in ((0, "karina"), (7, "liza"), (12, "marco"), (21, "karina"),
                      (29, "nina"), (38, "liza"), (47, "marco")):
        log.fail(hms(8, 1) + off, "192.168.50.1", user)
    for off, user in ((55, "karina"), (62, "liza"), (70, "marco"), (81, "nina")):
        log.login(hms(8, 1) + off, "192.168.50.1", user, "password")
    log.benign("192.168.50.1", "nat_gateway", "4 employees behind one NAT after a password change")
    for off, user in ((0, "oscar"), (16, "paolo"), (33, "oscar")):
        log.fail(hms(8, 30) + off, "192.168.51.1", user)
    log.login(hms(8, 31), "192.168.51.1", "oscar", "password")
    log.login(hms(8, 32), "192.168.51.1", "paolo", "password")
    log.benign("192.168.51.1", "nat_gateway", "2 employees behind one NAT with 3 typos")
    for i in range(12):
        log.fail(hms(2) + 5 * i, "192.168.1.20", "backup")
    log.benign("192.168.1.20", "misconfigured_script", "backup job retries an expired password every 5s")
    for i in range(60):
        log.fail(hms(10) + 300 * i, "192.168.1.21", "monitor", noise=False)
    log.benign("192.168.1.21", "misconfigured_script", "monitoring probe with a stale password every 5 min")
    for h in range(0, 24, 2):
        for i in range(3):
            log.fail(hms(h, 45) + 10 * i, "192.168.1.22", "sftpclient")
    log.benign("192.168.1.22", "misconfigured_script", "sync job makes 3 tries every 2 hours")
    log.typo_then_login(hms(13, 15), "10.8.0.61", "ines", 6, gap=(7, 11))
    log.benign("10.8.0.61", "forgetful_user", "6 hurried tries then success")
    log.typo_then_login(hms(14, 15), "10.8.0.62", "jomar", 5, gap=(40, 70))
    log.benign("10.8.0.62", "forgetful_user", "5 slow tries then success")
    return log


def demo():
    """A staged day for the web UI. Not scored."""
    log = Log("demo.log", (3, 16))
    log.system_noise()
    log.staff_day(STAFF[:8], logins=(1, 3))
    for i, wrong in enumerate((1, 3, 2)):
        ip = f"10.8.0.{31 + i}"
        log.typo_then_login(hms(9 + 3 * i, 12), ip, STAFF[10 + i], wrong)
        log.benign(ip, "typo", "typos then success")
    for start, count in ((hms(2, 11), 38), (hms(14, 32), 16), (hms(22, 6), 22)):
        log.guess(start, "203.0.113.77", count, 3)
    end = log.guess(hms(4, 47), "198.51.100.23", 24, 4, users=["backup", "root", "admin"])
    log.login(end + 5, "198.51.100.23", "backup", "password", length=415)
    log.guess(hms(9, 21), "192.0.2.146", 27, 5)
    log.guess(hms(12, 58), "2001:db8:bad::1337", 21, 6, users=["root", "git", "deploy"])
    log.guess(hms(18, 41), "203.0.113.201", 8, 7, users=["pi", "admin"])
    log.guess(hms(20, 15), "198.51.100.180", 11, 6, users=["postgres", "oracle", "mysql"])
    log.guess(hms(5), "192.0.2.90", 20, 600)  # low and slow
    for ip in ("203.0.113.77", "198.51.100.23", "192.0.2.146", "2001:db8:bad::1337",
               "203.0.113.201", "198.51.100.180", "192.0.2.90"):
        log.attack(ip, "demo", "demo attacker")
    for i in range(12):  # a botnet that shares one list of staff names
        ip = f"{('192.0.2', '198.51.100', '203.0.113')[i % 3]}.{41 + 9 * i}"
        for _ in range(log.rng.randrange(2, 4)):
            log.fail(log.rng.randrange(hms(15), hms(18)), ip, log.rng.choice(STAFF[:6]))
        log.attack(ip, "demo", "demo botnet member")
    return log


# ---- Self-checks and output --------------------------------------------------

def check(log, data):
    """Every address in the text is labeled, and every labeled one is there."""
    text = data.decode("utf-8", "replace")
    found = set(re.findall(r"(?<![\w.:])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])", text))
    found |= set(re.findall(r"2001:db8:[0-9a-f:]*[0-9a-f]", text))
    found -= {"0.0.0.0", "999.1.2.3"}
    if found != set(log.labels):
        raise SystemExit(f"{log.name}: label mismatch {found ^ set(log.labels)}")
    for ip in found:
        if not any(ipaddress.ip_address(ip) in net for net in ALLOWED_NETS):
            raise SystemExit(f"{log.name}: {ip} is outside the allowed ranges")


def main():
    default = Path(__file__).resolve().parent.parent / "samples"
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    out.mkdir(parents=True, exist_ok=True)
    rows = ["file,ip,label,category,failures,note"]
    totals = Counter()
    for build in (normal_day, typos, distributed_noise, bruteforce_basic,
                  bruteforce_mixed, edge_cases, iso8601, hard_cases, demo):
        log = build()
        data = log.data()
        check(log, data)
        (out / log.name).write_bytes(data)
        scored = build is not demo
        for ip, (label, category, note) in log.labels.items():
            if scored:
                rows.append(f"{log.name},{ip},{label},{category},{log.failures[ip]},{note}")
                totals[label] += 1
        lines = data.count(b"\n")
        print(f"{log.name:24s} {lines:5d} lines  {len(log.labels):3d} addresses"
              f"{'' if scored else '  (not scored)'}")
    (out / "labels.csv").write_bytes(("\n".join(rows) + "\n").encode())
    print(f"labels.csv: {sum(totals.values())} cases, "
          f"{totals['attack']} attack, {totals['benign']} benign")


if __name__ == "__main__":
    main()

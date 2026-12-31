/*
 * rules.c - the mythology-to-security mapping.
 *
 * To add a creature: add an alb_attack value, a row here, and a detector
 * that run_detectors() in detect.c calls.
 */
#include "albularyo.h"

static const char *const brute_force_mitigations[] = {
    "Block the source IP now, and let fail2ban or sshguard ban repeat "
    "offenders automatically.",
    "Turn off password logins (PasswordAuthentication no and "
    "KbdInteractiveAuthentication no) and use SSH keys.",
    "Set PermitRootLogin no so the best-known account cannot be guessed.",
    "Require multi-factor authentication for accounts that must keep "
    "passwords.",
    "Limit port 22 to trusted networks with a firewall or a VPN.",
    "Audit the targeted accounts: check for successful logins, reset weak "
    "passwords and remove unused users.",
    NULL
};

static const char *const compromise_mitigations[] = {
    "Lock the account now (usermod -L -e 1 NAME) and end its sessions "
    "(loginctl terminate-user NAME, or pkill -KILL -u NAME).",
    "Block the source addresses at the firewall.",
    "Replace the account's password and SSH keys, and every other secret the "
    "account could read.",
    "Check ~/.ssh/authorized_keys, cron jobs, systemd units, shell startup "
    "files and new user accounts for ways back in.",
    "Review what the account did after the login: sudo use, new processes, "
    "outbound connections and logins to other machines.",
    "If the account could become root, treat the whole machine as "
    "compromised: keep a copy as evidence and rebuild it from a clean image.",
    NULL
};

static const char *const spray_mitigations[] = {
    "Turn off password logins (PasswordAuthentication no and "
    "KbdInteractiveAuthentication no) and use SSH keys. Blocking addresses "
    "one by one does not stop a spray.",
    "Require multi-factor authentication for accounts that must keep "
    "passwords.",
    "Limit port 22 to trusted networks with a firewall or a VPN.",
    "Watch for failures per username across all addresses, since limits per "
    "address do not see this attack.",
    "Check the targeted accounts for weak or reused passwords and for logins "
    "you do not recognize.",
    "Block the listed sources, but expect new ones to take their place.",
    NULL
};

static const alb_rule rules[ALB_ATTACK_COUNT] = {
    [ALB_ATTACK_BRUTE_FORCE] = {
        .attack = ALB_ATTACK_BRUTE_FORCE,
        .id = "brute_force",
        .creature = "Kapre",
        .epithet = "The cigar-smoking giant in the tree outside your home",
        .warning =
            "A Kapre has settled in the tree outside your gate, cigar glowing "
            "in the dark, watching your door. He is patient and stubborn, and "
            "he will keep trying the latch until you make him leave.",
        .attack_name = "SSH brute-force login",
        .explanation =
            "One source, either a single IP address or several addresses in "
            "one IPv6 network, failed to log in over SSH many times. This is "
            "the usual pattern of an automated tool guessing passwords, "
            "whether it rushes through them in seconds or spreads them over "
            "hours to stay unnoticed. A single weak or reused password is "
            "enough for it to get in.",
        .mitre_id = "T1110",
        .mitigations = brute_force_mitigations,
    },
    [ALB_ATTACK_COMPROMISE] = {
        .attack = ALB_ATTACK_COMPROMISE,
        .id = "compromised_account",
        .creature = "Aswang",
        .epithet = "The night creature that passes for a neighbor by day",
        .warning =
            "An Aswang does not break the door. It comes in wearing a face "
            "you know. Something tried your locks again and again, then "
            "walked in under a trusted name. Do not greet it as a neighbor "
            "until you have made sure.",
        .attack_name = "Suspected account compromise",
        .explanation =
            "A source that was guessing SSH passwords then logged in with a "
            "password. The likely reason is that a guess was right, so the "
            "account is now used by someone else. It can also be the real "
            "owner after many mistakes, so ask them, but act first.",
        .mitre_id = "T1078",
        .mitigations = compromise_mitigations,
    },
    [ALB_ATTACK_SPRAY] = {
        .attack = ALB_ATTACK_SPRAY,
        .id = "password_spray",
        .creature = "Mambabarang",
        .epithet = "The unseen sorcerer who sends swarms of insects",
        .warning =
            "A Mambabarang never comes to your gate. Small insects do, one "
            "from here and one from there, each too small to fear. Do not "
            "count the insects one by one. Look at the swarm, and close "
            "every gap it could crawl through.",
        .attack_name = "SSH password spraying",
        .explanation =
            "Many addresses each failed only a few SSH logins, but they tried "
            "the same usernames in the same period. That is the usual pattern "
            "of a botnet sharing one list, so that no single address reaches "
            "a limit.",
        .mitre_id = "T1110.003",
        .mitigations = spray_mitigations,
    },
};

const alb_rule *alb_rule_get(alb_attack attack)
{
    /* Through int: the enum's underlying type may be signed or unsigned. */
    int index = (int)attack;
    if (index < 0 || index >= (int)ALB_ATTACK_COUNT)
        return NULL;
    return &rules[index];
}

const char *alb_severity_name(alb_severity sev)
{
    switch (sev) {
    case ALB_SEV_MEDIUM:   return "medium";
    case ALB_SEV_HIGH:     return "high";
    case ALB_SEV_CRITICAL: return "critical";
    }
    return "unknown";
}

const char *alb_detection_name(alb_detection d)
{
    switch (d) {
    case ALB_DETECT_BURST: return "burst";
    case ALB_DETECT_SLOW:  return "slow_burn";
    case ALB_DETECT_SPRAY: return "spray";
    }
    return "unknown";
}

const char *alb_scope_name(alb_scope s)
{
    switch (s) {
    case ALB_SCOPE_ADDRESS:     return "address";
    case ALB_SCOPE_PREFIX:      return "prefix";
    case ALB_SCOPE_DISTRIBUTED: return "distributed";
    }
    return "unknown";
}

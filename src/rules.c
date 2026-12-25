/*
 * rules.c - the mythology-to-security mapping.
 *
 * To add a creature: add an alb_attack value, a row here, and a detector
 * function in the table in analyzer.c.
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
            "One IP address failed to log in over SSH many times in a short "
            "period. This is the usual pattern of an automated tool guessing "
            "passwords, either many passwords against one account or a list of "
            "common usernames. A single weak or reused password is enough for "
            "it to get in.",
        .mitre_id = "T1110",
        .mitigations = brute_force_mitigations,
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

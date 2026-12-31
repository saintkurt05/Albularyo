# Bestiary

An *albularyo* is a folk healer. People go to one with a complaint that has no obvious cause, and the
albularyo works out what is behind it and what to do next. This tool borrows that shape: symptoms in
a log, a named cause, a remedy.

The creatures below belong to living traditions in the Philippines. Stories vary by region, language
and family, and many people hold these beliefs today. The descriptions are short summaries of common
versions, not the definitive ones. The mapping to security terms is this project's own analogy and
not part of the folklore.

| Creature | Attack | Status in v2 |
| --- | --- | --- |
| [Kapre](#kapre) | SSH brute-force login | **Active** |
| [Aswang](#aswang) | Compromised account | **Active** |
| [Mambabarang](#mambabarang) | Distributed password spraying | **Active** |
| [Tikbalang](#tikbalang) | Suspicious redirects | Planned, not detected |
| [Tiyanak](#tiyanak) | Trojans | Planned, not detected |

## Kapre

**Folklore.** A very tall, dark, hairy being that lives in large old trees such as the balete, acacia
or mango, often described sitting on a branch at night smoking tobacco. It is not always hostile. Many
stories have it playing tricks on passersby, or growing attached to a person and staying near them for
years.

**Mapping.** Brute-force login (MITRE ATT&CK T1110). The kapre camps in the tree outside a home,
watches, and will not leave. One IP address hammering one SSH door behaves the same way: it stays in
place and keeps coming back to the same house.

**Status.** Active.

**Signals.** Either of two patterns from one IP address, or from one IPv6 /64 network:

- a burst: at least `threshold` failed password or keyboard-interactive logins within `window`
  seconds
- a slow burn: at least `slow_threshold` failures within `slow_window` seconds that try at least
  `slow_users` different usernames

See [json-schema.md](json-schema.md#detection-semantics) for the exact rules.

## Aswang

**Folklore.** A broad term covering several kinds of feared beings, among them shapeshifters, blood
drinkers and viscera eaters. In many versions an aswang lives as an ordinary neighbor by day, which
is what makes it frightening. The label has also been used to accuse real people, so the project uses
it for account behavior and never for a person.

**Mapping.** Compromised accounts (MITRE ATT&CK T1078, Valid Accounts). The activity hides behind a
trusted, familiar identity.

**Status.** Active, for accounts whose password was guessed.

**Signals.** A source that was guessing passwords then logs in with one, between the start of its
attack and one hour after its end. The Aswang replaces the Kapre for that source, so one attack is
still one finding. A login with a public key does not count, because guessing passwords cannot
produce one.

**Not covered.** An account taken over with a stolen password and no failed attempts looks like any
other login. Finding it needs a per-user history: new source networks, unusual hours, two distant
locations in too short a time.

## Mambabarang

**Folklore.** In Visayan accounts, a sorcerer who practices *barang*: keeping unusual insects,
naming a victim to them, and sending them out to enter the victim's body. The sorcerer stays out of
sight, and the victim meets only the insects. Details differ between places and tellers.

**Mapping.** Password spraying (MITRE ATT&CK T1110.003). One unseen controller sends many small
attackers. Each address makes only a few guesses and looks harmless alone. The swarm is the attack.

**Status.** Active.

**Signals.** At least `spray_sources` different addresses fail within `spray_window` seconds, on
usernames that other addresses in the group are trying too. An address that already has a Kapre or
Aswang finding is not counted again.

**A word used against real people.** Like *aswang*, *mambabarang* is still used as an accusation. In
July 2025 a 75-year-old woman in Kibawe, Bukidnon, was burned to death by a man who accused her of
being one ([GMA News, in Filipino](https://www.gmanetwork.com/news/balitambayan/promdi/954191/babae-na-pinagbintangan-umano-na-mambabarang-sinilaban-hanggang-sa-mamatay/story/)).
This project uses the word for a pattern of traffic and never for a person. A finding does not say
who is behind an address.

**Sources.** Richard W. Lieban, [*Cebuano Sorcery: Malign Magic in the
Philippines*](https://www.ucpress.edu/books/cebuano-sorcery/paper) (University of California Press,
1967), a study based on fieldwork in Negros and Cebu City. The Aswang Project,
[Philippine Sorcery 101](https://www.aswangproject.com/philippine-sorcery-101-6-methods-and-how-to-counter-them/),
describes the insects and cites Lieban and Fr. Francisco Demetrio.

## Tikbalang

**Folklore.** A tall figure with the head and hooves of a horse and long limbs, found in forests and
mountains. It leads travelers astray, so that they walk for hours and arrive back where they started.
A widely known remedy is to wear your shirt inside out.

**Mapping.** Suspicious redirects. The victim believes they are on a known path while something else
chooses the destination.

**Status.** Planned. Not detected in v2.

**Signals a detector would need.** Web server or proxy logs, which v2 does not read: redirect
parameters that point to outside hosts, long 3xx chains, and redirects to domains not seen before.

## Tiyanak

**Folklore.** A being that takes the form of a baby and cries in the forest or a field. Someone who
picks it up out of pity finds out what it is too late. Accounts of its origin differ.

**Mapping.** Trojans. The harm depends on the victim bringing the thing inside because it looks
harmless.

**Status.** Planned. Not detected in v2.

**Signals a detector would need.** Process and file events such as auditd or EDR records: a newly
downloaded file being executed, a document or installer starting a shell, a binary whose name does not
match its hash or signature, and new outbound connections right after first run.

## Why Kapre and not Duwende or Aswang?

*Duwende* are small beings of mounds and hidden places who usually act when someone disturbs them.
Brute force is unprovoked, so the fit is poor. The *aswang* passes as human, which describes a
compromised account far better than an outsider failing at the door over and over.

## Adding a creature

Each new creature needs a detector that works before it gets a name in the output.

1. **Enum value.** Add an entry to `alb_attack` in `src/albularyo.h`, before `ALB_ATTACK_COUNT`. A
   new way of detecting also needs an `alb_detection` value and its name in `src/rules.c`.
2. **Rule row.** Add the matching `alb_rule` in `src/rules.c`: id, creature, epithet, warning, attack
   name, plain explanation, MITRE ID, mitigations.
3. **Detector.** Add it to `src/detect.c` or a file beside it, and call it from
   `run_detectors`. It runs after every log has been read and sees all
   login events grouped by address. Decide what happens when an older rule already explains the same
   address: one attack should give one finding. A new kind of log line also needs `src/parser.c`,
   `alb_event_type` and `src/ingest.c`.
4. **Limits.** A new setting goes in `alb_config`, `src/main.c` and the `config` object in
   `src/report_json.c`. Pick its default before you measure anything, and write down why.
5. **Labeled samples.** Add attack, benign and deliberately hard cases to `tests/generate_dataset.py`,
   run `make dataset`, and keep the ones the detector gets wrong.
6. **Tests.** Cover the detector at, just below and just above its limits in `tests/`.
7. **UI art.** Add an SVG to `web/assets/`, list its name in `ART` in `web/js/render.js`, and update
   the bestiary card in `web/index.html`.
8. **Docs.** Update this page, the detection rules in [json-schema.md](json-schema.md) and the mapping
   table in the README. A change to the shape of the report needs a new `schema_version`.

Research the folklore first, name your source, and explain why the creature fits the behavior. If the
analogy needs forcing, choose another one.

# Bestiary

An *albularyo* is a folk healer. People go to one with a complaint that has no obvious cause, and the
albularyo works out what is behind it and what to do next. This tool borrows that shape: symptoms in
a log, a named cause, a remedy.

The creatures below belong to living traditions in the Philippines. Stories vary by region, language
and family, and many people hold these beliefs today. The descriptions are short summaries of common
versions, not the definitive ones. The mapping to security terms is this project's own analogy and
not part of the folklore.

| Creature | Attack | Status in v1 |
| --- | --- | --- |
| [Kapre](#kapre) | SSH brute-force login | **Active** |
| [Tikbalang](#tikbalang) | Suspicious redirects | Planned, not detected |
| [Tiyanak](#tiyanak) | Trojans | Planned, not detected |
| [Aswang](#aswang) | Compromised accounts | Planned, not detected |

## Kapre

**Folklore.** A very tall, dark, hairy being that lives in large old trees such as the balete, acacia
or mango, often described sitting on a branch at night smoking tobacco. It is not always hostile. Many
stories have it playing tricks on passersby, or growing attached to a person and staying near them for
years.

**Mapping.** Brute-force login (MITRE ATT&CK T1110). The kapre camps in the tree outside a home,
watches, and will not leave. One IP address hammering one SSH door behaves the same way: it stays in
place and keeps coming back to the same house.

**Status.** Active.

**Signals.** At least `threshold` failed password or keyboard-interactive logins from one IP within
`window` seconds. See [json-schema.md](json-schema.md) for the exact rules.

## Tikbalang

**Folklore.** A tall figure with the head and hooves of a horse and long limbs, found in forests and
mountains. It leads travelers astray, so that they walk for hours and arrive back where they started.
A widely known remedy is to wear your shirt inside out.

**Mapping.** Suspicious redirects. The victim believes they are on a known path while something else
chooses the destination.

**Status.** Planned. Not detected in v1.

**Signals a detector would need.** Web server or proxy logs, which v1 does not read: redirect
parameters that point to outside hosts, long 3xx chains, and redirects to domains not seen before.

## Tiyanak

**Folklore.** A being that takes the form of a baby and cries in the forest or a field. Someone who
picks it up out of pity finds out what it is too late. Accounts of its origin differ.

**Mapping.** Trojans. The harm depends on the victim bringing the thing inside because it looks
harmless.

**Status.** Planned. Not detected in v1.

**Signals a detector would need.** Process and file events such as auditd or EDR records: a newly
downloaded file being executed, a document or installer starting a shell, a binary whose name does not
match its hash or signature, and new outbound connections right after first run.

## Aswang

**Folklore.** A broad term covering several kinds of feared beings, among them shapeshifters, blood
drinkers and viscera eaters. In many versions an aswang lives as an ordinary neighbor by day, which
is what makes it frightening. The label has also been used to accuse real people, so the project uses
it for account behavior and never for a person.

**Mapping.** Compromised accounts (MITRE ATT&CK T1078, Valid Accounts). The activity hides behind a
trusted, familiar identity.

**Status.** Planned. Not detected in v1. The Kapre finding does include a `compromise_suspected` flag
when an IP logs in successfully after its own burst. That is a follow-up check on brute force, not an
Aswang detector: an account taken over with a stolen password and no failed attempts is invisible to
v1.

**Signals a detector would need.** A per-user history of successful logins: new source networks,
unusual hours, two distant locations in too short a time, and unusual privilege use after login.

## Why Kapre and not Duwende or Aswang?

*Duwende* are small beings of mounds and hidden places who usually act when someone disturbs them.
Brute force is unprovoked, so the fit is poor. The *aswang* passes as human, which describes a
compromised account far better than an outsider failing at the door over and over.

## Adding a creature

Each new creature needs a detector that works before it gets a name in the output.

1. **Enum value.** Add an entry to `alb_attack` in `src/albularyo.h`, before `ALB_ATTACK_COUNT`.
2. **Rule row.** Add the matching `alb_rule` in `src/rules.c`: id, creature, epithet, warning, attack
   name, plain explanation, MITRE ID, mitigations.
3. **Detector function.** Add it to `src/analyzer.c` and register it in the `detectors` table there. It
   runs once per IP address and fills one `alb_finding`, setting `rule` only when it found something.
   A new kind of log line also needs `src/parser.c` and `alb_event_type`. A creature that is not
   about one IP, such as the Aswang, needs a new way to group events as well.
4. **Labeled samples.** Add attack, benign and deliberately hard cases to `samples/`, with rows in
   `samples/labels.csv`.
5. **Tests.** Cover the detector at, just below and just above its limits in `tests/`.
6. **UI art.** Add an SVG to `web/assets/`, list its name in `ART` in `web/js/render.js`, and update
   the bestiary card in `web/index.html`.
7. **Docs.** Update this page and the mapping table in the README.

Research the folklore first, name your source, and explain why the creature fits the behavior. If the
analogy needs forcing, choose another one.

# Suricata from an Information Security perspective

How Suricata 8.0.3 detects attacks, where it can be fooled, and what risks it carries itself,
explained through Information Security course concepts and compared with LayerGuard. Numbers
in square brackets point to [sources.md](sources.md); "(our test)" marks things we measured.

---

## 1. Detection approach

* **Signature-based detection:** a person describes what a known attack looks like, and the IDS
  alerts when traffic matches. Reliable for known attacks, blind to attacks nobody has
  described yet.
* **Anomaly-based detection:** define or learn what "normal" looks like and flag differences,
  often with statistics or machine learning.

**Suricata** is mainly signature-based, plus *protocol anomaly* checks: it alerts when a packet
or protocol breaks its own standard (e.g. a malformed header) [8][16]. It is not a statistical
or machine-learning detector.

**LayerGuard** is rule-based too, but its rules describe *behaviour* ("more than 15 different
ports in 10 seconds") rather than exact attack bytes. Nothing is learned from traffic.

## 2. How Suricata rules work

A rule has three parts [8]:

```
alert   tcp any any -> $HOME_NET 22   (msg:"..."; flow:to_server; threshold: ...; sid:1;)
action  header (who → whom)            options (what to look for)
```

* **Action:** alert, or (in IPS mode) drop / reject.
* **Header:** protocol, source and destination addresses and ports, usually through the
  variables *HOME_NET* and *EXTERNAL_NET*.
* **Options:** text to look for, in the whole packet or in one parsed field (e.g. the web
  address or the DNS name), after optional clean-up such as URL-decoding or lower-casing [12][13].
* **Thresholds:** "alert when this rule matched N times within T seconds" [9].

**An important limit.** Thresholds count *how many times* a rule matched, not *how many
different* ports, hosts or devices were involved [9]. LayerGuard's rules are built on
counting different things. This one difference caused most of the false alarms of our
Suricata rules (our test, see [comparison.md](comparison.md)).

| | Suricata rules | LayerGuard rules |
|---|---|---|
| A new attack type | a new rule line, if the needed keywords exist | new Python code |
| Changing a limit | edit every affected rule | edit one number in a settings file |
| Counting different values | not possible with thresholds | built in |
| Data Link (ARP, MAC) | not possible | 3 rules |
| Cleaning up encoded text | thorough | decode once, lower-case |
| Alert text | the rule's name | a plain-English sentence |

## 3. Rulesets and keeping them current

Rules are downloaded with the tool `suricata-update`; the default is the free *Emerging
Threats Open* ruleset, updated daily and meant to be refreshed often [20]. We used version
11342 with 53,593 active rules. LayerGuard has no ruleset to update, but also nobody else
maintaining its knowledge.

## 4. Alerts and priorities

Suricata writes alerts as lines of JSON (one record per line), with the rule's number and
name, a category and a priority from 1 (most serious) to 4 [15][18][19]. To understand an alert
the analyst reads the rule itself and its references [22].

LayerGuard gives each alert a severity (low / medium / high) based on *how far* the limit was
passed, and a sentence saying what happened.

## 5. Evasion: hiding an attack from the IDS

**Evasion** means sending an attack in a form the victim still accepts but the IDS does not
recognise [30]. Common techniques: splitting it into fragments or tiny TCP pieces,
overlapping pieces with different content, encoding text (once or twice), mixed upper and
lower case, going slower than the IDS's time window, and spreading it over many senders.

**Suricata's defences** [7][12]: rebuilding fragments and TCP streams, knowing how each
operating system and web server interprets ambiguous traffic, cleaning up web addresses
(including double decoding), and randomising inspection boundaries.

**Our tests (9 tricks, our test):**

| | Detected | Partly | Missed |
|---|---|---|---|
| LayerGuard | 2 | 1 | 6 |
| Suricata default | 0 | 1 | 8 |
| Suricata tuned | 6 | 1 | 2 |

With suitable rules, Suricata's packet handling beat every splitting and encoding trick. All
three configurations missed the slow attacks.

**Evasion is an ongoing problem even for Suricata:** at least 28 of the published security
advisories that affect version 8.0.3 mention a bypass or evasion [28].

## 6. Limits of any IDS, including Suricata

* **Encrypted traffic.** Suricata does not decrypt. After the encryption handshake, the
  content of an HTTPS connection cannot be inspected, so an SQL injection sent over HTTPS is
  invisible [7]. The same is true for LayerGuard.
* **Zero-day attacks.** A signature exists only after someone has seen the attack. LayerGuard's
  behaviour rules can flag a new scanning tool, but not a single clever exploit packet.
* **False positives** (false alarms on harmless traffic). On a real recording of everyday
  traffic, default Suricata raised 107 alerts about unusual protocol behaviour and policy
  matters (e.g. chat programs), none a confirmed attack (our test). Every network needs tuning.
* **Configuration matters.** Default Suricata treats every private address as "home", so it
  missed all 12 of our attackers inside the LAN (our test). Its network variables, server
  types and noisy rules must be set for the real network [8][20].
* **Resource exhaustion.** An attacker can try to fill Suricata's memory tables. In IDS mode
  it then lets traffic pass unchecked (*fail open*); in IPS mode it drops it by default
  (*fail closed*) [23].

## 7. The IDS as an attack surface

An IDS reads untrusted traffic, often with administrator rights, which makes the IDS itself
a target [21].

* **Published vulnerabilities (our count):** a snapshot of Suricata's security advisories
  (25 November 2026) lists at least **133 that affect version 8.0.3**: 2 critical, 36 high,
  53 medium, 42 low [28].
* **Patching lag:** the newest release at that time was 8.0.8 [29], but the Ubuntu package was
  still 8.0.3. Using the distribution's package can leave known holes open.
* **Supply chain:** rules are downloaded from the internet, so rule distribution is itself a
  possible attack path [21].
* **LayerGuard** has the same basic risk (it parses untrusted packets, and live mode runs as
  administrator) on a much smaller code base that has never been security-reviewed.

## 8. Privacy and law (GDPR)

* Under the EU's GDPR, IP addresses count as **personal data** [32].
* Protecting a network is a recognised **legitimate interest** for processing it, including
  stopping denial-of-service attacks [32].
* But **data minimisation** still applies: keep only what is necessary, for as short as
  possible [32].
* Suricata can store far more than alerts (full packets, extracted files, every web address
  and DNS name) [7][18], so an operator must choose what to keep and for how long.
* LayerGuard stores alerts only, never full packets.

*(We are students, not lawyers: this is a summary of the regulation's text, not legal advice.)*

## 9. Course topics at a glance

| Course topic | Suricata | LayerGuard |
|---|---|---|
| Attack taxonomy | rules grouped by category (web application attack, denial of service, …) [15] | attacks grouped by network layer |
| Attack surface | its own protocol parsers (many advisories); rule downloads | packet parsing; administrator rights in live mode |
| Risk assessment | priority 1–4 per alert category | severity low / medium / high from measured values |
| Risk mitigation | can drop traffic in IPS mode | alerts only; a human must act |
| Risk management | regular rule and software updates | manual edits of the settings file |
| Privacy (GDPR) | can log a lot, so minimisation is needed | stores alerts only |
| IoT security | parsers for some industrial/IoT protocols | Data Link attacks, a typical risk on flat IoT networks |
| Defence in depth | packet rebuilding, normalisation | none against splitting tricks |

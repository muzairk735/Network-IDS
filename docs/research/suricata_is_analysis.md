# Suricata from an Information Security perspective

*Phase 3 research notes for the LayerGuard report. Plain English, every claim cited.*
*Numbers in square brackets, e.g. [9], point to `docs/research/sources.md`.
"(our experiment)" means we measured it ourselves; the data is in `results/`.*

Version studied: **Suricata 8.0.3**.

---

## 1. Detection approach

**Signature-based detection** means: a human writes a description ("signature" or "rule")
of what an attack looks like, and the IDS alerts when traffic matches it. It finds *known*
attacks reliably but cannot recognise attacks nobody has written a rule for. **Anomaly-based**
detection instead learns or defines "normal" and flags deviations (often with statistics or
machine learning). LayerGuard is **rule-based**: 11 fixed threshold rules and one pattern list, all
written by people; nothing is learned from traffic (no ML, no statistics).

What Suricata 8.0.3 uses, from its documentation:

| Mechanism | What it does | Source |
|---|---|---|
| **Rules (signatures)** | the main mechanism; "In most occasions people are using existing rulesets" | [8] |
| **Protocol anomaly events** | the decoder, stream engine and app-layer parsers raise *events* when packets are malformed or protocols misbehave (e.g. `ethernet.unknown_ethertype`, `ipv4.opt_duplicate`, `applayer_mismatch_protocol_both_directions`); rules match them with `decode-event`, `stream-event`, `app-layer-event` | [16][17][9] |
| **Thresholds** | count rule matches over time (`threshold`, `detection_filter`) | [9] |
| **Datasets / datarep** | match a buffer (e.g. a DNS name) against large lists, e.g. a DNS blacklist; can also "track unique values" | [42] |
| **Lua scripts** | a rule can call a Lua script (`lua:` keyword) for logic that the rule language cannot express; since 8.0 "Lua rules are enabled by default and run in a sandboxed environment" | [43] |
| **Entropy** | `entropy` keyword computes the Shannon entropy of a buffer and compares it with a value | [11] |

So Suricata is mostly signature-based, plus *protocol anomaly* checks (is this packet valid
according to the protocol standard?). It is not a statistical/ML anomaly detector. The
`entropy` keyword is a fixed formula with a fixed threshold, exactly like LayerGuard's DNS
entropy check, not machine learning.

---

## 2. The rule language

### 2.1 Structure

A Suricata rule has three parts [8]:

```
alert  http $HOME_NET any -> $EXTERNAL_NET any  (msg:"..."; flow:established,to_server; http.method; content:"GET"; ... sid:123; rev:1;)
action header                                   options
```

* **Action**: `alert`, `pass`, `drop`, `reject`, `rejectsrc`, `rejectdst`, `rejectboth` [8].
* **Header**: protocol, source address and port, direction arrow, destination address and
  port. Addresses use CIDR, negation `!` and groups `[...]`, normally via variables
  `$HOME_NET`/`$EXTERNAL_NET` [8].
* **Options** in parentheses, separated by `;`. Every rule needs a unique `sid`
  (signature ID). `msg` is the alert text [8][15].

### 2.2 Content matching

`content:"..."` searches for bytes in the payload or in a *sticky buffer*. A sticky buffer
names one parsed part of the protocol, e.g. `http.uri`, `http.method`, `dns.query`; the
following `content` keywords look only there [12][27]. Modifiers like `nocase` ignore upper/
lower case. `pcre` adds regular expressions; `bsize` checks the buffer length; `isdataat`
checks whether data exists at a position [11].

**Transforms** change a buffer before matching: `url_decode` ("replacing '+' with space and
'%HH' with its value", but "does not decode unicode '%uZZZZ' encoding"), `to_lowercase`,
`dotprefix` and others [13].

### 2.3 Thresholds: `threshold` and `detection_filter`

`threshold: type <threshold|limit|both|backoff>, track <by_src|by_dst|by_rule|by_both|by_flow>,
count N, seconds T` [9]:

* `type threshold`: alert "the Cth time the alert matches" within T seconds (then the counter
  starts again).
* `type limit`: at most N alerts per period (anti-spam, like LayerGuard's
  `repeat_suppress_seconds`).
* `type both`: both of the above.
* `detection_filter: track ..., count N, seconds T`: alert on *every* match after the first N
  within T seconds [9].

**Important limit.** Both keywords count **how many times the rule matched** for a source,
destination, pair or flow [9]. They do **not** count *how many different values* were seen.
LayerGuard's port scan rule is "more than 15 **distinct** ports", its ping sweep "more than 10
**distinct** hosts", its ARP spoof "one IP claimed by **more than one** MAC". In Suricata's
rule language the nearest equivalent is "more than N SYN packets from one source", which also
counts the same port many times. (`datasets` can remember "seen" values [42], but the
documentation gives no way to count distinct values per source inside a time window.) We test
the practical effect in Task 3/4.

### 2.4 Flowbits

`flowbits` let one rule leave a mark on a flow (`set`) and a later rule check it (`isset`,
`isnotset`), e.g. "alert only if the login rule matched earlier in this connection" [10].
They work **inside one flow**. Related keywords (`xbits`) extend this to hosts or IP pairs; we
did not need them.

### 2.5 Comparison with LayerGuard's YAML rules

| | Suricata rules | LayerGuard `config/rules.yaml` |
|---|---|---|
| What a rule is | one line of a small language; the *logic* is in the line | a block of numbers and word lists; the *logic* is in a Python detector file |
| New attack type | write a new rule (no code), if the keywords exist | write a new Python detector (code) |
| Change a threshold | edit `count`/`seconds` in each rule | edit one number in YAML |
| Distinct counting (ports, hosts, MACs) | not available in `threshold` [9] | built in (`tracker.py`) |
| Layer 2 (ARP, MAC) | not available (no `arp` protocol) [8] | 3 detectors |
| Payload normalization | rich (libhtp, transforms) [7][12][13] | URL-decode once + lower-case |
| Alert text | `msg` + classtype; no explanation of the numbers | plain-English sentence with the measured value and threshold |

A side-by-side for one attack per layer is in `experiments/README.md` (Task 3).

---

## 3. Rulesets and updates

* `suricata-update` "is the official way to update and manage rules for Suricata". Running
  `sudo suricata-update` downloads the **Emerging Threats Open** ruleset into
  `/var/lib/suricata/rules/`, merges everything into one file `suricata.rules`, and can
  enable/disable rules by sid, file or regular expression (`enable.conf`, `disable.conf`) [20].
  Other rule sources are listed with `list-sources` and turned on with `enable-source` [20].
  "It is recommended to update your rules frequently" [20].
* The Suricata guide calls ET Open "free and a good reference that has a wide range of
  signature examples" [8]. In alert messages, "ET" marks a rule from "the Emerging Threats
  (Proofpoint) project" [22]. The download directory is published per Suricata version [38].
* The exact ruleset version and date we used are recorded in `docs/research/environment.md`.

LayerGuard has no ruleset: its 12 detectors and `rules.yaml` *are* its knowledge. There is
nothing to update, but also nobody else maintaining it.

---

## 4. Alert output and prioritisation

* **EVE JSON** ("Extensible Event Format") writes "alerts, anomalies, metadata, file info and
  protocol specific records" as one JSON object per line into `eve.json`, meant for tools such
  as Logstash or jq [18].
* An alert record contains `signature_id`, `signature` (the `msg`), `category`, `severity`,
  `metadata`, the addresses/ports, and in PCAP mode `pcap_cnt` (which packet triggered it) [19].
* **Classification and priority.** Each rule has a `classtype`; the file `classification.config`
  gives each class a long name and a priority from 1 (highest) to 4 (lowest), e.g.
  `web-application-attack,Web Application Attack,1` [15][7]. The `priority` keyword can
  override it (1–255) [15]. In EVE the number appears as `severity` [19].
* **Understanding an alert.** The guide's advice is to read the rule itself, starting with its
  `msg`, and follow its `reference` links, adding "It's not always straight forward and
  sometimes not all of that information is available publicly" [22].

LayerGuard stores alerts in SQLite with `attack`, `layer`, `severity` (low/medium/high),
the rule with its thresholds, the measured `count`, and an `explanation` sentence. Its
severity is computed from the measured value (e.g. ≥100 ports = high).

---

## 5. Evasion resistance

**Evasion** = sending an attack in a form the victim still accepts but the IDS does not
recognise [30].

What Suricata does against it (documentation):

* **IP defragmentation** and **TCP stream reassembly** before matching [7].
* **Target-based policies**: `host-os-policy` (how each OS resolves overlapping fragments and
  segments) and libhtp *personalities* (how each web server decodes URLs) [7]. This answers
  the core problem in [30]: the IDS must interpret ambiguous traffic the same way the victim
  does.
* **HTTP normalization**: `http.uri` "normalizes the URI buffer" (e.g. `//index.html` →
  `/index.html`), while `http.uri.raw` keeps the original [12]. libhtp options cover
  backslash separators, `%u` decoding, encoded separators, invalid encodings, NUL bytes, and
  optional **double decoding** of the path and query (`double-decode-path`,
  `double-decode-query`) [7].
* **Randomised inspection sizes** "lower the risk of some evasion technics" [7]; randomised
  stream chunk sizes avoid "making the borders predictable" [7].
* **Overlap checking** ("Resending different data on the same sequence number is a way to
  confuse network inspection") and, in IPS mode, rewriting overlapping data to the first copy
  [7][5].
* **Exception policies** decide what happens when a memory cap is hit or a parser fails; in
  IPS mode the default is to drop, so that rules "cannot be bypassed due to Suricata reaching
  an error state" [5][23]. In IDS mode the default is to ignore [23], i.e. the IDS fails open
  (Ptacek and Newsham's "fail-open" problem of passive systems [30]).

**Known evasion techniques** (from [30][31] and our tests): fragmentation, TCP segmentation,
overlapping fragments/segments with different data, TTL tricks (packets that reach the IDS
but expire before the victim), invalid checksums, encodings (URL, double URL, Unicode), mixed
case, slow attacks below time-window thresholds, and spreading an attack over many sources.

**Evasion is still an ongoing problem for Suricata itself.** Of the security advisories
published for Suricata, at least 28 that affect 8.0.3 have "bypass", "evasion" or
"desynchronize" in their title, for example "stream: desynchronization and detection bypass due
to invalid TCP timestamp handling", "tcp: generic detection bypass using TCP urgent support",
"defrag: BSD policy fragment overlap handling can lead to detection bypass" and "http2:
padded headers can bypass header inspection" [28] (count produced by
`experiments/advisories_summary.py` from the saved snapshot).

Our own evasion results **(our experiment, Task 5)**: of 9 evasion tests, Suricata with ET Open
alone detected none (one Partial); Suricata with our rules detected 6 (fragmentation,
TCP segmentation, double URL-encoding, mixed case, many-source SYN flood) and missed the
low-and-slow DNS tunnel and the ARP spoof. On the slow port scan it only blamed innocent clients
("Partial"). LayerGuard detected 2 of the 9 and missed both slow attacks too. Details:
`results/summary.md`, `docs/research/findings.md`.

---

## 6. Limits

* **Encrypted traffic (TLS).** "There is no decryption of encrypted traffic, so once the
  handshake is complete continued tracking of the session is of limited use." With the default
  `encryption-handling: track-only`, raw `content` inspection is disabled after the handshake;
  `bypass` stops all processing of the flow "for the best performance" [7]. Suricata can still
  read the unencrypted handshake (e.g. TLS keywords) [7], but an SQL injection sent over HTTPS
  is invisible to content rules. The same is true for LayerGuard (it only reads plain HTTP).
* **Zero-day (unknown) attacks.** A signature only exists after someone has seen the attack and
  written it. ET rules are updated often [20], but the first victims of a new attack are not
  protected. LayerGuard's *behavioural* threshold rules (e.g. "many ports") do not depend on
  knowing the exact exploit, so they can flag a new scanning tool, but they also cannot see a
  single well-crafted exploit packet.
* **False positives.** A false positive (false alarm) is an alert on harmless traffic. Large
  rulesets match many harmless things (policy/info rules); every network needs tuning. We
  measured false alarms **(our experiment, Task 4/6)**: on 300 s of normal synthetic traffic
  ET Open gave 0, ET Open + our rules gave 6 (5 from our port-scan rule and 1 from our SYN-flood rule, which can only count
  packets); on the real, unlabelled smallFlows capture ET Open gave 107 alerts, mostly
  protocol-anomaly and policy rules (`results/summary.md`).
* **Tuning effort.** Rules use `$HOME_NET`/`$EXTERNAL_NET` and port variables that must
  describe the real network [8]; host-os-policy and libhtp personalities must match the real
  servers [7]; noisy rules must be disabled with `disable.conf` [20]. Our own setup effort is
  recorded in `results/summary.md` (Task 4). One example **(our experiment)**: the packaged
  `HOME_NET` contains all private address ranges, so an attacker inside our 192.168.1.0/24 LAN
  is "home", and the 12,054 enabled ET rules written `$EXTERNAL_NET -> ...` can never match it.
* **Resource exhaustion.** Flow, stream and defrag tables have memory caps; an attacker who
  fills them pushes Suricata into emergency mode or into exception policies [7][23].

---

## 7. Security of the IDS itself

* The guide warns that Suricata "processes untrusted network data, as well as requiring
  elevated system privileges to acquire that data. This combination deserves extra security
  precautions", and that "supply chain attacks, particularly around rule distribution, could
  potentially target Suricata installations" [21]. It recommends dropping root privileges
  after start-up (Linux only) [21].
* **Real advisories.** OISF publishes advisories on GitHub [28]. Our snapshot of 25 November
  2026 lists **183 advisories** (17 published in 2024, 21 in 2025, 145 in 2026). By the
  affected-version ranges the authors entered, **at least 133 affect version 8.0.3**
  (2 critical, 36 high, 53 medium, 42 low). Examples with CVE numbers:
  * CVE-2026-94083 (GHSA-729c-fcmm-j57w, critical): "DoH2: upgrade from HTTP2 to DoH2 can cause
    a type-confused free", affected ">= 8.0.0, < 8.0.7" [28].
  * CVE-2026-94084 (GHSA-xj9w-c2rm-3g49, critical): "detect/http2: header inspection can
    trigger a use-after-free" [28].
  * CVE-2024-32867 (GHSA-xvrx-88mv-xcq5, medium): "defrag: mishandling of overlaps leading to
    policy bypass" (7.0.x and 6.0.x) [28].

  *Counting method:* `experiments/advisories_summary.py` reads the saved JSON and only uses
  ranges that mention the 8.0 branch, so the figure is a lower bound. The ranges are typed by
  the advisory authors and are not always consistent; one 6.0 entry, for example, reads
  `>=6.0.0,>=6.0.18`.
* **Practical lesson for us.** The newest release is **8.0.8** (29 October 2026) [29], but
  Ubuntu 26.04's package is **8.0.3** (our experiment: `apt-cache policy suricata`). A
  distribution package can lag far behind the security fixes. For our offline experiments on
  synthetic PCAPs this risk is negligible; for a real sensor it would not be.
* LayerGuard parses packets with Scapy, also untrusted input, and its live mode also runs as
  root. It is small, but it has never been security-reviewed. That is a limitation of our
  project as well.

---

## 8. Privacy and compliance (GDPR)

* Under the GDPR, **personal data** is "any information relating to an identified or
  identifiable natural person", including identification by "an online identifier" (Art. 4(1))
  [32]. Recital 30 names "internet protocol addresses" as such online identifiers [32].
  So an IDS log of IP addresses, MAC addresses, DNS names, URLs or HTTP bodies usually contains
  personal data.
* Network security is a recognised reason to process it: processing "strictly necessary and
  proportionate for the purposes of ensuring network and information security ... constitutes
  a legitimate interest", for example "preventing unauthorised access to electronic
  communications networks ... and stopping 'denial of service' attacks" (Recital 49) [32].
* But the principle of **data minimisation** still applies: data must be "adequate, relevant
  and limited to what is necessary" (Art. 5(1)(c)), and storage periods "limited to a strict
  minimum" (Recital 39) [32].
* What this means for Suricata: it can log far more than alerts: full protocol records,
  extracted files, and complete packets (`pcap-log`, `file-store`) [7][18]. EVE records include
  URLs, DNS queries and, optionally, MAC addresses [18]. An operator must decide what is
  "strictly necessary", limit retention (log rotation) and protect the logs.
* What this means for LayerGuard: it stores only alerts (addresses, the matched pattern,
  counts), no full packets. The `.gitignore` keeps alert databases and live captures out of
  the public repository. Its live mode on `eth0` could still capture other people's traffic
  on a shared network (CLAUDE.md tells us to demo on `lo`).

*(We are students, not lawyers: this is a summary of the regulation's text, not legal advice.)*

---

## 9. Mapping to our Information Security course topics

| Course topic | Suricata | LayerGuard |
|---|---|---|
| **Attack taxonomy** | rules grouped by `classtype` (e.g. `web-application-attack`, `attempted-dos`), ET categories in `msg` ("ET SCAN", "ET POLICY") [15][22] | attacks grouped by **network layer** (L2/L3/L4/L7), 3 per layer |
| **Attack surfaces and vectors** | the IDS's own parsers are an attack surface (183 advisories [28]); rule distribution is a supply-chain vector [21] | Scapy parsing, root in live mode; tiny code base |
| **Risk assessment / analysis** | priority 1–4 per class; operator chooses what to log, which rules to enable [15][20] | severity low/medium/high from measured values |
| **Risk mitigation** | IPS mode drops traffic; exception policies choose fail-open vs fail-closed [5][23] | alerts only (mitigation is up to a human) |
| **Risk management (ongoing)** | rule updates with `suricata-update`, software updates (8.0.3 vs 8.0.8) [20][29] | manual edits of `rules.yaml` |
| **GDPR / privacy** | payload and full-packet logging possible → minimisation needed [7][18][32] | stores alerts only |
| **IoT security** | parsers for industrial/IoT protocols MQTT, Modbus, DNP3, ENIP (the last three disabled by default) [8] | no IoT protocols; L2 attacks (ARP spoofing, MAC flooding) are a typical risk on flat IoT networks |
| **Evasion / defence in depth** | normalization, reassembly, target-based policies [7][30][31] | none (our evasion tests show the effect) |

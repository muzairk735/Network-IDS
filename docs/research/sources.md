# Sources

Every statement about Suricata, Snort, Zeek, the papers or the law in `docs/research/`
cites one of these numbers, e.g. **[7]**. Statements we **measured ourselves** are marked
**(our experiment)** instead and point to a file in `results/`.

**How the Suricata documentation was read.** The official site `docs.suricata.io` answered
our automated download with a Cloudflare "Just a moment..." check (HTTP 429), so we could not
open it from WSL. The site is built from text files in Suricata's **official GitHub
repository** (OISF/suricata, folder `doc/userguide/`). We therefore read those files at
the **exact release tag `suricata-8.0.3`** (commit `1e894fb0c0167af6cdc8b5a48544ad11793e496a`),
the same version we run. For each page we give both addresses: the rendered page (for the
report's reader) and the source file we actually read. The text is the same, but the
rendered page may show images and links that the source file only names.

Access date for every web source: **25 November 2026** (unless noted).

## A. Suricata official documentation (User Guide, version 8.0.3, OISF)

Rendered base: `https://docs.suricata.io/en/suricata-8.0.3/`
Source base: `https://raw.githubusercontent.com/OISF/suricata/suricata-8.0.3/doc/userguide/`

| # | Page | Rendered page (append to base) | Source file read |
|---|---|---|---|
| 1 | What is Suricata | `what-is-suricata.html` | `what-is-suricata.rst` |
| 2 | Runmodes | `performance/runmodes.html` | `performance/runmodes.rst` |
| 3 | PCAP File Reading | `capture-hardware/pcap-file.html` | `capture-hardware/pcap-file.rst` |
| 4 | AF_PACKET | `capture-hardware/af-packet.html` | `capture-hardware/af-packet.rst` |
| 5 | IPS Concept | `ips/ips-concept.html` | `ips/ips-concept.rst` |
| 6 | Setting up IPS/inline for Linux (NFQ) | `ips/setting-up-ipsinline-for-linux.html` | `ips/setting-up-ipsinline-for-linux.rst` |
| 7 | Suricata.yaml (sections: IP Defrag, Flow Settings, Stream-engine, Host-os-policy, Configure HTTP (libhtp), SSL/TLS "Encrypted traffic", Thresholding Settings, Decoder "Recursion Level", Classifications, Pattern matcher settings) | `configuration/suricata-yaml.html` | `configuration/suricata-yaml.rst` |
| 8 | Rules Format (action, header, protocols list) | `rules/intro.html` | `rules/intro.rst` |
| 9 | Thresholding Keywords (`threshold`, `detection_filter`) | `rules/thresholding.html` | `rules/thresholding.rst` |
| 10 | Flow Keywords (`flowbits`, `flow`) | `rules/flow-keywords.html` | `rules/flow-keywords.rst` |
| 11 | Payload Keywords (`content`, `isdataat`, `bsize`, `entropy`) | `rules/payload-keywords.html` | `rules/payload-keywords.rst` |
| 12 | HTTP Keywords (`http.uri` normalization, `http.uri.raw`) | `rules/http-keywords.html` | `rules/http-keywords.rst` |
| 13 | Transforms (`url_decode`, `to_lowercase`, `dotprefix`) | `rules/transforms.html` | `rules/transforms.rst` |
| 14 | IP/TCP/ICMP Header Keywords (`tcp.flags`, `fragbits`, `itype`) | `rules/header-keywords.html` | `rules/header-keywords.rst` |
| 15 | Meta Keywords (`classtype`, `priority`, `metadata`) | `rules/meta.html` | `rules/meta.rst` |
| 16 | Generic App Layer Keywords (`app-layer-protocol`, protocol detection) | `rules/app-layer.html` | `rules/app-layer.rst` |
| 17 | Generic Decode Layer Keywords (`decode-event`, recognised EtherTypes) | `rules/decode-layer.html` | `rules/decode-layer.rst` |
| 18 | EVE JSON Output (incl. ARP logger, `ethernet` option) | `output/eve/eve-json-output.html` | `output/eve/eve-json-output.rst` |
| 19 | EVE JSON Format (alert fields, ARP event type) | `output/eve/eve-json-format.html` | `output/eve/eve-json-format.rst` |
| 20 | Rule Management with Suricata-Update | `rule-management/suricata-update.html` | `rule-management/suricata-update.rst` |
| 21 | Security Considerations | `security.html` | `security.rst` |
| 22 | Making sense out of Alerts | `make-sense-alerts.html` | `make-sense-alerts.rst` |
| 23 | Exception Policies | `configuration/exception-policies.html` | `configuration/exception-policies.rst` |
| 24 | Packet Capture (load balancing, RSS) | `performance/packet-capture.html` | `performance/packet-capture.rst` |
| 25 | Hyperscan | `performance/hyperscan.html` | `performance/hyperscan.rst` |
| 26 | VLAN Keywords | `rules/vlan-keywords.html` | `rules/vlan-keywords.rst` |
| 27 | DNS Keywords (`dns.query`) | `rules/dns-keywords.html` | `rules/dns-keywords.rst` |
| 42 | Datasets (`dataset`, `datarep`) | `rules/datasets.html` | `rules/datasets.rst` |
| 43 | Lua Scripting for Detection (`lua` keyword, sandbox) | `rules/lua-detection.html` | `rules/lua-detection.rst` |
| 44 | Differences From Snort | `rules/differences-from-snort.html` | `rules/differences-from-snort.rst` |
| 41 | Command Line Options (`-r`, `--pcap`, `--af-packet`, `-S`, `-T`, `-l`, `-k`, `--runmode`, `--set`) | `command-line-options.html` | `command-line-options.rst`, which includes `partials/options.rst` |

Author/organisation for 1–27 and 41–44: the Open Information Security Foundation (OISF) and Suricata
contributors. Documentation licence: CC BY-NC 4.0 [1].

## B. Suricata project facts (OISF GitHub)

| # | Title | URL | What we used |
|---|---|---|---|
| 28 | OISF/suricata Security Advisories | https://github.com/OISF/suricata/security/advisories (read via the GitHub REST API `GET /repos/OISF/suricata/security-advisories`; snapshot saved as `docs/research/data/suricata_advisories_2026-11-25.json`) | list, severity and affected versions of published advisories |
| 29 | OISF/suricata Releases | https://github.com/OISF/suricata/releases | latest release = `suricata-8.0.8`, published 2026-10-29 |

## C. Research papers

| # | Reference | URL |
|---|---|---|
| 30 | T. H. Ptacek and T. N. Newsham, *Insertion, Evasion, and Denial of Service: Eluding Network Intrusion Detection*, Secure Networks, Inc., January 1998. | https://insecure.org/stf/secnet_ids/secnet_ids.html |
| 31 | M. Handley, V. Paxson and C. Kreibich, *Network Intrusion Detection: Evasion, Traffic Normalization, and End-to-End Protocol Semantics*, Proc. 10th USENIX Security Symposium, Washington D.C., August 2001, pp. 115–131. | https://www.usenix.org/legacy/events/sec01/full_papers/handley/handley_html/index.html |

## D. Law

| # | Reference | URL |
|---|---|---|
| 32 | Regulation (EU) 2016/679 (General Data Protection Regulation, GDPR), Official Journal of the EU, L 119, 4 May 2016. Parts used: Article 4(1) (personal data), Article 5(1)(c) (data minimisation), Recital 30 (IP addresses as online identifiers), Recital 39, Recital 49 (network security as a legitimate interest). | https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679 |

## E. Related IDS tools

| # | Title | Organisation | URL |
|---|---|---|---|
| 33 | Zeek README ("The Zeek Network Security Monitor") | The Zeek Project | https://github.com/zeek/zeek/blob/master/README.md |
| 34 | Zeek ARP packet analyzer events (`arp_request`, `arp_reply`, `bad_arp`), source file `src/packet_analysis/protocol/arp/events.bif` | The Zeek Project | https://github.com/zeek/zeek/blob/master/src/packet_analysis/protocol/arp/events.bif |
| 35 | Snort 3 product page ("Why Snort 3?") | Cisco Talos / Snort team | https://www.snort.org/snort3 |
| 36 | Snort 3 Reference Manual, version 3.1.82.0 (sections `arp_spoof` inspector and `port_scan` inspector) | The Snort Team | https://snort.org/downloads/snortplus/snort_reference.html |
| 37 | Snort 3 Rule Writing Guide (table of contents) | Cisco Talos | https://docs.snort.org/ |

Zeek's own documentation site (`docs.zeek.org`) gave the same HTTP 429 block as
docs.suricata.io, so for Zeek we only use [33] and [34] from Zeek's official GitHub.

## F. Rulesets and public sample traffic

| # | Title | Organisation | URL |
|---|---|---|---|
| 38 | Emerging Threats Open ruleset download directory | Proofpoint Emerging Threats | https://rules.emergingthreats.net/open/ |
| 39 | Wireshark Wiki: SampleCaptures (files used: `http.cap`, `dns.cap`, `dhcp.pcap`, `arp-storm.pcap`, `NMap-Captures.zip`) | The Wireshark project | https://wiki.wireshark.org/SampleCaptures |
| 40 | Tcpreplay: Sample captures (`smallFlows.pcap`, "well-known public sample set") | Tcpreplay project (AppNeta) | https://tcpreplay.appneta.com/reference/sample-captures/ ; file: https://s3.amazonaws.com/tcpreplay-pcap-files/smallFlows.pcap |

## G. Protocol standards and general guidance

Background sources for the written reports (read 3 December 2026).

| # | Reference | URL |
|---|---|---|
| 45 | K. Scarfone and P. Mell, *Guide to Intrusion Detection and Prevention Systems (IDPS)*, NIST Special Publication 800-94, February 2007. | https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-94.pdf |
| 46 | D. C. Plummer, *An Ethernet Address Resolution Protocol*, RFC 826, November 1982. | https://www.rfc-editor.org/rfc/rfc826 |
| 47 | J. Postel (ed.), *Internet Protocol*, RFC 791, September 1981. | https://www.rfc-editor.org/rfc/rfc791 |
| 48 | J. Postel, *Internet Control Message Protocol*, RFC 792, September 1981. | https://www.rfc-editor.org/rfc/rfc792 |
| 49 | W. Eddy (ed.), *Transmission Control Protocol (TCP)*, RFC 9293, August 2022. | https://www.rfc-editor.org/rfc/rfc9293 |
| 50 | J. Postel, *User Datagram Protocol*, RFC 768, August 1980. | https://www.rfc-editor.org/rfc/rfc768 |
| 51 | P. Mockapetris, *Domain Names - Implementation and Specification*, RFC 1035, November 1987. | https://www.rfc-editor.org/rfc/rfc1035 |
| 52 | R. Fielding, M. Nottingham and J. Reschke (eds.), *HTTP Semantics*, RFC 9110, June 2022. | https://www.rfc-editor.org/rfc/rfc9110 |

## H. Sources we could NOT open

| URL | Problem | What we did instead |
|---|---|---|
| https://docs.suricata.io/ (all pages) | HTTP 429, Cloudflare check | read the same pages from the official GitHub source at tag `suricata-8.0.3` (A) |
| https://docs.zeek.org/ (all pages) | HTTP 429, Cloudflare check | used Zeek's GitHub [33][34] only; no claims from docs.zeek.org |
| https://suricata-update.readthedocs.io/ | not attempted after the two blocks above (same hosting) | used [20] and `suricata-update --help` output (our experiment) |

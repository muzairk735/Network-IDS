# Experiment environment (Phase 3)

Everything below was read from the machine itself (command in brackets), on 25–26 November 2026;
the alerts were collected again on 3 December 2026 with the same versions, rules and recordings.
All experiments ran on this one laptop, inside WSL, one tool at a time.

## Machine

| Item | Value | How we got it |
|---|---|---|
| CPU | 13th Gen Intel Core i7-1355U; WSL sees 12 logical CPUs (6 "cores" × 2 threads) | `lscpu` |
| RAM visible to WSL | 7.6 GiB | `free -h` |
| Windows | 10.0.26300.9974 | `wsl.exe --version` |
| WSL | 3.0.5.0, kernel 6.18.58.1-microsoft-standard-WSL2, mirrored networking (CLAUDE.md) | `wsl.exe --version`, `uname -r` |
| Linux | Ubuntu 26.04.1 LTS | `/etc/os-release` |
| Power/thermal | laptop, not controlled (a limitation: timings can drift) | - |

## Software

| Item | Version | How we got it |
|---|---|---|
| Suricata | **8.0.3 RELEASE**, Ubuntu package `1:8.0.3-1` (universe). Features: NFQ, PCAP_SET_BUFF, AF_PACKET, HAVE_PACKET_FANOUT, LIBCAP_NG, LIBNET1.1, HAVE_HTP_URI_NORMALIZE_HOOK, PCRE_JIT, HAVE_NSS, HTTP2_DECOMPRESSION, HAVE_LUA, HAVE_JA3, HAVE_JA4, HAVE_LIBJANSSON, TLS, TLS_C11, MAGIC, RUST, POPCNT64; SIMD SSE 4.2 | `suricata --build-info` (pasted by the user) |
| Newest upstream Suricata at the time | 8.0.8 (29 Oct 2026); not used, see `suricata_is_analysis.md` §7 | [29] |
| suricata-update | 1.3.7 (package `1.3.7-2`) | `suricata-update --version` |
| Suricata configuration | the packaged `/etc/suricata/suricata.yaml`, unchanged. Only command-line changes: `-r <pcap> -l <log dir> -S <rules> --set unix-command.enabled=no`. Runmode: default for PCAP files (`autofp`, the yaml line `#runmode: autofp` is commented out [2]); pattern matcher `mpm-algo: auto` | `experiments/common.py` |
| Single-thread run for the alerts | Timings use the default mode (12 worker threads). The **alerts** come from one extra run with `--runmode single`, see "Why the alerts come from a single-thread run" below | `experiments/run_tools.py` |
| Hyperscan cache | **not used**: the default cache folder `/var/lib/suricata/cache/sgh` is not writable without root, so Suricata printed a warning and compiled its patterns from scratch on every start. A root install would cache them, so our start-up times are probably higher than a normal root installation's (not measured) | warning in every run's `stderr.txt` |
| Python (LayerGuard) | 3.14.4 in `.venv` | `python -c` |
| Scapy / PyYAML / matplotlib | 2.8.0 / 6.0.4 / 3.11.2 (matplotlib added in Phase 3 for charts) | `python -c` |
| Timing tool | GNU time 1.9 (`/usr/bin/time -v`: wall-clock time and "Maximum resident set size") | `apt-cache policy time` |

## Ruleset (the "standard ruleset" of configuration 2)

| Item | Value |
|---|---|
| Name | **Emerging Threats Open** (Proofpoint), chosen automatically by suricata-update ("No sources configured, will use Emerging Threats Open") |
| Download | `https://rules.emergingthreats.net/open/suricata-8.0.3/emerging.rules.tar.gz`, fetched 26 Nov 2026 21:31 (local time, UTC+5) [38] |
| Version | **11342** (`.../suricata-8.0.3/version.txt`); server `Last-Modified: Wed, 25 Nov 2026 20:19:15 GMT`; newest `updated_at` inside the rules: `2026_11_25` |
| Archive SHA-256 | `993ba9ec3a0a185e30f418a157e1858e2276f27dc8fb7059402d96ead16c0a88` |
| Size | 69,568 rules loaded, **53,593 enabled** (the rest are commented out by ET or disabled by suricata-update: 15 rules for protocols disabled in the yaml: pgsql, modbus, dnp3, enip; 136 enabled for flowbit dependencies). Includes Suricata's own rule files from `/etc/suricata/rules` (decoder, stream, app-layer events) |
| Command (no sudo) | `suricata-update -D experiments/suricata/data -o experiments/suricata/data/rules --no-reload` (log: `experiments/suricata/data/suricata-update.log`, git-ignored) |
| Test | suricata-update ran `suricata -T` on the result: passed |

Configuration 3 ("tuned") = the same file + our 27 rules
(`experiments/suricata/layerguard_equivalent.rules`), concatenated into
`experiments/suricata/data/rules/default_plus_layerguard_equivalent.rules` (53,620 rules).

## Why the alerts come from a single-thread run

When we repeated the experiments on 3 December 2026, Suricata with our rules raised a different
number of alerts on the *same* file. In its default mode Suricata hands the packets of a file to 12
worker threads, which don't finish in the recorded order; rules of the type "more than N in W
seconds" are sensitive to that order. Test on `normal.pcap`, Suricata tuned, four runs each:

| Mode | Alerts in the four runs |
|---|---|
| default (`autofp`, 12 workers) | 5, 7, 8, 9 |
| one thread (`--runmode single`) | 6, 6, 6, 6 (the same alerts each time) |

So `run_tools.py` now reads Suricata's alerts from a single-thread run. LayerGuard has one thread and
always gives the same alerts.

## How to reproduce

```bash
source .venv/bin/activate
python -m pcapgen && python -m pcapgen.evasion && python experiments/make_large_pcap.py
# public captures: see experiments/README.md (download commands + SHA-256)
suricata-update -D experiments/suricata/data -o experiments/suricata/data/rules --no-reload
cat experiments/suricata/data/rules/suricata.rules experiments/suricata/layerguard_equivalent.rules \
    > experiments/suricata/data/rules/default_plus_layerguard_equivalent.rules
./experiments/suricata/validate_rules.sh
# add --repeat 0 to keep the saved timings and only redo the alerts
python experiments/run_tools.py --sets main large --repeat 5
python experiments/run_tools.py --sets evasion external
python experiments/run_tools.py --sets main evasion external --configs suricata_default_extany   # extra check
python experiments/run_tools.py --sets external --only dhcp.pcap --repeat 5                     # start-up timing
python experiments/evaluate.py && python experiments/make_report.py
```
Note: a new ET download (a different version) can change the default/tuned results.

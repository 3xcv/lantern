<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,100:ffb000&height=180&section=header&text=Lantern&fontSize=56&fontColor=ffffff&fontAlignY=34&desc=network%20intrusion%20detection%20from%20packet%20captures&descAlignY=56&descSize=17" alt="Lantern: network intrusion detection from packet captures" width="100%"/>
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=500&size=19&pause=1200&color=FFB000&center=true&vCenter=true&width=640&lines=Network%20IDS%20from%20packet%20captures;9%20behaviour%20detections%20%2B%20Suricata-style%20signatures;IPv4%20and%20IPv6%2C%20EVE%20and%20Zeek-style%20output" alt="Network IDS from packet captures · 9 behaviour detections + Suricata-style signatures · IPv4 and IPv6, EVE and Zeek-style output"/>
</p>

<p align="center">
  <a href="https://github.com/3xcv/lantern/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/3xcv/lantern/tests.yml?branch=main&style=for-the-badge&label=tests&labelColor=0d1117" alt="tests"/></a>
  <a href="https://github.com/3xcv/lantern/releases/latest"><img src="https://img.shields.io/github/v/release/3xcv/lantern?style=for-the-badge&labelColor=0d1117&color=00d4ff" alt="latest release"/></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&labelColor=0d1117" alt="Python: 3.10+"/>
  <img src="https://img.shields.io/badge/Dependencies-none-2ea44f?style=for-the-badge&labelColor=0d1117" alt="Dependencies: none"/>
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge&labelColor=0d1117" alt="License: MIT"/>
</p>
<p align="center">
  <img src="https://img.shields.io/badge/Suricata-style%20rules-EF3B2D?style=for-the-badge&labelColor=0d1117" alt="Suricata: style rules"/>
  <img src="https://img.shields.io/badge/IPv6-supported-6f42c1?style=for-the-badge&labelColor=0d1117" alt="IPv6: supported"/>
</p>

<p align="center"><a href="#quick-start">Quick start</a> · <a href="#detections">Detections</a> · <a href="#the-demo-attack-story">The demo attack story</a> · <a href="#response-ips-mode">Response (IPS mode)</a> · <a href="#security-of-the-tool-itself">Security of the tool itself</a> · <a href="#tests">Tests</a></p>

---

<p align="center"><img src="docs/demo.gif" alt="Lantern analysing the demo capture: 21 alerts from signatures and behaviour detections" width="100%"/></p>

Lantern is a network intrusion detection system (NIDS) with an IPS-style response option. It reads packet captures
(`.pcap` / `.pcapng` from Wireshark or tcpdump) and reconstructs connections. It finds attacks two ways:

- **behavioural detections**: scans, brute force, floods, DNS tunneling, ARP spoofing, C2 beaconing, data
  exfiltration
- **signature rules** written in a subset of the **Suricata** rule language

Every alert is mapped to **MITRE ATT&CK**. Lantern writes Suricata-style JSON alerts, a Zeek-style connection log, a
Markdown incident report, and ready-to-review firewall scripts that block the attackers.

It is pure Python 3.10+ standard library: the packet parsing, protocol decoding and rule engine are written from
scratch, with no Scapy, no dpkt and no libpcap.

```
 .pcap / .pcapng ─> capture reader ─> decoders ─────────> detection engine ──┬─> alerts.jsonl  (Suricata EVE style)
 (Wireshark,         (pcap, pcapng)   Ethernet/VLAN/SLL     9 behavioural     ├─> conn.csv      (Zeek style)
  tcpdump)                            ARP IPv4 IPv6 TCP     12 signatures     ├─> report.md     (incident report)
                                      UDP ICMP DNS HTTP TLS + threat intel    └─> block.sh / block.ps1 (response)
                                              └─> flow tracker ─> beaconing + exfiltration analysis
```

**What this project demonstrates:** packet-level protocol knowledge (Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, HTTP,
TLS), network detection engineering (behavioural and signature-based), Suricata rule writing, MITRE ATT&CK mapping,
threat-intel matching, incident response (containment without blocking your own network), and defensive coding
against hostile input.

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | how each stage works: capture formats, decoders, flow tracking, the engines, outputs |
| [docs/DETECTIONS.md](docs/DETECTIONS.md) | every detection: how it decides, false positives, and an L1 triage playbook |
| [docs/WRITING-RULES.md](docs/WRITING-RULES.md) | the supported Suricata rule syntax, with examples |
| [docs/sample-report.md](docs/sample-report.md) | the report Lantern writes for the demo attack |

## Quick start

```bash
python -m lantern demo
```

This writes `samples/demo.pcap`: one hour of office traffic (about 23,000 packets) with an attack story hidden in
it. Lantern then analyses the capture, prints the alerts and writes the results to `output/`.

```
CRITICAL 2026-12-09 17:46:24  SID:1000004  T1190      Log4Shell JNDI lookup (CVE-2021-44228)               203.0.113.45
HIGH     2026-12-09 17:53:49  LN-003       T1110      Brute force against a login service                  203.0.113.45
HIGH     2026-12-09 18:03:57  LN-005       T1071.004  DNS tunneling                                        10.0.0.23
HIGH     2026-12-09 18:32:39  LN-008       T1071.001  C2 beaconing                                         10.0.0.23
...
```

You can open `samples/demo.pcap` in Wireshark to look at the same attacks packet by packet.

Analyse your own capture:

```bash
python -m lantern analyze capture.pcapng            # alerts, conn log, report
python -m lantern analyze capture.pcapng --block    # + block.sh / block.ps1 for high and critical alerts
python -m lantern --config my-network.json analyze capture.pcapng
python -m lantern rules                             # list every detection and signature
```

Capture traffic to analyse with `tcpdump -i eth0 -w capture.pcap`, or with Wireshark (File > Save As, pcapng).

## Detections

| ID | Detection | How it decides | ATT&CK | Severity |
|---|---|---|---|---|
| LN-001 | Port scan | one source sends SYNs to 15+ ports of one host within 60 s | T1046 | medium |
| LN-002 | Internal host sweep | one source probes 15+ internal hosts (ping or SYN) within 60 s | T1018 | medium |
| LN-003 | Brute force | 10+ connection attempts to a login port (SSH, RDP, SMB, FTP, Telnet, SQL, VNC) within 60 s | T1110 | high |
| LN-004 | SYN flood | 300+ SYNs to one service within 10 s | T1499.001 | high |
| LN-005 | DNS tunneling | 10+ queries under one domain with a 30+ character, high-entropy label within 5 min | T1071.004 | high |
| LN-006 | ARP spoofing | the MAC address answering for an IP changes | T1557.002 | high |
| LN-007 | Known-bad indicator | an IP, DNS name, TLS SNI or HTTP Host on the threat-intel list | T1071 | high |
| LN-008 | C2 beaconing | 8+ connections to one outside host at regular intervals (jitter 15% or less) | T1071.001 | high |
| LN-009 | Large outbound transfer | 50 MB+ sent from an internal host to one outside host | T1048 | high |
| SID:1000001-6 | Web attacks: SQL injection (2), path traversal, Log4Shell, Shellshock, command injection | signature | T1190 | high / critical |
| SID:1000010 | Attack tool User-Agent (sqlmap, nikto, nmap, gobuster...) | signature | T1595.002 | low |
| SID:1000020-22 | Cleartext credentials: FTP password, HTTP Basic auth, Telnet | signature | T1040 | medium |
| SID:1000030 | Executable or script downloaded over HTTP | signature | T1105 | medium |
| SID:1000031 | PowerShell User-Agent on the network | signature | T1059.001 | medium |

Each detection fires once per attacker or target, then stays quiet for that entity for 10 minutes. A 2,000-packet
flood is one alert, not 2,000. All thresholds can be changed in a JSON config (see
[`config.example.json`](config.example.json)).

## The demo attack story

| Minute | Actor | What happens | Caught by |
|---|---|---|---|
| +5 | 203.0.113.45 | Ping sweep of the network | LN-002 |
| +8 | 203.0.113.45 | Port scan of the web server (100 ports) | LN-001 |
| +12 | 203.0.113.45 | sqlmap, SQL injection, path traversal, Log4Shell, Shellshock, command injection | SID 1000001-1000006, 1000010 |
| +15 | 10.0.0.23 | Downloads `update.ps1` with PowerShell | SID 1000030, 1000031 |
| +16 | 10.0.0.23 | Beacons to 198.51.100.200:443 every 60 s | LN-008 |
| +20 | 203.0.113.45 | 40 SSH login attempts | LN-003 |
| +25 | spoofed | 2,000-packet SYN flood against the web server | LN-004 |
| +30 | 10.0.0.23 | Smuggles data out in DNS TXT queries | LN-005 |
| +33 | 10.0.0.42 | Resolves `evil-c2.example` and connects to it | LN-007 |
| +35 | 10.0.0.66 | Claims to be the gateway with forged ARP replies | LN-006 |
| +40 | 10.0.0.27-29 | FTP password, HTTP Basic auth and Telnet in cleartext | SID 1000020-1000022 |
| +45 | 10.0.0.23 | Uploads 60 MB to 203.0.113.99 | LN-009 |

The normal traffic around it is built to tempt false positives:
- an 80 MB backup to the NAS (big, but internal)
- a telemetry agent that phones home every 5 minutes, with random jitter
- monitoring pings to five servers every minute
- CDN lookups with long hashed DNS names

All addresses come from ranges reserved for documentation (RFC 5737, RFC 2544, RFC 2606).

## Response (IPS mode)

`--block` turns high and critical alerts into two scripts, `block.sh` (iptables) and `block.ps1` (Windows Firewall):

- **Outside attackers** are blocked inbound.
- **Outside hosts that internal machines talked to** (C2 servers, exfiltration targets, known-bad IPs) are blocked
  outbound.
- **Internal hosts are never blocked.** They are listed for isolation and investigation, because blocking your own
  machine hides the problem and can cause an outage.
- **Your own scanners or gateways** are protected with `--allow IP ...`.

Lantern only writes the scripts and never runs them. A person reviews them first, which is how real SOCs handle
automated response.

## Security of the tool itself

Packets are attacker-controlled input, so:

- Every decoder is bounds-checked. A malformed or truncated frame is skipped, never fatal. The tests feed thousands
  of fuzzed and truncated frames through the decoders.
- DNS name decompression has a loop limit, so a crafted packet cannot hang the parser.
- Only addresses that parse as valid IPv4 or IPv6 are written into the generated scripts. A crafted value can never inject a
  shell command.
- Rules are validated when they load. An unknown keyword or a bad regex stops the run with the file and line number,
  instead of being silently skipped.

## Tests

```bash
python -m unittest discover -s tests -v
```

The 18 tests check that:
- **every detection fires exactly once** on the demo attack
- **normal traffic alone produces zero alerts**
- every full packet in the demo capture has valid RFC 1071 checksums
- pcapng with nanosecond timestamps reads correctly
- fuzzed frames never crash the decoders
- the rule parser rejects bad rules
- thresholds can be overridden from the config
- block scripts never target internal hosts

CI runs the suite on Linux and Windows with Python 3.10 to 3.13.

## Limitations

- **Offline analysis:** Lantern reads capture files and does not sniff live traffic. A live mode would need raw
  sockets or Npcap/libpcap.
- **No fragment reassembly:** IPv4 and IPv6 fragments after the first are skipped and counted in the "skipped"
  figure. IPv6 is decoded through its extension headers (hop-by-hop, routing, destination options, AH,
  fragment). ESP-encrypted IPv6 is skipped.
- **No stream reassembly:** signatures match each packet on its own, so an attack split across TCP segments can
  slip past. Suricata reassembles streams.
- **No HTTPS inspection:** encrypted traffic is judged by metadata (SNI, timing, volume), which is exactly what
  beaconing and exfiltration detection use.

## Project layout

```
lantern/
  pcap.py        pcap + pcapng reader, pcap writer
  decode.py      Ethernet/VLAN/SLL, ARP, IPv4, IPv6, TCP, UDP, ICMP(v6), DNS, HTTP, TLS SNI
  rules.py       Suricata-subset rule parser and matcher
  detect.py      behavioural detections, flow tracking, beaconing and exfiltration analysis
  output.py      EVE alerts, conn log, Markdown report, block scripts
  samples.py     demo capture generator (valid checksums)
  __main__.py    CLI
rules/lantern.rules     signature rules
intel/indicators.txt    threat-intel IPs and domains
config.example.json     home network and thresholds
tests/                  unittest suite
docs/                   architecture, detections and playbooks, rule writing, sample report
```

## License

MIT. See [LICENSE](LICENSE).

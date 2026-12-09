# Changelog

## 1.0.0 (2026-12-10)

- pcap and pcapng reader (Ethernet, VLAN, Linux SLL, raw IP) and decoders for ARP, IPv4, TCP, UDP, ICMP, DNS, HTTP
  and TLS SNI. Standard library only.
- 9 behavioural detections: port scan, host sweep, brute force, SYN flood, DNS tunneling, ARP spoofing, known-bad
  indicators, C2 beaconing, large outbound transfers.
- Signature engine for a subset of the Suricata rule language, with 12 rules mapped to MITRE ATT&CK.
- Outputs: Suricata EVE-style alerts, Zeek-style connection log, Markdown incident report.
- IPS-style response: iptables and Windows Firewall block scripts, with isolation advice for internal hosts and an
  allow-list.
- Demo capture with a 21-step attack story. 18 tests, with CI on Linux and Windows (Python 3.10 to 3.13).

# Changelog

## 1.1.0 (2026-12-24)

- **IPv6 support.** IPv6 packets are decoded through hop-by-hop, routing, destination-options, AH and fragment
  headers, on Ethernet, VLAN, Linux SLL and raw-IP captures. Before, they were skipped. Every detection and
  signature now works on IPv6. The ping-sweep detector counts ICMPv6 echo requests (type 128). Checked on a real
  capture taken with tcpdump in WSL on the loopback interface: all 78 packets decoded, and the scanner User-Agent
  and SSH brute force were detected.
- **Default HOME_NET includes IPv6 private ranges** (`fc00::/7` unique local, `fe80::/10` link-local).
- **Block scripts handle IPv6:** `ip6tables` for v6 addresses, `iptables` for v4. Only addresses that parse as
  valid IPs are written.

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

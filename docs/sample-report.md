# Lantern Network Intrusion Report

Capture `demo.pcap`: 2026-12-09 17:36:35 to 2026-12-09 18:36:02 UTC.

## Summary

- Packets analysed: **23,137**, connections: **3,813**
- Alerts: **21** (critical: 2, high: 11, medium: 7, low: 1)
- Services seen: other tcp (2148), http (578), tls (557), dns (530)
- Top talkers by bytes: `10.0.0.21` (80.1 MB), `10.0.0.23` (60.1 MB), `10.0.0.5` (9.0 MB), `198.18.1.9` (1.1 MB), `198.18.7.8` (1.0 MB)

## ATT&CK coverage

| Tactic | Technique | Alert |
|---|---|---|
| Command and Control | [T1071](https://attack.mitre.org/techniques/T1071/) | Contact with known-bad indicator |
| Command and Control | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | C2 beaconing |
| Command and Control | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | DNS tunneling |
| Command and Control | [T1105](https://attack.mitre.org/techniques/T1105/) | Executable or script downloaded over cleartext HTTP |
| Credential Access | [T1040](https://attack.mitre.org/techniques/T1040/) | FTP password sent in cleartext |
| Credential Access | [T1040](https://attack.mitre.org/techniques/T1040/) | HTTP Basic authentication over cleartext HTTP |
| Credential Access | [T1040](https://attack.mitre.org/techniques/T1040/) | Telnet session (cleartext remote login) |
| Credential Access | [T1110](https://attack.mitre.org/techniques/T1110/) | Brute force against a login service |
| Credential Access | [T1557.002](https://attack.mitre.org/techniques/T1557/002/) | ARP spoofing |
| Discovery | [T1018](https://attack.mitre.org/techniques/T1018/) | Host sweep of the internal network |
| Discovery | [T1046](https://attack.mitre.org/techniques/T1046/) | Port scan |
| Execution | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell User-Agent on the network |
| Exfiltration | [T1048](https://attack.mitre.org/techniques/T1048/) | Large outbound data transfer |
| Impact | [T1499.001](https://attack.mitre.org/techniques/T1499/001/) | SYN flood |
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | SQL injection: UNION SELECT in URI |
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | SQL injection: boolean tautology in URI |
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Path traversal in URI |
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Log4Shell JNDI lookup (CVE-2021-44228) |
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Shellshock function definition in header (CVE-2014-6271) |
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | OS command injection in URI |
| Reconnaissance | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Attack tool User-Agent |

## Timeline

| Time (UTC) | Severity | ID | Alert | Entity |
|---|---|---|---|---|
| 2026-12-09 17:41:35 | medium | LN-002 | Host sweep of the internal network | `203.0.113.45` |
| 2026-12-09 17:44:35 | medium | LN-001 | Port scan | `203.0.113.45` |
| 2026-12-09 17:48:35 | high | SID:1000001 | SQL injection: UNION SELECT in URI | `203.0.113.45` |
| 2026-12-09 17:48:35 | low | SID:1000010 | Attack tool User-Agent | `203.0.113.45` |
| 2026-12-09 17:48:50 | high | SID:1000002 | SQL injection: boolean tautology in URI | `203.0.113.45` |
| 2026-12-09 17:49:05 | high | SID:1000003 | Path traversal in URI | `203.0.113.45` |
| 2026-12-09 17:49:20 | critical | SID:1000004 | Log4Shell JNDI lookup (CVE-2021-44228) | `203.0.113.45` |
| 2026-12-09 17:49:35 | critical | SID:1000005 | Shellshock function definition in header (CVE-2014-6271) | `203.0.113.45` |
| 2026-12-09 17:49:50 | high | SID:1000006 | OS command injection in URI | `203.0.113.45` |
| 2026-12-09 17:51:35 | medium | SID:1000030 | Executable or script downloaded over cleartext HTTP | `10.0.0.23` |
| 2026-12-09 17:51:35 | medium | SID:1000031 | PowerShell User-Agent on the network | `10.0.0.23` |
| 2026-12-09 17:56:45 | high | LN-003 | Brute force against a login service | `203.0.113.45` |
| 2026-12-09 18:01:35 | high | LN-004 | SYN flood | `10.0.0.5:80` |
| 2026-12-09 18:06:53 | high | LN-005 | DNS tunneling | `10.0.0.23` |
| 2026-12-09 18:09:35 | high | LN-007 | Contact with known-bad indicator | `10.0.0.42` |
| 2026-12-09 18:11:35 | high | LN-006 | ARP spoofing | `10.0.0.1` |
| 2026-12-09 18:16:35 | medium | SID:1000020 | FTP password sent in cleartext | `10.0.0.27` |
| 2026-12-09 18:17:05 | medium | SID:1000021 | HTTP Basic authentication over cleartext HTTP | `10.0.0.28` |
| 2026-12-09 18:17:35 | medium | SID:1000022 | Telnet session (cleartext remote login) | `10.0.0.29` |
| 2026-12-09 18:21:37 | high | LN-009 | Large outbound data transfer | `10.0.0.23` |
| 2026-12-09 18:35:35 | high | LN-008 | C2 beaconing | `10.0.0.23` |

## Alert details

### SID:1000004: Log4Shell JNDI lookup (CVE-2021-44228) (critical)

- When: 2026-12-09 17:49:20 UTC. Entity: `203.0.113.45`. Matching items: 1
- ATT&CK: T1190 (Initial Access). attempted-admin

```
2026-12-09 17:49:20 TCP 203.0.113.45:51524 -> 10.0.0.5:80 GET /
```

### SID:1000005: Shellshock function definition in header (CVE-2014-6271) (critical)

- When: 2026-12-09 17:49:35 UTC. Entity: `203.0.113.45`. Matching items: 1
- ATT&CK: T1190 (Initial Access). attempted-admin

```
2026-12-09 17:49:35 TCP 203.0.113.45:51278 -> 10.0.0.5:80 GET /cgi-bin/status
```

### SID:1000001: SQL injection: UNION SELECT in URI (high)

- When: 2026-12-09 17:48:35 UTC. Entity: `203.0.113.45`. Matching items: 1
- ATT&CK: T1190 (Initial Access). web-application-attack

```
2026-12-09 17:48:35 TCP 203.0.113.45:51918 -> 10.0.0.5:80 GET /products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users--
```

### SID:1000002: SQL injection: boolean tautology in URI (high)

- When: 2026-12-09 17:48:50 UTC. Entity: `203.0.113.45`. Matching items: 1
- ATT&CK: T1190 (Initial Access). web-application-attack

```
2026-12-09 17:48:50 TCP 203.0.113.45:53407 -> 10.0.0.5:80 GET /login.php?user=admin'%20OR%20'1'='1&pass=x
```

### SID:1000003: Path traversal in URI (high)

- When: 2026-12-09 17:49:05 UTC. Entity: `203.0.113.45`. Matching items: 1
- ATT&CK: T1190 (Initial Access). web-application-attack

```
2026-12-09 17:49:05 TCP 203.0.113.45:52804 -> 10.0.0.5:80 GET /download.php?file=../../../../etc/passwd
```

### SID:1000006: OS command injection in URI (high)

- When: 2026-12-09 17:49:50 UTC. Entity: `203.0.113.45`. Matching items: 1
- ATT&CK: T1190 (Initial Access). web-application-attack

```
2026-12-09 17:49:50 TCP 203.0.113.45:54300 -> 10.0.0.5:80 GET /ping.php?host=127.0.0.1;id
```

### LN-003: Brute force against a login service (high)

- When: 2026-12-09 17:56:45 UTC. Entity: `203.0.113.45`. Matching items: 10
- ATT&CK: T1110 (Credential Access). 10 connection attempts to 10.0.0.5:22 in 60 s

```
2026-12-09 17:56:37 TCP 203.0.113.45:59308 -> 10.0.0.5:22 [S]
2026-12-09 17:56:38 TCP 203.0.113.45:59495 -> 10.0.0.5:22 [S]
2026-12-09 17:56:39 TCP 203.0.113.45:53084 -> 10.0.0.5:22 [S]
2026-12-09 17:56:41 TCP 203.0.113.45:52667 -> 10.0.0.5:22 [S]
2026-12-09 17:56:42 TCP 203.0.113.45:61245 -> 10.0.0.5:22 [S]
2026-12-09 17:56:43 TCP 203.0.113.45:60829 -> 10.0.0.5:22 [S]
2026-12-09 17:56:44 TCP 203.0.113.45:51202 -> 10.0.0.5:22 [S]
2026-12-09 17:56:45 TCP 203.0.113.45:57959 -> 10.0.0.5:22 [S]
```

### LN-004: SYN flood (high)

- When: 2026-12-09 18:01:35 UTC. Entity: `10.0.0.5:80`. Matching items: 300
- ATT&CK: T1499.001 (Impact). 300 SYNs from 174 sources in 10 s

```
2026-12-09 18:01:35 TCP 198.51.100.112:59308 -> 10.0.0.5:80 [S]
2026-12-09 18:01:35 TCP 198.51.100.35:53803 -> 10.0.0.5:80 [S]
2026-12-09 18:01:35 TCP 198.51.100.60:61064 -> 10.0.0.5:80 [S]
2026-12-09 18:01:35 TCP 198.51.100.187:51469 -> 10.0.0.5:80 [S]
2026-12-09 18:01:35 TCP 198.51.100.180:53484 -> 10.0.0.5:80 [S]
2026-12-09 18:01:35 TCP 198.51.100.157:54117 -> 10.0.0.5:80 [S]
2026-12-09 18:01:35 TCP 198.51.100.6:58368 -> 10.0.0.5:80 [S]
2026-12-09 18:01:35 TCP 198.51.100.235:54593 -> 10.0.0.5:80 [S]
```

### LN-005: DNS tunneling (high)

- When: 2026-12-09 18:06:53 UTC. Entity: `10.0.0.23`. Matching items: 10
- ATT&CK: T1071.004 (Command and Control). 10 long high-entropy queries under tunnel-data.example in 300 s

```
2026-12-09 18:06:39 UDP 10.0.0.23:56583 -> 10.0.0.2:53 DNS 5m7l2jompbqqgqgltxws56xfp2him4insoyrqxsxdlc2q64cx3ipco57ra.2.t.tunnel-data.example
2026-12-09 18:06:41 UDP 10.0.0.23:62336 -> 10.0.0.2:53 DNS emswk744hvhp45qcltin2fo4seiy7nkellhrptz6zfpxms4xenaalehrbu.3.t.tunnel-data.example
2026-12-09 18:06:43 UDP 10.0.0.23:59480 -> 10.0.0.2:53 DNS zaxhhoevwjqlupemun4cmz6cwzsfrjjxn4n2uv5f6lz6a6eznn62dulir4.4.t.tunnel-data.example
2026-12-09 18:06:45 UDP 10.0.0.23:52352 -> 10.0.0.2:53 DNS q3jenywmltasyjcxv27suwajd3mnjunyk2mc7ypdsd5cuqtpg4nb2xd52q.5.t.tunnel-data.example
2026-12-09 18:06:47 UDP 10.0.0.23:60683 -> 10.0.0.2:53 DNS dstwdcqywc4rcdxry4ln2jx3dhm6tic3pq6quoffgz7fp2bhuxbzv4gtwy.6.t.tunnel-data.example
2026-12-09 18:06:49 UDP 10.0.0.23:63602 -> 10.0.0.2:53 DNS ywsobmipda6waf3mmfpk5tvch6cp6jxqy6emv2ohjhgsmatd7j54xesfhi.7.t.tunnel-data.example
2026-12-09 18:06:51 UDP 10.0.0.23:60783 -> 10.0.0.2:53 DNS 3s7k3rq7i64ufu4u32nqz73ixstnw3jfr7b2pvpa6mlighzclk7kt5rnru.8.t.tunnel-data.example
2026-12-09 18:06:53 UDP 10.0.0.23:52151 -> 10.0.0.2:53 DNS 37ckiuh27aigv434qwgeuhrz2ce2d4ehomsbqk46hqjsppo4ht24ghsy3a.9.t.tunnel-data.example
```

### LN-007: Contact with known-bad indicator (high)

- When: 2026-12-09 18:09:35 UTC. Entity: `10.0.0.42`. Matching items: 1
- ATT&CK: T1071 (Command and Control). 10.0.0.42 contacted known-bad domain evil-c2.example

```
2026-12-09 18:09:35 UDP 10.0.0.42:65015 -> 10.0.0.2:53 DNS evil-c2.example
```

### LN-006: ARP spoofing (high)

- When: 2026-12-09 18:11:35 UTC. Entity: `10.0.0.1`. Matching items: 1
- ATT&CK: T1557.002 (Credential Access). 10.0.0.1 moved from 02:00:0a:00:00:01 to 02:00:0a:00:00:42: find and isolate the device with MAC 02:00:0a:00:00:42

```
2026-12-09 18:11:35 ARP reply 10.0.0.1 is-at 02:00:0a:00:00:42
```

### LN-009: Large outbound data transfer (high)

- When: 2026-12-09 18:21:37 UTC. Entity: `10.0.0.23`. Matching items: 1
- ATT&CK: T1048 (Exfiltration). 60.0 MB sent from 10.0.0.23 to 203.0.113.99

```
2026-12-09 18:21:35 TCP 10.0.0.23:50334 -> 203.0.113.99:443 sent 60,037,840 bytes
```

### LN-008: C2 beaconing (high)

- When: 2026-12-09 18:35:35 UTC. Entity: `10.0.0.23`. Matching items: 44
- ATT&CK: T1071.001 (Command and Control). 44 connections every 60 s (jitter 0.7%) to cdn-update.example

```
2026-12-09 18:28:34 TCP 10.0.0.23:51953 -> 198.51.100.200:443 1061 bytes
2026-12-09 18:29:35 TCP 10.0.0.23:60289 -> 198.51.100.200:443 1061 bytes
2026-12-09 18:30:35 TCP 10.0.0.23:63521 -> 198.51.100.200:443 1061 bytes
2026-12-09 18:31:34 TCP 10.0.0.23:57040 -> 198.51.100.200:443 1061 bytes
2026-12-09 18:32:34 TCP 10.0.0.23:50619 -> 198.51.100.200:443 1061 bytes
2026-12-09 18:33:35 TCP 10.0.0.23:57873 -> 198.51.100.200:443 1061 bytes
2026-12-09 18:34:34 TCP 10.0.0.23:59488 -> 198.51.100.200:443 1061 bytes
2026-12-09 18:35:35 TCP 10.0.0.23:50863 -> 198.51.100.200:443 1061 bytes
```

### LN-002: Host sweep of the internal network (medium)

- When: 2026-12-09 17:41:35 UTC. Entity: `203.0.113.45`. Matching items: 15
- ATT&CK: T1018 (Discovery). 15 internal hosts probed in 60 s

```
2026-12-09 17:41:35 ICMP 203.0.113.45 -> 10.0.0.8
2026-12-09 17:41:35 ICMP 203.0.113.45 -> 10.0.0.9
2026-12-09 17:41:35 ICMP 203.0.113.45 -> 10.0.0.10
2026-12-09 17:41:35 ICMP 203.0.113.45 -> 10.0.0.11
2026-12-09 17:41:35 ICMP 203.0.113.45 -> 10.0.0.12
2026-12-09 17:41:35 ICMP 203.0.113.45 -> 10.0.0.13
2026-12-09 17:41:35 ICMP 203.0.113.45 -> 10.0.0.14
2026-12-09 17:41:35 ICMP 203.0.113.45 -> 10.0.0.15
```

### LN-001: Port scan (medium)

- When: 2026-12-09 17:44:35 UTC. Entity: `203.0.113.45`. Matching items: 15
- ATT&CK: T1046 (Discovery). 15 ports on 10.0.0.5 in 60 s

```
2026-12-09 17:44:35 TCP 203.0.113.45:52177 -> 10.0.0.5:44 [S]
2026-12-09 17:44:35 TCP 203.0.113.45:55160 -> 10.0.0.5:719 [S]
2026-12-09 17:44:35 TCP 203.0.113.45:61031 -> 10.0.0.5:467 [S]
2026-12-09 17:44:35 TCP 203.0.113.45:64451 -> 10.0.0.5:178 [S]
2026-12-09 17:44:35 TCP 203.0.113.45:55772 -> 10.0.0.5:400 [S]
2026-12-09 17:44:35 TCP 203.0.113.45:64878 -> 10.0.0.5:707 [S]
2026-12-09 17:44:35 TCP 203.0.113.45:53894 -> 10.0.0.5:494 [S]
2026-12-09 17:44:35 TCP 203.0.113.45:64530 -> 10.0.0.5:633 [S]
```

### SID:1000030: Executable or script downloaded over cleartext HTTP (medium)

- When: 2026-12-09 17:51:35 UTC. Entity: `10.0.0.23`. Matching items: 1
- ATT&CK: T1105 (Command and Control). policy-violation

```
2026-12-09 17:51:35 TCP 10.0.0.23:56364 -> 198.51.100.200:80 GET /update.ps1
```

### SID:1000031: PowerShell User-Agent on the network (medium)

- When: 2026-12-09 17:51:35 UTC. Entity: `10.0.0.23`. Matching items: 1
- ATT&CK: T1059.001 (Execution). trojan-activity

```
2026-12-09 17:51:35 TCP 10.0.0.23:56364 -> 198.51.100.200:80 GET /update.ps1
```

### SID:1000020: FTP password sent in cleartext (medium)

- When: 2026-12-09 18:16:35 UTC. Entity: `10.0.0.27`. Matching items: 1
- ATT&CK: T1040 (Credential Access). policy-violation

```
2026-12-09 18:16:35 TCP 10.0.0.27:63779 -> 10.0.0.10:21 [PA]
```

### SID:1000021: HTTP Basic authentication over cleartext HTTP (medium)

- When: 2026-12-09 18:17:05 UTC. Entity: `10.0.0.28`. Matching items: 1
- ATT&CK: T1040 (Credential Access). policy-violation

```
2026-12-09 18:17:05 TCP 10.0.0.28:58862 -> 10.0.0.12:80 GET /admin
```

### SID:1000022: Telnet session (cleartext remote login) (medium)

- When: 2026-12-09 18:17:35 UTC. Entity: `10.0.0.29`. Matching items: 1
- ATT&CK: T1040 (Credential Access). policy-violation

```
2026-12-09 18:17:35 TCP 10.0.0.29:58104 -> 10.0.0.13:23 [PA]
```

### SID:1000010: Attack tool User-Agent (low)

- When: 2026-12-09 17:48:35 UTC. Entity: `203.0.113.45`. Matching items: 1
- ATT&CK: T1595.002 (Reconnaissance). attempted-recon

```
2026-12-09 17:48:35 TCP 203.0.113.45:51918 -> 10.0.0.5:80 GET /products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users--
```

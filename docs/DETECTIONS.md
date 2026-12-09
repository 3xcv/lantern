# Detections and triage playbooks

For each detection: what it looks for, what else can trigger it, and what an L1 analyst does next. Every playbook
follows the same four steps:

1. **Validate:** read the evidence in the alert. Is it real, or does it have a harmless cause?
2. **Scope:** what else did this IP or host do? Search `conn.csv` and the other alerts for it.
3. **Decide:** close it as a false positive with a note, or escalate to L2 with what you found.
4. **Contain:** after L2 or the playbook approves, block, isolate or reset.

Useful shortcut: open the capture in Wireshark and use the evidence's IPs and ports as a display filter, such as
`ip.addr == 203.0.113.45 && tcp.port == 22`.

---

## Behavioural detections

### LN-001 Port scan (T1046 Network Service Discovery), medium
**Logic:** SYN packets from one source to 15 or more different ports on one host within 60 s.
**False positives:** your own vulnerability scanner (Nessus, Qualys) and some monitoring tools. Put their IPs in
`--allow` for response, and ask whether they should be scanning at all.
**Triage:**
- Which ports answered with SYN-ACK? In `conn.csv`, look for `state = RST` or `SF` rows from this source. Those ports
  are open and are where the attacker goes next.
- Is the source internal? An internal workstation scanning is far more serious than internet noise.
- Watch the same IP for LN-003 and web signatures: scans come before attacks.

### LN-002 Internal host sweep (T1018 Remote System Discovery), medium
**Logic:** one source probes 15 or more internal hosts (ICMP echo or TCP SYN) within 60 s.
**False positives:** network monitoring, inventory and backup servers.
**Triage:** from outside, block it at the perimeter. From inside, an unknown workstation mapping the network is a
classic sign of a foothold doing discovery: escalate.

### LN-003 Brute force (T1110 Brute Force), high
**Logic:** 10 or more connection attempts from one source to one login service (SSH 22, RDP 3389, SMB 445, FTP 21,
Telnet 23, MSSQL 1433, MySQL 3306, VNC 5900) within 60 s.
**False positives:** a script or service with a wrong saved password, and load-balancer health checks.
**Triage:**
- Look at the connection durations in `conn.csv`. Many short sessions mean failed logins. One long session at the
  end may mean **success**.
- Check the server's own auth log for an accepted login from that IP.
- Contain: block the IP, and make sure SSH keys / MFA are enforced and RDP isn't exposed to the internet.

### LN-004 SYN flood (T1499.001 OS Exhaustion Flood), high
**Logic:** 300 or more SYNs to one service within 10 s, usually from many spoofed sources.
**False positives:** a real traffic spike (a sale, a news mention): those connections finish the handshake.
**Triage:** count how many SYNs got an answer and finished (`state` in `conn.csv`). Blocking spoofed sources does
not help: mitigation is SYN cookies, rate limiting, or upstream DDoS protection. Escalate to the network team.

### LN-005 DNS tunneling (T1071.004 DNS), high
**Logic:** 10 or more queries from one host under one domain, each with a label of 30+ characters and Shannon
entropy of 3.5 bits per character or more, within 5 minutes. Encoded data looks random. Real hostnames don't.
**False positives:** some CDNs and anti-virus products put hashes in DNS names. They usually use well-known
domains, so check the domain's reputation.
**Triage:**
- Try to decode a label. Base32 or base64 that turns into readable data confirms the tunnel.
- Note the query type: TXT and NULL queries carry more data back.
- Contain: block the domain at the DNS resolver, isolate the host, and escalate. It is already compromised.

### LN-006 ARP spoofing (T1557.002 ARP Cache Poisoning), high
**Logic:** an ARP reply says an IP now belongs to a different MAC address than before.
**False positives:** a replaced network card, a VM that moved, a router failover pair (VRRP/HSRP).
**Triage:**
- Find the switch port with the new MAC (from the switch's MAC table).
- If the claimed IP is the **gateway**, every machine on the network may be sending its traffic through the
  attacker (man-in-the-middle). Treat it as urgent.
- Contain: shut the switch port or isolate the device. Long term: Dynamic ARP Inspection on the switches.

### LN-007 Known-bad indicator (T1071 Application Layer Protocol), high
**Logic:** an IP, DNS query, TLS SNI or HTTP Host matches `intel/indicators.txt`. A domain also matches its
subdomains.
**False positives:** stale threat intel (an IP reassigned to a new owner), or sinkholed domains.
**Triage:**
- Check the indicator on VirusTotal / AbuseIPDB: why is it listed and how recently?
- A DNS lookup alone may mean a blocked attempt. A completed TCP session (`state = SF` in `conn.csv`) means data
  moved.
- Contain: block the indicator outbound and isolate the internal host.

### LN-008 C2 beaconing (T1071.001 Web Protocols), high
**Logic:** 8 or more connections from one internal host to one outside host and port, at gaps of 10 s or more with
a jitter (standard deviation ÷ mean of the gaps) of 15% or less. People are irregular, malware runs on a timer.
**False positives:** software update checks, telemetry agents, NTP-like sync, health checks. Most add random
jitter, which is why the demo's telemetry agent does not trigger it.
**Triage:**
- Look at the TLS SNI or Host in the alert detail, and at the domain's age and reputation.
- Which process makes the connections? Ask the EDR, or run `netstat -b` on the host.
- Contain: block the destination outbound and isolate the host. Beaconing means the attacker can send commands.

### LN-009 Large outbound transfer (T1048 Exfiltration Over Alternative Protocol), high
**Logic:** 50 MB or more sent from one internal host to one outside host during the capture.
**False positives:** cloud backups, uploads to OneDrive or Google Drive, video calls. Put known services in a
config or an allow-list.
**Triage:**
- Is the destination a known business service?
- Does the host have other alerts? Exfiltration after beaconing or tunneling (as in the demo) is a confirmed
  incident.
- Contain: block the destination, isolate the host, and escalate as a possible data breach. Legal and privacy
  teams may need to be told.

---

## Signature rules

### SID 1000001-1000006 Web application attacks (T1190 Exploit Public-Facing Application), high / critical
SQL injection (UNION SELECT, `' OR '1'='1`), path traversal (`../`, `/etc/passwd`), Log4Shell (`${jndi:`),
Shellshock (`() {` in a header) and OS command injection (`;id`, `|whoami`).
**Triage:**
- Check the server's response. In `conn.csv`, a large `server_bytes` on that connection may mean data came back
  and the attack worked. A small error response usually means it failed.
- Check whether the application or library is actually vulnerable. Log4Shell only matters if Java with Log4j 2 is
  behind the URL.
- Contain: block the source and add a WAF rule. A likely successful attack is escalated so the application owners
  check their logs and database.

### SID 1000010 Attack tool User-Agent (T1595.002 Vulnerability Scanning), low
sqlmap, nikto, nmap, masscan, gobuster, nuclei and others announce themselves in the User-Agent. Usually internet
noise, but check that it isn't an authorised pentest. Then look for the same IP on the higher-severity web rules.

### SID 1000020-1000022 Credentials in cleartext (T1040 Network Sniffing), medium
FTP `PASS`, HTTP `Authorization: Basic`, Telnet sessions. Anyone on the network path can read these passwords. This
is a hardening finding more than an attack. Reset the exposed password, and move the service to SFTP, HTTPS or SSH.

### SID 1000030 Executable or script downloaded over HTTP (T1105 Ingress Tool Transfer), medium
A `.exe`, `.dll`, `.ps1`, `.hta`, `.vbs`, `.scr` or `.bat` fetched over cleartext HTTP from outside. Malware
droppers often work this way. Check the URL's reputation. If the file can be recovered (for example with File >
Export Objects > HTTP in Wireshark), hash it and look it up.

### SID 1000031 PowerShell User-Agent on the network (T1059.001 PowerShell), medium
`Invoke-WebRequest` and `Invoke-RestMethod` announce `WindowsPowerShell` in their User-Agent. Admin scripts do
this, and so do download cradles. Check which host and which URL. Together with SID 1000030 (as in the demo), it is
very likely a malicious download.

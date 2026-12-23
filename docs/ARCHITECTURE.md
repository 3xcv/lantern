# Architecture

Lantern is a single pass over a capture file. Each packet flows through four stages. After the last packet, a
second pass over the reconstructed connections looks for slow patterns (beaconing, exfiltration).

```
pcap.read() ─> decode.decode() ─> Engine.process() ─┬─> behavioural detectors (sliding windows)
                                                    ├─> signature rules (rules.Rule.match)
                                                    ├─> threat-intel lookup
                                                    └─> flow tracker ─> Engine.finish(): beaconing, exfiltration
                                                                                 └─> output: EVE alerts, conn.csv,
                                                                                     report.md, block scripts
```

## 1. Reading captures (`pcap.py`)

| Format | What is supported |
|---|---|
| pcap (libpcap) | both byte orders; microsecond (`a1b2c3d4`) and nanosecond (`a1b23c4d`) timestamps |
| pcapng (Wireshark default) | Section Header, Interface Description (with `if_tsresol` for the timestamp unit), Enhanced Packet and Simple Packet blocks; several interfaces and sections |
| Link types | Ethernet (1), raw IP (101, IPv4 or IPv6), Linux cooked capture SLL (113, from `tcpdump -i any`) |

Each record yields `(timestamp, bytes, original length, link type)`. The **original length** matters: captures are
often cut to a snap length, so Lantern counts traffic volume from the IP header's length field, never from the
bytes stored.

## 2. Decoding (`decode.py`)

Each frame becomes a plain dict. All fields are optional, so a detector checks for what it needs:

| Field | From | Example |
|---|---|---|
| `ts`, `proto` | all | `1765000000.25`, `tcp` / `udp` / `icmp` / `arp` |
| `src`, `dst`, `ttl`, `ip_len` | IPv4 / IPv6 | `10.0.0.23`, `2001:db8::45`, `64`, `1500` |
| `ipv6` | IPv6 | `True` (ICMPv6 is `proto` `icmp`; its echo request is type 128) |
| `src_mac`, `dst_mac` | Ethernet | `02:00:0a:00:00:17` |
| `sport`, `dport`, `flags`, `payload`, `payload_len` | TCP / UDP | `51953`, `443`, `SA` (SYN+ACK) |
| `icmp_type`, `icmp_code` | ICMP | `8` (echo request) |
| `arp_op` | ARP | `1` request, `2` reply |
| `dns` | UDP port 53 | `{'qname': 'evil-c2.example', 'qtype': 1, 'response': False, 'rcode': 0}` |
| `http` | TCP payload starting with an HTTP method | `{'method', 'uri', 'host', 'ua', 'auth'}` |
| `tls_sni` | TLS ClientHello | `cdn-update.example` |

Every decoder works on attacker-controlled bytes. `decode()` catches every parsing error, so a malformed frame
returns `None` and is counted as skipped. DNS name decompression follows at most 10 pointers, so a pointer loop
cannot hang it.

## 3. Detection (`detect.py`, `rules.py`)

### Sliding windows

Threshold detections (scan, sweep, brute force, flood, tunneling) use a `Window`: for each key, such as
`(attacker, target)`, it keeps a queue of recent events and drops the ones older than the window. The check is
either "N events" or "N distinct values", for example 15 different ports. When a detection fires, its window is
cleared.

### Suppression

`fire()` remembers when each `(detection, entity)` last fired and ignores repeats for `suppress` seconds (default
600). This keeps one attack to one alert. Real SOCs tune for exactly this to fight alert fatigue.

### Flow tracking

Every TCP and UDP packet updates a `Flow` keyed by its 5-tuple (protocol, client IP and port, server IP and port).
The client is whoever sent the first packet, unless that packet is a SYN-ACK. Each flow records:

- packets and bytes in each direction
- the TCP flags seen, which give the connection state, as in Zeek: `S0` no answer, `REJ` rejected, `SF` normal
  close, `RST` reset
- the application name: HTTP Host, TLS SNI or DNS query

The flows feed `conn.csv` and the two end-of-capture detections:
- **Beaconing:** outbound TCP flows are grouped by (client, server, port). With 8+ connections, the gaps between
  start times are measured. A mean gap of 10 s or more with a jitter (standard deviation / mean) of 15% or less
  means a machine is keeping a schedule, not a person.
- **Exfiltration:** bytes sent by internal clients are summed per outside server.

### Signature rules

`rules.py` parses a subset of the Suricata rule language (see [WRITING-RULES.md](WRITING-RULES.md)) into `Rule`
objects. Each `Rule.match(packet)` checks, in order:

1. the protocol, where `http`, `dns` and `tls` require that the decoder found that application
2. the addresses and ports, in both directions for `<>` rules
3. every `content` and `pcre` against its buffer

The buffers are the raw payload, the URL-decoded URI, the User-Agent, the headers, the DNS query or the TLS SNI.
URI decoding means `%27%20OR` is matched as `' OR`, just as Suricata normalises URIs.

### Threat intelligence

`intel/indicators.txt` holds IPs and domains. A domain also matches its subdomains. Lantern checks the source and
destination IPs, DNS queries, TLS SNI and the HTTP Host header against it.

## 4. Outputs (`output.py`)

| File | Format | For |
|---|---|---|
| `alerts.jsonl` | one JSON object per alert, shaped like Suricata EVE (`timestamp`, `event_type`, `src_ip`, `dest_ip`, `alert.signature_id`...) | loading into a SIEM (Splunk, Elastic, Wazuh) |
| `conn.csv` | one row per connection, like Zeek's `conn.log` | hunting, spreadsheets |
| `report.md` | summary, ATT&CK coverage, timeline, evidence per alert, response | the incident ticket |
| `block.sh`, `block.ps1` | iptables / Windows Firewall commands | containment, after a human reviews them |

## Configuration

`--config file.json` overrides any key of `DEFAULTS` in `detect.py`. An unknown key is an error, so a typo can't
silently leave a default in place. Copy [`config.example.json`](../config.example.json) and set `home_net` to your
own ranges first. `home_net` decides what counts as inside and outside for the sweep, beaconing, exfiltration and
response logic, and for `$HOME_NET` in rules.

## Performance

The demo capture (23,000 packets) is analysed in about 2 seconds on a laptop. Memory grows with the number of
connections, because flows are kept until the end for beaconing analysis. For multi-gigabyte captures, split them
first with `editcap -i 3600`.

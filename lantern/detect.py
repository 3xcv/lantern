"""Detection engine: behavioural detectors + signature rules over a time-ordered packet stream, plus flow analysis.

Behavioural detectors (thresholds in DEFAULTS, overridable from a JSON config):
  LN-001 port scan          LN-004 SYN flood         LN-007 known-bad indicator (IP, domain, SNI, Host)
  LN-002 host sweep         LN-005 DNS tunneling     LN-008 C2 beaconing           (flow analysis, at the end)
  LN-003 brute force        LN-006 ARP spoofing      LN-009 large outbound transfer (flow analysis, at the end)
Signature rules come from rules/*.rules (see rules.py). Every detection is suppressed per entity for `suppress` seconds,
so one attack produces one alert.
"""
import ipaddress
import math
import statistics
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

DEFAULTS = {
    'home_net': ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7', 'fe80::/10'],
    'suppress': 600,
    'portscan': {'ports': 15, 'window': 60},
    'sweep': {'hosts': 15, 'window': 60},
    'bruteforce': {'attempts': 10, 'window': 60, 'ports': [21, 22, 23, 445, 1433, 3306, 3389, 5900]},
    'synflood': {'syns': 300, 'window': 10},
    'dns_tunnel': {'queries': 10, 'window': 300, 'min_label': 30, 'min_entropy': 3.5},
    'beacon': {'min_connections': 8, 'min_interval': 10, 'max_jitter': 0.15},
    'exfil': {'bytes': 50_000_000},
}

DETECTIONS = {  # id: (title, severity, ATT&CK technique, tactic)
    'LN-001': ('Port scan', 'medium', 'T1046', 'Discovery'),
    'LN-002': ('Host sweep of the internal network', 'medium', 'T1018', 'Discovery'),
    'LN-003': ('Brute force against a login service', 'high', 'T1110', 'Credential Access'),
    'LN-004': ('SYN flood', 'high', 'T1499.001', 'Impact'),
    'LN-005': ('DNS tunneling', 'high', 'T1071.004', 'Command and Control'),
    'LN-006': ('ARP spoofing', 'high', 'T1557.002', 'Credential Access'),
    'LN-007': ('Contact with known-bad indicator', 'high', 'T1071', 'Command and Control'),
    'LN-008': ('C2 beaconing', 'high', 'T1071.001', 'Command and Control'),
    'LN-009': ('Large outbound data transfer', 'high', 'T1048', 'Exfiltration'),
}
SEVERITIES = ['critical', 'high', 'medium', 'low']


def merge_config(user=None):
    cfg = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULTS.items()}
    for k, v in (user or {}).items():
        if k not in cfg:
            raise ValueError(f'unknown config key: {k}')
        if isinstance(cfg[k], dict):
            cfg[k].update(v)
        else:
            cfg[k] = v
    return cfg


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def base_domain(name):
    # shortcut: last two labels, so "evil.co.uk" groups as "co.uk"; use the Public Suffix List if that matters
    return '.'.join(name.rstrip('.').split('.')[-2:])


def fmt_ts(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def describe(p):
    if p.get('proto') == 'arp':
        return f"{fmt_ts(p['ts'])} ARP {'reply' if p['arp_op'] == 2 else 'request'} {p['src']} is-at {p['src_mac']}"
    ports = f":{p['sport']} -> {p['dst']}:{p['dport']}" if 'sport' in p else f" -> {p['dst']}"
    extra = ''
    if p.get('flags'):
        extra = f" [{p['flags']}]"
    if p.get('http'):
        extra = f" {p['http']['method']} {p['http']['uri'][:120]}"
    elif p.get('dns'):
        extra = f" DNS {p['dns']['qname'][:120]}"
    elif p.get('tls_sni'):
        extra = f" TLS SNI {p['tls_sni']}"
    return f"{fmt_ts(p['ts'])} {p['proto'].upper()} {p['src']}{ports}{extra}"


class Window:
    """Events per key inside a sliding time window; `distinct` counts different values instead of events."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.q = defaultdict(deque)

    def add(self, key, ts, value=None, evidence=None):
        q = self.q[key]
        q.append((ts, value, evidence))
        while ts - q[0][0] > self.seconds:
            q.popleft()
        return q

    def clear(self, key):
        self.q.pop(key, None)


class Flow:
    __slots__ = ('proto', 'client', 'cport', 'server', 'sport', 'start', 'end', 'pkts_c', 'pkts_s', 'bytes_c',
                 'bytes_s', 'flags', 'service', 'name')

    def __init__(self, p, client_is_src):
        self.proto = p['proto']
        if client_is_src:
            self.client, self.cport, self.server, self.sport = p['src'], p.get('sport'), p['dst'], p.get('dport')
        else:
            self.client, self.cport, self.server, self.sport = p['dst'], p.get('dport'), p['src'], p.get('sport')
        self.start = self.end = p['ts']
        self.pkts_c = self.pkts_s = self.bytes_c = self.bytes_s = 0
        self.flags, self.service, self.name = set(), '', ''

    def state(self):
        f = self.flags
        if 'R' in f:
            return 'RST' if 'SA' in f else 'REJ'
        if 'S' in f and 'SA' not in f:
            return 'S0'  # SYN sent, no answer
        if 'F' in f:
            return 'SF'  # established and closed
        return 'EST' if self.proto == 'tcp' else '-'


class Engine:
    def __init__(self, config=None, signatures=(), iocs=None):
        self.cfg = merge_config(config)
        self.home = [ipaddress.ip_network(n) for n in self.cfg['home_net']]
        self.sigs = list(signatures)
        iocs = iocs or {}
        self.bad_ips, self.bad_domains = set(iocs.get('ips', ())), set(iocs.get('domains', ()))
        self.alerts, self.last = [], {}
        c = self.cfg
        self.w_scan = Window(c['portscan']['window'])
        self.w_sweep = Window(c['sweep']['window'])
        self.w_brute = Window(c['bruteforce']['window'])
        self.w_flood = Window(c['synflood']['window'])
        self.w_dns = Window(c['dns_tunnel']['window'])
        self.brute_ports = set(c['bruteforce']['ports'])
        self.arp = {}
        self.flows = {}
        self.packets = 0
        self.first_ts = self.last_ts = None
        self._home_cache = {}

    # ---- helpers ---------------------------------------------------------------------------------------
    def is_home(self, ip):
        r = self._home_cache.get(ip)
        if r is None:
            a = ipaddress.ip_address(ip)
            r = self._home_cache[ip] = any(a in n for n in self.home)
        return r

    def fire(self, rule_id, ts, entity, evidence, src=None, dst=None, dport=None, proto=None, count=1, detail='',
             title=None, severity=None, mitre=None, tactic=None):
        key = (rule_id, entity)
        if key in self.last and ts - self.last[key] < self.cfg['suppress']:
            return None
        self.last[key] = ts
        t, sev, tech, tac = DETECTIONS.get(rule_id, (title, severity, mitre, tactic))
        a = {'rule_id': rule_id, 'title': title or t, 'severity': severity or sev, 'mitre': mitre or tech,
             'tactic': tactic or tac, 'ts': ts, 'src': src, 'dst': dst, 'dport': dport, 'proto': proto,
             'entity': entity, 'count': count, 'detail': detail, 'evidence': evidence[-8:]}
        self.alerts.append(a)
        return a

    # ---- per packet ------------------------------------------------------------------------------------
    def process(self, p):
        self.packets += 1
        ts = p['ts']
        self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
        self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)
        if p['proto'] == 'arp':
            return self._arp(p)
        self._track_flow(p)
        if p['proto'] == 'tcp' and p['flags'] == 'S':
            self._syn(p)
        elif p['proto'] == 'icmp' and p['icmp_type'] == (128 if p.get('ipv6') else 8) and self.is_home(p['dst']):
            self._sweep(p)
        if p.get('dns') and not p['dns']['response']:
            self._dns(p)
        self._ioc(p)
        for r in self.sigs:
            if r.match(p):
                self.fire(f'SID:{r.sid}', ts, p['src'], [describe(p)], p['src'], p['dst'], p.get('dport'), p['proto'],
                          detail=getattr(r, 'classtype', ''), title=r.msg, severity=r.severity, mitre=r.mitre, tactic=r.tactic)

    def _syn(self, p):
        ts, src, dst, dport, ev = p['ts'], p['src'], p['dst'], p['dport'], describe(p)
        c = self.cfg
        q = self.w_scan.add((src, dst), ts, dport, ev)
        ports = {v for _, v, _ in q}
        if len(ports) >= c['portscan']['ports']:
            if self.fire('LN-001', ts, src, [e for *_, e in q], src, dst, None, 'tcp', len(ports),
                         f'{len(ports)} ports on {dst} in {c["portscan"]["window"]} s'):
                self.w_scan.clear((src, dst))
        if self.is_home(dst):
            self._sweep(p)
        if dport in self.brute_ports:
            q = self.w_brute.add((src, dst, dport), ts, None, ev)
            if len(q) >= c['bruteforce']['attempts']:
                if self.fire('LN-003', ts, src, [e for *_, e in q], src, dst, dport, 'tcp', len(q),
                             f'{len(q)} connection attempts to {dst}:{dport} in {c["bruteforce"]["window"]} s'):
                    self.w_brute.clear((src, dst, dport))
        q = self.w_flood.add((dst, dport), ts, src, ev)
        if len(q) >= c['synflood']['syns']:
            srcs = len({v for _, v, _ in q})
            if self.fire('LN-004', ts, f'{dst}:{dport}', [e for *_, e in q], None, dst, dport, 'tcp', len(q),
                         f'{len(q)} SYNs from {srcs} sources in {c["synflood"]["window"]} s'):
                self.w_flood.clear((dst, dport))

    def _sweep(self, p):
        q = self.w_sweep.add(p['src'], p['ts'], p['dst'], describe(p))
        hosts = {v for _, v, _ in q}
        if len(hosts) >= self.cfg['sweep']['hosts']:
            if self.fire('LN-002', p['ts'], p['src'], [e for *_, e in q], p['src'], None, None, p['proto'], len(hosts),
                         f'{len(hosts)} internal hosts probed in {self.cfg["sweep"]["window"]} s'):
                self.w_sweep.clear(p['src'])

    def _dns(self, p):
        c = self.cfg['dns_tunnel']
        name = p['dns']['qname']
        labels = name.split('.')[:-2]
        longest = max(labels, key=len, default='')
        if len(longest) < c['min_label'] or entropy(longest) < c['min_entropy']:
            return
        base = base_domain(name)
        q = self.w_dns.add((p['src'], base), p['ts'], name, describe(p))
        if len(q) >= c['queries']:
            if self.fire('LN-005', p['ts'], p['src'], [e for *_, e in q], p['src'], p['dst'], 53, 'udp', len(q),
                         f'{len(q)} long high-entropy queries under {base} in {c["window"]} s'):
                self.w_dns.clear((p['src'], base))

    def _arp(self, p):
        if p['arp_op'] != 2 or p['src'] == '0.0.0.0':
            return
        old = self.arp.get(p['src'])
        self.arp[p['src']] = p['src_mac']
        if old and old != p['src_mac']:
            # src stays empty: the claimed IP is the victim, the new MAC is the suspect
            self.fire('LN-006', p['ts'], p['src'], [describe(p)], None, None, None, 'arp', 1,
                      f'{p["src"]} moved from {old} to {p["src_mac"]}: find and isolate the device with MAC {p["src_mac"]}')

    def _ioc(self, p):
        hit = None
        for ip in (p['src'], p['dst']):
            if ip in self.bad_ips:
                hit = f'IP {ip}'
        names = [p['dns']['qname'] if p.get('dns') and not p['dns']['response'] else None,
                 p.get('tls_sni'), p['http']['host'].split(':')[0].lower() if p.get('http') else None]
        for n in filter(None, names):
            if any(n == d or n.endswith('.' + d) for d in self.bad_domains):
                hit = f'domain {n}'
        if hit:
            inside = p['src'] if self.is_home(p['src']) else p['dst']
            self.fire('LN-007', p['ts'], inside, [describe(p)], p['src'], p['dst'], p.get('dport'), p['proto'], 1,
                      f'{inside} contacted known-bad {hit}')

    def _track_flow(self, p):
        if p['proto'] not in ('tcp', 'udp'):
            return
        k = (p['proto'], p['src'], p['sport'], p['dst'], p['dport'])
        rk = (p['proto'], p['dst'], p['dport'], p['src'], p['sport'])
        f = self.flows.get(k) or self.flows.get(rk)
        if f is None:
            f = self.flows[k] = Flow(p, client_is_src=p.get('flags') != 'SA')
        f.end = max(f.end, p['ts'])
        size = p.get('ip_len', 0)
        if p['src'] == f.client and p.get('sport') == f.cport:
            f.pkts_c += 1
            f.bytes_c += size
        else:
            f.pkts_s += 1
            f.bytes_s += size
        if p['proto'] == 'tcp':
            fl = p['flags']
            if 'S' in fl:
                f.flags.add('SA' if 'A' in fl else 'S')
            f.flags.update(x for x in 'RF' if x in fl)
        if not f.service:
            if p.get('http'):
                f.service, f.name = 'http', p['http']['host']
            elif p.get('tls_sni'):
                f.service, f.name = 'tls', p['tls_sni']
            elif p.get('dns'):
                f.service, f.name = 'dns', p['dns']['qname']

    # ---- after the capture -----------------------------------------------------------------------------
    def finish(self):
        self._beacons()
        self._exfil()
        self.alerts.sort(key=lambda a: a['ts'])
        return self.alerts

    def _outbound(self, f):
        return self.is_home(f.client) and not self.is_home(f.server)

    def _beacons(self):
        c = self.cfg['beacon']
        groups = defaultdict(list)
        for f in self.flows.values():
            if f.proto == 'tcp' and self._outbound(f):
                groups[(f.client, f.server, f.sport)].append(f)
        for (client, server, port), fl in groups.items():
            if len(fl) < c['min_connections']:
                continue
            starts = sorted(f.start for f in fl)
            gaps = [b - a for a, b in zip(starts, starts[1:])]
            mean = statistics.mean(gaps)
            jitter = statistics.pstdev(gaps) / mean if mean else 1
            if mean >= c['min_interval'] and jitter <= c['max_jitter']:
                name = next((f.name for f in fl if f.name), '')
                ev = [f'{fmt_ts(f.start)} TCP {client}:{f.cport} -> {server}:{port} {f.bytes_c + f.bytes_s} bytes' for f in sorted(fl, key=lambda f: f.start)]
                self.fire('LN-008', starts[-1], client, ev, client, server, port, 'tcp', len(fl),
                          f'{len(fl)} connections every {mean:.0f} s (jitter {jitter:.1%}){" to " + name if name else ""}')

    def _exfil(self):
        totals, flows = defaultdict(int), defaultdict(list)
        for f in self.flows.values():
            if self._outbound(f):
                totals[(f.client, f.server)] += f.bytes_c
                flows[(f.client, f.server)].append(f)
        for (client, server), total in totals.items():
            if total >= self.cfg['exfil']['bytes']:
                fl = sorted(flows[(client, server)], key=lambda f: f.start)
                ev = [f'{fmt_ts(f.start)} {f.proto.upper()} {client}:{f.cport} -> {server}:{f.sport} sent {f.bytes_c:,} bytes' for f in fl]
                self.fire('LN-009', fl[-1].end, client, ev, client, server, fl[-1].sport, fl[-1].proto, len(fl),
                          f'{total / 1e6:.1f} MB sent from {client} to {server}')

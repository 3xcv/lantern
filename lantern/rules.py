"""Signature rules in a subset of the Suricata rule language.

    alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"SQL injection"; http.uri; content:"union"; nocase;
        content:"select"; nocase; sid:1000001; rev:1; metadata:mitre T1190, tactic Initial Access, severity high;)

Supported: protocols tcp/udp/icmp/ip/http/dns/tls; addresses any, $HOME_NET, $EXTERNAL_NET, IP, CIDR, [lists], !negation;
ports any, N, N:M, [lists], !negation; directions -> and <>; options msg, content (with |hex| bytes), nocase, pcre, sid,
rev, classtype, metadata, and the sticky buffers http.uri, http.user_agent, http.host, http.header, dns.query, tls.sni.
Every content and pcre must match (offset/depth/distance/flow keywords are not supported).
"""
import ipaddress
import re
from urllib.parse import unquote_plus

RULE = re.compile(r'^(alert|drop|reject)\s+(\w+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s+\((.*)\)\s*$')
BUFFERS = {'http.uri', 'http.user_agent', 'http.host', 'http.header', 'dns.query', 'tls.sni'}
APP_PROTO = {'http': ('tcp', 'http'), 'dns': ('udp', 'dns'), 'tls': ('tcp', 'tls_sni')}


class RuleError(ValueError):
    pass


def _split_options(body):
    """Split 'a:"x;y"; b; c:1;' on semicolons outside quotes."""
    opts, cur, quoted, esc = [], '', False, False
    for ch in body:
        if esc:
            cur, esc = cur + ch, False
        elif ch == '\\':
            cur, esc = cur + ch, True
        elif ch == '"':
            cur, quoted = cur + ch, not quoted
        elif ch == ';' and not quoted:
            if cur.strip():
                opts.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        opts.append(cur.strip())
    return opts


def _unquote(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == '"':
        v = v[1:-1]
    return re.sub(r'\\([";])', r'\1', v)  # only \" and \; are escapes; pcre keeps its own backslashes


def content_bytes(s):
    """Suricata content: text with |hex bytes| sections, e.g. 'USER|20|' -> b'USER '."""
    out = b''
    for i, part in enumerate(s.split('|')):
        out += bytes.fromhex(part) if i % 2 else part.encode('latin-1')
    return out


class AddrSet:
    def __init__(self, spec, variables):
        spec = spec.strip()
        self.neg = spec.startswith('!')
        spec = spec.lstrip('!')
        if spec.startswith('$'):
            if spec[1:] not in variables:
                raise RuleError(f'unknown variable {spec}')
            spec = variables[spec[1:]]
            if spec.startswith('!'):
                self.neg, spec = not self.neg, spec[1:]
        items = [x.strip() for x in spec.strip('[]').split(',') if x.strip()]
        self.any = items == ['any']
        self.nets = [] if self.any else [ipaddress.ip_network(x, strict=False) for x in items]

    def match(self, ip):
        if self.any:
            return not self.neg
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.nets) != self.neg


class PortSet:
    def __init__(self, spec):
        spec = spec.strip()
        self.neg = spec.startswith('!')
        items = [x.strip() for x in spec.lstrip('!').strip('[]').split(',') if x.strip()]
        self.any = items == ['any']
        self.ranges = []
        for x in [] if self.any else items:
            lo, _, hi = x.partition(':')
            self.ranges.append((int(lo or 0), int(hi or (lo if not _ else 65535))))

    def match(self, port):
        if self.any:
            return not self.neg
        return (port is not None and any(lo <= port <= hi for lo, hi in self.ranges)) != self.neg


class Rule:
    def __init__(self, text, variables):
        m = RULE.match(text.strip())
        if not m:
            raise RuleError(f'cannot parse rule: {text[:80]}')
        self.action, self.proto, src, sport, self.direction, dst, dport, body = m.groups()
        if self.proto not in ('tcp', 'udp', 'icmp', 'ip', *APP_PROTO):
            raise RuleError(f'unsupported protocol {self.proto}')
        self.src, self.dst = AddrSet(src, variables), AddrSet(dst, variables)
        self.sport, self.dport = PortSet(sport), PortSet(dport)
        self.matchers, self.meta = [], {}
        buffer, last = 'payload', None
        for opt in _split_options(body):
            key, _, val = opt.partition(':')
            key = key.strip()
            if key in BUFFERS:
                buffer = key
            elif key == 'content':
                neg = val.strip().startswith('!')
                last = {'buf': buffer, 'content': content_bytes(_unquote(val.strip().lstrip('!'))), 'nocase': False, 'neg': neg}
                self.matchers.append(last)
            elif key == 'nocase':
                if last is None:
                    raise RuleError('nocase without content')
                last['nocase'] = True
            elif key == 'pcre':
                pat = _unquote(val)
                body_, _, flags = pat[1:].rpartition('/')
                f = (re.I if 'i' in flags else 0) | (re.S if 's' in flags else 0) | (re.M if 'm' in flags else 0)
                self.matchers.append({'buf': buffer, 'pcre': re.compile(body_.encode('latin-1'), f)})
            elif key == 'msg':
                self.msg = _unquote(val)
            elif key in ('sid', 'rev'):
                setattr(self, key, int(val))
            elif key == 'classtype':
                self.classtype = val.strip()
            elif key == 'metadata':
                for item in val.split(','):
                    k, _, v = item.strip().partition(' ')
                    self.meta[k] = v.strip()
            else:
                raise RuleError(f'sid {getattr(self, "sid", "?")}: unsupported option {key}')
        if not hasattr(self, 'sid') or not hasattr(self, 'msg'):
            raise RuleError(f'rule needs msg and sid: {text[:80]}')
        if not self.matchers and self.proto not in APP_PROTO:
            raise RuleError(f'sid {self.sid}: needs at least one content or pcre')
        self.severity = self.meta.get('severity', 'medium')
        self.mitre = self.meta.get('mitre', '')
        self.tactic = self.meta.get('tactic', '')

    def _addr_ok(self, p):
        fwd = self.src.match(p['src']) and self.dst.match(p['dst']) and self.sport.match(p.get('sport')) and self.dport.match(p.get('dport'))
        if fwd or self.direction == '->':
            return fwd
        return self.src.match(p['dst']) and self.dst.match(p['src']) and self.sport.match(p.get('dport')) and self.dport.match(p.get('sport'))

    def match(self, p):
        if self.proto in APP_PROTO:
            l4, field = APP_PROTO[self.proto]
            if p.get('proto') != l4 or not p.get(field):
                return False
        elif self.proto != 'ip' and p.get('proto') != self.proto:
            return False
        if p.get('proto') == 'arp' or not self._addr_ok(p):
            return False
        for m in self.matchers:
            buf = buffer_of(p, m['buf'])
            if buf is None:
                return False
            if 'pcre' in m:
                if not m['pcre'].search(buf):
                    return False
                continue
            hay, needle = (buf.lower(), m['content'].lower()) if m['nocase'] else (buf, m['content'])
            if (needle in hay) == m['neg']:
                return False
        return True


def buffer_of(p, name):
    if name == 'payload':
        return p.get('payload') or None
    h, dns = p.get('http'), p.get('dns')
    if name == 'http.uri':
        return unquote_plus(h['uri']).encode('latin-1', 'replace') if h else None  # normalized, like Suricata
    if name == 'http.user_agent':
        return h['ua'].encode('latin-1', 'replace') if h else None
    if name == 'http.host':
        return h['host'].encode('latin-1', 'replace') if h else None
    if name == 'http.header':
        return p['payload'].split(b'\r\n\r\n', 1)[0] if h else None
    if name == 'dns.query':
        return dns['qname'].encode() if dns and not dns['response'] else None
    if name == 'tls.sni':
        return p['tls_sni'].encode() if p.get('tls_sni') else None
    return None


def load(path, variables):
    rules, errors = [], []
    with open(path, encoding='utf-8') as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            try:
                rules.append(Rule(line, variables))
            except (RuleError, ValueError, re.error) as e:
                errors.append(f'{path}:{n}: {e}')
    sids = [r.sid for r in rules]
    if len(sids) != len(set(sids)):
        errors.append('duplicate sid')
    if errors:
        raise RuleError('\n'.join(errors))
    return rules

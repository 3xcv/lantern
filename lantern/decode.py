"""Decode raw frames into packet dicts: Ethernet/VLAN/Linux-SLL -> ARP, IPv4/IPv6 -> TCP/UDP/ICMP -> DNS, HTTP, TLS SNI.

Non-first IP fragments are skipped (see Limitations in the README). ICMPv6 is reported as proto 'icmp' with
the ICMPv6 type, so echo request is type 128 there.
"""
import ipaddress
import socket
import struct

ETH_IPV4, ETH_ARP, ETH_VLAN, ETH_IPV6 = 0x0800, 0x0806, 0x8100, 0x86DD
IPV6_EXT = {0, 43, 60, 51}  # hop-by-hop, routing, destination options, AH: skipped to reach the transport header
LINK_ETHERNET, LINK_RAW, LINK_SLL = 1, 101, 113
TCP_FLAGS = 'FSRPAU'  # bit order: FIN SYN RST PSH ACK URG
HTTP_METHODS = (b'GET ', b'POST ', b'PUT ', b'HEAD ', b'DELETE ', b'OPTIONS ', b'PATCH ', b'CONNECT ')


def mac(b):
    return ':'.join(f'{x:02x}' for x in b)


def decode(ts, frame, orig_len=None, linktype=LINK_ETHERNET):
    """Return a packet dict, or None for traffic we don't analyse. Never raises on malformed input."""
    try:
        return _decode(ts, frame, linktype)
    except (struct.error, IndexError, ValueError, UnicodeDecodeError, OSError):  # OSError: inet_ntoa on short bytes
        return None  # malformed or truncated frame: skip it, never abort the whole capture


def _decode(ts, frame, linktype):
    pkt = {'ts': ts}
    if linktype == LINK_ETHERNET:
        pkt['dst_mac'], pkt['src_mac'] = mac(frame[0:6]), mac(frame[6:12])
        etype, off = struct.unpack('!H', frame[12:14])[0], 14
        while etype == ETH_VLAN:
            etype, off = struct.unpack('!H', frame[off + 2:off + 4])[0], off + 4
    elif linktype == LINK_SLL:
        etype, off = struct.unpack('!H', frame[14:16])[0], 16
    elif linktype == LINK_RAW:
        etype, off = (ETH_IPV6 if frame[0] >> 4 == 6 else ETH_IPV4), 0
    else:
        return None

    if etype == ETH_ARP:
        op = struct.unpack('!H', frame[off + 6:off + 8])[0]
        pkt.update(proto='arp', arp_op=op, src_mac=mac(frame[off + 8:off + 14]),
                   src=socket.inet_ntoa(frame[off + 14:off + 18]), dst=socket.inet_ntoa(frame[off + 24:off + 28]))
        return pkt
    if etype == ETH_IPV6 and frame[off] >> 4 == 6:
        plen, proto, ttl = struct.unpack('!HBB', frame[off + 4:off + 8])
        pkt.update(src=ipaddress.IPv6Address(frame[off + 8:off + 24]).compressed,
                   dst=ipaddress.IPv6Address(frame[off + 24:off + 40]).compressed, ip_len=40 + plen, ttl=ttl, ipv6=True)
        t, ihl = off + 40, 40
        while proto in IPV6_EXT or proto == 44:
            if proto == 44:  # fragment header: only the first fragment carries the transport header
                if struct.unpack('!H', frame[t + 2:t + 4])[0] & 0xFFF8:
                    return None
                proto, t, ihl = frame[t], t + 8, ihl + 8
                continue
            size = (frame[t + 1] + 2) * 4 if proto == 51 else (frame[t + 1] + 1) * 8
            proto, t, ihl = frame[t], t + size, ihl + size
        if proto == 58:
            proto = 1  # ICMPv6: same header layout as ICMP for type, code and payload
    elif etype != ETH_IPV4 or frame[off] >> 4 != 4:
        return None
    else:
        ihl = (frame[off] & 0x0F) * 4
        ip_len, frag, ttl, proto = struct.unpack('!H2xHBB', frame[off + 2:off + 10])
        if frag & 0x1FFF:
            return None  # non-first fragment: no transport header
        pkt.update(src=socket.inet_ntoa(frame[off + 12:off + 16]), dst=socket.inet_ntoa(frame[off + 16:off + 20]),
                   ip_len=ip_len, ttl=ttl)
        t = off + ihl
    ip_len = pkt['ip_len']
    if proto == 6:
        sport, dport, seq, ack, offflags = struct.unpack('!HHIIH', frame[t:t + 14])
        bits = offflags & 0x3F
        payload = frame[t + (offflags >> 12) * 4:]
        pkt.update(proto='tcp', sport=sport, dport=dport,
                   flags=''.join(c for i, c in enumerate(TCP_FLAGS) if bits >> i & 1),
                   payload=payload, payload_len=max(0, ip_len - ihl - (offflags >> 12) * 4))
        if payload:
            _app_tcp(pkt, payload)
    elif proto == 17:
        sport, dport = struct.unpack('!HH', frame[t:t + 4])
        payload = frame[t + 8:]
        pkt.update(proto='udp', sport=sport, dport=dport, payload=payload, payload_len=max(0, ip_len - ihl - 8))
        if 53 in (sport, dport) and payload:
            pkt['dns'] = parse_dns(payload)
    elif proto == 1:
        pkt.update(proto='icmp', icmp_type=frame[t], icmp_code=frame[t + 1], payload=frame[t + 8:], payload_len=max(0, ip_len - ihl - 8))
    else:
        return None
    return pkt


def _app_tcp(pkt, payload):
    if payload.startswith(HTTP_METHODS):
        pkt['http'] = parse_http(payload)
    elif payload[0] == 0x16:
        sni = parse_sni(payload)
        if sni:
            pkt['tls_sni'] = sni


def parse_dns(b):
    """Question name, type and QR flag of a DNS message, or None."""
    try:
        flags, qd = struct.unpack('!HH', b[2:6])
        if qd < 1:
            return None
        name, i = read_name(b, 12)
        qtype = struct.unpack('!H', b[i:i + 2])[0]
        return {'qname': name.lower(), 'qtype': qtype, 'response': bool(flags & 0x8000), 'rcode': flags & 0xF}
    except (struct.error, IndexError, UnicodeDecodeError):
        return None


def read_name(b, i, depth=0):
    labels = []
    while True:
        n = b[i]
        if n == 0:
            return '.'.join(labels), i + 1
        if n & 0xC0 == 0xC0:  # compression pointer
            if depth > 10:
                raise IndexError('DNS pointer loop')
            ptr = struct.unpack('!H', b[i:i + 2])[0] & 0x3FFF
            rest, _ = read_name(b, ptr, depth + 1)
            return '.'.join(labels + ([rest] if rest else [])), i + 2
        labels.append(b[i + 1:i + 1 + n].decode('ascii', 'replace'))
        i += 1 + n


def parse_http(b):
    head = b.split(b'\r\n\r\n', 1)[0].decode('latin-1')
    lines = head.split('\r\n')
    parts = lines[0].split(' ')
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(':')
        headers[k.strip().lower()] = v.strip()
    return {'method': parts[0], 'uri': parts[1] if len(parts) > 1 else '', 'host': headers.get('host', ''),
            'ua': headers.get('user-agent', ''), 'auth': headers.get('authorization', '')}


def parse_sni(b):
    """Server Name Indication from a TLS ClientHello, or None."""
    try:
        if b[5] != 1:  # handshake type: ClientHello
            return None
        i = 5 + 4 + 2 + 32  # handshake header, client version, random
        i += 1 + b[i]  # session id
        i += 2 + struct.unpack('!H', b[i:i + 2])[0]  # cipher suites
        i += 1 + b[i]  # compression methods
        end = i + 2 + struct.unpack('!H', b[i:i + 2])[0]
        i += 2
        while i + 4 <= min(end, len(b)):
            etype, elen = struct.unpack('!HH', b[i:i + 4])
            if etype == 0:  # server_name: list length (2), name type (1), name length (2), name
                nlen = struct.unpack('!H', b[i + 7:i + 9])[0]
                return b[i + 9:i + 9 + nlen].decode('ascii').lower()
            i += 4 + elen
    except (struct.error, IndexError, UnicodeDecodeError):
        pass
    return None

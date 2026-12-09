import contextlib
import io
import json
import random
import struct
import tempfile
import unittest
from pathlib import Path

from lantern import __main__ as cli, decode, detect, output, pcap, rules, samples

ROOT = Path(__file__).resolve().parent.parent
VARS = {'HOME_NET': '[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]'}
VARS['EXTERNAL_NET'] = '!' + VARS['HOME_NET']
SIGS = rules.load(ROOT / 'rules' / 'lantern.rules', VARS)
IOCS = cli.load_iocs(ROOT / 'intel' / 'indicators.txt')
TMP = tempfile.TemporaryDirectory()


def capture(attacks):
    path = Path(TMP.name) / f'{attacks}.pcap'
    if not path.exists():
        samples.generate(path, attacks=attacks, start=1_765_000_000)
    return path


def run(path, config=None):
    eng = detect.Engine(config, SIGS, IOCS)
    for ts, frame, orig, link in pcap.read(path):
        p = decode.decode(ts, frame, orig, link)
        if p:
            eng.process(p)
    return eng, eng.finish()


def sum16(data):
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


class CaptureTests(unittest.TestCase):
    def test_pcap_round_trip(self):
        path = Path(TMP.name) / 'rt.pcap'
        frame = samples.tcp('10.0.0.1', '10.0.0.2', 1234, 80, 'S')
        with pcap.Writer(path) as w:
            w.write(1.5, frame)
            w.write(2.25, frame + bytes(1000), orig_len=5000)
        recs = list(pcap.read(path))
        self.assertEqual([(r[0], r[2]) for r in recs], [(1.5, len(frame)), (2.25, 5000)])

    def test_pcapng_with_nanosecond_resolution(self):
        frame = samples.udp('10.0.0.1', '10.0.0.2', 5353, 53, samples.dns_query(1, 'example.com'))
        shb = struct.pack('<IIIHHq', 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1) + struct.pack('<I', 28)
        opts = struct.pack('<HHB3x', 9, 1, 9) + struct.pack('<HH', 0, 0)  # if_tsresol = 10^-9
        idb_body = struct.pack('<HHI', 1, 0, 65535) + opts
        idb = struct.pack('<II', 1, 12 + len(idb_body)) + idb_body + struct.pack('<I', 12 + len(idb_body))
        ts = 1_700_000_000_123_456_789
        pad = (-len(frame)) % 4
        epb_body = struct.pack('<IIIII', 0, ts >> 32, ts & 0xFFFFFFFF, len(frame), len(frame)) + frame + bytes(pad)
        epb = struct.pack('<II', 6, 12 + len(epb_body)) + epb_body + struct.pack('<I', 12 + len(epb_body))
        path = Path(TMP.name) / 'x.pcapng'
        path.write_bytes(shb + idb + epb)
        (t, data, orig, link), = pcap.read(path)
        self.assertAlmostEqual(t, 1_700_000_000.123456789, places=5)
        self.assertEqual(decode.decode(t, data, orig, link)['dns']['qname'], 'example.com')

    def test_not_a_capture(self):
        path = Path(TMP.name) / 'junk.pcap'
        path.write_bytes(b'hello world, not a pcap at all')
        with self.assertRaises(pcap.CaptureError):
            list(pcap.read(path))

    def test_demo_checksums_are_valid(self):
        """RFC 1071: a header summed with its own checksum gives 0xFFFF. Bulk packets cut by snaplen are skipped."""
        checked = 0
        for _, frame, orig, _ in pcap.read(capture(True)):
            if frame[12:14] != b'\x08\x00' or len(frame) < orig:
                continue
            ip = frame[14:]
            self.assertEqual(sum16(ip[:20]), 0xFFFF)
            proto, src, dst, seg = ip[9], ip[12:16], ip[16:20], ip[20:]
            if proto in (6, 17):
                pseudo = src + dst + struct.pack('!BBH', 0, proto, len(seg))
                self.assertEqual(sum16(pseudo + seg), 0xFFFF)
            checked += 1
        self.assertGreater(checked, 10_000)


class DecodeTests(unittest.TestCase):
    def test_http_tls_dns(self):
        h = decode.decode(0, samples.tcp('1.2.3.4', '10.0.0.5', 5000, 80, 'PA', payload=samples.http_get('a.example', '/x?q=1', 'curl/8')))
        self.assertEqual((h['http']['method'], h['http']['uri'], h['http']['ua'], h['http']['host']), ('GET', '/x?q=1', 'curl/8', 'a.example'))
        t = decode.decode(0, samples.tcp('10.0.0.5', '1.2.3.4', 5000, 443, 'PA', payload=samples.client_hello('Secure.Example.org')))
        self.assertEqual(t['tls_sni'], 'secure.example.org')
        d = decode.decode(0, samples.udp('10.0.0.5', '10.0.0.2', 5000, 53, samples.dns_query(7, 'abc.example.net', 16)))
        self.assertEqual(d['dns'], {'qname': 'abc.example.net', 'qtype': 16, 'response': False, 'rcode': 0})

    def test_tcp_flags_and_arp(self):
        self.assertEqual(decode.decode(0, samples.tcp('1.1.1.1', '2.2.2.2', 1, 2, 'SA'))['flags'], 'SA')
        a = decode.decode(0, samples.arp(2, '02:00:00:00:00:aa', '10.0.0.1', 'ff:ff:ff:ff:ff:ff', '10.0.0.9'))
        self.assertEqual((a['proto'], a['arp_op'], a['src'], a['src_mac']), ('arp', 2, '10.0.0.1', '02:00:00:00:00:aa'))

    def test_malformed_frames_never_raise(self):
        r = random.Random(1)
        real = [f for _, f, _, _ in pcap.read(capture(True))][:300]
        for frame in real:
            for cut in (1, 13, 20, 34, 40, 54, 60):
                decode.decode(0, frame[:cut])  # truncated
            mutated = bytearray(frame)
            for _ in range(5):
                mutated[r.randrange(len(mutated))] = r.randrange(256)
            decode.decode(0, bytes(mutated))  # corrupted
        for _ in range(2000):
            decode.decode(0, r.randbytes(r.randint(0, 120)))  # noise


class RuleTests(unittest.TestCase):
    def rule(self, text):
        return rules.Rule(text, VARS)

    def test_hex_content_nocase_and_ports(self):
        r = self.rule('alert tcp any any -> any [21,2121] (msg:"x"; content:"pass|20|"; nocase; sid:1;)')
        p = decode.decode(0, samples.tcp('10.0.0.1', '10.0.0.2', 4000, 2121, 'PA', payload=b'PASS hunter2\r\n'))
        self.assertTrue(r.match(p))
        p['dport'] = 22
        self.assertFalse(r.match(p))

    def test_negated_content_and_external_net(self):
        r = self.rule('alert http $EXTERNAL_NET any -> $HOME_NET 80 (msg:"x"; http.uri; content:"/admin"; content:!"token="; sid:2;)')
        mk = lambda src, uri: decode.decode(0, samples.tcp(src, '10.0.0.5', 4000, 80, 'PA', payload=samples.http_get('h', uri)))
        self.assertTrue(r.match(mk('8.8.8.8', '/admin')))
        self.assertFalse(r.match(mk('8.8.8.8', '/admin?token=1')))
        self.assertFalse(r.match(mk('10.0.0.9', '/admin')))  # internal source is not $EXTERNAL_NET

    def test_bad_rules_are_rejected(self):
        for text in ['alert tcp any any -> any any (msg:"no sid"; content:"x";)',
                     'alert tcp any any -> any any (msg:"x"; content:"x"; flowbits:set,a; sid:3;)',
                     'alert foo any any -> any any (msg:"x"; content:"x"; sid:4;)',
                     'alert tcp any any -> any any (msg:"x"; pcre:"/[unclosed/"; sid:5;)']:
            with self.assertRaises((rules.RuleError, Exception)):
                self.rule(text)

    def test_shipped_rules_load(self):
        self.assertEqual(len({r.sid for r in SIGS}), len(SIGS))
        self.assertTrue(all(r.mitre and r.tactic for r in SIGS))


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.eng, cls.alerts = run(capture(True))

    def test_every_detection_fires_exactly_once(self):
        expected = sorted(list(detect.DETECTIONS) + [f'SID:{r.sid}' for r in SIGS])
        self.assertEqual(sorted(a['rule_id'] for a in self.alerts), expected)

    def test_no_false_positives_on_normal_traffic(self):
        eng, alerts = run(capture(False))
        self.assertGreater(eng.packets, 15_000)
        self.assertEqual([a['title'] for a in alerts], [])

    def test_entities(self):
        by = {a['rule_id']: a for a in self.alerts}
        self.assertEqual(by['LN-001']['entity'], '203.0.113.45')
        self.assertEqual(by['LN-008']['entity'], '10.0.0.23')
        self.assertEqual(by['LN-009']['dst'], '203.0.113.99')
        self.assertIn('every 60 s', by['LN-008']['detail'])

    def test_thresholds_are_configurable(self):
        _, alerts = run(capture(True), {'portscan': {'ports': 500}, 'exfil': {'bytes': 10**12}})
        ids = {a['rule_id'] for a in alerts}
        self.assertNotIn('LN-001', ids)
        self.assertNotIn('LN-009', ids)

    def test_unknown_config_key_is_rejected(self):
        with self.assertRaises(ValueError):
            detect.Engine({'portscna': {}})

    def test_block_targets_never_include_internal_hosts(self):
        inbound, outbound, isolate = output.block_targets(self.alerts, self.eng, allow=['198.51.100.200'])
        self.assertEqual(set(inbound), {'203.0.113.45'})
        self.assertEqual(set(outbound), {'203.0.113.99', '192.0.2.66'})  # C2 host was allow-listed
        self.assertTrue(all(ip.startswith('10.') for ip in isolate))
        self.assertNotIn('10.0.0.1', isolate)  # the spoofed gateway is the victim of ARP spoofing, not the attacker


class CliTests(unittest.TestCase):
    def test_analyze_writes_all_outputs(self):
        out = Path(TMP.name) / 'out'
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(['--out', str(out), 'analyze', str(capture(True)), '--block'])
        for name in ('alerts.jsonl', 'conn.csv', 'report.md', 'block.sh', 'block.ps1'):
            self.assertTrue((out / name).stat().st_size > 0, name)
        first = json.loads((out / 'alerts.jsonl').read_text(encoding='utf-8').splitlines()[0])
        self.assertEqual(first['event_type'], 'alert')
        self.assertIn('## ATT&CK coverage', (out / 'report.md').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()

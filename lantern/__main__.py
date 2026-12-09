"""Lantern CLI.

  python -m lantern demo                       generate a demo capture with an attack story and analyse it
  python -m lantern analyze CAPTURE [--block]  analyse a .pcap / .pcapng file
  python -m lantern generate FILE              write the demo capture only
  python -m lantern rules                      list detections and signature rules
"""
import argparse
import json
import sys
from pathlib import Path

from . import decode, detect, output, pcap, rules, samples

ROOT = Path(__file__).resolve().parent.parent
SEV_COLOR = {'critical': '\033[1;31m', 'high': '\033[31m', 'medium': '\033[33m', 'low': '\033[36m'}


def load_iocs(path):
    ips, domains = set(), set()
    if path and Path(path).exists():
        for line in Path(path).read_text(encoding='utf-8').splitlines():
            v = line.split('#')[0].strip().lower()
            if v:
                (ips if v.replace('.', '').isdigit() else domains).add(v)
    return {'ips': ips, 'domains': domains}


def build_engine(a):
    cfg = json.loads(Path(a.config).read_text(encoding='utf-8')) if a.config else {}
    home = detect.merge_config(cfg)['home_net']
    variables = {'HOME_NET': '[' + ','.join(home) + ']'}
    variables['EXTERNAL_NET'] = '!' + variables['HOME_NET']
    rp = Path(a.rules)
    sigs = [r for f in (sorted(rp.glob('*.rules')) if rp.is_dir() else [rp]) for r in rules.load(f, variables)]
    return detect.Engine(cfg, sigs, load_iocs(a.intel))


def analyze(a, capture):
    eng = build_engine(a)
    skipped = 0
    for ts, frame, orig, link in pcap.read(capture):
        p = decode.decode(ts, frame, orig, link)
        if p is None:
            skipped += 1
            continue
        eng.process(p)
    alerts = eng.finish()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    output.write_alerts(alerts, out / 'alerts.jsonl')
    output.write_conn(eng.flows.values(), out / 'conn.csv')
    response = None
    if a.block:
        response = output.block_targets(alerts, eng, allow=a.allow or ())
        output.write_block_scripts(*response, out)
    output.report(alerts, eng, Path(capture).name, out / 'report.md', response)

    color = sys.stdout.isatty()
    print(f'{eng.packets:,} packets ({skipped:,} skipped: IPv6, fragments or unsupported), {len(eng.flows):,} connections, {len(alerts)} alerts\n')
    for al in sorted(alerts, key=lambda x: (output.SEV_RANK[x['severity']], x['ts'])):
        sev = al['severity'].upper().ljust(8)
        if color:
            sev = SEV_COLOR[al['severity']] + sev + '\033[0m'
        print(f"{sev} {detect.fmt_ts(al['ts'])}  {al['rule_id']:<12} {al['mitre']:<10} {al['title'][:52]:<52} {al['entity']}")
    print(f'\nresults in {out}: alerts.jsonl, conn.csv, report.md' + (', block.sh, block.ps1' if a.block else ''))
    return alerts


def list_rules(a):
    eng = build_engine(a)
    print('Behavioural detections')
    for rid, (title, sev, tech, tactic) in detect.DETECTIONS.items():
        print(f'  {rid:<12} {sev:<9} {tech:<10} {title}')
    print(f'\nSignature rules ({a.rules})')
    for r in eng.sigs:
        print(f'  SID:{r.sid:<8} {r.severity:<9} {r.mitre:<10} {r.msg}')


def main(argv=None):
    if hasattr(sys.stdout, 'reconfigure'):  # not there when stdout is redirected to a StringIO (tests, embedding)
        sys.stdout.reconfigure(line_buffering=True)
    p = argparse.ArgumentParser(prog='lantern', description='Network intrusion detection from packet captures.')
    p.add_argument('--rules', default=str(ROOT / 'rules'), help='a .rules file or a folder of them')
    p.add_argument('--intel', default=str(ROOT / 'intel' / 'indicators.txt'), help='IOC list: IPs and domains')
    p.add_argument('--config', help='JSON file overriding home_net and detection thresholds')
    p.add_argument('--out', default=str(ROOT / 'output'), help='folder for results')
    sub = p.add_subparsers(dest='cmd', required=True)
    d = sub.add_parser('demo', help='generate the demo capture and analyse it')
    d.add_argument('--block', action='store_true', default=True, help=argparse.SUPPRESS)
    an = sub.add_parser('analyze', help='analyse a capture file')
    an.add_argument('capture')
    an.add_argument('--block', action='store_true', help='also write block.sh / block.ps1 for high and critical alerts')
    an.add_argument('--allow', nargs='*', help='IPs that must never be blocked (gateway, scanners you run)')
    sub.add_parser('generate', help='write the demo capture').add_argument('file')
    sub.add_parser('rules', help='list detections and signature rules')
    a = p.parse_args(argv)
    try:
        if a.cmd == 'demo':
            cap = ROOT / 'samples' / 'demo.pcap'
            print(f'writing demo capture {cap} ...')
            print(f'{samples.generate(cap):,} packets written')
            a.allow = None
            analyze(a, cap)
        elif a.cmd == 'analyze':
            analyze(a, a.capture)
        elif a.cmd == 'generate':
            print(f'{samples.generate(a.file):,} packets written to {a.file}')
        elif a.cmd == 'rules':
            list_rules(a)
    except (pcap.CaptureError, rules.RuleError, OSError, ValueError) as e:
        sys.exit(f'error: {e}')


if __name__ == '__main__':
    main()

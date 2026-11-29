#!/usr/bin/env python3
"""Run every line of a klp-watch --json-log file through wazuh-logtest (inside a running wazuh-manager container) and
compare the rule that fires with the rule expected from the line's own fields. Expectations are fixed here, before
any run. Usage: wazuh-check.py CONTAINER EVENTS.jsonl"""
import json
import re
import subprocess
import sys

container, events = sys.argv[1], sys.argv[2]


def expected(e):
    if e.get('event') == 'alert':
        if e.get('state') == 'resolved':
            return '100801'
        return {
            'enable-failed': '100802',
            'transition-stalled': '100803',
            'transition-forced': '100804',
            'module-without-patch': '100805',
            'ebpf-unavailable': '100806',
            'in-transition': '100807',
        }.get(e.get('code'))
    if e.get('event') == 'klp' and e.get('function') == 'klp_enable_patch' and e.get('ret') == 0:
        return '100810'
    if e.get('event') == 'sysfs' and e.get('present') is False:
        return '100811'
    return None  # no klp-watch rule: Wazuh's generic JSON handling only


def logtest(line):
    out = subprocess.run(['docker', 'exec', '-i', container, '/var/ossec/bin/wazuh-logtest'], input=line + '\n',
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60).stdout  # logtest prints to stderr
    ids = re.findall(r"id: '(\d+)'", out)
    descr = re.findall(r"description: '([^']*)'", out)
    return (ids[-1] if ids else None), (descr[-1] if descr else ''), out


passed = failed = 0
for line in open(events, encoding='utf8'):
    line = line.strip()
    if not line:
        continue
    e = json.loads(line)
    exp = expected(e)
    got, descr, raw = logtest(line)
    got_ours = got if got and got.startswith('1008') else None
    ok = got_ours == exp
    passed += ok
    failed += not ok
    tag = e.get('code') or e.get('function') or e.get('event')
    if exp or got_ours or not ok:
        print(f"{'PASS' if ok else 'FAIL'} {e.get('event')}/{tag}/{e.get('state', '')}: expected {exp} got {got} {descr}")
print(f'RESULT pass={passed} fail={failed}')

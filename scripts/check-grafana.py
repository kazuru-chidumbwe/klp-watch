#!/usr/bin/env python3
"""Check the klp-watch Grafana dashboard against a running Prometheus (fed by node_exporter's textfile collector
with a real klp-watch metrics file) and a running Grafana.
- Every panel query, with $instance=.*, $__rate_interval=1m and $__range=10m, runs against Prometheus; a panel passes
  when it returns data, except the panels listed in EXPECT_EMPTY (fixed before the run).
- The dashboard is imported through Grafana's API and read back.
Usage: grafana-check.py DASHBOARD.json PROMETHEUS_URL GRAFANA_URL"""
import base64
import json
import sys
import urllib.parse
import urllib.request

dash_path, prom, graf = sys.argv[1], sys.argv[2], sys.argv[3]
EXPECT_EMPTY = {"Time in transition"}  # no transition was running when the metrics file was written

dash = json.load(open(dash_path, encoding='utf8'))
passed = failed = 0


def ok(name, cond, detail=''):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(f"{'PASS' if cond else 'FAIL'} {name} {detail}")


for p in dash['panels']:
    for t in p.get('targets', []):
        q = t['expr'].replace('$instance', '.*').replace('$__rate_interval', '1m').replace('$__range', '10m')
        url = prom + '/api/v1/query?' + urllib.parse.urlencode({'query': q})
        r = json.load(urllib.request.urlopen(url, timeout=20))
        n = len(r['data']['result']) if r.get('status') == 'success' else -1
        want_empty = p['title'] in EXPECT_EMPTY
        ok(f"query '{p['title']}' {t['refId']}", r.get('status') == 'success' and ((n == 0) if want_empty else (n > 0)),
           f'series={n}')

auth = 'Basic ' + base64.b64encode(b'admin:admin').decode()
body = json.dumps({'dashboard': dash, 'overwrite': True}).encode()
req = urllib.request.Request(graf + '/api/dashboards/db', data=body, method='POST',
                             headers={'Content-Type': 'application/json', 'Authorization': auth})
res = json.load(urllib.request.urlopen(req, timeout=20))
ok('grafana import', res.get('status') == 'success', json.dumps(res)[:120])
req = urllib.request.Request(graf + '/api/dashboards/uid/klp-watch', headers={'Authorization': auth})
back = json.load(urllib.request.urlopen(req, timeout=20))
ok('grafana read back', len(back['dashboard']['panels']) == len(dash['panels']),
   f"panels={len(back['dashboard']['panels'])}")
print(f'RESULT pass={passed} fail={failed}')

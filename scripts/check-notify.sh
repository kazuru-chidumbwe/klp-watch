#!/bin/bash
# klp-watch notification acceptance test, inside a throwaway guest. A local HTTP receiver stands in for the
# generic, Slack and Teams webhooks, and a fake sendmail writes each message to a file. Expected deliveries are
# fixed here before any run. No forced transition, so it can run on any boot.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$HERE/../target/release/klp-watch}
MODDIR=${MODDIR:?set MODDIR to the directory with livepatch-sample.ko, the selftest callback modules and klpw_fail.ko}
LP=/sys/kernel/livepatch
O=/tmp/notify; sudo rm -rf $O; mkdir -p $O/recv $O/mail; chmod 777 $O $O/recv $O/mail
pass=0; fail=0
wait_for() { local n=$(( $1 * 10 )); shift; until "$@"; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.1; done; }
settled() { [ "$(cat $LP/$1/transition 2>/dev/null)" = 0 ]; }
gone() { [ ! -e $LP/$1 ]; }
expect() {   # expect NAME REGEX FILES...
  local name=$1 re=$2; shift 2
  if cat "$@" 2>/dev/null | grep -E -q "$re"; then echo "PASS $name"; pass=$((pass + 1)); else echo "FAIL $name (no match for $re)"; fail=$((fail + 1)); fi
}
expect_not() {   # expect_not NAME REGEX FILES...
  local name=$1 re=$2; shift 2
  if cat "$@" 2>/dev/null | grep -E -q "$re"; then echo "FAIL $name (found $re)"; fail=$((fail + 1)); else echo "PASS $name"; pass=$((pass + 1)); fi
}

cat > $O/recv.py <<'EOF'
import http.server, itertools, sys
n = itertools.count()
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        with open(f"{sys.argv[1]}/{self.path.strip('/')}-{next(n):03d}.json", 'wb') as f:
            f.write(body)
        self.send_response(200); self.end_headers()
    def log_message(self, *a):
        pass
http.server.HTTPServer(('127.0.0.1', 8099), H).serve_forever()
EOF
python3 $O/recv.py $O/recv & RECV=$!
cat > $O/fakesendmail <<EOF
#!/bin/sh
cat > $O/mail/\$(date +%s%N).txt
EOF
chmod 755 $O/fakesendmail
printf '# test targets\ngeneric http://127.0.0.1:8099/generic-secret-token\nslack http://127.0.0.1:8099/slack-secret-token\nteams http://127.0.0.1:8099/teams-secret-token\n' > $O/webhooks
chmod 600 $O/webhooks; sudo chown root $O/webhooks
sleep 1

echo "kernel $(uname -r), binary $($BIN --version)"
sudo sh -c "echo \$\$ > $O/pid; exec $BIN agent --status-every 1 --stall-after 5 --webhook-file $O/webhooks --mail-to ops@example.invalid --sendmail $O/fakesendmail" \
  > $O/stdout.txt 2> $O/stderr.txt &
sleep 3
sudo insmod $MODDIR/livepatch-sample.ko && wait_for 30 settled livepatch_sample
sleep 2
echo 0 | sudo tee $LP/livepatch_sample/enabled > /dev/null      # module left behind: WARNING firing
wait_for 30 gone livepatch_sample
sleep 3
sudo rmmod livepatch_sample                                       # RESOLVED
sleep 3
sudo insmod $MODDIR/klpw_fail.ko 2> /dev/null                     # CRITICAL event
sleep 4
sudo kill -TERM "$(cat $O/pid)"; sleep 2
kill $RECV 2>/dev/null

R=$O/recv
expect generic-warning-firing   '"code":"module-without-patch".*' $R/generic-secret-token-*.json
expect generic-fields           '"host":.*"severity":"warning".*"state":"firing"|"state":"firing".*"severity":"warning"' $R/generic-secret-token-*.json
expect generic-critical-event   '"code":"enable-failed"' $R/generic-secret-token-*.json
expect slack-warning            '"text":"\[WARNING\] ' $R/slack-secret-token-*.json
expect slack-resolved           '"text":"\[RESOLVED\] ' $R/slack-secret-token-*.json
expect slack-critical           '"text":"\[CRITICAL\] .*klp_enable_patch returned -' $R/slack-secret-token-*.json
expect teams-adaptive-card      '"contentType":"application/vnd.microsoft.card.adaptive"' $R/teams-secret-token-*.json
expect teams-critical           '\[CRITICAL\]' $R/teams-secret-token-*.json
expect mail-to                  '^To: ops@example.invalid$' $O/mail/*.txt
expect mail-subject-critical    '^Subject: \[klp-watch\] \[CRITICAL\] ' $O/mail/*.txt
expect mail-subject-resolved    '^Subject: \[klp-watch\] \[RESOLVED\] ' $O/mail/*.txt
expect_not no-secret-in-stdout  'secret-token' $O/stdout.txt
expect_not no-secret-in-stderr  'secret-token' $O/stderr.txt
expect_not no-notify-failures   'notify .* failed' $O/stderr.txt
echo "deliveries: generic $(ls $R/generic-* 2>/dev/null | wc -l), slack $(ls $R/slack-* 2>/dev/null | wc -l), teams $(ls $R/teams-* 2>/dev/null | wc -l), mail $(ls $O/mail | wc -l)"
echo "RESULT pass=$pass fail=$fail"

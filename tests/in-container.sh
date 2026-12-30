#!/bin/bash
# Runs inside a throwaway container (see tests/run.sh): a real nginx and a real fail2ban, a fake list server in
# place of Cloudflare, a fake sendmail, and for the last part a fake `plesk` command.
# /build holds two builds of the program: cf-origin (version 0.1.0) and cf-origin-newer (9.9.9).
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null; then
  apt-get update -qq >/dev/null && apt-get install -y -qq nginx fail2ban curl python3 openssl cron logrotate util-linux bsdutils >/dev/null 2>&1 || { echo "apt failed"; exit 1; }
else # the Red Hat family: fail2ban comes from EPEL
  { dnf -y -q install epel-release && dnf -y -q install nginx fail2ban-server python3 openssl cronie logrotate util-linux iproute procps-ng hostname diffutils findutils; } >/dev/null 2>&1 || { echo "dnf failed"; exit 1; }
  touch /var/log/secure
fi

PASS=0; FAIL=0
t() { # description, command...
  local d=$1; shift
  if "$@" >/tmp/t.out 2>&1; then PASS=$((PASS + 1)); echo "  pass  $d"; else FAIL=$((FAIL + 1)); echo "  FAIL  $d"; sed 's/^/        | /' /tmp/t.out | tail -15; fi
}
not() { ! "$@"; }

# --- the stage
install -m 755 /build/cf-origin /root/cf-origin-checkout
cat > /usr/sbin/sendmail <<'EOF2'
#!/bin/bash
# Stands in for the mail system: keeps the mail, and writes the line a mail log would get.
echo "args: $*" >> /tmp/mail.txt; cat > /tmp/mail.last; cat /tmp/mail.last >> /tmp/mail.txt; echo ---- >> /tmp/mail.txt
to=$(sed -n 's/^To: //p' /tmp/mail.last)
[ -e /tmp/mail-silent ] && exit 0
if [ -e /tmp/mail-bounce ]; then st="bounced (host mx.example said: 550-5.7.26 This mail is unauthenticated, SPF and DKIM did not pass)"; else st="sent (250 2.0.0 OK)"; fi
echo "$(date '+%b %e %T') host postfix/smtp[1]: ABC: to=<$to>, relay=mx.example[192.0.2.1]:25, delay=1, status=$st" >> /var/log/mail.log
EOF2
chmod 755 /usr/sbin/sendmail
mkdir -p /srv/lists; cd /srv/lists
V4="173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18"
V6="2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32"
echo $V4 | tr ' ' '\n' > v4; echo $V6 | tr ' ' '\n' > v6
(python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1 &)
export CF_ORIGIN_URL_V4=http://127.0.0.1:8099/v4 CF_ORIGIN_URL_V6=http://127.0.0.1:8099/v6
export CF_ORIGIN_LATEST_URL=http://127.0.0.1:8099/latest.json CF_ORIGIN_RELEASE_BASE=http://127.0.0.1:8099/releases
echo '{"tag_name": "v0.1.0", "name": "v0.1.0"}' > /srv/lists/latest.json
touch /var/log/auth.log
printf '[sshd]\nenabled = true\nbackend = polling\n[nginx-botsearch]\nenabled = true\nbackend = polling\nlogpath = /var/log/nginx/error.log\n' > /etc/fail2ban/jail.d/test.conf
nginx; mkdir -p /var/run/fail2ban; fail2ban-client start >/dev/null 2>&1; sleep 3
CF=/usr/local/sbin/cf-origin
CONF=/etc/nginx/conf.d/00-cf-origin-realip.conf

echo "== plain server: install"
t "fail2ban is up with two jails" bash -c '[ "$(fail2ban-client status | grep -c "sshd")" = 1 ]'
cp -a /etc/nginx /tmp/nginx.before; fail2ban-client get sshd ignoreip > /tmp/f2b.before
t "plan says what would be done" bash -c "/root/cf-origin-checkout plan > /tmp/plan.out; grep -q 'would write /etc/nginx/conf.d/00-cf-origin-realip.conf' /tmp/plan.out && grep -q 'would make the 10 ranges trusted' /tmp/plan.out"
t "plan changed nothing" bash -c "diff -r /etc/nginx /tmp/nginx.before && [ ! -e /usr/local/sbin/cf-origin ] && [ ! -e /etc/cf-origin ] && [ ! -e /etc/cron.d/cf-origin ] && fail2ban-client get sshd ignoreip | cmp -s - /tmp/f2b.before"
t "guide before anything: step 1 is next" bash -c "/root/cf-origin-checkout guide > /tmp/g0.out; grep -q '\[NEXT\] 1. Prepare this server' /tmp/g0.out && grep -q 'Next: step 1' /tmp/g0.out && grep -q 'paste it into the terminal' /tmp/g0.out"
t "install without a terminal and without --yes is refused" not /root/cf-origin-checkout install
t "install --yes --email" /root/cf-origin-checkout install --yes --email ops@example.org
t "program is in place" test -x $CF
t "nginx file has the 10 ranges" bash -c "[ \$(grep -c set_real_ip_from $CONF) = 10 ]"
t "nginx reads them" bash -c "[ \$(nginx -T 2>/dev/null | grep -c set_real_ip_from) = 10 ]"
t "both jails ignore a Cloudflare range" bash -c 'fail2ban-client get sshd ignoreip | grep -q "173.245.48.0/20" && fail2ban-client get nginx-botsearch ignoreip | grep -q "2606:4700::/32"'
t "the jails still ignore localhost" bash -c 'fail2ban-client get sshd ignoreip | grep -q "127.0.0.0/8"'
t "cron line, daily" grep -q "refresh --quiet" /etc/cron.d/cf-origin
t "logrotate file" test -f /etc/logrotate.d/cf-origin
chgrp "$(getent group syslog adm | head -1 | cut -d: -f1)" /var/log; chmod 775 /var/log   # as on Ubuntu servers
t "logrotate accepts it where /var/log is writable by a group" bash -c "! logrotate -d /etc/logrotate.d/cf-origin 2>&1 | grep -v 'state file' | grep -q 'error:'"
sed -i '/su root root/d' /etc/logrotate.d/cf-origin
t "status notices a logrotate file that logrotate refuses" bash -c "$CF status | grep -q 'FAIL  logrotate would not rotate'"
$CF install --yes >/dev/null 2>&1
t "status passes" $CF status
t "without a terminal the output has no colour codes" bash -c "! $CF status | grep -q \$'\\033'"
t "CLICOLOR_FORCE colours it, with marks instead of words" bash -c "CLICOLOR_FORCE=1 LANG=C.UTF-8 $CF status > /tmp/col.out; grep -q \$'\\033' /tmp/col.out && grep -q '✓' /tmp/col.out && grep -q 'RESULT: ok' /tmp/col.out && ! grep -q '  ok    ' /tmp/col.out"
t "NO_COLOR wins over it" bash -c "! NO_COLOR=1 CLICOLOR_FORCE=1 $CF status | grep -q \$'\\033'"
t "guide in colour marks the steps" bash -c "CLICOLOR_FORCE=1 LANG=C.UTF-8 $CF guide > /tmp/gcol.out; grep -q '✓ done' /tmp/gcol.out && grep -q 'NEXT' /tmp/gcol.out && ! grep -q '\[done\]' /tmp/gcol.out"
t "plan after install: nothing left to do" bash -c "$CF plan > /tmp/plan2.out; grep -q 'no change, no reload' /tmp/plan2.out && grep -q 'every jail already ignores every range' /tmp/plan2.out"
t "status: forged header is ignored" bash -c "$CF status | grep -q 'forged-header test: a CF-Connecting-IP header from a non-Cloudflare address is ignored'"
t "a second refresh changes nothing and does not reload" bash -c "$CF refresh && tail -1 /var/log/cf-origin.log | grep -q 'changed: no'"
t "test-mail reaches sendmail and reports what the mail system answered" bash -c "$CF test-mail > /tmp/tm.out && grep -q 'To: ops@example.org' /tmp/mail.txt && grep -q 'The mail system says: sent (250' /tmp/tm.out"
touch /tmp/mail-bounce
t "a refused test mail is reported as not delivered, with the answer" bash -c "! $CF test-mail > /tmp/tm2.out; grep -q 'unauthenticated' /tmp/tm2.out && grep -q 'NOT delivered' /tmp/tm2.out"
rm /tmp/mail-bounce; touch /tmp/mail-silent
t "an older line in the mail log is not taken for the answer to this mail" bash -c "$CF test-mail > /tmp/tm3.out; grep -q 'shows nothing about it yet' /tmp/tm3.out && ! grep -q 'The mail system says' /tmp/tm3.out"
rm /tmp/mail-silent
t "a sender can be set, and is used as header and envelope sender" bash -c "$CF install --yes --from shop@example.org >/dev/null && $CF test-mail >/dev/null && grep -q 'args: -t -f shop@example.org' /tmp/mail.txt && grep -q 'From: cf-origin <shop@example.org>' /tmp/mail.last"

echo "== the header is believed from a trusted range (localhost put into the list for this test)"
echo "127.0.0.1/32" >> /srv/lists/v4
t "refresh with the changed list" $CF refresh
t "mail about the change names the new range" bash -c "grep -q 'ranges changed' /tmp/mail.txt && grep -q 'Added:   127.0.0.1/32' /tmp/mail.txt"
curl -s -o /dev/null -H 'CF-Connecting-IP: 203.0.113.50' http://127.0.0.1/positive-probe; sleep 1
t "nginx logs the visitor named by the header" bash -c "grep positive-probe /var/log/nginx/access.log | grep -q '^203.0.113.50 '"
t "status now reports the forged header as believed (the check can fail)" bash -c "$CF status | grep -q 'FAIL  forged-header test'"
echo $V4 | tr ' ' '\n' > /srv/lists/v4
t "refresh back" $CF refresh
t "the dropped range is no longer ignored by fail2ban" bash -c '! fail2ban-client get sshd ignoreip | grep -qx ".- 127.0.0.1"'
t "mail names the removed range" grep -q 'Removed: 127.0.0.1/32' /tmp/mail.txt

echo "== bans: nginx turns away what fail2ban has banned (localhost trusted again, to play a visitor behind Cloudflare)"
BANS=/etc/nginx/conf.d/00-cf-origin-bans.conf
echo "127.0.0.1/32" >> /srv/lists/v4; $CF refresh --quiet
as() { curl -s -o /dev/null -w '%{http_code}' -H "CF-Connecting-IP: $1" http://127.0.0.1/; }
t "sync is refused before it is switched on" not $CF bans sync
fail2ban-client set sshd banip 203.0.113.50 >/dev/null; fail2ban-client set sshd banip 173.245.48.9 >/dev/null; fail2ban-client set nginx-botsearch banip 10.1.2.3 >/dev/null
t "a visitor banned by fail2ban still gets through before" bash -c '[ "$(curl -s -o /dev/null -w "%{http_code}" -H "CF-Connecting-IP: 203.0.113.50" http://127.0.0.1/)" = 200 ]'
t "bans on" bash -c "$CF bans on | grep -q 'nginx now answers 403 to the 1 addresses'"
sleep 1
t "the banned visitor gets 403 from nginx" bash -c '[ "$(curl -s -o /dev/null -w "%{http_code}" -H "CF-Connecting-IP: 203.0.113.50" http://127.0.0.1/)" = 403 ]'
t "another visitor is served" bash -c '[ "$(curl -s -o /dev/null -w "%{http_code}" -H "CF-Connecting-IP: 203.0.113.51" http://127.0.0.1/)" = 200 ]'
t "a Cloudflare address and a private address are never denied, even when banned" bash -c "! grep -q '173.245.48.9\|10.1.2.3' $BANS"
t "the cron file has the minute line next to the refresh" bash -c "grep -q '\* \* \* \* \* root .* bans sync' /etc/cron.d/cf-origin && grep -q ' refresh --quiet' /etc/cron.d/cf-origin"
t "status reports it, and says what is never denied" bash -c "$CF status > /tmp/b1.out; grep -q 'ok    nginx denies the 1 addresses fail2ban has banned now' /tmp/b1.out && grep -q '2 banned entries are never denied' /tmp/b1.out && grep -q 'ok    cron: .* refresh --quiet' /tmp/b1.out"
fail2ban-client set sshd banip 198.51.100.7 >/dev/null
t "a new ban is taken over by the next run" bash -c "$CF bans sync | grep -q 'added: 198.51.100.7' && grep -q 'deny 198.51.100.7;' $BANS"
t "a run with nothing new changes nothing and does not reload" bash -c "b=\$(stat -c %Y $BANS); sleep 1; $CF bans sync | grep -q 'no change' && [ \"\$(stat -c %Y $BANS)\" = \"\$b\" ]"
fail2ban-client set sshd unbanip 203.0.113.50 >/dev/null
t "an unban is followed, and the visitor is served again" bash -c "$CF bans sync | grep -q 'removed: 203.0.113.50'; sleep 1; [ \"\$(curl -s -o /dev/null -w '%{http_code}' -H 'CF-Connecting-IP: 203.0.113.50' http://127.0.0.1/)\" = 200 ]"
t "bans list" bash -c "$CF bans list | grep -q '198.51.100.7'"
t "guide shows the step done" bash -c "$CF guide | grep -q 'done\] 7. Make fail2ban.s bans count'"
t "install --yes keeps it switched on" bash -c "$CF install --yes >/dev/null 2>&1; grep -q 'BLOCK_BANNED=yes' /etc/cf-origin/config && grep -q 'bans sync' /etc/cron.d/cf-origin"
t "bans off: file and cron line gone, nobody is turned away" bash -c "$CF bans off >/dev/null && test ! -e $BANS && ! grep -q 'bans sync' /etc/cron.d/cf-origin && nginx -t 2>/dev/null"
fail2ban-client unban --all >/dev/null 2>&1
echo $V4 | tr ' ' '\n' > /srv/lists/v4; $CF refresh --quiet; : > /tmp/mail.txt

echo "== failures change nothing"
cp $CONF /tmp/conf.good; : > /tmp/mail.txt
echo "<html>error</html>" > /srv/lists/v4
t "a list that is not a list is refused" not $CF refresh
t "nginx file untouched" cmp -s $CONF /tmp/conf.good
t "mail about the failure" grep -q 'refresh failed' /tmp/mail.txt
echo "173.245.48.0/20" > /srv/lists/v4
t "a list that is too short is refused" not $CF refresh
t "nginx file untouched" cmp -s $CONF /tmp/conf.good
mv /srv/lists/v6 /srv/lists/v6.away
t "a download that fails is refused" not $CF refresh
mv /srv/lists/v6.away /srv/lists/v6
{ echo $V4 | tr ' ' '\n'; echo "198.41.128.0/17"; } > /srv/lists/v4
echo "real_ip_header X-Forwarded-For;" > /etc/nginx/conf.d/zz-other.conf   # a second one in the same place: nginx refuses
t "nginx refusing the new file stops the refresh" not $CF refresh
t "the old nginx file is back" cmp -s $CONF /tmp/conf.good
t "and it says that the other file names another header, which is a different setup" bash -c "$CF refresh 2>&1 | grep -q 'zz-other.conf already sets real_ip_header X-Forwarded-For'"
rm /etc/nginx/conf.d/zz-other.conf
t "nginx still passes its test" nginx -t
t "the next refresh goes through" $CF refresh
t "status passes again" $CF status

echo "== a server where real_ip_header CF-Connecting-IP was set by hand before"
cp $CONF /tmp/conf.own; rm $CONF
printf '# by hand\nset_real_ip_from 173.245.48.0/20;\nset_real_ip_from 203.0.113.0/24;\nreal_ip_header CF-Connecting-IP;\n' > /etc/nginx/conf.d/zz-byhand.conf; cp /etc/nginx/conf.d/zz-byhand.conf /tmp/byhand.keep
t "the refresh goes through next to it and says so" bash -c "$CF refresh > /tmp/sh1.out 2>&1 && grep -q 'zz-byhand.conf already sets real_ip_header CF-Connecting-IP; it was left as it is' /tmp/sh1.out || { cat /tmp/sh1.out; false; }"
t "the file of cf-origin brings the ranges without the header line, and names the other file" bash -c "! grep -q '^real_ip_header' $CONF && [ \$(grep -c '^set_real_ip_from' $CONF) = \$(grep -c . /var/lib/cf-origin/ranges) ] && grep -q '^# because this file already sets it: /etc/nginx/conf.d/zz-byhand.conf' $CONF"
t "the file made by hand is untouched and nginx passes its test" bash -c "cmp -s /etc/nginx/conf.d/zz-byhand.conf /tmp/byhand.keep && nginx -t"
t "the visitor's address is still taken from the header, from Cloudflare only" bash -c "$CF status > /tmp/sh2.out; grep -q 'ok    forged-header test' /tmp/sh2.out && grep -q 'ok    nginx reads it' /tmp/sh2.out"
t "status says who sets the header, and warns of the range Cloudflare does not list" bash -c "grep -q 'real_ip_header CF-Connecting-IP is set by /etc/nginx/conf.d/zz-byhand.conf' /tmp/sh2.out && grep -q 'warn  that file also trusts 1 range(s) Cloudflare does not list now (203.0.113.0/24)' /tmp/sh2.out && ! grep -q FAIL /tmp/sh2.out || { grep -v '  ok  ' /tmp/sh2.out; false; }"
t "a second refresh changes nothing" bash -c "cp $CONF /tmp/sh.conf; $CF refresh >/dev/null 2>&1; cmp -s $CONF /tmp/sh.conf"
t "the plan says the file is as it should be" bash -c "$CF plan 2>/dev/null | grep -q 'is already as it should be'"
rm /etc/nginx/conf.d/zz-byhand.conf
t "once the file made by hand is gone, the next refresh brings the header line itself" bash -c "$CF refresh >/dev/null 2>&1; grep -q '^real_ip_header CF-Connecting-IP;' $CONF && nginx -t 2>/dev/null && cmp -s $CONF /tmp/conf.own"
t "status passes without a warning about it" bash -c "$CF status > /tmp/sh3.out; ! grep -q 'is set by\|that file also trusts' /tmp/sh3.out && ! grep -q FAIL /tmp/sh3.out"

echo "== status as JSON, and the daily self-check by mail"
t "the cron file holds the daily self-check" grep -q ' 5 \* \* \* root .* status --mail' /etc/cron.d/cf-origin
t "status says that it runs daily" bash -c "$CF status | grep -q 'ok    this check runs daily from cron'"
t "status --json is JSON with every check and the result" bash -c "$CF status --json > /tmp/s.json && python3 -c \"import json; d=json.load(open('/tmp/s.json')); assert d['result']=='ok' and d['failed']==0 and len(d['checks'])>10 and all(c['level'] in ('ok','warn','info','fail') and c['text'] for c in d['checks']) and any(c['section']=='nginx' for c in d['checks'])\""
: > /tmp/mail.txt
t "the daily run is silent and sends nothing while all is well" bash -c "[ -z \"\$($CF status --mail 2>&1)\" ] && ! test -s /tmp/mail.txt"
cp $CONF /tmp/realip.keep; echo "# emptied by the test" > $CONF; nginx -s reload; sleep 1
t "status --json reports a failure and exits 1" bash -c "! $CF status --json > /tmp/s2.json; python3 -c \"import json; d=json.load(open('/tmp/s2.json')); assert d['result']=='failed' and d['failed']>=1 and any(c['level']=='fail' for c in d['checks'])\""
t "the daily run mails the failure" bash -c "! $CF status --mail; grep -q 'self-check: [0-9]* FAILED' /tmp/mail.txt && grep -q 'nginx: ' /tmp/mail.txt"
: > /tmp/mail.txt
t "the same failure is not mailed again the next day" bash -c "! $CF status --mail; ! test -s /tmp/mail.txt"
cp /tmp/realip.keep $CONF; nginx -s reload; sleep 1
t "when it is fixed, one mail says so" bash -c "$CF status --mail && grep -q 'all checks pass again' /tmp/mail.txt"
: > /tmp/mail.txt
t "install --no-check takes the cron line out, --check puts it back" bash -c "$CF install --yes --no-check >/dev/null 2>&1; ! grep -q 'status --mail' /etc/cron.d/cf-origin && $CF install --yes --check >/dev/null 2>&1; grep -q 'status --mail' /etc/cron.d/cf-origin"
: > /tmp/mail.txt

echo "== fail2ban"
fail2ban-client set sshd banip 173.245.48.7 >/dev/null 2>&1   # a ban set by hand goes past ignoreip
t "status notices a Cloudflare address that is banned" bash -c "$CF status | grep -q 'FAIL  1 Cloudflare addresses are banned right now'"
fail2ban-client set sshd unbanip 173.245.48.7 >/dev/null 2>&1
t "status passes once it is unbanned" $CF status
fail2ban-client set sshd delignoreip 173.245.48.0/20 >/dev/null 2>&1
t "status notices a range that a jail does not ignore" not $CF status
t "refresh repairs it" bash -c "$CF refresh && fail2ban-client get sshd ignoreip | grep -q '173.245.48.0/20'"

echo "== upgrade"
cp /build/cf-origin-newer /tmp/newer
head -c 4096 /dev/urandom > /tmp/broken
printf '#!/bin/sh\necho hello\n' > /tmp/other
t "a file that is not a program is refused" not $CF upgrade /tmp/broken
t "a program that is not cf-origin is refused" not $CF upgrade /tmp/other
t "still the old version" bash -c "$CF version | grep -q 0.1.0"
t "the same version is not installed again" bash -c "$CF upgrade /build/cf-origin | grep -q 'nothing to do'"
t "upgrade to a newer version" $CF upgrade /tmp/newer
t "new version runs" bash -c "$CF version | grep -q 9.9.9"
t "old version kept" test -x /var/lib/cf-origin/backup/cf-origin-0.1.0
t "settings survived the upgrade" grep -q 'NOTIFY_EMAIL=ops@example.org' /etc/cf-origin/config
t "status passes after the upgrade" $CF status
install -m 755 /build/cf-origin $CF

echo "== upgrade from a URL, with the checksum published next to it"
case "$(uname -m)" in aarch64|arm64) ARCH=arm64 ;; *) ARCH=amd64 ;; esac; mkdir -p /srv/lists/rel; cp /build/cf-origin-newer /srv/lists/rel/cf-origin-linux-$ARCH
t "a download without a checksum is refused" not $CF upgrade "http://127.0.0.1:8099/rel/cf-origin-linux-{arch}"
echo "0000000000000000000000000000000000000000000000000000000000000000  x" > /srv/lists/rel/cf-origin-linux-$ARCH.sha256
t "a download with a wrong checksum is refused" not $CF upgrade "http://127.0.0.1:8099/rel/cf-origin-linux-{arch}"
t "still the old version" bash -c "$CF version | grep -q 0.1.0"
(cd /srv/lists/rel && sha256sum cf-origin-linux-$ARCH > cf-origin-linux-$ARCH.sha256)
t "a download that matches its checksum is installed" $CF upgrade "http://127.0.0.1:8099/rel/cf-origin-linux-{arch}"
t "new version runs" bash -c "$CF version | grep -q 9.9.9"
install -m 755 /build/cf-origin $CF

echo "== upgrade from the releases: it asks for the latest release first"
REL=/srv/lists/releases/download/v9.9.9; mkdir -p $REL
t "status says this is the latest release" bash -c "$CF status | grep -q 'cf-origin 0.1.0 is the latest release'"
t "upgrade with nothing newer does nothing" bash -c "$CF upgrade | grep -q 'v0.1.0 is the latest release: nothing to do'"
echo '{"tag_name": "v9.9.9"}' > /srv/lists/latest.json
t "status mentions the newer release" bash -c "$CF status | grep -q 'a newer release is out: v9.9.9'"
t "upgrade --check names it and changes nothing" bash -c "$CF upgrade --check | grep -q 'the latest release is v9.9.9' && $CF version | grep -q 0.1.0"
t "a release whose files are missing is refused" not $CF upgrade
cp /build/cf-origin-newer $REL/cf-origin-linux-$ARCH; (cd $REL && sha256sum cf-origin-linux-$ARCH > cf-origin-linux-$ARCH.sha256)
t "upgrade fetches that release, checks it and installs it" $CF upgrade
t "new version runs" bash -c "$CF version | grep -q 9.9.9"
t "and has nothing more to do" bash -c "$CF upgrade | grep -q 'nothing to do'"
echo 'not json' > /srv/lists/latest.json
t "an answer that names no release stops the upgrade" not $CF upgrade
echo '{"tag_name": "v0.1.0"}' > /srv/lists/latest.json
install -m 755 /build/cf-origin $CF

echo "== the banner is for people only"
t "no banner into a pipe" bash -c "! $CF help | grep -q '____'"
t "a banner on a terminal" bash -c "script -qec '$CF help' /dev/null | grep -q '/____/'"

echo "== install again, with other choices"
t "install --yes again" $CF install --yes
t "install --yes --no-cron --weekly removes the cron file" bash -c "$CF install --yes --no-cron && [ ! -e /etc/cron.d/cf-origin ]"
t "install --yes --cron --weekly writes a Monday line" bash -c "$CF install --yes --cron --weekly && grep -q ' \* \* 1 root' /etc/cron.d/cf-origin"

echo "== origin certificate (plain server)"
cd /tmp
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj "/O=CloudFlare, Inc./OU=CloudFlare Origin SSL Certificate Authority" >/dev/null 2>&1
mk() { openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" >/dev/null 2>&1
       openssl x509 -req -in "$1.csr" -CA "${3:-ca.pem}" -CAkey "${4:-ca.key}" -CAcreateserial -out "$1.pem" -days 90 -extfile <(echo "subjectAltName=DNS:$2,DNS:*.$2") >/dev/null 2>&1; }
mk good shop.example; mk other other.example
openssl req -x509 -newkey rsa:2048 -nodes -keyout self.key -out self.pem -days 30 -subj "/CN=shop.example" -addext "subjectAltName=DNS:shop.example" >/dev/null 2>&1
t "a key that belongs to another certificate is refused" not $CF cert install --domain shop.example --cert good.pem --key other.key
t "a certificate for another name is refused" not $CF cert install --domain shop.example --cert other.pem --key other.key
t "a certificate not from Cloudflare is refused" not $CF cert install --domain shop.example --cert self.pem --key self.key
t "a name that is not behind the proxy is refused" not $CF cert install --domain shop.example --cert good.pem --key good.key
t "nothing was stored by the refused attempts" test ! -e /etc/ssl/cf-origin/shop.example
echo "173.245.48.10 shop.example" >> /etc/hosts
printf 'server { listen 443 ssl; server_name shop.example; ssl_certificate /etc/ssl/cf-origin/shop.example/cert.pem; ssl_certificate_key /etc/ssl/cf-origin/shop.example/key.pem; }\n' > /tmp/shop.conf
t "a proxied name: the certificate is stored" bash -c "$CF cert install --domain shop.example --cert good.pem --key good.key; test -f /etc/ssl/cf-origin/shop.example/cert.pem"
t "the key file is private" bash -c '[ "$(stat -c %a /etc/ssl/cf-origin/shop.example/key.pem)" = 600 ]'
cp /tmp/shop.conf /etc/nginx/conf.d/shop.conf; nginx -s reload; sleep 1
t "with the two lines in nginx, the install confirms what the server presents" bash -c "$CF cert install --domain shop.example --cert good.pem --key good.key | grep -q 'the server presents this certificate'"
t "status lists the certificate" bash -c "$CF status | grep -q 'shop.example: the server presents this certificate'"
t "guide: server prepared, the proxied site has its origin certificate" bash -c "$CF guide > /tmp/g1.out; grep -q '\[done\] 1. Prepare' /tmp/g1.out && grep -q '\[check\] 2. In Cloudflare' /tmp/g1.out && grep -q 'shop.example .*origin certificate, valid until' /tmp/g1.out"
echo "== origin certificate, guided: key and certificate pasted on a terminal"
apt-get install -y -qq bsdutils >/dev/null 2>&1
# stdin of script = what is typed. NO_COLOR: on this terminal the lines would be styled, and the tests read the plain text.
paste() { NO_COLOR=1 script -qec "$CF cert install $1" /dev/null 2>&1 | tr -d '\r'; }
rm -rf /etc/ssl/cf-origin/shop.example /var/lib/cf-origin/certs
t "without a terminal the guided way is refused" not $CF cert install --domain shop.example
t "only one of --cert and --key is refused" not $CF cert install --domain shop.example --cert good.pem
# As a person does it: each part is pasted after its prompt has appeared (typed ahead, the terminal would echo it).
{ sleep 3; cat good.key; sleep 2; cat good.pem; } | paste "--domain shop.example" > /tmp/guided.out
t "it says where to click and asks for the key first, then the certificate" bash -c "grep -q 'SSL/TLS > Origin Server' /tmp/guided.out && grep -q 'Step 1 of 2' /tmp/guided.out && grep -q 'Step 2 of 2' /tmp/guided.out"
t "the pasted key is not shown, the pasted certificate is" bash -c "! grep -q 'PRIVATE KEY-----' /tmp/guided.out && grep -q 'BEGIN CERTIFICATE' /tmp/guided.out"
t "the pasted pair is installed and is what the server presents" bash -c "grep -q 'the server presents this certificate' /tmp/guided.out && cmp -s good.pem /etc/ssl/cf-origin/shop.example/cert.pem && cmp -s good.key /etc/ssl/cf-origin/shop.example/key.pem"
t "the stored key is private" bash -c '[ "$(stat -c %a /etc/ssl/cf-origin/shop.example/key.pem)" = 600 ]'
# Three sites for the list: one proxied with TLS, one proxied without, one not proxied.
echo "173.245.48.10 www.shop.example" >> /etc/hosts
printf 'server { listen 80; server_name www.shop.example; }\nserver { listen 80; server_name notproxied.example *.wild.example; }\n' > /etc/nginx/conf.d/more.conf; nginx -s reload; sleep 1
{ sleep 3; echo 2; sleep 2; cat good.key; sleep 2; cat good.pem; } | paste "" > /tmp/guided2.out
t "without --domain the sites of the server are listed, with their state" bash -c "grep -q '1) notproxied.example .*NOT behind' /tmp/guided2.out && grep -q '2) shop.example .*behind Cloudflare' /tmp/guided2.out && grep -q '3) www.shop.example' /tmp/guided2.out && ! grep -q 'wild.example' /tmp/guided2.out"
t "the chosen site gets the certificate" grep -q 'shop.example: the server presents this certificate' /tmp/guided2.out
rm -rf /etc/ssl/cf-origin/www.shop.example
{ sleep 3; echo "2 3"; sleep 2; cat good.key; sleep 2; cat good.pem; } | paste "" > /tmp/guided2b.out
t "several sites can be chosen for one certificate" bash -c "test -f /etc/ssl/cf-origin/shop.example/key.pem && test -f /etc/ssl/cf-origin/www.shop.example/key.pem && grep -q 'ok: it covers shop.example, www.shop.example' /tmp/guided2b.out"
{ sleep 3; echo a; sleep 2; cat good.key; sleep 2; cat good.pem; } | paste "" > /tmp/guided2c.out
t "\"a\" takes all sites behind Cloudflare and leaves the other out" bash -c "grep -q 'checking shop.example, www.shop.example first' /tmp/guided2c.out"
{ sleep 3; echo 1; } | paste "" > /tmp/guided2d.out
t "guide: with a site that is not proxied, switching the proxy on is next, and it says where to click" bash -c "$CF guide > /tmp/g2.out; grep -q 'notproxied.example .*NOT proxied yet' /tmp/g2.out && grep -q 'Proxy status' /tmp/g2.out && grep -q 'Next: step 2' /tmp/g2.out"
t "a site that is not proxied cannot be chosen" bash -c "grep -q 'notproxied.example is not behind Cloudflare' /tmp/guided2d.out && ! grep -q 'Step 1 of 2' /tmp/guided2d.out"
rm -rf /etc/ssl/cf-origin/www.shop.example /var/lib/cf-origin/certs/www.shop.example
mk narrow shop.example; openssl x509 -req -in narrow.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out narrow.pem -days 30 -extfile <(echo "subjectAltName=DNS:shop.example") >/dev/null 2>&1
t "a certificate that leaves one chosen site out installs nothing" bash -c "! $CF cert install --domain shop.example,www.shop.example --cert narrow.pem --key narrow.key > /tmp/narrow.out 2>&1; grep -q 'does not cover www.shop.example' /tmp/narrow.out && cmp -s good.pem /etc/ssl/cf-origin/shop.example/cert.pem"
cat good.pem good.key good.pem | paste "--domain shop.example" > /tmp/guided3.out
t "a certificate pasted where the key belongs is noticed, and asked again" bash -c "grep -q 'that is a CERTIFICATE, not a PRIVATE KEY' /tmp/guided3.out && grep -q 'the server presents this certificate' /tmp/guided3.out"
cat other.key good.pem | paste "--domain shop.example" > /tmp/guided4.out
t "a pasted key of another certificate is refused" grep -q 'the key does not belong to this certificate' /tmp/guided4.out
cat good.key good.pem | paste "--domain notproxied.example" > /tmp/guided5.out
t "a name that is not proxied is refused before anything is asked for" bash -c "grep -q 'is not behind Cloudflare' /tmp/guided5.out && ! grep -q 'Step 1 of 2' /tmp/guided5.out"
t "www of a wildcard is covered" bash -c "$CF cert install --domain www.shop.example --cert good.pem --key good.key | grep -q 'it covers www.shop.example'"

echo "== Cloudflare API (optional; a stand-in for the API on 127.0.0.1:8098)"
(python3 /src/tests/fake-cloudflare.py 8098 >/dev/null 2>&1 &); sleep 1
export CF_ORIGIN_API=http://127.0.0.1:8098
TOK=/etc/cf-origin/cloudflare-token
t "check without a token explains where to set each thing by hand" bash -c "$CF cloudflare check > /tmp/c0.out && grep -q 'SSL/TLS > Overview' /tmp/c0.out && grep -q 'DNSSEC' /tmp/c0.out && grep -q 'cf-origin cloudflare connect' /tmp/c0.out"
t "apply without a token is refused" not $CF cloudflare apply --yes
t "cert install --api without a token is refused" not $CF cert install --api --domain shop.example
echo "bad-token" > /tmp/tok.bad; echo "good-token-0123456789" > /tmp/tok.good; echo "readonly-token-0123456789" > /tmp/tok.ro
t "a token Cloudflare refuses is not stored" bash -c "! $CF cloudflare connect --token-file /tmp/tok.bad > /tmp/c1.out 2>&1; grep -q 'nothing is stored' /tmp/c1.out && test ! -e $TOK"
t "connect without a terminal and without a file is refused" not $CF cloudflare connect
echo "ip=203.0.113.5" > /srv/lists/trace; export CF_ORIGIN_TRACE_URL=http://127.0.0.1:8099/trace
{ sleep 4; echo good-token-0123456789; } | script -qec "$CF cloudflare connect" /dev/null 2>&1 | tr -d '\r' > /tmp/cg.out
t "guided connect follows Cloudflare's form: name, zone, permissions, expiration, address" bash -c "grep -q 'Token name:  cf-origin-' /tmp/cg.out && grep -q 'Include  |  Specific zone' /tmp/cg.out && grep -q 'DNS                     Read' /tmp/cg.out && grep -q 'under \"Cache & Performance\"' /tmp/cg.out && grep -q 'Token expiration:  No expiration' /tmp/cg.out && grep -q 'Client IP address filtering:  Allow' /tmp/cg.out"
t "it names the address Cloudflare sees this server under, and says IPv6 was tried" bash -c "grep -q '203.0.113.5' /tmp/cg.out && grep -q 'over IPv4 only (it was tried over IPv6 too)' /tmp/cg.out"
t "the pasted token is not shown, and is stored" bash -c "! grep -q 'good-token' /tmp/cg.out && grep -q 'Cloudflare accepts the token' /tmp/cg.out && test -f $TOK"
$CF cloudflare disconnect >/dev/null
t "a refused token names the addresses the filter must hold" bash -c "$CF cloudflare connect --token-file /tmp/tok.bad 2>&1 | grep -q 'Cloudflare sees this server as 203.0.113.5'"
t "a good token is stored, for root only, and the zone is found" bash -c "$CF cloudflare connect --token-file /tmp/tok.good > /tmp/c2.out && grep -q 'zone shop.example (active) for: .*shop.example' /tmp/c2.out && [ \"\$(stat -c %a $TOK)\" = 600 ]"
t "the token is in no output and not in the log" bash -c "! grep -rq 'good-token' /tmp/c2.out /var/log/cf-origin.log"
t "check fails on SSL mode Flexible and warns about the rest" bash -c "! $CF cloudflare check > /tmp/c3.out; grep -q 'FAIL  SSL mode: Flexible' /tmp/c3.out && grep -q 'warn  Minimum TLS version: 1.0' /tmp/c3.out && grep -q 'warn  Always Use HTTPS: off' /tmp/c3.out && grep -q 'ok    Automatic HTTPS Rewrites: on' /tmp/c3.out && grep -q 'warn  DNSSEC: disabled' /tmp/c3.out"
t "status reports the SSL mode as a failure" bash -c "! $CF status > /tmp/c3s.out; grep -q 'FAIL  shop.example (.*): SSL mode Flexible' /tmp/c3s.out && grep -q 'the stored token is accepted' /tmp/c3s.out"
t "guide reads the SSL mode and makes step 2 the next one" bash -c "$CF guide > /tmp/c3g.out; grep -q 'NEXT\] 2. In Cloudflare' /tmp/c3g.out && grep -q 'SSL mode: Flexible' /tmp/c3g.out"
t "apply without a terminal and without --yes is refused" not $CF cloudflare apply
: > /tmp/cfapi/calls
t "a zone that also sends visitors to another server: check names them" bash -c "CF_ORIGIN_OWN_ADDRESSES=203.0.113.5 $CF cloudflare check 2>&1 | grep -q 'this zone also sends visitors to other servers: shop.example (173.245.48.10)'"
t "there apply --yes alone sets nothing, and says how to decide for the zone" bash -c ": > /tmp/cfapi/calls; CF_ORIGIN_OWN_ADDRESSES=203.0.113.5 $CF cloudflare apply --yes > /tmp/c4o.out 2>&1; grep -q 'left as it is: the zone also serves other servers.*--yes --domain shop.example' /tmp/c4o.out && ! grep -q PATCH /tmp/cfapi/calls || { cat /tmp/c4o.out; false; }"
t "apply --yes sets the safe ones" bash -c "$CF cloudflare apply --yes > /tmp/c4.out; grep -q 'PATCH /zones/z1/settings/ssl \"strict\"' /tmp/cfapi/calls && grep -q 'settings/min_tls_version \"1.2\"' /tmp/cfapi/calls && grep -q 'settings/always_use_https \"on\"' /tmp/cfapi/calls && grep -q 'settings/tls_1_3 \"on\"' /tmp/cfapi/calls"
t "apply --yes leaves DNSSEC and HSTS alone, and says so" bash -c "! grep -q 'dnssec\|security_header' /tmp/cfapi/calls && grep -q 'name it with --dnssec' /tmp/c4.out && grep -q 'name it with --hsts' /tmp/c4.out"
t "apply does not touch what is already as recommended" bash -c "! grep -q automatic_https_rewrites /tmp/cfapi/calls"
t "check passes afterwards (warnings only for DNSSEC and HSTS)" bash -c "$CF cloudflare check > /tmp/c5.out && grep -q 'ok    SSL mode: Full (strict)' /tmp/c5.out && ! grep -q FAIL /tmp/c5.out"
t "status and guide agree" bash -c "$CF status | grep -q 'ok    shop.example: SSL mode Full (strict)' && $CF guide | grep -q 'done\] 2. In Cloudflare'"
t "apply --yes --dnssec switches it on and shows the DS record for the registrar" bash -c "$CF cloudflare apply --yes --dnssec > /tmp/c6.out; grep -q 'DS 2371 13 2' /tmp/c6.out && grep -q 'at the registrar' /tmp/c6.out"
t "apply --yes --hsts sets six months without subdomains" bash -c "$CF cloudflare apply --yes --hsts >/dev/null; grep -q '\"max_age\": 15552000' /tmp/cfapi/state.json && grep -q '\"include_subdomains\": false' /tmp/cfapi/state.json"
# Strict is refused when this server's certificate would not pass.
python3 - <<'PY'
import json; s=json.load(open('/tmp/cfapi/state.json')); s['ssl']='full'; json.dump(s,open('/tmp/cfapi/state.json','w'))
PY
cp /etc/ssl/cf-origin/shop.example/cert.pem /tmp/keep.pem; cp /etc/ssl/cf-origin/shop.example/key.pem /tmp/keep.key
cp /tmp/self.pem /etc/ssl/cf-origin/shop.example/cert.pem; cp /tmp/self.key /etc/ssl/cf-origin/shop.example/key.pem; nginx -s reload; sleep 1
t "Full (strict) is not set while this server's certificate would be refused" bash -c "! $CF cloudflare apply --yes > /tmp/c7.out; grep -q 'NOT set: not switched to Full (strict)' /tmp/c7.out && grep -q '\"ssl\": \"full\"' /tmp/cfapi/state.json"
cp /tmp/keep.pem /etc/ssl/cf-origin/shop.example/cert.pem; cp /tmp/keep.key /etc/ssl/cf-origin/shop.example/key.pem; nginx -s reload; sleep 1
$CF cloudflare apply --yes >/dev/null
t "cert install --api: issued, installed, and what the server presents" bash -c "$CF cert install --api --domain shop.example > /tmp/c8.out 2>&1; grep -q 'asking Cloudflare for an origin certificate for: shop.example \*.shop.example (5475 days)' /tmp/c8.out && grep -q 'shop.example: the server presents this certificate' /tmp/c8.out"
t "the key was made here and is private" bash -c "[ \"\$(stat -c %a /etc/ssl/cf-origin/shop.example/key.pem)\" = 600 ] && openssl rsa -in /etc/ssl/cf-origin/shop.example/key.pem -check -noout >/dev/null 2>&1"
t "status says it is renewed through the API" bash -c "$CF status | grep -q 'shop.example: valid for .* cf-origin renews it through the API'"
t "nothing to renew while it is fresh" bash -c "$CF cert renew | grep -q 'nothing to renew'"
t "--days takes only Cloudflare's validities" not $CF cert install --api --domain shop.example --days 45
$CF cert install --api --domain shop.example --days 7 >/dev/null 2>&1
before=$(openssl x509 -in /var/lib/cf-origin/certs/shop.example -noout -serial); : > /tmp/mail.txt
t "the cron run renews a certificate with under 30 days left, keeps its validity, and mails" bash -c "$CF refresh --quiet; [ \"\$(openssl x509 -in /var/lib/cf-origin/certs/shop.example -noout -serial)\" != '$before' ] && grep -q 'origin certificate renewed' /tmp/mail.txt && $CF status | grep -q 'shop.example: the server presents this certificate'"
touch /tmp/cfapi/no-certs; : > /tmp/mail.txt
t "a renewal Cloudflare refuses is mailed, and the old certificate stays" bash -c "$CF refresh --quiet; grep -q 'origin certificate NOT renewed' /tmp/mail.txt && grep -q 'quota' /tmp/mail.txt && $CF status | grep -q 'shop.example: the server presents this certificate'"
rm /tmp/cfapi/no-certs
t "cert renew --force renews now" bash -c "$CF cert install --api --domain shop.example >/dev/null 2>&1; b=\$(openssl x509 -in /var/lib/cf-origin/certs/shop.example -noout -serial); $CF cert renew --force >/dev/null; [ \"\$(openssl x509 -in /var/lib/cf-origin/certs/shop.example -noout -serial)\" != \"\$b\" ]"
t "a pasted certificate takes the site out of the API renewals" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good.pem --key good.key >/dev/null && test ! -e /var/lib/cf-origin/cert-api-shop.example"
t "a read-only token can check but not set, and says why" bash -c "$CF cloudflare connect --token-file /tmp/tok.ro >/dev/null && python3 -c \"import json; s=json.load(open('/tmp/cfapi/state.json')); s['tls_1_3']='off'; json.dump(s,open('/tmp/cfapi/state.json','w'))\" && $CF cloudflare check >/dev/null; ! $CF cloudflare apply --yes > /tmp/c9.out; grep -q 'NOT set: Cloudflare refused .* lacks the permission' /tmp/c9.out"
t "disconnect removes the token and says to delete it at Cloudflare" bash -c "$CF cloudflare disconnect | grep -q 'delete it there too' && test ! -e $TOK"
t "status has no Cloudflare section when disconnected" bash -c "$CF status > /tmp/c10.out; ! grep -q 'Cloudflare account (API)' /tmp/c10.out"
unset CF_ORIGIN_API
echo "== checks beyond the installation: DNS and mail records, what gives the address away, applications"
(python3 /src/tests/fake-dns.py 8053 >/dev/null 2>&1 &); sleep 1
export CF_ORIGIN_RESOLVER=127.0.0.1:8053 CF_ORIGIN_OWN_ADDRESSES=203.0.113.5
dns() { echo "$1" > /tmp/dns.json; }
export -f dns
unhost() { grep -v "$1" /etc/hosts > /tmp/hosts.new; cat /tmp/hosts.new > /etc/hosts; } # sed -i cannot replace this file in a container
NSCF='"NS": ["a.ns.cloudflare.com", "b.ns.cloudflare.com"]'
dns "{\"shop.example\": {$NSCF}}"
t "a domain without mail and without DNSSEC: said, and no warning" bash -c "$CF status > /tmp/d1.out; grep -q -- '-     shop.example: no DNSSEC' /tmp/d1.out && grep -q 'shop.example: receives no mail (no MX)' /tmp/d1.out && grep -q 'RESULT: ok$' /tmp/d1.out || { grep -v '  ok  ' /tmp/d1.out; false; }"
dns "{\"shop.example\": {$NSCF, \"MX\": [\"mail.shop.example\"], \"DS\": [\"2371 13 2 0123ABCD\"]}}"
t "mail without SPF and DMARC: two warnings, and DNSSEC seen at the registry" bash -c "$CF status > /tmp/d2.out; grep -q 'ok    shop.example: DNSSEC is complete, the registry holds the DS record (key tag 2371)' /tmp/d2.out && grep -q 'warn  shop.example: no SPF record' /tmp/d2.out && grep -q 'warn  shop.example: no DMARC record' /tmp/d2.out && grep -q 'RESULT: ok, 2 warnings' /tmp/d2.out || { grep -v '  ok  ' /tmp/d2.out; false; }"
t "a resolver that fails on DS: the parent zone's own servers are asked" bash -c "dns '{\"shop.example\": {\"NS\": [\"a.ns.cloudflare.com\"], \"DS\": [\"2371 13 2 0123ABCD\"], \"FAIL\": [\"DS\"]}, \"example\": {\"NS\": [\"a.nic.example\"]}, \"a.nic.example\": {\"A\": [\"127.0.0.1\"]}}'; CF_ORIGIN_PARENT_PORT=8053 $CF status | grep -q 'DNSSEC is complete, the registry holds the DS record (key tag 2371)'"
t "and when those cannot be asked either, it is said, not guessed" bash -c "dns '{\"shop.example\": {\"NS\": [\"a.ns.cloudflare.com\"], \"FAIL\": [\"DS\"]}}'; $CF status | grep -q -- '-     shop.example: DNSSEC could not be looked up'"
dns "{\"shop.example\": {$NSCF, \"MX\": [\"mail.shop.example\"], \"TXT\": [\"some-verification=1\", \"v=spf1 mx -all\"]}, \"_dmarc.shop.example\": {\"TXT\": [\"v=DMARC1; p=quarantine; adkim=s\"]}, \"default._domainkey.shop.example\": {\"TXT\": [\"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\"]}}"
t "SPF, DMARC and DKIM in place: three ok lines" bash -c "$CF status > /tmp/d3.out; grep -q 'ok    shop.example: SPF: v=spf1 mx -all' /tmp/d3.out && grep -q 'ok    shop.example: DMARC: v=DMARC1; p=quarantine' /tmp/d3.out && grep -q 'ok    shop.example: DKIM key published (selector \"default\")' /tmp/d3.out"
t "an SPF record that lets everybody send is a warning" bash -c "dns '{\"shop.example\": {\"NS\": [\"a.ns.cloudflare.com\"], \"MX\": [\"mail.shop.example\"], \"TXT\": [\"v=spf1 +all\"]}}'; $CF status | grep -q 'warn  shop.example: the SPF record lets everybody send'"
dns "{\"shop.example\": {$NSCF, \"MX\": [\"mail.shop.example\"], \"TXT\": [\"v=spf1 mx -all\"]}, \"_dmarc.shop.example\": {\"TXT\": [\"v=DMARC1; p=reject\"]}}"
echo "203.0.113.5 mail.shop.example ftp.shop.example old.shop.example" >> /etc/hosts
t "without a token the usual names are tried: the mail name is explained, another one is a warning" bash -c "$CF status > /tmp/e1.out; grep -q -- '-     shop.example: mail.shop.example resolve(s) to this server. Mail needs that' /tmp/e1.out && grep -q 'warn  shop.example: ftp.shop.example resolve(s) straight to this server' /tmp/e1.out && grep -q 'the usual names were tried' /tmp/e1.out && grep -q 'cf-origin lock closes that way' /tmp/e1.out || { sed -n '/gives this/,/^[a-zA-Z]/p' /tmp/e1.out; false; }"
export CF_ORIGIN_API=http://127.0.0.1:8098; $CF cloudflare connect --token-file /tmp/tok.good >/dev/null
t "with a token the zone's real records are read: a forgotten name is found" bash -c "$CF status > /tmp/e2.out; grep -q 'warn  shop.example: old.shop.example resolve(s) straight to this server' /tmp/e2.out && ! grep -q 'usual names' /tmp/e2.out || { sed -n '/gives this/,/^[a-zA-Z]/p' /tmp/e2.out; false; }"
$CF cloudflare disconnect >/dev/null; unset CF_ORIGIN_API
unhost 'mail.shop.example ftp.shop.example'
t "no name points here: one ok line, and how it was looked for is said once" bash -c "$CF status > /tmp/e3.out; grep -q 'ok    shop.example: no name was found that resolves to this server\$' /tmp/e3.out && [ \$(grep -c 'where no name was found: ' /tmp/e3.out) = 1 ]"
mkdir -p /srv/app/public /srv/app/bootstrap /srv/blog; touch /srv/app/artisan; echo "\$middleware->trustProxies(at: '*');" > /srv/app/bootstrap/app.php; echo "<?php define('DB_NAME', 'x');" > /srv/blog/wp-config.php
printf 'server { listen 80; server_name app.shop.example; root /srv/app/public; }\nserver { listen 80; server_name blog.shop.example; root /srv/blog; }\n' > /etc/nginx/conf.d/apps.conf; nginx -s reload; sleep 1
echo "173.245.48.10 app.shop.example blog.shop.example" >> /etc/hosts
t "applications: Laravel trusting every proxy is a warning, a plain WordPress is fine" bash -c "$CF status > /tmp/a1.out; grep -q \"warn  app.shop.example: Laravel trusts every proxy\" /tmp/a1.out && grep -q 'ok    blog.shop.example: WordPress takes the visitor.s address from nginx' /tmp/a1.out || { sed -n '/^applications/,/^[A-Z]/p' /tmp/a1.out; false; }"
echo "\$middleware->trustProxies(at: '127.0.0.1');" > /srv/app/bootstrap/app.php
t "fixed in the application: the warning is gone" bash -c "$CF status | grep -q 'ok    app.shop.example: Laravel trusts named proxies only'"
# every site gets a line: a path handed to a local program, a Flutter build, plain files, and one with nothing known
# the location stands in a file of its own, as a panel keeps it: "nginx -T" prints that file apart from the server block
echo 'location ^~ /v1/ { proxy_pass http://127.0.0.1:8788; proxy_set_header Host $host; proxy_set_header X-Real-IP $http_cf_connecting_ip; }' > /etc/nginx/api-shop.inc
mkdir -p /srv/flutter /srv/plain /srv/odd; touch /srv/flutter/index.html /srv/flutter/main.dart.js /srv/plain/index.html /srv/odd/data.bin
cat > /etc/nginx/conf.d/apps2.conf <<'EOF2'
server { listen 80; server_name api.shop.example; root /srv/odd; include /etc/nginx/api-shop.inc; }
server { listen 80; server_name web.shop.example; root /srv/flutter; }
server { listen 80; server_name plain.shop.example; root /srv/plain; }
server { listen 80; server_name odd.shop.example; root /srv/odd; }
EOF2
nginx -s reload; sleep 1; echo "173.245.48.10 api.shop.example web.shop.example plain.shop.example odd.shop.example" >> /etc/hosts
t "a program behind nginx that gets the header as it arrived is a warning" bash -c "$CF status > /tmp/a2.out; grep -q 'warn  api.shop.example: /v1/ is handed to a program on 127.0.0.1:8788, and nginx passes it X-Real-IP \$http_cf_connecting_ip' /tmp/a2.out || { sed -n '/^applications/,/^[A-Z]/p' /tmp/a2.out; false; }"
t "Flutter and plain files are recognised, and a site with nothing known is named" bash -c "grep -q 'ok    web.shop.example: Flutter web is static files' /tmp/a2.out && grep -q 'ok    plain.shop.example: Static files only' /tmp/a2.out && grep -q -- '-     odd.shop.example: no well-known application recognised, so not looked at' /tmp/a2.out"
sed -i 's/\$http_cf_connecting_ip/$remote_addr/' /etc/nginx/api-shop.inc; nginx -s reload; sleep 1
t "with \$remote_addr it is fine" bash -c "$CF status | grep -q 'ok    api.shop.example: /v1/ is handed to a program on 127.0.0.1:8788; nginx passes it the visitor.s address (X-Real-IP \$remote_addr)'"
t "an explanation is shown once on a terminal, however many sites have the finding" bash -c "CLICOLOR_FORCE=1 LANG=C.UTF-8 COLUMNS=200 $CF status > /tmp/a3.out; [ \$(grep -c 'no DNSSEC' /tmp/a3.out) -ge 1 ] && [ \$(grep -c 'has not been entered at the registrar yet' /tmp/a3.out) -le 1 ]"
rm -f /etc/nginx/conf.d/apps2.conf /etc/nginx/api-shop.inc; nginx -s reload; sleep 1; sed -i '/api.shop.example/d' /etc/hosts 2>/dev/null || { grep -v api.shop.example /etc/hosts > /tmp/hosts.new; cat /tmp/hosts.new > /etc/hosts; }
t "warnings never fail the check, and the daily mail stays silent about them" bash -c "dns '{\"shop.example\": {\"NS\": [\"a.ns.cloudflare.com\"], \"MX\": [\"mail.shop.example\"]}}'; : > /tmp/mail.txt; $CF status --mail && ! test -s /tmp/mail.txt"
rm -f /etc/nginx/conf.d/apps.conf; nginx -s reload; unhost 'app.shop.example blog.shop.example'
dns "{\"shop.example\": {$NSCF}}"; unset CF_ORIGIN_OWN_ADDRESSES

echo "== lock: only Cloudflare may use HTTPS here (a stand-in for Cloudflare's edge on 127.0.0.1:8443)"
cd /tmp
openssl req -x509 -newkey rsa:2048 -nodes -keyout pull.key -out /srv/lists/pullca.pem -days 60 -subj "/O=CloudFlare, Inc./CN=origin-pull.cloudflare.net" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout edge-client.key -out edge-client.csr -subj "/CN=edge" >/dev/null 2>&1
openssl x509 -req -in edge-client.csr -CA /srv/lists/pullca.pem -CAkey pull.key -CAcreateserial -out edge-client.pem -days 30 >/dev/null 2>&1
edge() { # with or without Cloudflare's certificate
  local cert=""; [ "$1" = with ] && cert="proxy_ssl_certificate /tmp/edge-client.pem; proxy_ssl_certificate_key /tmp/edge-client.key;"
  printf 'server { listen 127.0.0.1:8443 ssl; server_name _; ssl_certificate /tmp/good.pem; ssl_certificate_key /tmp/good.key; ssl_verify_client off;\n  location / { proxy_pass https://127.0.0.1:443; proxy_ssl_server_name on; proxy_ssl_name $host; proxy_set_header Host $host; %s } }\n' "$cert" > /etc/nginx/conf.d/zz-edge.conf
  nginx -s reload; sleep 1
}
edge without
export CF_ORIGIN_EDGE=127.0.0.1:8443 CF_ORIGIN_PULL_CA_URL=http://127.0.0.1:8099/pullca.pem CF_ORIGIN_LOCK_SETTLE=1 CF_ORIGIN_LOCK_PATIENCE=5
LOCK=/etc/nginx/conf.d/00-cf-origin-lock.conf
direct() { curl -sk -o /tmp/direct.out -w '%{http_code}' --resolve shop.example:443:127.0.0.1 https://shop.example/; }
t "lock without a terminal and without --yes is refused" not $CF lock
t "lock refuses while a site is not behind the proxy, and changes nothing" bash -c "! $CF lock --yes > /tmp/l0.out 2>&1; grep -q 'notproxied.example is NOT behind' /tmp/l0.out && grep -q 'would stop working for visitors' /tmp/l0.out && test ! -e $LOCK"
printf 'server { listen 80; server_name www.shop.example; }\n' > /etc/nginx/conf.d/more.conf; nginx -s reload; sleep 1
t "when Cloudflare does not show its certificate, the lock takes itself off again" bash -c "! $CF lock --yes > /tmp/l1.out 2>&1; grep -q 'visitors were turned away' /tmp/l1.out && grep -q 'taken off again' /tmp/l1.out && test ! -e $LOCK"
t "and the site answers everybody as before" bash -c '[ "$(curl -sk -o /dev/null -w "%{http_code}" --resolve shop.example:443:127.0.0.1 https://shop.example/)" != 400 ]'
edge with
t "lock: on, with the proof both ways" bash -c "$CF lock --yes > /tmp/l2.out 2>&1; grep -q 'shop.example answers through Cloudflare' /tmp/l2.out && grep -q 'asked directly, without Cloudflare.s certificate, this server refuses (400)' /tmp/l2.out && test -f $LOCK"
t "a direct visitor is refused by nginx" bash -c '[ "$(curl -sk -o /tmp/direct.out -w "%{http_code}" --resolve shop.example:443:127.0.0.1 https://shop.example/)" = 400 ] && grep -q "No required SSL certificate" /tmp/direct.out'
t "through the edge the site still answers" bash -c '[ "$(curl -sk -o /dev/null -w "%{http_code}" -H "Host: shop.example" https://127.0.0.1:8443/)" != 400 ]'
t "status checks the lock and passes" bash -c "$CF status > /tmp/l3.out; grep -q 'ok    nginx demands Cloudflare.s certificate' /tmp/l3.out && grep -q 'ok    asked directly, without Cloudflare.s certificate, this server refuses' /tmp/l3.out && grep -q 'RESULT: ok' /tmp/l3.out || { grep -v '  ok  ' /tmp/l3.out; false; }"
t "guide shows the last step done" bash -c "$CF guide | grep -q 'done\] 6. Let only Cloudflare use HTTPS'"
t "the certificate checks still work on a locked server" bash -c "$CF status | grep -q 'shop.example: the server presents this certificate'"
edge without
t "status fails when Cloudflare stops showing its certificate, and says how to let visitors in" bash -c "! $CF status > /tmp/l4.out; grep -q 'FAIL  shop.example: visitors are turned away' /tmp/l4.out && grep -q 'cf-origin unlock' /tmp/l4.out"
edge with
openssl req -x509 -newkey rsa:2048 -nodes -keyout pull2.key -out /srv/lists/pullca.pem -days 90 -subj "/O=CloudFlare, Inc./CN=origin-pull.cloudflare.net" >/dev/null 2>&1; : > /tmp/mail.txt
t "the cron run takes over a new CA that Cloudflare publishes, keeps the old one, and mails" bash -c "$CF refresh --quiet; cmp -s /srv/lists/pullca.pem /etc/ssl/cf-origin/origin-pull-ca.pem && test -f /etc/ssl/cf-origin/origin-pull-ca.pem.old && grep -q 'origin-pull CA changed' /tmp/mail.txt"
echo "not a certificate" > /srv/lists/pullca.pem
t "something that is not Cloudflare's CA is never taken over" bash -c "$CF refresh --quiet; openssl x509 -in /etc/ssl/cf-origin/origin-pull-ca.pem -noout -subject | grep -qi cloudflare"
t "unlock takes it off" bash -c "$CF unlock | grep -q 'The lock is off' && test ! -e $LOCK && [ \"\$(curl -sk -o /dev/null -w '%{http_code}' --resolve shop.example:443:127.0.0.1 https://shop.example/)\" != 400 ]"
t "lock with a bad CA download changes nothing" bash -c "! $CF lock --yes > /tmp/l5.out 2>&1; grep -q 'is not a certificate' /tmp/l5.out && test ! -e $LOCK"
cp /etc/ssl/cf-origin/origin-pull-ca.pem /srv/lists/pullca.pem
openssl x509 -req -in edge-client.csr -CA /srv/lists/pullca.pem -CAkey pull2.key -CAcreateserial -out edge-client.pem -days 30 >/dev/null 2>&1; edge with
export CF_ORIGIN_API=http://127.0.0.1:8098; $CF cloudflare connect --token-file /tmp/tok.good >/dev/null; : > /tmp/cfapi/calls
t "with a token, lock switches Authenticated Origin Pulls on at Cloudflare itself" bash -c "$CF lock --yes > /tmp/l6.out 2>&1; grep -q 'PATCH /zones/z1/settings/tls_client_auth \"on\"' /tmp/cfapi/calls && grep -q 'Authenticated Origin Pulls is now on at Cloudflare' /tmp/l6.out && test -f $LOCK"
: > /tmp/cfapi/calls
t "a second lock finds it on and changes nothing at Cloudflare" bash -c "$CF lock --yes > /tmp/l7.out 2>&1; grep -q 'Authenticated Origin Pulls is on at Cloudflare' /tmp/l7.out && ! grep -q PATCH /tmp/cfapi/calls"
echo "== lock for some sites only (the others stay open)"
$CF unlock >/dev/null; INC=/etc/nginx/cf-origin-lock-site.inc
printf 'server { listen 443 ssl; server_name open.example; ssl_certificate /tmp/good.pem; ssl_certificate_key /tmp/good.key; location / { return 200 "open"; } }\n' > /etc/nginx/conf.d/open.conf; nginx -s reload; sleep 1
code() { curl -sk -o /dev/null -w '%{http_code}' --resolve "$1:443:127.0.0.1" ${2:+-H "Host: $2"} "https://$1/"; }; export -f code
t "the whole-server lock is refused with a site off the proxy, and names the way for single sites" bash -c "! $CF lock --yes > /tmp/s0.out 2>&1; grep -q 'open.example is NOT behind' /tmp/s0.out && grep -q 'cf-origin lock --site' /tmp/s0.out && test ! -e $LOCK"
t "install --ignore: the site is left out of the checks, and status says so" bash -c "$CF install --yes --ignore open.example >/dev/null 2>&1; $CF status > /tmp/i1.out; grep -q 'left alone at your word.*open.example' /tmp/i1.out && [ \$(grep -c 'open.example' /tmp/i1.out) = 1 ] && grep -q '^IGNORE_SITES=open.example' /etc/cf-origin/config || { grep -n open.example /tmp/i1.out; false; }"
t "the guide no longer waits for it" bash -c "! $CF guide | grep -q 'open.example'"
t "the lock for the whole server still refuses because of it: it would close that site too" bash -c "! $CF lock --yes > /tmp/i2.out 2>&1; grep -q 'open.example is NOT behind' /tmp/i2.out && test ! -e $LOCK"
t "another install keeps the choice, and --ignore none takes it back" bash -c "$CF install --yes >/dev/null 2>&1; grep -q '^IGNORE_SITES=open.example' /etc/cf-origin/config && $CF install --yes --ignore none >/dev/null 2>&1 && grep -q '^IGNORE_SITES=\$' /etc/cf-origin/config && $CF guide | grep -q 'open.example'"
t "--site with a name that is no site of the server is refused" bash -c "! $CF lock --yes --site nosuch.example 2>&1 | grep -q 'is not a site of this server' || true; ! $CF lock --yes --site nosuch.example >/dev/null 2>&1"
t "--site with a site off the proxy is refused" bash -c "! $CF lock --yes --site open.example > /tmp/s1.out 2>&1; grep -q 'would stop working for visitors' /tmp/s1.out"
t "without a panel it names the one line to add, leaves an empty file for it, and locks nothing yet" bash -c "! $CF lock --yes --site shop.example > /tmp/s2.out 2>&1; grep -q 'include $INC;' /tmp/s2.out && test -f $INC && ! grep -q ssl_verify_client $INC && [ \"\$(code shop.example)\" != 400 ] || { cat /tmp/s2.out; false; }"
sed -i "s#server_name shop.example;#& include $INC;#" /etc/nginx/conf.d/shop.conf
t "the line can be added while the file is empty" bash -c "nginx -t 2>/dev/null && nginx -s reload && sleep 1 && [ \"\$(code shop.example)\" != 400 ]"
t "lock --site: on for that site, with the proof both ways" bash -c "$CF lock --yes --site shop.example > /tmp/s3.out 2>&1; grep -q 'shop.example answers through Cloudflare' /tmp/s3.out && grep -q 'shop.example, asked directly without Cloudflare.s certificate: refused (400)' /tmp/s3.out && grep -q ssl_verify_client $INC && test ! -e $LOCK || { cat /tmp/s3.out; false; }"
sleep 1
t "the locked site refuses a direct visitor, the other site answers him" bash -c '[ "$(code shop.example)" = 400 ] && [ "$(code open.example)" = 200 ]'
t "asking for the locked site under the open site's name is refused too" bash -c 'c=$(code open.example shop.example); [ "$c" = 421 ] || [ "$c" = 403 ]'
t "through the edge the locked site answers" bash -c '[ "$(curl -sk -o /dev/null -w "%{http_code}" -H "Host: shop.example" https://127.0.0.1:8443/)" != 400 ]'
t "status knows the lock is for that site only, and passes" bash -c "$CF status > /tmp/s4.out; grep -q 'ok    nginx demands Cloudflare.s certificate for shop.example only' /tmp/s4.out && grep -q 'ok    shop.example, asked directly without Cloudflare.s certificate: refused' /tmp/s4.out && grep -q 'RESULT: ok' /tmp/s4.out || { grep -v '  ok  ' /tmp/s4.out; false; }"
t "the whole-server lock is refused over it" bash -c "! $CF lock --yes 2>&1 | grep -q 'for some sites only'; ! $CF lock --yes >/dev/null 2>&1"
cp /tmp/edge-client.pem /tmp/edge-keep.pem; cp /tmp/edge-client.key /tmp/edge-keep.key
t "the stricter lock works on single sites as well" bash -c "CF_ORIGIN_ZONE_SETTLE=1 CF_ORIGIN_ZONE_POLL=1 CF_ORIGIN_ZONE_TRIES=2 $CF lock --zone-cert > /tmp/s5.out 2>&1; grep -q 'ssl_client_certificate /etc/ssl/cf-origin/zone-ca.pem;' $INC && grep -q 'cf_origin_refuse' $INC && sleep 1 && [ \"\$(code open.example)\" = 200 ] && [ \"\$(code shop.example)\" = 400 ] || { cat /tmp/s5.out; false; }"
t "unlock: the site is open again, the file is empty, nginx is fine with the line still there" bash -c "$CF unlock > /tmp/s6.out 2>&1; sleep 1; [ \"\$(code shop.example)\" != 400 ] && test -f $INC && ! grep -q ssl_verify_client $INC && test ! -e /etc/nginx/conf.d/00-cf-origin-lock-sites.conf && nginx -t 2>/dev/null && grep -q 'may stay or go' /tmp/s6.out || { cat /tmp/s6.out; false; }"
cp /tmp/edge-keep.pem /tmp/edge-client.pem; cp /tmp/edge-keep.key /tmp/edge-client.key
cp /tmp/shop.conf /etc/nginx/conf.d/shop.conf; rm /etc/nginx/conf.d/open.conf; nginx -s reload; sleep 1
t "(whole-server lock back on for what follows)" bash -c "$CF lock --yes >/dev/null 2>&1 && test -f $LOCK"
echo "== bans at Cloudflare (API): the banned addresses get IP Access Rules"
rulesnow() { python3 -c "import json; print(' '.join(sorted(r['configuration']['value'] for r in json.load(open('/tmp/cfapi/state.json')).get('rules', []))))"; }
export -f rulesnow
t "bans cloudflare needs the nginx bans first" bash -c "! $CF bans cloudflare on 2>&1 | grep -q 'first: cf-origin bans on' || true; ! $CF bans cloudflare on >/dev/null 2>&1"
fail2ban-client set sshd banip 203.0.113.50 >/dev/null; fail2ban-client set sshd banip 2001:db8::77 >/dev/null; fail2ban-client set sshd banip 173.245.48.9 >/dev/null
$CF bans on >/dev/null
touch /tmp/cfapi/no-firewall
t "a token without the permission: not switched on, and it says which permission to add" bash -c "! $CF bans cloudflare on > /tmp/bc0.out 2>&1; grep -q 'Firewall Services    Edit' /tmp/bc0.out && ! grep -q 'BLOCK_AT_CLOUDFLARE=yes' /etc/cf-origin/config"
rm /tmp/cfapi/no-firewall
t "cloudflare check --domain: a name with no zone here is refused, a site's name finds its zone" bash -c "! $CF cloudflare check --domain other.example > /tmp/d0.out 2>&1; grep -q 'no zone of this server.s sites for other.example' /tmp/d0.out && $CF cloudflare check --domain www.shop.example 2>&1 | grep -q '^zone shop.example'"
t "bans cloudflare on --domain with a name that has no zone here is refused" bash -c "! $CF bans cloudflare on --domain other.example > /tmp/d1.out 2>&1; grep -q 'no zone of this server.s sites for other.example' /tmp/d1.out && ! grep -q '^BLOCK_AT_CLOUDFLARE=yes' /etc/cf-origin/config"
t "bans cloudflare on: one rule per banned address, IPv6 too, never Cloudflare's own" bash -c "$CF bans cloudflare on > /tmp/bc1.out && grep -q '2 rules added' /tmp/bc1.out && [ \"\$(rulesnow)\" = '2001:db8::77 203.0.113.50' ]"
fail2ban-client set sshd unbanip 173.245.48.9 >/dev/null
python3 - <<'PY'
import json
s=json.load(open('/tmp/cfapi/state.json'))
s['rules'].append({"id":"mine1","mode":"block","notes":"my own rule","configuration":{"target":"ip","value":"192.0.2.99"}})
json.dump(s,open('/tmp/cfapi/state.json','w'))
PY
fail2ban-client set sshd banip 198.51.100.7 >/dev/null; fail2ban-client set sshd unbanip 203.0.113.50 >/dev/null
t "the minute run follows a ban and an unban at Cloudflare, and leaves other people's rules alone" bash -c "$CF bans sync > /tmp/bc2.out; [ \"\$(rulesnow)\" = '192.0.2.99 198.51.100.7 2001:db8::77' ] || { cat /tmp/bc2.out; rulesnow; false; }"
: > /tmp/cfapi/calls
t "a run with nothing new makes no changing call" bash -c "$CF bans sync >/dev/null; ! grep -q 'POST\|DELETE' /tmp/cfapi/calls"
t "status compares Cloudflare's rules with fail2ban" bash -c "$CF status | grep -q 'ok    shop.example: Cloudflare blocks the same 2 addresses'"
t "bans cloudflare on --domain: kept in the settings, said, and the rules stay as they are" bash -c "before=\$(rulesnow); $CF bans cloudflare on --domain www.shop.example > /tmp/d2.out && grep -q 'Where: only shop.example' /tmp/d2.out && grep -q '^BLOCK_AT_CLOUDFLARE_DOMAINS=www.shop.example' /etc/cf-origin/config && $CF bans sync --quiet && [ \"\$(rulesnow)\" = \"\$before\" ]"
t "without --domain it is every zone again" bash -c "$CF bans cloudflare on | grep -q 'Where: every zone' && grep -q '^BLOCK_AT_CLOUDFLARE_DOMAINS=\$' /etc/cf-origin/config"
t "bans off is refused while the rules are at Cloudflare" bash -c "! $CF bans off > /tmp/bc3.out 2>&1; grep -q 'First: cf-origin bans cloudflare off' /tmp/bc3.out"
t "disconnect is refused too, so the rules cannot be orphaned" bash -c "! $CF cloudflare disconnect > /tmp/bc4.out 2>&1; grep -q 'First: cf-origin bans cloudflare off' /tmp/bc4.out && test -f /etc/cf-origin/cloudflare-token"
t "bans cloudflare off removes its rules and only its rules" bash -c "$CF bans cloudflare off | grep -q '2 rules removed' && [ \"\$(rulesnow)\" = '192.0.2.99' ]"
$CF bans cloudflare on >/dev/null
t "(switched on again for the uninstall test)" bash -c "[ \"\$(rulesnow)\" = '192.0.2.99 198.51.100.7 2001:db8::77' ]"

echo "== lock with a certificate that belongs to the zone alone (API)"
export CF_ORIGIN_ZONE_SETTLE=1 CF_ORIGIN_ZONE_POLL=1 CF_ORIGIN_ZONE_TRIES=2
cp /tmp/edge-client.pem /tmp/shared-client.pem; cp /tmp/edge-client.key /tmp/shared-client.key
viaedge() { curl -sk -o /dev/null -w '%{http_code}' -H 'Host: shop.example' https://127.0.0.1:8443/; }
export -f viaedge
touch /tmp/cfapi/zone-stuck
t "if Cloudflare keeps showing the shared certificate, nginx goes back to accepting both and nobody is turned away" bash -c "! $CF lock --zone-cert > /tmp/z0.out 2>&1; grep -q 'still showing its shared certificate' /tmp/z0.out && grep -q lock-bundle.pem $LOCK && sleep 2 && [ \"\$(viaedge)\" != 400 ] || { cat /tmp/z0.out; false; }"
t "and direct visitors stay locked out meanwhile" bash -c '[ "$(curl -sk -o /dev/null -w "%{http_code}" --resolve shop.example:443:127.0.0.1 https://shop.example/)" = 400 ]'
rm /tmp/cfapi/zone-stuck; : > /tmp/cfapi/calls
t "lock --zone-cert: own CA, the certificate uploaded earlier is used again, nginx trusts the own CA alone" bash -c "$CF lock --zone-cert > /tmp/z1.out 2>&1; grep -q 'uploaded earlier is in use' /tmp/z1.out && grep -q 'Locked with a certificate of your own' /tmp/z1.out && grep -q 'ssl_client_certificate /etc/ssl/cf-origin/zone-ca.pem;' $LOCK && ! grep -q 'POST /zones/z1/origin_tls_client_auth' /tmp/cfapi/calls || { cat /tmp/z1.out; false; }"
t "the CA's key is for root only" bash -c '[ "$(stat -c %a /etc/ssl/cf-origin/zone-ca.key)" = 600 ]'
t "through Cloudflare the site answers" bash -c '[ "$(viaedge)" != 400 ]'
t "a request with the certificate Cloudflare shares between its customers is now refused" bash -c '[ "$(curl -sk -o /tmp/z2.out -w "%{http_code}" --cert /tmp/shared-client.pem --key /tmp/shared-client.key --resolve shop.example:443:127.0.0.1 https://shop.example/)" = 400 ] && grep -q "SSL certificate error" /tmp/z2.out'
t "status: the stricter lock passes" bash -c "$CF status > /tmp/z3.out; grep -q 'ok    nginx trusts only this server.s own CA' /tmp/z3.out && grep -q 'ok    shop.example: the certificate Cloudflare shows is valid for 7[0-9][0-9] more days' /tmp/z3.out && grep -q 'RESULT: ok' /tmp/z3.out || { grep -v '  ok  ' /tmp/z3.out; false; }"
t "the plain lock is refused over the stricter one" bash -c "! $CF lock --yes 2>&1 | grep -q 'stricter lock'; ! $CF lock --yes >/dev/null 2>&1"
t "disconnect is refused while the lock needs the token" bash -c "$CF bans cloudflare off >/dev/null; ! $CF cloudflare disconnect > /tmp/z4.out 2>&1; grep -q 'First: cf-origin unlock' /tmp/z4.out; $CF bans cloudflare on >/dev/null"
: > /tmp/cfapi/calls; : > /tmp/mail.txt
t "a daily run with a certificate that is not near its end changes nothing" bash -c "$CF refresh --quiet; ! grep -q origin_tls_client_auth /tmp/cfapi/calls"
t "lock --renew: new certificate up, in use, old one deleted, visitors still served, mail sent" bash -c "$CF lock --renew > /tmp/z5.out 2>&1; grep -q 'POST /zones/z1/origin_tls_client_auth' /tmp/cfapi/calls && grep -q 'DELETE /zones/z1/origin_tls_client_auth/zc' /tmp/cfapi/calls && sleep 1 && [ \"\$(viaedge)\" != 400 ] && grep -q 'client certificate renewed' /tmp/mail.txt || { cat /tmp/z5.out /tmp/cfapi/calls; false; }"
: > /tmp/cfapi/calls
t "unlock: lock off here, zone-level setting off and certificate deleted at Cloudflare" bash -c "$CF unlock > /tmp/z6.out 2>&1; test ! -e $LOCK && grep -q 'PUT /zones/z1/origin_tls_client_auth/settings' /tmp/cfapi/calls && grep -q 'DELETE /zones/z1/origin_tls_client_auth/zc' /tmp/cfapi/calls && test ! -e /var/lib/cf-origin/lock-zone.json || { cat /tmp/z6.out /tmp/cfapi/calls; false; }"
cp /tmp/shared-client.pem /tmp/edge-client.pem; cp /tmp/shared-client.key /tmp/edge-client.key; nginx -s reload; sleep 1
t "(locked again, both steps, for the uninstall test)" bash -c "$CF lock --yes >/dev/null 2>&1 && $CF lock --zone-cert > /tmp/z7.out 2>&1 && grep -q zone-ca.pem $LOCK || { cat /tmp/z7.out; false; }"
: > /tmp/cfapi/calls
echo "== uninstall (plain)"
t "uninstall without a terminal is refused while a site is still proxied, and removes nothing" bash -c "! $CF uninstall > /tmp/un0.out 2>&1; grep -q 'Still behind Cloudflare.s proxy: shop.example' /tmp/un0.out && test -f /etc/nginx/conf.d/00-cf-origin-realip.conf && test -f /etc/cron.d/cf-origin"
t "uninstall --yes" bash -c "$CF uninstall --yes > /tmp/un1.out 2>&1"
sleep 2
t "uninstall removes what it put at Cloudflare: the ban rules and the zone's certificate, not other people's rules" bash -c "[ \"\$(rulesnow)\" = '192.0.2.99' ] && grep -q 'PUT /zones/z1/origin_tls_client_auth/settings' /tmp/cfapi/calls && grep -q 'DELETE /zones/z1/origin_tls_client_auth/zc' /tmp/cfapi/calls || { cat /tmp/un1.out /tmp/cfapi/calls; false; }"
rm -f /etc/cf-origin/cloudflare-token; unset CF_ORIGIN_API; fail2ban-client unban --all >/dev/null 2>&1
t "uninstall takes the lock off too" bash -c '[ ! -e /etc/nginx/conf.d/00-cf-origin-lock.conf ] && [ "$(curl -sk -o /dev/null -w "%{http_code}" --resolve shop.example:443:127.0.0.1 https://shop.example/)" != 400 ]'
rm -f /etc/nginx/conf.d/zz-edge.conf; nginx -s reload; unset CF_ORIGIN_EDGE
t "nginx file gone, nginx fine" bash -c "[ ! -e $CONF ] && nginx -t"
t "fail2ban no longer ignores Cloudflare" bash -c '! fail2ban-client get sshd ignoreip | grep -q "173.245.48.0/20"'
t "its own fail2ban file is gone" test ! -e /etc/fail2ban/jail.d/zz-cf-origin.local

echo "== Plesk (a stand-in for the plesk command: trusted addresses live in jail.local, as Plesk keeps them)"
printf '[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 198.51.100.9\n' > /etc/fail2ban/jail.local; fail2ban-client reload >/dev/null 2>&1
cat > /usr/local/bin/plesk <<'EOF'
#!/bin/bash
echo "plesk $*" >> /tmp/plesk-calls.txt
if [ "$2" = ip_ban ] && [ "$3" = --trusted ]; then
  echo "Trusted IP addresses:"; sed -n 's/^ignoreip = //p' /etc/fail2ban/jail.local | tr ' ' '\n'
elif [ "$2" = ip_ban ]; then
  # As the real one: several addresses in one call, separated by semicolons.
  case "$4" in *";"*) [ -e /tmp/plesk-no-batch ] && exit 1 ;; esac
  cur=$(sed -n 's/^ignoreip = //p' /etc/fail2ban/jail.local)
  for a in $(echo "$4" | tr ';' ' '); do
    case "$3" in
      --add-trusted) cur="$cur $a" ;;
      --remove-trusted) cur=$(echo " $cur " | sed "s# $a # #") ;;
    esac
  done
  printf '[DEFAULT]\nignoreip = %s\n' "$(echo $cur)" > /etc/fail2ban/jail.local
  fail2ban-client reload >/dev/null 2>&1
elif [ "$2" = certificate ] && [ "$3" = --create ] && [ -e /tmp/plesk-needs-csr ]; then
  case "$*" in *"-csr-file "*) cp "$(echo "$*" | sed 's/.*-csr-file \([^ ]*\).*/\1/')" /tmp/seen.csr ;; *) echo "CSR file is required"; exit 1 ;; esac
elif [ "$2" = site ] && [ "$3" = --update ] && [ -e /tmp/plesk-slow-cert ]; then
  # As the real one: the web server takes the new certificate up some seconds after the command returns.
  (sleep 6; cp /tmp/good2.pem /etc/ssl/cf-origin/shop.example/cert.pem; cp /tmp/good2.key /etc/ssl/cf-origin/shop.example/key.pem; nginx -s reload) >/dev/null 2>&1 &
elif [ "$2" = domain_pref ] && [ "$3" = --info ]; then echo "SSL/TLS certificate for webmail: $(cat /tmp/plesk-webmail-cert 2>/dev/null || echo "Lets Encrypt $4")"
elif [ "$2" = domain_pref ] && [ "$3" = --update ]; then
  [ -e /tmp/plesk-no-webmail-option ] && { echo "Unknown option -webmail_certificate"; exit 1; }
  shift 5; echo "$*" > /tmp/plesk-webmail-cert
elif [ "$1" = sbin ] && [ "$2" = httpdmng ]; then
  # As the real one: a site's configuration reads its file of additional directives only if the file was there when it was written.
  f=/tmp/vhosts/$4/conf/vhost_nginx.conf
  if [ -e "$f" ] && ! grep -q vhost_nginx /etc/nginx/conf.d/shop.conf; then sed -i "s#server_name $4;#& include \"$f\";#" /etc/nginx/conf.d/shop.conf; nginx -s reload; sleep 1; fi
elif [ "$2" = site ] && [ "$3" = --info ]; then echo "Certificate:          Lets Encrypt $4"
elif [ "$2" = site ] && [ "$3" = --list ]; then printf 'shop.example\nwww.shop.example\n'
elif [ "$2" = certificate ] && [ "$3" = --list ]; then echo "none"
fi
exit 0
EOF
chmod 755 /usr/local/bin/plesk
t "install on the Plesk stand-in" $CF install --yes --email ops@example.org
t "it used Plesk's trusted addresses, not its own file" bash -c "grep -q 'ip_ban --add-trusted .*2606:4700::/32' /tmp/plesk-calls.txt && [ ! -e /etc/fail2ban/jail.d/zz-cf-origin.local ]"
t "all 11 ranges in one call, with a description for the panel" bash -c "[ \$(grep -c 'add-trusted' /tmp/plesk-calls.txt) = 1 ] && grep -q 'add-trusted .*;.* -description Cloudflare (cf-origin)' /tmp/plesk-calls.txt"
t "status reads Plesk's own list" bash -c "$CF status | grep -q \"Plesk's own list of trusted addresses holds all 11 ranges\""
t "the address trusted before is still trusted" bash -c 'fail2ban-client get sshd ignoreip | grep -q "198.51.100.9"'
t "status passes" $CF status
t "a second refresh adds nothing twice" bash -c "$CF refresh && [ \$(grep -c 'add-trusted' /tmp/plesk-calls.txt) = 1 ]"
touch /tmp/plesk-no-batch; $CF uninstall --yes >/dev/null 2>&1; : > /tmp/plesk-calls.txt
t "a Plesk that refuses several addresses in one call gets them one by one" bash -c "$CF install --yes --email ops@example.org && [ \$(grep -c 'add-trusted [0-9a-f:.]*/[0-9]* ' /tmp/plesk-calls.txt) = 11 ]"
rm /tmp/plesk-no-batch
echo $V4 | tr ' ' '\n' | grep -v 103.31.4.0 > /srv/lists/v4
t "a range Cloudflare drops is taken out through Plesk" bash -c "$CF refresh && grep -q 'ip_ban --remove-trusted 103.31.4.0/22' /tmp/plesk-calls.txt"
t "certificate goes to Plesk and is assigned" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good.pem --key good.key; grep -q 'certificate --create Cloudflare Origin shop.example' /tmp/plesk-calls.txt && grep -q 'site --update shop.example -certificate-name Cloudflare Origin shop.example' /tmp/plesk-calls.txt"
: > /tmp/plesk-calls.txt
cat /tmp/good.key /tmp/good.pem | paste "--domain shop.example" > /tmp/guided6.out
t "pasted on Plesk: handed over as files, assigned, and the files are gone afterwards" bash -c "grep -q 'certificate --create Cloudflare Origin shop.example .* -key-file /tmp/cf-origin-cert-' /tmp/plesk-calls.txt && grep -q 'site --update shop.example' /tmp/plesk-calls.txt && ! ls -d /tmp/cf-origin-cert-* 2>/dev/null | grep -q ."
touch /tmp/plesk-needs-csr; : > /tmp/plesk-calls.txt
t "a Plesk that wants a certificate request gets one made from the key" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good.pem --key good.key; grep -q 'certificate --create .* -csr-file /tmp/cf-origin-cert-' /tmp/plesk-calls.txt && grep -q 'site --update shop.example' /tmp/plesk-calls.txt"
t "that request is valid and belongs to the key" bash -c 'cd /tmp && openssl req -in seen.csr -noout -verify 2>&1 | grep -qi "verify ok" && [ "$(openssl req -in seen.csr -noout -pubkey | openssl sha256)" = "$(openssl pkey -in good.key -pubout | openssl sha256)" ]'
rm /tmp/plesk-needs-csr
{ sleep 3; echo "1 2"; sleep 2; cat /tmp/good.key; sleep 2; cat /tmp/good.pem; } | paste "" > /tmp/guided7.out; 
t "on Plesk the list comes from Plesk and shows each site's certificate" bash -c "grep -q '1) shop.example .*certificate now: Lets Encrypt shop.example' /tmp/guided7.out"
t "on Plesk both chosen sites get the certificate assigned" bash -c "grep -q 'site --update shop.example -certificate-name' /tmp/plesk-calls.txt && grep -q 'site --update www.shop.example -certificate-name Cloudflare Origin www.shop.example' /tmp/plesk-calls.txt"
(cd /tmp && mk good2 shop.example && openssl x509 -req -in good2.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out good2.pem -days 30 -extfile <(echo "subjectAltName=DNS:shop.example,DNS:*.shop.example") >/dev/null 2>&1)
touch /tmp/plesk-slow-cert
t "on Plesk the check waits until the web server has taken up the new certificate" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good2.pem --key good2.key > /tmp/slow.out 2>&1; grep -q 'waiting for the web server' /tmp/slow.out && grep -q 'shop.example: the server presents this certificate' /tmp/slow.out"
rm /tmp/plesk-slow-cert
t "it tells how to go back to the old certificate" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good.pem --key good.key | grep -q \"certificate-name 'Lets Encrypt shop.example'\""
# webmail: its own setting in Plesk, changed only when asked for
export CF_ORIGIN_CERT_WAIT=3
: > /tmp/plesk-calls.txt
t "without a webmail name in the DNS nothing is asked or said about webmail" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good.pem --key good.key > /tmp/w0.out 2>&1; ! grep -qi 'webmail' /tmp/w0.out && ! grep -q domain_pref /tmp/plesk-calls.txt"
echo "203.0.113.5 webmail.shop.example" >> /etc/hosts
t "a webmail name that is not behind the proxy is left alone, even with --webmail" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good.pem --key good.key --webmail > /tmp/w1.out 2>&1; grep -q 'webmail.shop.example is not behind Cloudflare.s proxy' /tmp/w1.out && ! grep -q 'domain_pref --update' /tmp/plesk-calls.txt"
unhost webmail.shop.example; echo "173.245.48.10 webmail.shop.example" >> /etc/hosts
t "without a terminal and without the option webmail is left alone, and the option is named" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good.pem --key good.key > /tmp/w2.out 2>&1; grep -q 'To give it this one as well, add --webmail' /tmp/w2.out && ! grep -q 'domain_pref --update' /tmp/plesk-calls.txt"
{ sleep 3; cat /tmp/good.key; sleep 2; cat /tmp/good.pem; sleep 2; echo n; } | paste "--domain shop.example" > /tmp/w3.out
t "guided: it asks about webmail, and 'n' leaves it alone" bash -c "grep -q 'Use this certificate for webmail as well?' /tmp/w3.out && grep -q 'webmail keeps the certificate it has' /tmp/w3.out && ! grep -q 'domain_pref --update' /tmp/plesk-calls.txt"
{ sleep 3; cat /tmp/good.key; sleep 2; cat /tmp/good.pem; sleep 2; echo y; } | paste "--domain shop.example" > /tmp/w4.out
t "guided: 'y' assigns it to webmail and tells how to go back" bash -c "grep -q 'domain_pref --update shop.example -webmail_certificate Cloudflare Origin shop.example' /tmp/plesk-calls.txt && grep -q \"To go back:  plesk bin domain_pref --update shop.example -webmail_certificate 'Lets Encrypt shop.example'\" /tmp/w4.out || { cat /tmp/w4.out; false; }"
t "status then looks at what the server presents for webmail too" bash -c "$CF status | grep -q 'webmail.shop.example: the server presents'"
t "--no-webmail asks nothing" bash -c "{ sleep 3; cat /tmp/good.key; sleep 2; cat /tmp/good.pem; } | paste '--domain shop.example --no-webmail' > /tmp/w5.out; ! grep -q 'for webmail as well' /tmp/w5.out"
: > /tmp/plesk-calls.txt
t "a certificate that does not name the webmail is not given to it" bash -c "cd /tmp && $CF cert install --domain shop.example --cert narrow.pem --key narrow.key --webmail > /tmp/w6.out 2>&1; grep -q 'webmail.shop.example is not named by this certificate' /tmp/w6.out && ! grep -q 'domain_pref --update' /tmp/plesk-calls.txt"
touch /tmp/plesk-no-webmail-option
t "a Plesk that refuses the webmail option: the site is done, and the place in the panel is named" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good.pem --key good.key --webmail > /tmp/w7.out 2>&1; grep -q 'Mail Settings' /tmp/w7.out && grep -q \"Plesk: 'Cloudflare Origin shop.example\" /tmp/w7.out"
rm /tmp/plesk-no-webmail-option; unhost webmail.shop.example; unset CF_ORIGIN_CERT_WAIT
# lock for single sites on Plesk: through the site's file of additional nginx directives
export CF_ORIGIN_PLESK_VHOSTS=/tmp/vhosts CF_ORIGIN_EDGE=127.0.0.1:8443; VH=/tmp/vhosts/shop.example/conf/vhost_nginx.conf
cp /tmp/good.pem /etc/ssl/cf-origin/shop.example/cert.pem; cp /tmp/good.key /etc/ssl/cf-origin/shop.example/key.pem; : > /tmp/plesk-calls.txt
cp /tmp/shared-client.pem /tmp/edge-client.pem; cp /tmp/shared-client.key /tmp/edge-client.key; edge with   # the certificate Cloudflare shares, as before the zone lock
t "Plesk: lock --site writes the line into the site's additional directives and has Plesk rebuild the site" bash -c "$CF lock --yes --site shop.example > /tmp/p1.out 2>&1; grep -q 'Plesk: the line is in the additional nginx directives of shop.example' /tmp/p1.out && grep -q 'include $INC; # cf-origin lock' $VH && grep -q 'httpdmng --reconfigure-domain shop.example' /tmp/plesk-calls.txt && grep -q 'refused (400)' /tmp/p1.out || { cat /tmp/p1.out; false; }"
t "Plesk: the site refuses a direct visitor" bash -c 'sleep 1; [ "$(code shop.example)" = 400 ]'
t "Plesk: it says that webmail is not reached this way" grep -q 'Webmail has a server block of its own' /tmp/p1.out
t "Plesk: unlock takes the line out again and removes the file" bash -c "$CF unlock >/dev/null 2>&1; sleep 1; ! grep -q cf-origin $VH && test ! -e $INC && nginx -t 2>/dev/null && [ \"\$(code shop.example)\" != 400 ]"
echo "# my own directive" > $VH; : > /tmp/plesk-calls.txt
t "Plesk: directives of your own in that file are kept, and no rebuild is needed the second time" bash -c "$CF lock --yes --site shop.example >/dev/null 2>&1; grep -q '# my own directive' $VH && grep -q 'include $INC;' $VH && ! grep -q httpdmng /tmp/plesk-calls.txt && $CF unlock >/dev/null 2>&1 && [ \"\$(cat $VH)\" = '# my own directive' ]"
rm -f /etc/nginx/conf.d/zz-edge.conf; cp /tmp/shop.conf /etc/nginx/conf.d/shop.conf; rm -rf /tmp/vhosts; nginx -s reload; unset CF_ORIGIN_EDGE CF_ORIGIN_PLESK_VHOSTS; sleep 1
t "uninstall takes the ranges out through Plesk, keeps the other address" bash -c "$CF uninstall --yes > /tmp/un1.out && ! grep -q 173.245.48.0 /etc/fail2ban/jail.local && grep -q 198.51.100.9 /etc/fail2ban/jail.local"
t "uninstall names the way back for webmail as well" grep -q "plesk bin domain_pref --update shop.example -webmail_certificate 'Lets Encrypt shop.example'" /tmp/un1.out
t "uninstall on Plesk tells how to give each site its old certificate back" grep -q "plesk bin site --update shop.example -certificate-name 'Lets Encrypt shop.example'" /tmp/un1.out

echo
echo "TESTS: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]

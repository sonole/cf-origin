#!/bin/bash
# Runs inside a throwaway container (see tests/run.sh): a real nginx and a real fail2ban, a fake list server in
# place of Cloudflare, a fake sendmail, and for the last part a fake `plesk` command.
# /build holds two builds of the program: cf-origin (version 0.1.0) and cf-origin-newer (9.9.9).
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq nginx fail2ban curl python3 openssl cron logrotate util-linux bsdutils >/dev/null 2>&1 || { echo "apt failed"; exit 1; }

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
t "logrotate accepts it where /var/log is writable by a group" bash -c "! logrotate -d /etc/logrotate.d/cf-origin 2>&1 | grep -q 'error:'"
sed -i '/su root root/d' /etc/logrotate.d/cf-origin
t "status notices a logrotate file that logrotate refuses" bash -c "$CF status | grep -q 'FAIL  logrotate would not rotate'"
$CF install --yes >/dev/null 2>&1
t "status passes" $CF status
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
rm /etc/nginx/conf.d/zz-other.conf
t "nginx still passes its test" nginx -t
t "the next refresh goes through" $CF refresh
t "status passes again" $CF status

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
ARCH=$(dpkg --print-architecture); mkdir -p /srv/lists/rel; cp /build/cf-origin-newer /srv/lists/rel/cf-origin-linux-$ARCH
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
       openssl x509 -req -in "$1.csr" -CA "${3:-ca.pem}" -CAkey "${4:-ca.key}" -CAcreateserial -out "$1.pem" -days 30 -extfile <(echo "subjectAltName=DNS:$2,DNS:*.$2") >/dev/null 2>&1; }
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
paste() { script -qec "$CF cert install $1" /dev/null 2>&1 | tr -d '\r'; }   # stdin of script = what is typed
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

echo "== uninstall (plain)"
t "uninstall without a terminal is refused while a site is still proxied, and removes nothing" bash -c "! $CF uninstall > /tmp/un0.out 2>&1; grep -q 'Still behind Cloudflare.s proxy: shop.example' /tmp/un0.out && test -f /etc/nginx/conf.d/00-cf-origin-realip.conf && test -f /etc/cron.d/cf-origin"
t "uninstall --yes" $CF uninstall --yes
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
t "uninstall takes the ranges out through Plesk, keeps the other address" bash -c "$CF uninstall --yes > /tmp/un1.out && ! grep -q 173.245.48.0 /etc/fail2ban/jail.local && grep -q 198.51.100.9 /etc/fail2ban/jail.local"
t "uninstall on Plesk tells how to give each site its old certificate back" grep -q "plesk bin site --update shop.example -certificate-name 'Lets Encrypt shop.example'" /tmp/un1.out

echo
echo "TESTS: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]

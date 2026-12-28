#!/bin/bash
# Runs inside a throwaway container (see tests/run.sh IMAGE apache): a real Apache that faces "Cloudflare" itself,
# with no nginx on the machine, and a real fail2ban. A second virtual host on 127.0.0.1:8443 stands in for
# Cloudflare's edge; a list server stands in for Cloudflare's published ranges.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null; then
  apt-get update -qq >/dev/null && apt-get install -y -qq apache2 fail2ban curl python3 openssl cron logrotate util-linux bsdutils >/dev/null 2>&1 || { echo "apt failed"; exit 1; }
  CTL=apache2ctl; ROOT=/etc/apache2; CONFD=/etc/apache2/conf-enabled; SITE=/etc/apache2/sites-enabled/shop.conf; LOGDIR=/var/log/apache2; DEB=1
  a2enmod -q ssl >/dev/null
else # the Red Hat family: httpd, everything in conf.d, mod_remoteip loaded from the start; fail2ban comes from EPEL
  { dnf -y -q install epel-release && dnf -y -q install httpd mod_ssl fail2ban-server python3 openssl cronie logrotate util-linux iproute procps-ng hostname diffutils findutils; } >/dev/null 2>&1 || { echo "dnf failed"; exit 1; }
  CTL=httpd; ROOT=/etc/httpd; CONFD=/etc/httpd/conf.d; SITE=/etc/httpd/conf.d/shop.conf; LOGDIR=/var/log/httpd; DEB=
  printf 'Listen 443 https\n' > /etc/httpd/conf.d/ssl.conf   # the packaged file names a certificate that a service would make at first start
  mkdir -p /run/httpd; touch /var/log/secure
fi
export CTL
command -v nginx >/dev/null && { echo "this stage must have no nginx"; exit 1; }

PASS=0; FAIL=0
t() { # description, command...
  local d=$1; shift
  if "$@" >/tmp/t.out 2>&1; then PASS=$((PASS + 1)); echo "  pass  $d"; else FAIL=$((FAIL + 1)); echo "  FAIL  $d"; sed 's/^/        | /' /tmp/t.out | tail -15; fi
}
not() { ! "$@"; }

# --- the stage
install -m 755 /build/cf-origin /root/cf-origin-checkout
printf '#!/bin/bash\necho "args: $*" >> /tmp/mail.txt; cat >> /tmp/mail.txt\n' > /usr/sbin/sendmail; chmod 755 /usr/sbin/sendmail
mkdir -p /srv/lists; cd /srv/lists
V4="173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18"
V6="2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32"
echo $V4 | tr ' ' '\n' > v4; echo $V6 | tr ' ' '\n' > v6
(python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1 &)
echo '{}' > /tmp/dns.json; (python3 /src/tests/fake-dns.py 8053 >/dev/null 2>&1 &)
export CF_ORIGIN_URL_V4=http://127.0.0.1:8099/v4 CF_ORIGIN_URL_V6=http://127.0.0.1:8099/v6 CF_ORIGIN_RESOLVER=127.0.0.1:8053
export CF_ORIGIN_LATEST_URL=http://127.0.0.1:8099/latest.json CF_ORIGIN_RELEASE_BASE=http://127.0.0.1:8099/releases
echo '{"tag_name": "v0.1.0", "name": "v0.1.0"}' > /srv/lists/latest.json
touch /var/log/auth.log
printf '[sshd]\nenabled = true\nbackend = polling\n' > /etc/fail2ban/jail.d/test.conf

cd /tmp
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj "/O=CloudFlare, Inc./CN=Origin SSL Certificate Authority" >/dev/null 2>&1
mk() { openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" >/dev/null 2>&1
       openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$1.pem" -days 90 -extfile <(echo "subjectAltName=DNS:$2,DNS:*.$2") >/dev/null 2>&1; }
mk good shop.example; mk good2 shop.example
mkdir -p /etc/ssl/cf-origin/shop.example /var/www/shop/private; cp good.pem /etc/ssl/cf-origin/shop.example/cert.pem; cp good.key /etc/ssl/cf-origin/shop.example/key.pem
echo shop > /var/www/shop/index.html; echo private > /var/www/shop/private/index.html
cat > $SITE <<X
<VirtualHost *:443>
  ServerName shop.example
  ServerAlias www.shop.example
  DocumentRoot /var/www/shop
  SSLEngine on
  SSLCertificateFile /etc/ssl/cf-origin/shop.example/cert.pem
  SSLCertificateKeyFile /etc/ssl/cf-origin/shop.example/key.pem
  CustomLog $LOGDIR/shop_access.log combined
  <Directory /var/www/shop/private>
    Require all denied
  </Directory>
</VirtualHost>
<VirtualHost *:80>
  ServerName shop.example
  DocumentRoot /var/www/shop
</VirtualHost>
X
echo "173.245.48.10 shop.example www.shop.example" >> /etc/hosts
$CTL -k start; mkdir -p /var/run/fail2ban; fail2ban-client start >/dev/null 2>&1; sleep 3
CF=/usr/local/sbin/cf-origin
CONF=$CONFD/00-cf-origin-realip.conf
code() { curl -sk -o /dev/null -w '%{http_code}' --resolve shop.example:443:127.0.0.1 "$@" https://shop.example/; }; export -f code

echo "== Apache without nginx: install"
cp -a $ROOT /tmp/apache2.before
t "plan says what would be done for Apache" bash -c "/root/cf-origin-checkout plan > /tmp/plan.out; grep -q 'would write $CONF (mod_remoteip' /tmp/plan.out"
t "plan changed nothing" bash -c "diff -r $ROOT /tmp/apache2.before && [ ! -e /usr/local/sbin/cf-origin ]"
[ -n "$DEB" ] && t "mod_remoteip is not loaded before" bash -c "! apache2ctl -M 2>/dev/null | grep -q remoteip"
t "install --yes --email" /root/cf-origin-checkout install --yes --email ops@example.org
t "it names the web server it found" bash -c "/root/cf-origin-checkout install --yes 2>&1 | grep -q 'web server: Apache/2'"
t "the file has the 10 ranges and the header" bash -c "[ \$(grep -c '^RemoteIPTrustedProxy ' $CONF) = 10 ] && grep -q '^RemoteIPHeader CF-Connecting-IP' $CONF"
t "mod_remoteip is loaded now, and Apache's test passes" bash -c "$CTL -M 2>/dev/null | grep -q remoteip_module && $CTL -t 2>&1 | grep -q 'Syntax OK'"
t "the log formats that wrote %h write %a" bash -c "grep -q '^LogFormat \"%a .* combined\$' $CONF && { [ -z \"$DEB\" ] || grep -q '^LogFormat \"%v:%p %a .* vhost_combined\$' $CONF; } && ! grep -q '^LogFormat.*%h' $CONF"
t "fail2ban ignores a Cloudflare range" bash -c 'fail2ban-client get sshd ignoreip | grep -q "173.245.48.0/20"'
t "status passes" bash -c "$CF status > /tmp/st1.out || { grep -v '  ok  ' /tmp/st1.out; false; }"
t "status: Apache reads the file, and a forged header is ignored" bash -c "grep -q 'ok    Apache reads it (mod_remoteip, 10 RemoteIPTrustedProxy lines' /tmp/st1.out && grep -q 'forged-header test: a CF-Connecting-IP header from a non-Cloudflare address is ignored' /tmp/st1.out"
t "status lists the sites Apache serves" bash -c "$CF guide | grep -q 'shop.example'"
t "a second refresh changes nothing" bash -c "$CF refresh && tail -1 /var/log/cf-origin.log | grep -q 'changed: no'"
t "plan after install: nothing left to do" bash -c "$CF plan | grep -q 'no change, no reload'"

echo "== the header is believed from a trusted range, and the logs name the visitor (localhost put into the list)"
echo "127.0.0.1/32" >> /srv/lists/v4; $CF refresh >/dev/null; sleep 1
code -H 'CF-Connecting-IP: 203.0.113.9' >/dev/null; curl -s -o /dev/null -H 'CF-Connecting-IP: 2001:db8::5' -H 'Host: shop.example' http://127.0.0.1/
t "a log written in the format 'combined' starts with the visitor's address" bash -c "grep -q '^203.0.113.9 ' $LOGDIR/shop_access.log"
if [ -n "$DEB" ]; then
  t "the log of the other virtual hosts names the visitor too, IPv6 included" bash -c "grep -q '^shop.example:80 2001:db8::5 ' $LOGDIR/other_vhosts_access.log"
else
  t "the server's main log names the visitor too, IPv6 included" bash -c "grep -q '^2001:db8::5 ' $LOGDIR/access_log"
fi
sed -i '$d' /srv/lists/v4; $CF refresh >/dev/null; sleep 1
code -H 'CF-Connecting-IP: 203.0.113.99' >/dev/null
t "from an address outside the ranges the header is ignored" bash -c "! grep -q '203.0.113.99 ' $LOGDIR/shop_access.log"
cp $CONF /tmp/conf.good; echo "RemoteIPTrustedProxy not-an-address/99" > /srv/lists/broken
t "a list that is not Cloudflare's is refused and the file stays" bash -c "! CF_ORIGIN_URL_V4=http://127.0.0.1:8099/broken $CF refresh >/dev/null 2>&1; cmp -s $CONF /tmp/conf.good && $CTL -t 2>&1 | grep -q 'Syntax OK'"

echo "== origin certificate"
t "where Apache already reads the files, the new certificate is stored, Apache reloaded, and it is what the server presents" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good2.pem --key good2.key > /tmp/c1.out 2>&1; grep -q 'Apache (which already reads these files) is reloaded' /tmp/c1.out && grep -q 'shop.example: the server presents this certificate' /tmp/c1.out || { cat /tmp/c1.out; false; }"
sed -i 's#/etc/ssl/cf-origin/shop.example/cert.pem#/tmp/good2.pem#; s#/etc/ssl/cf-origin/shop.example/key.pem#/tmp/good2.key#' $SITE; $CTL -k graceful; sleep 2
t "otherwise it names the two lines for the virtual host" bash -c "cd /tmp && $CF cert install --domain shop.example --cert good2.pem --key good2.key 2>&1 | grep -q 'SSLCertificateFile    /etc/ssl/cf-origin/shop.example/cert.pem'"

echo "== bans: Apache turns away what fail2ban has banned (localhost trusted, to play a visitor behind Cloudflare)"
echo "127.0.0.1/32" >> /srv/lists/v4; $CF refresh >/dev/null
fail2ban-client set sshd banip 203.0.113.50 >/dev/null; fail2ban-client set sshd banip 2001:db8::77 >/dev/null; fail2ban-client set sshd banip 173.245.48.9 >/dev/null
BANS=$CONFD/00-cf-origin-bans.conf
t "bans on" bash -c "$CF bans on > /tmp/b1.out 2>&1 && grep -q 'Apache now answers 403 to the 2 addresses' /tmp/b1.out && grep -q 'Require not ip 203.0.113.50' $BANS && grep -q 'Require not ip 2001:db8::77' $BANS && ! grep -q 173.245.48.9 $BANS || { cat /tmp/b1.out; false; }"
sleep 1
t "a banned visitor gets 403, IPv4 and IPv6" bash -c '[ "$(code -H "CF-Connecting-IP: 203.0.113.50")" = 403 ] && [ "$(code -H "CF-Connecting-IP: 2001:db8::77")" = 403 ]'
t "another visitor is served" bash -c '[ "$(code -H "CF-Connecting-IP: 203.0.113.9")" = 200 ]'
t "what the site itself closed stays closed for everybody" bash -c '[ "$(curl -sk -o /dev/null -w "%{http_code}" -H "CF-Connecting-IP: 203.0.113.9" --resolve shop.example:443:127.0.0.1 https://shop.example/private/)" = 403 ]'
t "bans list shows them" bash -c "$CF bans list | grep -q 'Apache denies 2 addresses' && $CF bans list | grep -q 203.0.113.50"
fail2ban-client set sshd unbanip 173.245.48.9 >/dev/null
t "status sees the bans in place" bash -c "$CF status > /tmp/b2.out; grep -q 'ok    Apache denies the 2 addresses fail2ban has banned now' /tmp/b2.out"   # (not the whole result: with localhost trusted for this test the forged-header check rightly objects)
fail2ban-client set sshd unbanip 203.0.113.50 >/dev/null
t "an unban is followed by the next run" bash -c "$CF bans sync --quiet; sleep 1; ! grep -q 203.0.113.50 $BANS && [ \"\$(code -H 'CF-Connecting-IP: 203.0.113.50')\" = 200 ]"
t "an empty list is a file Apache accepts" bash -c "fail2ban-client unban --all >/dev/null; $CF bans sync --quiet && $CTL -t 2>&1 | grep -q 'Syntax OK' && [ \"\$(code -H 'CF-Connecting-IP: 2001:db8::77')\" = 200 ]"
t "bans off" bash -c "$CF bans off | grep -q 'Apache no longer turns away' && test ! -e $BANS"
sed -i '$d' /srv/lists/v4; $CF refresh >/dev/null

echo "== lock: only Cloudflare may use HTTPS here"
openssl req -x509 -newkey rsa:2048 -nodes -keyout pull.key -out /srv/lists/pullca.pem -days 60 -subj "/O=CloudFlare, Inc./CN=origin-pull.cloudflare.net" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout edge-client.key -out edge-client.csr -subj "/CN=edge" >/dev/null 2>&1
openssl x509 -req -in edge-client.csr -CA /srv/lists/pullca.pem -CAkey pull.key -CAcreateserial -out edge-client.pem -days 30 >/dev/null 2>&1
cat edge-client.pem edge-client.key > edge-both.pem
(python3 /src/tests/fake-edge.py /tmp/good.pem /tmp/good.key >/dev/null 2>&1 &)
edge() { if [ "$1" = with ]; then touch /tmp/edge-with; else rm -f /tmp/edge-with; fi; }   # with or without Cloudflare's certificate
edge without; sleep 1
export CF_ORIGIN_EDGE=127.0.0.1:8443 CF_ORIGIN_PULL_CA_URL=http://127.0.0.1:8099/pullca.pem CF_ORIGIN_LOCK_SETTLE=1 CF_ORIGIN_LOCK_PATIENCE=5
LOCK=$CONFD/00-cf-origin-lock.conf
viaedge() { curl -sk -o /dev/null -w '%{http_code}' -H 'Host: shop.example' https://127.0.0.1:8443/; }; export -f viaedge
t "through the edge the site answers before the lock" bash -c '[ "$(viaedge)" = 200 ]'
t "the lock for single sites is refused with Apache" bash -c "! $CF lock --yes --site shop.example 2>&1 | grep -q 'built for nginx so far' || true; ! $CF lock --yes --site shop.example >/dev/null 2>&1"
t "when Cloudflare does not show its certificate, the lock takes itself off again" bash -c "! $CF lock --yes > /tmp/l1.out 2>&1; grep -q 'visitors were turned away' /tmp/l1.out && grep -q 'taken off again' /tmp/l1.out && test ! -e $LOCK || { cat /tmp/l1.out; false; }"
t "and the site answers everybody as before" bash -c 'sleep 1; [ "$(code)" = 200 ]'
edge with
t "lock: on, with the proof both ways" bash -c "$CF lock --yes > /tmp/l2.out 2>&1; grep -q 'shop.example answers through Cloudflare' /tmp/l2.out && grep -q 'asked directly, without Cloudflare.s certificate, this server refuses (TLS alert)' /tmp/l2.out && grep -q 'SSLVerifyClient require' $LOCK || { cat /tmp/l2.out; false; }"
sleep 1
t "a direct visitor gets no answer over HTTPS" bash -c '[ "$(code)" = 000 ]'
t "with Cloudflare's certificate a request is served" bash -c '[ "$(code --cert /tmp/edge-client.pem --key /tmp/edge-client.key)" = 200 ]'
t "through the edge the site still answers" bash -c '[ "$(viaedge)" = 200 ]'
t "status checks the lock and passes" bash -c "$CF status > /tmp/l3.out; grep -q 'ok    Apache demands Cloudflare.s certificate' /tmp/l3.out && grep -q 'ok    asked directly, without Cloudflare.s certificate, this server refuses' /tmp/l3.out && grep -q 'RESULT: ok' /tmp/l3.out || { grep -v '  ok  ' /tmp/l3.out; false; }"
t "guide shows the step done, for Apache" bash -c "$CF guide | grep -q 'Locked: Apache demands'"
edge without
t "status fails when Cloudflare stops showing its certificate" bash -c "! $CF status > /tmp/l4.out; grep -q 'FAIL  shop.example: visitors are turned away' /tmp/l4.out"
edge with
t "unlock takes it off" bash -c "$CF unlock | grep -q 'The lock is off: Apache answers every HTTPS client again' && test ! -e $LOCK && sleep 1 && [ \"\$(code)\" = 200 ]"
t "(locked again for the uninstall test)" bash -c "$CF lock --yes >/dev/null 2>&1 && test -f $LOCK"

echo "== uninstall"
t "uninstall --yes" bash -c "$CF uninstall --yes > /tmp/un1.out 2>&1"
sleep 2
t "its files are gone, Apache is fine and answers everybody" bash -c "! ls $CONFD/ | grep -q cf-origin && $CTL -t 2>&1 | grep -q 'Syntax OK' && [ \"\$(code)\" = 200 ] || { cat /tmp/un1.out; ls $CONFD/; false; }"
t "fail2ban no longer ignores Cloudflare" bash -c '! fail2ban-client get sshd ignoreip | grep -q "173.245.48.0/20"'

echo
echo "TESTS: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]

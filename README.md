# cf-origin

```
        ____                 _       _
  _____/ __/     ____  _____(_)___ _(_)___
 / ___/ /_______/ __ \/ ___/ / __ `/ / __ \
/ /__/ __/_____/ /_/ / /  / / /_/ / / / / /
\___/_/        \____/_/  /_/\__, /_/_/ /_/
                           /____/
   your origin, correct behind Cloudflare
```

**Sets up a Linux web server to work correctly and safely behind Cloudflare's proxy, and keeps it that way.**

One program, no dependencies. Works on Debian, Ubuntu and the Red Hat family (AlmaLinux, Rocky Linux, RHEL) with nginx
or Apache, with or without Plesk. A Cloudflare API token is
optional: everything basic works without one.

## The problem

When you switch on Cloudflare's proxy (the orange cloud), visitors no longer talk to your server. Cloudflare does, on
their behalf. That is the point of it, but it leaves four gaps on the server that Cloudflare does not close for you.

```mermaid
flowchart LR
    V["Visitor<br/>203.0.113.50"] --> CF["Cloudflare"]
    CF -->|"request arrives from<br/>a Cloudflare address"| S["Your server"]
    A["Attacker who knows<br/>the server's address"] -.->|"goes around Cloudflare"| S
```

| Gap | What goes wrong | What cf-origin does |
|---|---|---|
| **1. The server sees Cloudflare, not the visitor** | Logs, statistics and security tools show Cloudflare's addresses for everybody. | Teaches nginx to read the visitor's real address, and only from genuine Cloudflare requests. |
| **2. fail2ban can ban Cloudflare** | One ban on a Cloudflare address and the site is gone for a large part of the world. | Tells fail2ban never to ban Cloudflare, and keeps Cloudflare's address list current. |
| **3. fail2ban's bans stop working for web visitors** | An attacker is "banned", but keeps getting through: the firewall only ever sees Cloudflare. | Has nginx turn the banned visitors away, and optionally blocks them at Cloudflare itself. |
| **4. The back door is open** | Anybody who finds the server's address reaches it directly, past Cloudflare's protection. | Locks the server so that it answers over HTTPS only to Cloudflare. |

Cloudflare's and Plesk's documentation describe most of this as manual steps. cf-origin does them, checks them, and
repeats the check every time you ask.

## What you get

| | Feature | Command | Token needed |
|---|---|---|---|
| 🧭 | A step-by-step guide that knows what is done and what is next | `cf-origin guide` | no |
| 👤 | Real visitor addresses in nginx and Apache logs | `cf-origin install` | no |
| 🛡️ | fail2ban can never ban Cloudflare | `cf-origin install` | no |
| 🔄 | Cloudflare's address list refreshed by cron, with mail on failure or change | automatic | no |
| ✅ | A self-check of the whole setup, line by line | `cf-origin status` | no |
| 📜 | A Cloudflare origin certificate installed for "Full (strict)" | `cf-origin cert install` | no |
| 🚫 | Addresses banned by fail2ban are refused by the web server | `cf-origin bans on` | no |
| 🔒 | The server, or single sites of it, answer over HTTPS only to Cloudflare | `cf-origin lock` | no |
| ⚙️ | Cloudflare settings checked against good practice, and set for you | `cf-origin cloudflare check` / `apply` | check: no, apply: yes |
| 📜 | Origin certificates issued and renewed without pasting | `cf-origin cert install --api` | yes |
| 🚫 | Banned addresses blocked at Cloudflare, before they reach the server | `cf-origin bans cloudflare on` | yes |
| 🔐 | The lock with a certificate that belongs to your zone alone | `cf-origin lock --zone-cert` | yes |

Every change is tested before it takes effect, and undone if the test fails. Every feature has an off switch.

## Requirements

| | Needed? | Notes |
|---|---|---|
| Linux, amd64 or arm64 | **required** | Debian, Ubuntu, or the Red Hat family; tested on Ubuntu 22.04 and 24.04, Debian 12, AlmaLinux 9 and Rocky Linux 9 |
| root access | **required** | it writes web server and fail2ban settings |
| nginx, or Apache 2.4 | **required** | nginx in front of the sites (with or without Apache behind it), or Apache facing Cloudflare itself |
| A Cloudflare account with the domain on it | **required** | the free plan is enough for everything here |
| Plesk | optional | not needed. Where there is one, cf-origin works through Plesk's own commands and lists |
| fail2ban | optional | without it, the fail2ban parts and `bans` are skipped |
| cron | optional | without it, run `cf-origin refresh` yourself |
| a working `sendmail` (postfix, exim, msmtp) | optional | only for the notification mails |
| A Cloudflare API token | optional | only for the features marked "token needed" above |

Nothing else has to be installed: no curl (except for the one-line installer), no Python, no OpenSSL.

## Quick start

On the server, as root:

```sh
curl -fsSL https://github.com/sonole/cf-origin/releases/latest/download/install.sh | sh
cf-origin guide
```

The installer asks a few questions (cron, mail address), sets everything up and prints the result of the self-check.
`cf-origin guide` then shows where you are and what to do next, including where to click in Cloudflare:

```mermaid
flowchart LR
    S1["1. Prepare<br/>the server"] --> S2["2. SSL mode<br/>Full (strict)"] --> S3["3. Switch the<br/>proxy on"] --> S4["4. Check the<br/>logs"] --> S5["5. Origin<br/>certificate"] --> S6["6. Lock"] --> S7["7. Bans"]
```

Steps 1 to 4 are the essentials. Steps 5 to 7 harden the setup and can be done any time later. Nothing in step 1 is a
problem while no site is proxied yet, so prepare the server **before** switching the proxy on.

This is what the self-check looks like on a finished server (shortened):

```
$ cf-origin status
nginx:
  ok    /etc/nginx/conf.d/00-cf-origin-realip.conf holds the 22 ranges
  ok    forged-header test: a CF-Connecting-IP header from a non-Cloudflare address is ignored
what the logs show (last 2000 requests of the logs written today):
  ok    nginx: none of 431 requests is logged with a Cloudflare address
fail2ban:
  ok    all 13 jails ignore all 22 ranges
  ok    no Cloudflare address is banned now (24 bans looked at)
origin certificates installed by cf-origin:
  ok    example.com: the server presents this certificate
bans (fail2ban's bans, kept by nginx for web visitors):
  ok    nginx denies the 22 addresses fail2ban has banned now
  ok    example.com: Cloudflare blocks the same 22 addresses
lock (only Cloudflare may use HTTPS here):
  ok    example.com answers through Cloudflare (status 200)
  ok    asked directly, without Cloudflare's certificate, this server refuses

RESULT: ok
```

## Install

```sh
curl -fsSL https://github.com/sonole/cf-origin/releases/latest/download/install.sh | sh
```

The installer fetches the program for the machine (amd64 or arm64) from the latest release, checks it against the
checksum published next to it, and starts `cf-origin install`. It asks its questions on the terminal even though the
script itself comes through the pipe.

You can also download `cf-origin-linux-ARCH` from the releases yourself, make it executable and run
`./cf-origin-linux-ARCH install`. It copies itself to `/usr/local/sbin/cf-origin`.

Without a terminal (a provisioning script, plain `ssh host command`), answer with options:

```sh
curl -fsSL https://github.com/sonole/cf-origin/releases/latest/download/install.sh | sh -s -- --yes --daily --email ops@example.org
```

**To look before anything is installed**, add `--look`: the program is fetched and checked as above, shows what
`install` would do on this server and where the server stands, and is thrown away again. Nothing is changed.

```sh
curl -fsSL https://github.com/sonole/cf-origin/releases/latest/download/install.sh | sh -s -- --look
```

Running `cf-origin install` again is how settings are changed. `cf-origin plan` shows what it would do without changing
anything.

**Mail.** cf-origin mails when a refresh fails, when Cloudflare changes its ranges, and when a certificate is renewed
or cannot be. Big mail providers often refuse mail from `root@` a host name; `--from ADDRESS` sets a sender on a domain
of the server that has SPF and DKIM. `cf-origin test-mail` sends a test and reports what the receiving side answered.

## How the basics work

* **nginx** takes the visitor's address from the `CF-Connecting-IP` header, and only for requests that really come
  from one of Cloudflare's ranges. Anybody else who sends that header is ignored; `status` proves it with a forged one.
* **If nginx already has `real_ip_header CF-Connecting-IP`** from a file somebody wrote by hand, that file is left
  alone: cf-origin's own file then brings only the ranges, kept current, next to it. `status` says so, and warns if
  the older file still trusts a range Cloudflare no longer lists. Another header there (say `X-Forwarded-For`) is a
  different setup, and `install` stops with the reason.
* **Apache without nginx in front** gets the same through `mod_remoteip`, which cf-origin switches on if it is not.
  Its log formats that write `%h` are given `%a`, so that the logs, and fail2ban which reads them, name the visitor.
* **fail2ban** trusts Cloudflare's ranges, so no jail can ban Cloudflare. On Plesk this goes through Plesk's own list
  of trusted addresses; elsewhere through one file in `jail.d`.
* **The ranges are fetched from Cloudflare** and refreshed by cron, daily or weekly. A download that fails, is too
  short or holds anything that is not an address range changes nothing. If nginx refuses the new file, the previous one
  is put back.

## The self-check

`cf-origin status` checks cf-origin's own work first: the ranges, nginx, a request with a forged header, what the logs
show, fail2ban, cron, mail, certificates, the lock and the bans. A failure there makes the result `FAILED` and the exit
status 1.

It then looks at three things around the installation. These only ever warn:

| | What it looks at |
|---|---|
| **DNS and mail records** | For each domain: is DNSSEC complete (DS record at the registry), are SPF, DKIM and DMARC in place and sensible, and does a DNS server listen on the server although the nameservers are elsewhere. |
| **What gives the address away** | Which names of the domains resolve straight to the server instead of to Cloudflare. With a token it reads every record of the zone; without one it tries the usual names (`mail`, `ftp`, `direct`, ...). A mail name is explained, anything else is a warning. |
| **Applications and the proxy** | Says for every site what answers there. A well-known application in the site's directory (Laravel, WordPress, Symfony, Drupal, Nextcloud, Django, Flask, FastAPI, Rails, Express, Next.js): a warning when it believes forwarded headers from anybody (Laravel's `trustProxies('*')`, Express's `trust proxy: true`, ...), because a visitor can then name any address as his own. A program nginx hands the requests to (`proxy_pass` to a local port): a warning when nginx passes it a header as it arrived (`$http_cf_connecting_ip`, `$http_x_forwarded_for`) instead of `$remote_addr`. Plain files (a Flutter web build, a static site): nothing to check. Anything else is named as not looked at. |

Three ways to use it:

```sh
cf-origin status            # on the screen
cf-origin status --json     # for a monitoring system; exit status 1 when a check failed
cf-origin status --mail     # what cron runs every day: silent, mails when a check starts to fail
```

On a terminal the lines are coloured: `✓` passed, `!` a warning, `✗` failed, `·` only said. What was found stands on
the first line, what to do about it dimmed below it; an explanation that holds for several sites or zones is
shown the first time only. Into a pipe, a file, cron or a mail the same lines go as plain
text (`ok`, `warn`, `FAIL`, `-`), which is what a script should read. `NO_COLOR=1` gives the plain text on a terminal
too, and `CLICOLOR_FORCE=1` the colours everywhere.

The daily run is set up by the installer where cron and a mail address are set. It mails once when something starts
to fail, not every day, and once more when everything passes again.

## Origin certificate

For SSL mode "Full (strict)", the server needs a certificate Cloudflare trusts. A Cloudflare origin certificate is free,
lasts up to 15 years and needs no renewals.

```sh
cf-origin cert install
```

This is the guided way. It lists the sites of the server with their state and current certificate, and asks which of
them get the new one. It then tells where to create the certificate in Cloudflare (SSL/TLS > Origin Server > Create
Certificate) and waits for two pastes: first the "Private Key" box (not shown on the screen), then the "Origin
Certificate" box. Nothing is installed before both have passed the checks and the certificate covers every chosen site.
It needs a terminal (`ssh -t`).

With the two parts already in files:

```sh
cf-origin cert install --domain example.com --cert origin.pem --key origin.key
```

**Webmail on Plesk.** Plesk keeps a certificate setting of its own for `webmail.example.com`. When that name is
behind the proxy too and the certificate covers it (`*.example.com` does), `cert install` asks whether webmail should
get the same certificate. The answer is yours: nothing is changed without a `y`. Without a terminal, say it with
`--webmail` or `--no-webmail`. A renewal through the API takes webmail along. The mail server itself (IMAP, SMTP) is
never touched: it cannot stand behind the proxy and needs a publicly trusted certificate.

What it checks: the certificate comes from Cloudflare's origin CA, the key belongs to it, it covers the name and has
not expired, and the name is behind the proxy. It **refuses a site that is not proxied**, because a browser does not
trust an origin certificate and visitors would get a security warning.

On Plesk it stores the certificate in the domain's repository, assigns it, and prints the command that goes back to the
previous one. On a server without a panel it stores the files under `/etc/ssl/cf-origin/NAME/` and prints the two nginx
lines. Either way it then asks the server which certificate it really presents.

The order that never shows a visitor a warning: set "Full (strict)" in Cloudflare, switch the proxy on while the
publicly trusted certificate is still installed, and only then install the origin certificate.

## Bans: make fail2ban count for web visitors

Behind the proxy, fail2ban still reads the right addresses in the logs and "bans" them. But its firewall rule never
matches a web request, because the packets come from Cloudflare.

```mermaid
flowchart LR
    B["Banned visitor"] --> CF["Cloudflare"]
    CF -->|"with: bans cloudflare on"| X1["blocked at Cloudflare"]
    CF -->|"with: bans on"| N["nginx on your server"]
    N --> X2["403"]
    F["fail2ban"] -.->|"its list of bans,<br/>every minute"| N
    F -.->|"every minute,<br/>through the API"| CF
```

```sh
cf-origin bans on
```

nginx then answers `403` to every address fail2ban has banned in any jail, and a run every minute follows new bans and
unbans. `cf-origin bans list` shows them, `cf-origin bans off` stops it. No token is needed, and fail2ban's own
configuration is not touched.

Never refused, even when banned: Cloudflare's ranges, the server's own addresses, private addresses, and anything a
jail is told to ignore.

**With a token, also at Cloudflare.** `cf-origin bans cloudflare on` gives every banned address an IP Access Rule
"block" in the zones of the server, so the visitor is stopped at Cloudflare and no longer reaches the server. The same
minute run adds and removes the rules. They carry the note `cf-origin ban (fail2ban on <host>)`, and cf-origin never
touches a rule without exactly that note. `cf-origin bans cloudflare off` removes them. The token needs one more
permission for this, "Firewall Services: Edit"; the command says so when it is missing.

With Apache the list is a `Require not ip` line per address, joined to what each site already demands, so nothing a
site has closed is opened by it.

Limits: a ban takes up to a minute to arrive. A site whose own nginx settings contain `allow` or `deny` lines does not
inherit nginx's list. At most 200 rules are changed per zone in one run.

## Lock: only Cloudflare may reach the sites

Whoever knows the server's address can go around Cloudflare, and with it around its firewall and rate limits.

```mermaid
flowchart LR
    V["Visitor"] --> CF["Cloudflare"]
    CF -->|"shows its certificate"| S["Your server"]
    S --> OK["200"]
    A["Anybody else,<br/>directly"] -->|"no certificate"| S2["Your server"]
    S2 --> NO["400 refused"]
```

```sh
cf-origin lock
```

After it, nginx answers over HTTPS only to clients that show Cloudflare's certificate
([Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)).
Everybody else gets `400 No required SSL certificate was sent`. No token is needed. In this order, it:

1. checks that every site of the server (on Plesk also its webmail name) is behind the proxy and answers through
   Cloudflare now; otherwise it stops and changes nothing;
2. has "Authenticated Origin Pulls" switched on at Cloudflare: itself with a token, or it tells where and asks;
3. downloads Cloudflare's origin-pull CA, checks it, writes one nginx file, tests and reloads;
4. asks for each site through Cloudflare and once directly. **If visitors are turned away it takes the lock off again
   at once** and says so.

`cf-origin unlock` takes it off. While it is on, `status` checks both ways on every run, and the cron run follows a new
CA when Cloudflare publishes one.

**With a token, a certificate of your own.** The certificate Cloudflare shows by default is shared by all its
customers: it proves that a request comes from Cloudflare, not from *your* zone. `cf-origin lock --zone-cert` closes
that gap. It builds on the plain lock: cf-origin makes a CA that exists only on the server, signs a client certificate
with it, hands that to Cloudflare for your zone, and then lets nginx trust that CA alone. A request that comes through
somebody else's Cloudflare account is refused too.

During the change nginx accepts both certificates, so visitors are never turned away. If Cloudflare does not start
showing the new one, it stays that way and the command says so. The certificate at Cloudflare runs two years; the cron
run replaces it when under 30 days are left and mails. `cf-origin lock --renew` does it now. `cf-origin unlock` removes
the lock and the certificate at Cloudflare.

**With Apache instead of nginx** the lock is `SSLVerifyClient require` with Cloudflare's CA for the whole server. A
direct visitor then gets no HTTP answer at all: Apache ends the TLS connection. The lock for single sites is built
for nginx so far.

**Some sites only.** A server often carries sites that are behind Cloudflare next to sites that are not. The lock
for the whole server would shut the second kind off, so it refuses. Lock the first kind alone:

```sh
cf-origin lock --site example.com,shop.example.com
```

The checks and the proof are the same, for the named sites; the others answer everybody as before. The lock then
lives in one small file that only the server blocks of those sites read:

* **Plesk:** cf-origin puts the one `include` line into the site's "Additional nginx directives" itself, and takes
  it out again on `unlock`. What you wrote there stays. Webmail has a server block of its own that this does not reach.
* **Without a panel:** cf-origin does not edit your nginx files. It prints the one line to put into the site's
  server block and creates the file empty, so the line is harmless until you run the command again.

To change the set, run the command again with all the sites that should be locked. `--zone-cert` works on top of it
in the same way.

Limits: Plain HTTP on port 80 still answers directly;
with "Always Use HTTPS" on, Cloudflare never uses it. Other services (mail, SSH, a panel on its own port) are not
covered: the lock is about the websites.

## With a Cloudflare API token (optional)

Nothing basic needs access to your Cloudflare account. If you want cf-origin to look at and set things there for you,
connect it once, at install time or any time later:

```sh
cf-origin cloudflare connect
```

It walks through Cloudflare's "Create token" form field by field: a custom token, limited to the zones of the server
and to the server's own address, with the fewest permissions that do the job. It waits for the token to be pasted
without showing it, checks it, and stores it in `/etc/cf-origin/cloudflare-token`, readable by root only. A read-only
token is enough for the checks.

| Command | What it does |
|---|---|
| `cf-origin cloudflare check [--domain NAME[,NAME...]]` | Compares each zone with the recommended settings: SSL mode Full (strict), Always Use HTTPS, minimum TLS 1.2, TLS 1.3, Automatic HTTPS Rewrites, DNSSEC, HSTS. **Without a token** it explains each one and where to set it in the dashboard. |
| `cf-origin cloudflare apply [--domain NAME[,NAME...]]` | Sets what is not as recommended, asking for each one. `--yes` sets all but DNSSEC and HSTS. Those two are only set when named (`--dnssec`, `--hsts`): DNSSEC needs a DS record entered at the registrar, and browsers remember HSTS for months. |
| `cf-origin cert install --api` | Cloudflare issues the origin certificate. The key is made on the server and never leaves it. The cron run renews such a certificate when under 30 days are left, and mails. |
| `cf-origin cert renew [--force]` | Renews those certificates now. |
| `cf-origin bans cloudflare on [--domain NAME[,NAME...]]` / `off` | Blocks the addresses fail2ban has banned at Cloudflare too; see "Bans". |
| `cf-origin lock --zone-cert` | The lock with a certificate that belongs to your zone alone; see "Lock". |
| `cf-origin cloudflare disconnect` | Removes the token. Refused while something that needs it is still on at Cloudflare. |

"Full (strict)" is only set when the certificate the server presents would pass it; otherwise Cloudflare would answer
visitors with error 526. With a token, `status` also checks the token and the SSL mode.

## A server with several domains

cf-origin works on every site of the server at once where that is harmless, and lets you choose where it is not.

| What | Reach | To keep it to some domains |
|---|---|---|
| `install` (visitor addresses, fail2ban) | the whole server | Not needed: the header is believed only from Cloudflare, so a site that is not behind it works as before. |
| `cert install` | the sites you choose | Choose from the list, or `--domain NAME[,NAME...]`. Webmail is asked about. |
| `lock` | the whole server | `lock --site NAME[,NAME...]` locks only those. |
| `bans on` | the whole server | It only concerns addresses fail2ban has banned already. |
| `bans cloudflare on` | every zone the token sees | `bans cloudflare on --domain NAME[,NAME...]`; kept in the settings, and this server's rules leave the other zones. |
| `cloudflare check` / `apply` | every zone the token sees | `--domain NAME[,NAME...]`. With a terminal `apply` also asks for each setting of each zone. |
| `status`, `guide` | every site | `install --ignore NAME[,NAME...]` leaves sites out of the checks and the guide (`--ignore none` takes it back). |

A zone often holds more than this server: names that Cloudflare sends to another machine. Settings such as the SSL
mode or the minimum TLS version hold for the whole zone, so `cloudflare check` and `apply` name those other servers,
and `apply --yes` alone leaves such a zone as it is; say `--yes --domain ZONE` to decide for it too. (This needs the
server's own public address; behind NAT, give it with `CF_ORIGIN_OWN_ADDRESSES`.)

`--ignore` is about what cf-origin looks at, not about what the web server does: the lock for the whole server still
insists that an ignored site is behind the proxy, because it would close that site too.

## All commands

| Command | What it does |
|---|---|
| `cf-origin guide` | The whole way step by step: what is done, what is next. Changes nothing. |
| `cf-origin plan` | Looks at the server and says what `install` would do. Changes nothing. |
| `cf-origin install [--yes] [--cron\|--no-cron] [--daily\|--weekly] [--email A\|--no-email] [--from A] [--fail2ban\|--no-fail2ban] [--ignore NAME[,NAME...]]` | Sets up or changes the settings, then refreshes and checks. |
| `cf-origin status` | Checks the installation. Exit status 0 only when no check failed, so it fits a monitoring job. |
| `cf-origin refresh [--quiet]` | Fetches and checks the ranges, updates nginx and fail2ban, renews what is due. What cron runs. |
| `cf-origin cert install [--domain NAME] [--cert FILE --key FILE] [--api] [--webmail\|--no-webmail] [--force]` | Installs a Cloudflare origin certificate. |
| `cf-origin bans on` / `off` / `list` | nginx refuses the addresses fail2ban has banned. |
| `cf-origin lock [--site NAME[,NAME...]] [--zone-cert]` / `unlock` | The server, or the named sites, answer over HTTPS only to Cloudflare. |
| `cf-origin cloudflare connect` / `check` / `apply` / `disconnect` | The optional API side. |
| `cf-origin test-mail` | Sends a test mail and reports what the receiving side answered. |
| `cf-origin upgrade [--check] [FILE\|URL] [--force]` | Looks for a newer release and installs it. |
| `cf-origin uninstall [--yes]` | Takes out everything cf-origin put in, on the server and at Cloudflare. |

## Upgrade and uninstall

`cf-origin upgrade` asks GitHub for the latest release. If it is newer, it downloads that release's program and uses it
only if it matches the published checksum and runs on this machine. It keeps the old program under
`/var/lib/cf-origin/backup/`, then lets the new version set up, refresh and check. If that fails it prints the command
that puts the old version back. `cf-origin upgrade --check` only says whether there is a newer release. Settings are
kept.

`cf-origin uninstall` removes the nginx files, the fail2ban settings, the cron line, the lock, and what it put at
Cloudflare (ban rules, the zone's client certificate). Installed origin certificates stay, and it prints the command
that goes back to the certificate each site had before. It warns and asks while a site is still proxied, because from
then on the server would see Cloudflare's addresses again.

## Files

| Path | |
|---|---|
| `/usr/local/sbin/cf-origin` | the program |
| `/etc/cf-origin/config` | settings |
| `/etc/cf-origin/cloudflare-token` | the API token, if connected; readable by root only |
| `/var/lib/cf-origin/` | ranges of the last good refresh, its time, older versions of the program |
| `/var/log/cf-origin.log` | one line per change; rotated monthly through `/etc/logrotate.d/cf-origin` |
| `/etc/cron.d/cf-origin` | the refresh, and the minute run of the bans |
| `/etc/nginx/conf.d/00-cf-origin-realip.conf` | visitor addresses; rewritten by a refresh that finds a change |
| `/etc/nginx/conf.d/00-cf-origin-bans.conf` | the addresses nginx refuses, while `bans` is on |
| `/etc/nginx/conf.d/00-cf-origin-lock.conf` | the lock, while it is on |
| `/etc/nginx/cf-origin-lock-site.inc` | the lock for single sites, read only by their server blocks |
| `/etc/apache2/conf-enabled/00-cf-origin-*.conf` (`/etc/httpd/conf.d/` on the Red Hat family) | the same three files where Apache faces Cloudflare itself |
| `/etc/ssl/cf-origin/` | certificates and CAs: origin certificates on servers without a panel, Cloudflare's origin-pull CA, the server's own CA for `lock --zone-cert` (keys readable by root only) |
| `/etc/fail2ban/jail.d/zz-cf-origin.local` | the fail2ban side, on servers without Plesk |

## What it does not do

* Without a token it does not touch Cloudflare at all. With one, it changes only what is named above, and only when
  asked. It never changes DNS records or the proxy switch.
* It does not hide the server's address. Mail, for one, needs a name that points straight at the server.
* It does not protect services other than the websites. Keep a firewall for those.
* The Plesk panel itself (port 8443) cannot restore visitor addresses; keep it off the proxy.

## Supported and tested

Debian, Ubuntu and the Red Hat family (AlmaLinux, Rocky Linux, RHEL), with nginx in front (with or without Apache
behind it, with or without Plesk) or with Apache facing Cloudflare itself (tested without a panel).

On the Red Hat family the tests ran in containers, where SELinux does not enforce. cf-origin writes only into the
directories the web server and fail2ban already read their settings from, so the files get the labels of those
directories; on a server with SELinux enforcing, run `cf-origin status` after the install and look at its result.

`tests/run.sh` runs more than 250 checks in Ubuntu 22.04, Ubuntu 24.04, Debian 12, AlmaLinux 9 and Rocky Linux 9
containers with a real nginx and fail2ban, and `tests/run.sh IMAGE apache` another 45 with a real Apache and no nginx:
install, refresh, every refusal, mail, upgrade, certificates, bans, the locks and uninstall. Cloudflare's API and
edge, and the `plesk` command, are played by stand-ins in those tests. Besides that, the nginx features have been run
on a production Plesk server behind Cloudflare, except `cert install --api` and the lock for single sites.

## Development

```sh
make check                 # gofmt, go vet, unit tests
tests/run.sh               # builds for the container and runs the tests in it; needs Docker
tests/run.sh debian:12
make dist                  # dist/cf-origin-linux-amd64 and -arm64 with checksums
```

Go, standard library only. The layout:

```
cmd/cf-origin/     the command line: reads the command and hands over
internal/
  sys/             paths, running commands, files, log, terminal
  config/          the settings file
  cfranges/        Cloudflare's address ranges: fetch and check
  nginx/  apache/  the real-ip file of each web server
  web/             what both web servers are asked alike: test, reload, whole configuration
  dnsq/  checks/   DNS questions; the checks beyond the installation
  fail2ban/        trusted ranges (Plesk or plain), reading the bans
  vhosts/          the sites of the server, and whether they are proxied
  cfapi/           the part of Cloudflare's API that is used, and the token
  cert/            origin certificates
  lock/            Authenticated Origin Pulls, shared and zone-level
  bans/            fail2ban's bans in nginx and at Cloudflare
  practices/       the `cloudflare` command: connect, check, apply
  refresh/         what cron runs
  status/  guide/  the self-check and the step-by-step guide
  setup/           install, plan, upgrade, uninstall
  mail/  cron/  report/  release/    small helpers
tests/             the container tests, with stand-ins for Cloudflare and Plesk
```

A release is a tag `vX.Y.Z` that matches the `VERSION` file;
`.github/workflows/release.yml` tests, builds and publishes it.

## License

MIT, see `LICENSE`.

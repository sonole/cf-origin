# Changelog

## 0.2.3 (2026-12-30)

* Easier to read on a terminal: check lines are coloured and marked `✓` `!` `✗` `·`, what was found is set apart
  from what to do about it, long lines are wrapped to the terminal's width, and the site a line is about stands
  out. `guide` shows which step is done, which is next and which come later at a glance.
* Nothing changes for scripts, cron and mail: without a terminal the output is the plain text it was.
  `NO_COLOR=1` switches the colours off, `CLICOLOR_FORCE=1` on. `status --json` is unchanged.
* The first line of `status`, `plan` and `install` names the system in words: `system: Plesk` or
  `system: plain server (no panel)`, where it said `plesk` or `plain`. `status --json` keeps the short values.
* `plan` marks a problem it finds as a failed check line (`FAIL`), where it wrote `PROBLEM:` before.
* `guide`: a domain that takes no mail (MX `.`) no longer gets an empty "keep DNS only for mail" line.

## 0.2.2 (2026-12-29)

* `install.sh --look`: fetches and checks the program, shows what `install` would do and where the server stands,
  and installs nothing.

## 0.2.1 (2026-12-29)

* A server where `real_ip_header CF-Connecting-IP` was set by hand before: `install` no longer stops. That file is
  left as it is and cf-origin's own file brings the ranges only, kept current; `status` says who sets the header
  and warns when the older file still trusts a range Cloudflare no longer lists. Another header there
  (`X-Forwarded-For`...) is still refused, with the reason.
* `cloudflare check` and `apply` say when a zone also sends visitors to other servers than this one, because what
  is set holds for the whole zone. `apply --yes` alone then sets nothing for that zone: name it with `--domain`.

## 0.2.0 (2026-12-29)

* `status --json`: the whole check as JSON, for a monitoring system.
* A daily self-check from cron (`status --mail`) that mails when a check starts to fail, and once when all pass
  again. On by default where cron and a mail address are set; `install --no-check` switches it off.
* `status` now also looks beyond the installation, and only warns there:
  DNSSEC at the registry, SPF, DKIM and DMARC of each domain, a DNS server listening without need;
  which names of the domains resolve straight to the server (all records with a token, the usual names without);
  and how well-known applications in the sites' directories treat forwarded headers (Laravel, WordPress, Symfony,
  Drupal, Nextcloud, Django, Flask, FastAPI, Rails, Express, Next.js).
* `cert install` on Plesk offers to give the webmail name the same certificate (asked; `--webmail`,
  `--no-webmail`), tells how to go back, and a renewal through the API takes webmail along.
* The DNSSEC check asks the parent zone's own servers when the local resolver fails on the question.
* `lock --site NAME[,NAME...]`: the lock for some sites of a server, while the others stay open. On Plesk through the
  site's additional nginx directives; without a panel through one line you add to the server block.
  `--zone-cert` works on top of it.
* Apache without nginx in front: the visitor's address through mod_remoteip (switched on if it is not, with the
  log formats that wrote `%h` writing `%a`), the bans as `Require not ip`, the lock as `SSLVerifyClient require`,
  and `cert install` naming Apache's two lines. Tested without a panel.
* The Red Hat family: AlmaLinux 9 and Rocky Linux 9 pass the same tests as Debian and Ubuntu, with nginx and with
  Apache (`httpd`, `/etc/httpd/conf.d`).
* `status` no longer takes a logrotate that has never run (no state file yet) for a broken logrotate file.
* Several domains on one server: `--domain NAME[,NAME...]` for `cloudflare check`, `cloudflare apply` and
  `bans cloudflare on` (kept in the settings), and `install --ignore NAME[,NAME...]` to leave sites out of the checks
  and the guide.

## 0.1.0 (2026-12-28)

First release. One program in Go without dependencies, for Debian and Ubuntu with nginx, with or without Plesk.

Without a Cloudflare token:

* `install`, `plan`, `refresh`, `status`, `guide`, `upgrade`, `uninstall`, `test-mail`.
* Visitor addresses in nginx (real-ip file), Cloudflare's ranges trusted in fail2ban (Plesk and plain), refreshed by
  cron, with logrotate and mail on failure and change.
* `cert install`: a Cloudflare origin certificate, pasted or from files.
* `bans on` / `off`: nginx refuses the addresses fail2ban has banned, followed every minute.
* `lock` / `unlock`: nginx answers over HTTPS only to Cloudflare (Authenticated Origin Pulls), with a self-test that
  takes the lock off if visitors are turned away.

Optional, with a token:

* `cloudflare connect | check | apply | disconnect`: recommended zone settings, read and set.
* `cert install --api` and `cert renew`: origin certificates issued and renewed without pasting.
* `bans cloudflare on` / `off`: the banned addresses are blocked at Cloudflare too (IP Access Rules).
* `lock --zone-cert`: the lock with a client certificate that belongs to the zone alone, renewed by the cron run.

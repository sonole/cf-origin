# Changelog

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

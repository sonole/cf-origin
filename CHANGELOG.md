# Changelog

## 0.1.0 (unreleased)

First version, in Go, one program without dependencies: `install` (interactive or with options), `refresh`, `status`,
`cert install`, `test-mail`, `upgrade` (checksum-checked), `uninstall`. nginx real-ip file, fail2ban trusted ranges
(Plesk and plain), cron, logrotate, mail on failure and change. `guide` walks through the whole way. `bans on` / `off`: nginx turns away the
addresses fail2ban has banned, followed every minute. With a token, `bans cloudflare on` blocks them at Cloudflare too (IP Access Rules), and `lock --zone-cert` locks with a client certificate that belongs to the zone alone, renewed by the cron run. `lock` / `unlock`: nginx answers over
HTTPS only to Cloudflare (Authenticated Origin Pulls), with a self-test that takes the lock off if visitors are turned away.

Optional, with a Cloudflare API token: `cloudflare connect | check | apply | disconnect` (recommended zone settings,
read and set), `cert install --api` and `cert renew` (origin certificates issued and renewed without pasting).

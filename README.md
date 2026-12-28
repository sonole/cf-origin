# cf-origin

Keeps a server correct behind Cloudflare's proxy. One static program (Go, no dependencies: no curl, Python or OpenSSL needed on the server).

When a site goes behind Cloudflare's proxy, every request reaches the server from a Cloudflare address. Unless the server
is told otherwise, its logs, its web application firewall and fail2ban all see Cloudflare instead of the visitor. The
dangerous part is fail2ban: a ban then lands on a Cloudflare address, and the site is gone for everybody behind it.

cf-origin does what Cloudflare's and Plesk's documentation tell you to do by hand, and keeps it current:

* **nginx** takes the visitor's address from `CF-Connecting-IP`, and only for requests that really come from one of
  Cloudflare's ranges. Anybody else who sends that header is ignored.
* **fail2ban** trusts Cloudflare's ranges, so no jail can ban Cloudflare. On Plesk this goes through Plesk's own list of
  trusted addresses; elsewhere through one file in `jail.d`.
* **The ranges are fetched from Cloudflare** and refreshed by cron. A download that fails, is too short or holds anything
  that is not an address range changes nothing. If nginx refuses the new file, the previous one is put back.
* **Mail** when a refresh fails or Cloudflare changes its ranges. `--from` sets the sender: big mail providers often
  refuse mail from `root@` a host name, and accept a sender on a domain of the server that has SPF and DKIM.
* **`cf-origin status`** checks the whole installation line by line, including a request with a forged header.
* **Origin certificates:** checks a Cloudflare origin certificate and its key and installs it, and refuses to do so for a
  name that is not behind the proxy (visitors would get a security warning).

## Install

One line, on the server, as root:

```sh
curl -fsSL https://github.com/sonole/cf-origin/releases/latest/download/install.sh | sh
```

It asks its questions on the terminal even though the script itself comes through the pipe.

The installer fetches the program for the machine (amd64 or arm64) from the latest release, checks it against the
checksum published next to it, and starts `cf-origin install`. Or download `cf-origin-linux-ARCH` from the releases
yourself, make it executable and run `./cf-origin-linux-ARCH install`: it copies itself to `/usr/local/sbin/cf-origin`.

It asks: trust Cloudflare in fail2ban, refresh by cron (daily or weekly), mail and to which address. Then it sets
everything up, runs the first refresh and prints the result of `cf-origin status`.

Without a terminal (over plain `ssh host command`, in a provisioning script) answer with options:

```sh
curl -fsSL https://github.com/sonole/cf-origin/releases/latest/download/install.sh | sh -s -- --yes --daily --email ops@example.org
```

Running the installer again is how settings are changed. Nothing here is a problem while no site is proxied yet, so set
it up **before** switching the proxy on.

## Commands

| Command | What it does |
|---|---|
| `cf-origin guide` | The whole way step by step: what is done, what is next, where to click in Cloudflare. Changes nothing. |
| `cf-origin plan` | Looks at the server and says what `install` would do. Changes nothing. |
| `cf-origin install [--yes] [--cron\|--no-cron] [--daily\|--weekly] [--email A\|--no-email] [--fail2ban\|--no-fail2ban]` | Sets up or changes the settings, then refreshes and checks. |
| `cf-origin status` | Checks the installation. Exit status 0 only when no check failed, so it fits a monitoring job. |
| `cf-origin refresh [--quiet]` | Fetches and checks the ranges, updates nginx and fail2ban. What cron runs. |
| `cf-origin cert install [--domain NAME] [--cert FILE --key FILE] [--force]` | Installs a Cloudflare origin certificate: guided with paste, or from two files. |
| `cf-origin test-mail` | Sends a test mail and reports from the mail log what the receiving side answered. |
| `cf-origin upgrade [--check] [FILE\|URL] [--force]` | Looks for a newer release, installs it, keeps the old program, sets up and checks again. |
| `cf-origin uninstall` | Takes out everything `install` and `refresh` put in; certificates stay. Warns and asks while a site is still proxied (`--yes` skips the question). |

## What `status` checks

The program and its settings are in place; the ranges on the server equal Cloudflare's current list; the nginx file holds
them, nginx reads it and passes its own test; a request with a forged `CF-Connecting-IP` from a non-Cloudflare address is
logged with its true address; no recent request in the nginx and Apache access logs is logged with a Cloudflare address;
Apache behind nginx has a module that takes over the address; every fail2ban jail ignores every range and no Cloudflare
address is banned right now; the cron line is there and the last good refresh is recent; the log is rotated; mail can be
sent; certificates installed by cf-origin are the ones the server presents and are not about to expire.

## Origin certificate

```sh
cf-origin cert install
```

This is the guided way. It lists the sites of the server (Plesk's list, or the names nginx serves) with their state
and current certificate, and asks which of them get the new certificate. A site holds one certificate, but one
certificate can serve several sites when it names them all, so several can be chosen; sites that are not behind the
proxy cannot. `--domain a.example,b.example` skips the question. It then tells where to create the certificate
in Cloudflare (SSL/TLS > Origin Server > Create Certificate) and waits: first for the content of the "Private Key" box
to be pasted (not shown on the screen), then for the "Origin Certificate" box. It goes on by itself after each END
line. Nothing is installed before both parts have passed the checks and the certificate covers every chosen site. It needs a terminal (`ssh -t`).

With the two parts already in files, as one line:

```sh
cf-origin cert install --domain example.com --cert origin.pem --key origin.key
```

It checks that the file is a certificate from Cloudflare's origin CA, that the key belongs to it, that it covers the
name and has not expired, and that the name resolves to Cloudflare. On Plesk it stores the certificate in the domain's
repository, assigns it to the domain, and prints the command that goes back to the previous one. On a server without a
panel it stores the files under `/etc/ssl/cf-origin/NAME/` (key readable by root only) and prints the two nginx lines.
Either way it then asks the server which certificate it presents for the name.

The order that never shows a visitor a warning: set SSL mode "Full (strict)" in Cloudflare, switch the proxy on while
the publicly trusted certificate is still installed, and only then install the origin certificate.

## Upgrade

`cf-origin upgrade` asks GitHub for the latest release. If it is newer than the installed version it downloads that
release's program and uses it only if it matches the checksum published next to it, runs on this machine and is
cf-origin. `cf-origin upgrade --check` only says whether there is a newer release, and `cf-origin status` mentions one. It keeps the old program under
`/var/lib/cf-origin/backup/`, and then lets the new version set up, refresh and check. If that fails it prints the
command that puts the old version back. `cf-origin upgrade /path/to/cf-origin-linux-ARCH` upgrades from a file.
Settings are kept. Changes of layout between versions are handled by the new version's `install`.

## Files

| Path | |
|---|---|
| `/usr/local/sbin/cf-origin` | the program |
| `/etc/cf-origin/config` | settings |
| `/var/lib/cf-origin/` | ranges of the last good refresh, its time, older versions of the program, installed certificates (no keys) |
| `/var/log/cf-origin.log` | one line per run; rotated monthly through `/etc/logrotate.d/cf-origin` |
| `/etc/nginx/conf.d/00-cf-origin-realip.conf` | the nginx side; rewritten by every refresh that finds a change |
| `/etc/cron.d/cf-origin` | the refresh |
| `/etc/fail2ban/jail.d/zz-cf-origin.local` | the fail2ban side, on servers without Plesk |

## What it does not do

* It does not touch Cloudflare: no API token, no DNS, no proxy switch.
* It does not close the server to non-Cloudflare visitors. A firewall rule for ports 80 and 443, or Cloudflare's
  Authenticated Origin Pulls, does that. If such a firewall lists the ranges by hand, the change mail tells you when to
  update it.
* Once a site is proxied, a fail2ban ban of a web visitor no longer blocks anything: the connection comes from
  Cloudflare. Blocking web attackers is then Cloudflare's job. Jails for SSH and mail work as before.
* The Plesk panel itself (port 8443) cannot restore visitor addresses; keep it off the proxy.

## Supported and tested

Tested by `tests/run.sh` in Ubuntu 22.04, Ubuntu 24.04 and Debian 12 containers with a real nginx and fail2ban:
install, refresh, every refusal, mail, upgrade from a file and from a URL, certificate checks and uninstall. The Plesk paths are tested against a stand-in for the `plesk` command
and use `plesk bin ip_ban`, `plesk bin certificate` and `plesk bin site` as documented by Plesk. Expected to work on
Debian and Ubuntu with nginx in front (with or without Apache behind it). Not yet: Apache without nginx, RHEL-family
paths for the Apache checks.

## Development

```sh
make check                 # gofmt, go vet, unit tests
tests/run.sh               # builds for the container and runs the tests in it; needs Docker
tests/run.sh debian:12
make dist                  # dist/cf-origin-linux-amd64 and -arm64 with checksums
```

A release is a tag `vX.Y.Z` that matches the `VERSION` file; `.github/workflows/release.yml` tests, builds and
publishes it.

## License

MIT, see `LICENSE`.

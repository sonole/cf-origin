// cf-origin keeps an origin server correct behind Cloudflare's proxy.
//
//   - nginx takes the visitor's address from CF-Connecting-IP, only for requests that come from Cloudflare's ranges
//   - fail2ban can never ban Cloudflare itself (the ranges are trusted addresses; Plesk or plain fail2ban)
//   - the ranges are fetched from Cloudflare, checked before use, and refreshed by cron
//   - mail when a refresh fails or the ranges change
//   - a Cloudflare origin certificate can be checked and installed
package main

import (
	"fmt"
	"os"

	"github.com/sonole/cf-origin/internal/bans"
	"github.com/sonole/cf-origin/internal/cert"
	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/guide"
	"github.com/sonole/cf-origin/internal/lock"
	"github.com/sonole/cf-origin/internal/mail"
	"github.com/sonole/cf-origin/internal/practices"
	"github.com/sonole/cf-origin/internal/refresh"
	"github.com/sonole/cf-origin/internal/setup"
	"github.com/sonole/cf-origin/internal/status"
	"github.com/sonole/cf-origin/internal/sys"
)

func main() {
	cmd := "help"
	var args []string
	if len(os.Args) > 1 {
		cmd, args = os.Args[1], os.Args[2:]
	}
	switch cmd {
	case "guide", "next":
		guide.Command()
	case "plan":
		setup.Plan()
	case "install":
		setup.Install(args)
	case "refresh":
		refresh.Command(args)
	case "status", "verify":
		status.Command(args)
	case "cert":
		cert.Command(args)
	case "cloudflare", "cf":
		practices.Command(args)
	case "bans":
		bans.Command(args)
	case "lock":
		lock.Command(args)
	case "unlock":
		lock.Unlock()
	case "test-mail":
		mail.TestCommand()
	case "migrate":
		sys.NeedRoot()
		setup.Migrate(len(args) > 0 && args[0] == "quiet")
	case "upgrade":
		setup.Upgrade(args)
	case "uninstall":
		setup.Uninstall(os.Args[2:])
	case "version", "--version", "-V":
		fmt.Println("cf-origin " + sys.Version)
	case "help", "--help", "-h":
		sys.Banner()
		fmt.Print(helpText())
	default:
		fmt.Fprintln(os.Stderr, "unknown command: "+cmd)
		fmt.Fprint(os.Stderr, helpText())
		os.Exit(2)
	}
}

func helpText() string {
	return "cf-origin " + sys.Version + `: keep an origin server correct behind Cloudflare's proxy.

  cf-origin guide
        The whole way step by step: what is done, what is next, where to click in Cloudflare, and how the
        key and certificate are pasted. Looks at the server and at DNS; changes nothing.
  cf-origin plan
        Looks at the server and says what install would do. Changes nothing.
  cf-origin install [--yes] [--cron|--no-cron] [--daily|--weekly] [--email ADDRESS|--no-email] [--from ADDRESS] [--ignore NAME[,NAME...]] [--fail2ban|--no-fail2ban]
        Sets everything up. Asks its questions on the terminal; with --yes it takes the options and the
        settings already saved. Safe to run again: it is also how settings are changed.
  cf-origin status [--json | --mail]
        Checks the installation, line by line. Exit status 0 only when nothing failed. --json prints the
        same as JSON for a monitoring system. --mail is the daily run from cron: silent, and one mail when
        a check starts to fail (and one when all pass again).
  cf-origin refresh [--quiet]
        Fetches Cloudflare's ranges, checks them, updates nginx and fail2ban. This is what cron runs.
  cf-origin cloudflare connect | check [--domain NAMES] | apply [--domain NAMES] [--yes] [--dnssec] [--hsts] | disconnect
        Optional: work with your Cloudflare account through an API token. connect tells which token to create
        and stores it (root only). check compares the zone's settings with the recommended ones (SSL mode,
        Always Use HTTPS, minimum TLS, TLS 1.3, HTTPS rewrites, DNSSEC, HSTS); without a token it explains
        where to set them by hand. apply sets them, asking for each one.
  cf-origin cert install --api [--domain NAME[,NAME...]] [--days N]
        With a token: has Cloudflare issue the origin certificate (the key is made on this server) and installs
        it, with nothing to paste. Such certificates are renewed by the cron run when under 30 days are left.
  cf-origin cert renew [--force]       Renews those certificates now.
  cf-origin cert install [--domain NAME[,NAME...]] [--cert FILE --key FILE] [--webmail|--no-webmail] [--force]
        Installs a Cloudflare origin certificate. Without --domain it lists the sites of the server to choose
        from (one certificate can serve several sites; each site holds one). Without files it tells where to
        create it in Cloudflare and waits for the private key and then the certificate to be pasted. Checks
        everything first, then installs (Plesk: stored and assigned). Refuses names that are not proxied.
  cf-origin lock --zone-cert
        The stricter lock, with a token: Cloudflare shows a certificate that belongs to your zone alone, and
        nginx accepts nothing else. Builds on the plain lock; the certificate is renewed by the cron run.
  cf-origin lock [--site NAME[,NAME...]] [--yes] | unlock
        lock: nginx answers over HTTPS only to Cloudflare (Authenticated Origin Pulls), so nobody can go
        around the proxy. Every site of the server must be proxied; with --site only the named sites are
        locked and must be, and the others stay open. It checks first, switches the setting on
        at Cloudflare (with a token) or tells where to do it, and takes itself off again if visitors are
        turned away. No token needed.
  cf-origin bans cloudflare on [--domain NAME[,NAME...]] | off
        With a token, on top of "bans on": the banned addresses are also blocked at Cloudflare (IP Access
        Rules), so they never reach this server. off removes those rules again.
  cf-origin bans on | off | list | sync
        Behind the proxy a fail2ban ban does not stop a web visitor: the packets come from Cloudflare. With
        this on, nginx itself answers 403 to every address fail2ban has banned, and follows bans and unbans
        within a minute. No token needed.
  cf-origin test-mail         Sends a test mail to the address in the settings and reports what the mail
                              system did with it.
  cf-origin upgrade [--check] [FILE|URL] [--force]
        Looks for a newer release and, if there is one, downloads it, checks it against its checksum,
        keeps the old program, then sets up and checks again. --check only says what it would do.
  cf-origin uninstall [--yes]         Takes out everything install and refresh put in.
  cf-origin version

Files: ` + sys.EtcDir + `/config, ` + cfapi.TokenFile + ` (only when connected), ` + sys.StateDir + `/, ` + sys.LogFile + `, ` + sys.NginxConf + `, ` + sys.CronFile + "\n"
}

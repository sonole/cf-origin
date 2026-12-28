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
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = "0.0.0-dev"

func main() {
	cmd := "help"
	var args []string
	if len(os.Args) > 1 {
		cmd, args = os.Args[1], os.Args[2:]
	}
	switch cmd {
	case "guide", "next":
		cmdGuide()
	case "plan":
		cmdPlan()
	case "install":
		cmdInstall(args)
	case "refresh":
		cmdRefresh(args)
	case "status", "verify":
		cmdStatus()
	case "cert":
		cmdCert(args)
	case "test-mail":
		cmdTestMail()
	case "migrate":
		needRoot()
		migrate(len(args) > 0 && args[0] == "quiet")
	case "upgrade":
		cmdUpgrade(args)
	case "uninstall":
		cmdUninstall(os.Args[2:])
	case "version", "--version", "-V":
		fmt.Println("cf-origin " + version)
	case "help", "--help", "-h":
		banner()
		fmt.Print(helpText())
	default:
		fmt.Fprintln(os.Stderr, "unknown command: "+cmd)
		fmt.Fprint(os.Stderr, helpText())
		os.Exit(2)
	}
}

func helpText() string {
	return "cf-origin " + version + `: keep an origin server correct behind Cloudflare's proxy.

  cf-origin guide
        The whole way step by step: what is done, what is next, where to click in Cloudflare, and how the
        key and certificate are pasted. Looks at the server and at DNS; changes nothing.
  cf-origin plan
        Looks at the server and says what install would do. Changes nothing.
  cf-origin install [--yes] [--cron|--no-cron] [--daily|--weekly] [--email ADDRESS|--no-email] [--from ADDRESS] [--fail2ban|--no-fail2ban]
        Sets everything up. Asks its questions on the terminal; with --yes it takes the options and the
        settings already saved. Safe to run again: it is also how settings are changed.
  cf-origin status
        Checks the installation, line by line. Exit status 0 only when nothing failed.
  cf-origin refresh [--quiet]
        Fetches Cloudflare's ranges, checks them, updates nginx and fail2ban. This is what cron runs.
  cf-origin cert install [--domain NAME[,NAME...]] [--cert FILE --key FILE] [--force]
        Installs a Cloudflare origin certificate. Without --domain it lists the sites of the server to choose
        from (one certificate can serve several sites; each site holds one). Without files it tells where to
        create it in Cloudflare and waits for the private key and then the certificate to be pasted. Checks
        everything first, then installs (Plesk: stored and assigned). Refuses names that are not proxied.
  cf-origin test-mail         Sends a test mail to the address in the settings and reports what the mail
                              system did with it.
  cf-origin upgrade [--check] [FILE|URL] [--force]
        Looks for a newer release and, if there is one, downloads it, checks it against its checksum,
        keeps the old program, then sets up and checks again. --check only says what it would do.
  cf-origin uninstall [--yes]         Takes out everything install and refresh put in.
  cf-origin version

Files: ` + etcDir + `/config, ` + stateDir + `/, ` + logFile + `, ` + nginxConf + `, ` + cronFile + "\n"
}

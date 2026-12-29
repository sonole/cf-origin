package setup

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sonole/cf-origin/internal/bans"
	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/fail2ban"
	"github.com/sonole/cf-origin/internal/lock"
	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/vhosts"
	"github.com/sonole/cf-origin/internal/web"
)

func Uninstall(args []string) {
	sys.NeedRoot()
	yes := len(args) > 0 && args[0] == "--yes"
	old := sys.ReadLines(sys.StateDir + "/ranges")
	// Say what it means before anything is taken away: a site that is still proxied needs what is removed here.
	var proxied []string
	for _, d := range vhosts.Sites() {
		if ok, _ := vhosts.IsProxied(d, old); ok {
			proxied = append(proxied, d)
		}
	}
	if len(proxied) > 0 {
		fmt.Printf("Still behind Cloudflare's proxy: %s\n", strings.Join(proxied, ", "))
		fmt.Println("Without cf-origin their logs show Cloudflare's addresses instead of the visitors', and fail2ban")
		fmt.Println("can ban Cloudflare, which blocks the site for everybody. Switch the proxy off in Cloudflare first")
		fmt.Println("(DNS > Records > Proxy status), or go on knowing this.")
		if !yes {
			tty, err := os.Open("/dev/tty")
			if err != nil || !sys.IsTerminal(os.Stdout) {
				sys.Die("not removed. To remove anyway: cf-origin uninstall --yes")
			}
			fmt.Print("Remove anyway? Type yes: ")
			l, _ := bufio.NewReader(tty).ReadString('\n')
			tty.Close()
			if strings.TrimSpace(l) != "yes" {
				sys.Die("not removed")
			}
		}
	}
	// Certificates stay where they are. The record of what each site had before goes with the state, so print it.
	if before, _ := filepath.Glob(sys.StateDir + "/cert-before-*"); len(before) > 0 {
		fmt.Println("Certificates are not touched: the sites keep the origin certificate. To give a site back what it had before:")
		for _, f := range before {
			d := strings.TrimPrefix(filepath.Base(f), "cert-before-")
			name := strings.Join(sys.ReadLines(f), "")
			if name == "" {
				name = "NAME OF THE OLD ONE"
			}
			fmt.Printf("  plesk bin site --update %s -certificate-name '%s'\n", d, name)
		}
		wm, _ := filepath.Glob(sys.StateDir + "/cert-webmail-before-*")
		for _, f := range wm {
			fmt.Printf("  plesk bin domain_pref --update %s -webmail_certificate '%s'\n", strings.TrimPrefix(filepath.Base(f), "cert-webmail-before-"), strings.Join(sys.ReadLines(f), ""))
		}
		fmt.Println("  (only with the proxy off, or while that certificate is still valid: \"Full (strict)\" refuses an expired one.)")
	}
	os.Remove(sys.CronFile)
	os.Remove(sys.LogrotateFile)
	if cfg := config.Load(); cfg.BansCF {
		if token := cfapi.Token(); token != "" {
			if _, n, err := bans.SyncCloudflare(token, nil, nil); err == nil {
				fmt.Printf("bans: %d rules removed at Cloudflare\n", n)
			} else {
				fmt.Printf("bans: the rules at Cloudflare could NOT be removed (%v). Delete them by hand: Security > WAF > Tools, note \"%s\"\n", err, bans.CloudflareNote())
			}
		} else {
			fmt.Printf("bans: rules were left at Cloudflare. Delete them by hand: Security > WAF > Tools, note \"%s\"\n", bans.CloudflareNote())
		}
	}
	if lock.ZoneCertOn() {
		lock.RemoveAtCloudflare()
	}
	os.Remove(bans.ConfFile)
	if lock.IsOn() {
		lock.RemoveFiles()
		fmt.Println("lock: taken off (" + web.Name() + " answers every HTTPS client again)")
	}
	if sys.Exists(sys.NginxConf) {
		os.Remove(sys.NginxConf)
		if _, ok := web.Test(); ok {
			web.Reload()
			fmt.Printf("%s: %s removed, reloaded\n", web.Name(), sys.NginxConf)
		} else {
			fmt.Printf("%s: %s removed, but its configuration test fails now: look at it\n", web.Name(), sys.NginxConf)
		}
	}
	if fail2ban.Running() {
		if sys.Platform() == "plesk" {
			for _, r := range old {
				sys.Run("plesk", "bin", "ip_ban", "--remove-trusted", r)
			}
		} else {
			os.Remove(sys.F2bFile)
			sys.Run("fail2ban-client", "reload")
		}
		fmt.Println("fail2ban: Cloudflare's ranges are not trusted any more")
	}
	if sys.Exists(cfapi.TokenFile) {
		fmt.Println("The Cloudflare API token stored here is removed with the settings. It is still valid at Cloudflare:")
		fmt.Println("delete it there too (https://dash.cloudflare.com/profile/api-tokens).")
	}
	os.RemoveAll(sys.EtcDir)
	os.RemoveAll(sys.StateDir)
	fmt.Printf("Removed. Left in place: %s, certificates assigned in Plesk or stored under %s, and %s itself (rm %s).\n", sys.LogFile, sys.CertDir, sys.BinPath, sys.BinPath)
	fmt.Println("If a site is still behind Cloudflare's proxy, its logs and fail2ban see Cloudflare's addresses again.")
}

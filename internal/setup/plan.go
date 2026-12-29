package setup

import (
	"fmt"
	"os"
	"strings"

	"github.com/sonole/cf-origin/internal/apache"
	"github.com/sonole/cf-origin/internal/cfranges"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/fail2ban"
	"github.com/sonole/cf-origin/internal/nginx"
	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/web"
)

// Plan looks at the server and says what `install` would do. It changes nothing.
func Plan() {
	sys.NeedRoot()
	cfg := config.Load()
	fmt.Printf("cf-origin %s on %s | system: %s\n", sys.Version, sys.Hostname(), sys.Platform())
	ranges, err := cfranges.Fetch()
	if err != nil {
		sys.Die("%v", err)
	}
	n4 := 0
	for _, r := range ranges {
		if !strings.Contains(r, ":") {
			n4++
		}
	}
	fmt.Printf("Cloudflare's list: %d ranges (%d IPv4, %d IPv6), fetched and checked\n", len(ranges), n4, len(ranges)-n4)

	if web.IsApache() {
		fmt.Println("Apache (no nginx in front of it):")
		if _, ok := apache.Test(); !ok {
			fmt.Println("  PROBLEM: Apache's configuration test fails already now, before anything is changed; install would stop and put its file away again")
		}
		cur, err := os.ReadFile(sys.NginxConf)
		switch {
		case err != nil:
			fmt.Printf("  would write %s (mod_remoteip: %d RemoteIPTrustedProxy lines, RemoteIPHeader CF-Connecting-IP; switched on if it is not), test, reload\n", sys.NginxConf, len(ranges))
			fmt.Println("  the named log formats that write %h would write %a there, so that the logs name the visitor")
		case string(cur) == apache.Text(ranges):
			fmt.Printf("  %s is already as it should be: no change, no reload\n", sys.NginxConf)
		default:
			fmt.Printf("  would rewrite %s with the current ranges, test, reload\n", sys.NginxConf)
		}
	} else if !nginx.Present() {
		fmt.Println("nginx:")
		fmt.Println("  not installed: nothing would be done for it")
	} else {
		fmt.Println("nginx:")
		v, _ := sys.Run("nginx", "-V")
		if !strings.Contains(v, "--with-http_realip_module") {
			fmt.Println("  PROBLEM: this nginx is built without the realip module; install would stop")
		}
		if _, ok := sys.Run("nginx", "-t"); !ok {
			fmt.Println("  PROBLEM: nginx -t fails already now, before anything is changed; install would stop and put its file away again")
		}
		cur, err := os.ReadFile(sys.NginxConf)
		switch {
		case err != nil:
			fmt.Printf("  would write %s (%d set_real_ip_from lines, real_ip_header CF-Connecting-IP), run nginx -t, reload\n", sys.NginxConf, len(ranges))
		case string(cur) == nginx.Text(ranges) || string(cur) == func() string { t, _ := nginx.Current(ranges); return t }():
			fmt.Printf("  %s is already as it should be: no change, no reload\n", sys.NginxConf)
		default:
			fmt.Printf("  would rewrite %s with the current ranges, run nginx -t, reload\n", sys.NginxConf)
		}
		if others := nginx.OtherRealIPFiles(); len(others) > 0 {
			fmt.Printf("  NOTE: other files set real_ip_header: %s. They are left as they are. If one of them sets it for the whole of nginx and names CF-Connecting-IP, ours brings the ranges only; if it names another header, install stops without a change\n", strings.Join(others, " "))
		}
	}

	fmt.Println("fail2ban:")
	switch {
	case !fail2ban.Running():
		fmt.Println("  not running: nothing would be done for it")
	case cfg.Fail2ban == "no":
		fmt.Println("  switched off in the settings: nothing would be done for it")
	default:
		jails := fail2ban.Jails()
		miss := fail2ban.Missing(ranges)
		fmt.Printf("  %d jails: %s\n", len(jails), strings.Join(jails, " "))
		if len(jails) > 0 {
			fmt.Printf("  trusted now: %s\n", sys.OrNone(fail2ban.Ignored(jails[0])))
		}
		how := "through " + sys.F2bFile
		if sys.Platform() == "plesk" {
			how = "through Plesk's trusted addresses (plesk bin ip_ban --add-trusted, one call per range)"
		}
		if len(miss) == 0 {
			fmt.Println("  every jail already ignores every range: no change")
		} else {
			fmt.Printf("  would make the %d ranges trusted %s\n", len(ranges), how)
		}
		if inside, _ := cfranges.CountInside(fail2ban.Banned(), ranges); inside > 0 {
			fmt.Printf("  PROBLEM: %d Cloudflare addresses are banned right now\n", inside)
		}
	}

	fmt.Println("upkeep (as the settings stand; install asks about each):")
	if cfg.Cron {
		fmt.Printf("  would write %s (%s refresh) and %s\n", sys.CronFile, cfg.Schedule, sys.LogrotateFile)
	} else {
		fmt.Println("  no cron")
	}
	if cfg.Email != "" {
		fmt.Printf("  mail to %s\n", cfg.Email)
	} else {
		fmt.Println("  no mail")
	}
	if self := sys.SelfPath(); self != sys.BinPath {
		fmt.Printf("  would copy this program to %s\n", sys.BinPath)
	}
	fmt.Println("\nNothing was changed. To do it: cf-origin install")
}

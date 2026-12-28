package main

import (
	"fmt"
	"os"
	"strings"
)

// cmdPlan looks at the server and says what `install` would do. It changes nothing.
func cmdPlan() {
	needRoot()
	cfg := loadConfig()
	fmt.Printf("cf-origin %s on %s | system: %s\n", version, hostname(), platform())
	ranges, err := fetchRanges()
	if err != nil {
		die("%v", err)
	}
	n4 := 0
	for _, r := range ranges {
		if !strings.Contains(r, ":") {
			n4++
		}
	}
	fmt.Printf("Cloudflare's list: %d ranges (%d IPv4, %d IPv6), fetched and checked\n", len(ranges), n4, len(ranges)-n4)

	fmt.Println("nginx:")
	if !hasNginx() {
		fmt.Println("  not installed: nothing would be done for it")
	} else {
		v, _ := run("nginx", "-V")
		if !strings.Contains(v, "--with-http_realip_module") {
			fmt.Println("  PROBLEM: this nginx is built without the realip module; install would stop")
		}
		if _, ok := run("nginx", "-t"); !ok {
			fmt.Println("  PROBLEM: nginx -t fails already now, before anything is changed; install would stop and put its file away again")
		}
		cur, err := os.ReadFile(nginxConf)
		switch {
		case err != nil:
			fmt.Printf("  would write %s (%d set_real_ip_from lines, real_ip_header CF-Connecting-IP), run nginx -t, reload\n", nginxConf, len(ranges))
		case string(cur) == nginxText(ranges):
			fmt.Printf("  %s is already as it should be: no change, no reload\n", nginxConf)
		default:
			fmt.Printf("  would rewrite %s with the current ranges, run nginx -t, reload\n", nginxConf)
		}
		if others := otherRealIPFiles(); len(others) > 0 {
			fmt.Printf("  NOTE: other files set real_ip_header: %s. If one of them is in the same place (http), nginx will refuse ours and install will stop without a change\n", strings.Join(others, " "))
		}
	}

	fmt.Println("fail2ban:")
	switch {
	case !hasFail2ban():
		fmt.Println("  not running: nothing would be done for it")
	case cfg.Fail2ban == "no":
		fmt.Println("  switched off in the settings: nothing would be done for it")
	default:
		jails := f2bJails()
		miss := f2bMissing(ranges)
		fmt.Printf("  %d jails: %s\n", len(jails), strings.Join(jails, " "))
		if len(jails) > 0 {
			fmt.Printf("  trusted now: %s\n", orNone(f2bIgnored(jails[0])))
		}
		how := "through " + f2bFile
		if platform() == "plesk" {
			how = "through Plesk's trusted addresses (plesk bin ip_ban --add-trusted, one call per range)"
		}
		if len(miss) == 0 {
			fmt.Println("  every jail already ignores every range: no change")
		} else {
			fmt.Printf("  would make the %d ranges trusted %s\n", len(ranges), how)
		}
		if inside, _ := countInside(f2bBanned(), ranges); inside > 0 {
			fmt.Printf("  PROBLEM: %d Cloudflare addresses are banned right now\n", inside)
		}
	}

	fmt.Println("upkeep (as the settings stand; install asks about each):")
	if cfg.Cron {
		fmt.Printf("  would write %s (%s refresh) and %s\n", cronFile, cfg.Schedule, logrotateFile)
	} else {
		fmt.Println("  no cron")
	}
	if cfg.Email != "" {
		fmt.Printf("  mail to %s\n", cfg.Email)
	} else {
		fmt.Println("  no mail")
	}
	if self := selfPath(); self != binPath {
		fmt.Printf("  would copy this program to %s\n", binPath)
	}
	fmt.Println("\nNothing was changed. To do it: cf-origin install")
}

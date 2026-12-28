package guide

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/bans"
	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/cfranges"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/fail2ban"
	"github.com/sonole/cf-origin/internal/lock"
	"github.com/sonole/cf-origin/internal/practices"
	"github.com/sonole/cf-origin/internal/status"
	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/vhosts"
	"github.com/sonole/cf-origin/internal/web"
)

// presented returns issuer and expiry of the certificate this server presents for a name, or "" when none.
func presented(domain string) (issuer string, notAfter time.Time) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(sys.FirstPublicAddress(), "443"),
		&tls.Config{ServerName: domain, InsecureSkipVerify: true})
	if err != nil {
		return "", time.Time{}
	}
	defer conn.Close()
	if c := conn.ConnectionState().PeerCertificates; len(c) > 0 {
		return c[0].Issuer.String(), c[0].NotAfter
	}
	return "", time.Time{}
}

// mailHosts lists the names the domain's mail goes to. They must stay off the proxy: Cloudflare does not pass mail.
func mailHosts(domain string) []string {
	mx, _ := net.LookupMX(domain)
	var out []string
	for _, m := range mx {
		out = append(out, strings.TrimSuffix(m.Host, "."))
	}
	return out
}

// Command walks through putting the sites of this server behind Cloudflare: what is done, what is next, and
// where to click. It looks at the server and at DNS; it changes nothing.
func Command() {
	sys.NeedRoot()
	sys.Banner()
	ranges := sys.ReadLines(sys.StateDir + "/ranges")
	prepared := sys.Exists(sys.EtcDir+"/config") && len(ranges) > 0 && (!web.Present() || sys.Exists(sys.NginxConf))
	if prepared && config.Load().UseFail2ban() && fail2ban.Running() && len(fail2ban.Missing(ranges)) > 0 {
		prepared = false
	}
	sites := vhosts.Sites()
	next := ""
	mark := func(done bool, step string) string {
		switch {
		case done:
			return "[done]"
		case next == "":
			next = step
			return "[NEXT]"
		}
		return "[later]"
	}

	fmt.Println("Putting the sites of this server behind Cloudflare, step by step.")
	fmt.Println("This looks at the server and at DNS and changes nothing. Run it again after each step.")

	fmt.Printf("\n%s 1. Prepare this server\n", mark(prepared, "1"))
	if prepared {
		fmt.Println("       " + web.Name() + " takes the visitor's address from Cloudflare, fail2ban cannot ban Cloudflare.")
	} else {
		fmt.Println("       Run:  cf-origin install")
		fmt.Println("       It is safe while no site is proxied, and must be done BEFORE the proxy is switched on:")
		fmt.Println("       otherwise fail2ban may ban Cloudflare's addresses, which is the site for everybody.")
	}
	if len(ranges) == 0 {
		ranges, _ = cfranges.Fetch()
	}

	if len(sites) == 0 {
		fmt.Println("\nNo sites were found on this server (Plesk's list, or the names the web server serves), so the next steps are general:")
		sites = []string{"example.com"}
	}
	var on, off []string
	for _, d := range sites {
		if ok, _ := vhosts.IsProxied(d, ranges); ok {
			on = append(on, d)
		} else {
			off = append(off, d)
		}
	}

	// The SSL mode cannot be seen from the server, so this step is never called done: with the proxy on it is
	// a thing to confirm.
	m2, mode := "[check]", ""
	if token := cfapi.Token(); token != "" && len(sites) > 0 {
		// Connected: ask Cloudflare. Every zone must be strict for the step to be done.
		all := true
		if zones, _, _, err := cfapi.ServerZones(token); err == nil && len(zones) > 0 {
			for _, z := range zones {
				now, good, err := practices.Read(token, z, practices.All[0])
				if err != nil {
					all, mode = false, ""
					break
				}
				all = all && good
				mode += fmt.Sprintf("       %-30s SSL mode: %s\n", z.Name, now)
			}
			if mode != "" {
				m2 = mark(all, "2")
			}
		}
	} else if len(off) > 0 {
		m2 = mark(false, "2")
	}
	fmt.Printf("\n%s 2. In Cloudflare, set the SSL mode to \"Full (strict)\"\n", m2)
	fmt.Println("       https://dash.cloudflare.com > the domain > SSL/TLS > Overview > Configure > Full (strict).")
	fmt.Println("       It has no effect while the records are \"DNS only\", and it works with the certificate the")
	fmt.Println("       server has now. With \"Flexible\" Cloudflare would talk to the server without encryption.")
	if mode != "" {
		fmt.Print(mode)
		fmt.Println("       Read through the API. To set it from here: cf-origin cloudflare apply")
	} else if len(off) > 0 {
		fmt.Println("       This cannot be seen from the server: confirm it in Cloudflare yourself before step 3,")
		fmt.Println("       or let cf-origin read it: cf-origin cloudflare connect")
	} else {
		fmt.Println("       This cannot be seen from the server. The sites are proxied, so look once in Cloudflare that")
		fmt.Println("       the mode is \"Full (strict)\" and not \"Full\": both work, only the strict one checks the certificate.")
	}

	fmt.Printf("\n%s 3. Switch the proxy on\n", mark(len(off) == 0, "3"))
	for _, d := range on {
		fmt.Printf("       %-30s behind Cloudflare\n", d)
	}
	for _, d := range off {
		_, addrs := vhosts.IsProxied(d, ranges)
		fmt.Printf("       %-30s NOT proxied yet (resolves to %s)\n", d, sys.OrNothing(addrs))
	}
	if len(off) > 0 {
		fmt.Println("       Cloudflare > the domain > DNS > Records > \"Edit\" on the record of the name (and of \"www\")")
		fmt.Println("       > switch \"Proxy status\" on (orange cloud) > Save.")
		for _, d := range off {
			if mx := mailHosts(d); len(mx) > 0 {
				fmt.Printf("       Keep \"DNS only\" for mail: %s (mail of %s). Cloudflare does not pass mail.\n", strings.Join(mx, ", "), d)
			}
		}
		fmt.Println("       If a site does not open afterwards, switch the proxy off again: it is back within minutes.")
	}

	// Done only when the logs of today really hold requests and none of them carries a Cloudflare address.
	seen, fromCF := 0, 0
	for _, kind := range []string{"nginx", "apache"} {
		for _, f := range status.AccessLogs(kind) {
			in, total := cfranges.CountInside(status.FirstFields(sys.TailLines(f, 2000)), ranges)
			seen, fromCF = seen+total, fromCF+in
		}
	}
	fmt.Printf("\n%s 4. Check that the server sees the visitors, not Cloudflare\n", mark(len(on) > 0 && len(off) == 0 && prepared && seen > 0 && fromCF == 0, "4"))
	if len(on) > 0 {
		fmt.Printf("       Today's logs: %d requests looked at, %d of them logged with a Cloudflare address.\n", seen, fromCF)
	}
	fmt.Println("       Run:  cf-origin status")
	fmt.Println("       The lines under \"what the logs show\" must say that no request is logged with a Cloudflare")
	fmt.Println("       address, and the result must be \"RESULT: ok\". Open the site in a browser first, so that")
	fmt.Println("       there are requests to look at.")

	allOrigin := len(on) > 0
	var lines []string
	for _, d := range on {
		issuer, end := presented(d)
		switch {
		case issuer == "":
			lines = append(lines, fmt.Sprintf("       %-30s no certificate answered on port 443", d))
			allOrigin = false
		case strings.Contains(strings.ToLower(issuer), "cloudflare"):
			lines = append(lines, fmt.Sprintf("       %-30s origin certificate, valid until %s", d, end.Format("2006-01-02")))
		default:
			lines = append(lines, fmt.Sprintf("       %-30s still a public certificate, valid until %s; it keeps working until then", d, end.Format("2006-01-02")))
			allOrigin = false
		}
	}
	fmt.Printf("\n%s 5. Install a Cloudflare origin certificate (15 years, no renewals)\n", mark(allOrigin, "5"))
	for _, l := range lines {
		fmt.Println(l)
	}
	if !allOrigin {
		if cfapi.Connected() {
			fmt.Println("       Run:  cf-origin cert install --api   (Cloudflare issues it, nothing to paste, renewed by cron)")
			fmt.Println("       or, by hand:")
		}
		fmt.Println("       Run:  cf-origin cert install        (on a terminal; over ssh use `ssh -t`)")
		fmt.Println("       It lists the sites and asks which get the certificate, tells where to create it in")
		fmt.Println("       Cloudflare (SSL/TLS > Origin Server > Create Certificate), and then waits twice:")
		fmt.Println("         - copy the box \"Private Key\" in Cloudflare, paste it into the terminal (it is not shown)")
		fmt.Println("         - copy the box \"Origin Certificate\", paste it")
		fmt.Println("       It goes on by itself after each END line, checks both parts and installs them.")
		fmt.Println("       Only for sites of step 3 that are proxied: browsers do not trust an origin certificate.")
	}

	fmt.Printf("\n%s 6. Let only Cloudflare use HTTPS on this server\n", mark(lock.IsOn(), "6"))
	if lock.IsOn() {
		if per := lock.PerSite(); len(per) > 0 {
			fmt.Printf("       Locked for %s: there nginx demands Cloudflare's certificate. The other sites are open.\n", strings.Join(per, ", "))
		} else {
			fmt.Println("       Locked: " + web.Name() + " demands Cloudflare's certificate (Authenticated Origin Pulls).")
		}
	} else {
		fmt.Println("       Until then anybody who knows the server's address can go around Cloudflare.")
		fmt.Println("       Run:  cf-origin lock")
		fmt.Println("       It checks that every site is proxied, has \"Authenticated Origin Pulls\" switched on at")
		fmt.Println("       Cloudflare (itself with a token, or it tells you where), and takes itself off again if")
		fmt.Println("       visitors are turned away. Take it off any time with: cf-origin unlock")
		fmt.Println("       With sites on this server that stay off the proxy: cf-origin lock --site NAME[,NAME...]")
	}

	cfgNow := config.Load()
	if fail2ban.Running() {
		fmt.Printf("\n%s 7. Make fail2ban's bans count for web visitors\n", mark(cfgNow.Bans, "7"))
		if cfgNow.Bans {
			fmt.Printf("       On: %s answers 403 to the %d addresses fail2ban has banned now.\n", web.Name(), len(bans.InFile()))
		} else {
			fmt.Println("       Behind the proxy the firewall sees Cloudflare, not the visitor, so a ban does not stop")
			fmt.Println("       a web request. Run:  cf-origin bans on")
			fmt.Println("       " + web.Name() + " then turns the banned addresses away itself and follows fail2ban within a minute.")
		}
	}

	fmt.Println()
	if next == "" {
		fmt.Println("Every step is done.")
	} else {
		fmt.Println("Next: step " + next + ".")
	}
}

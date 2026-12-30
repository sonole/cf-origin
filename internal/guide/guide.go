package guide

import (
	"crypto/tls"
	"fmt"
	"net"
	"regexp"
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
		if h := strings.TrimSuffix(m.Host, "."); h != "" { // "." is a domain that takes no mail
			out = append(out, h)
		}
	}
	return out
}

var tick, arrow, dot = "✓", "▶", "·"

var (
	runCmd   = regexp.MustCompile(`(cf-origin [a-z]+(?: [a-z-]+| --[a-z-]+| NAME\[,NAME\.\.\.\])*)`)
	siteLine = regexp.MustCompile(`^(\S+)(\s{2,})(.*)$`)
)

// paintLine colours one line under a step: the commands to run, and the site a line is about.
func paintLine(state, text string) string {
	if state == "[done]" || state == "[later]" {
		return sys.Dim(text)
	}
	if m := siteLine.FindStringSubmatch(text); m != nil && strings.Contains(m[1], ".") {
		rest := m[3]
		if strings.HasPrefix(rest, "NOT ") || strings.HasPrefix(rest, "no certificate") {
			rest = sys.Yellow(rest)
		}
		return sys.Cyan(m[1]) + m[2] + rest
	}
	return runCmd.ReplaceAllStringFunc(text, sys.Bold)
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
	nameW := 0 // the names stand in a column as wide as the longest of them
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
	// state is the mark of the step whose lines are being printed: on a terminal the steps that are done or
	// not yet due step back, and the next one stands out.
	state := ""
	step := func(m, title string) {
		state = m
		if !sys.Styled() {
			fmt.Printf("\n%s %s\n", m, title)
			return
		}
		fmt.Println()
		switch m {
		case "[done]":
			fmt.Println("  " + sys.Green(tick+" done") + "   " + sys.Dim(title))
		case "[NEXT]":
			fmt.Println("  " + sys.Orange(sys.Bold(arrow+" NEXT")) + "   " + sys.Bold(title))
		case "[check]":
			fmt.Println("  " + sys.Yellow("? check") + "  " + sys.Bold(title))
		default:
			fmt.Println("  " + sys.Dim(dot+" later  "+title))
		}
	}
	// help is a line that says how to do the step: left out once the step is done
	var line func(string)
	help := func(text string) {
		if state != "[done]" {
			line(text)
		}
	}
	line = func(text string) {
		if !sys.Styled() {
			fmt.Println("       " + text)
			return
		}
		fmt.Println("           " + paintLine(state, text))
	}

	fmt.Println(sys.Bold("Putting the sites of this server behind Cloudflare, step by step."))
	fmt.Println(sys.Dim("This looks at the server and at DNS and changes nothing. Run it again after each step."))

	step(mark(prepared, "1"), "1. Prepare this server")
	if prepared {
		line("" + web.Name() + " takes the visitor's address from Cloudflare, fail2ban cannot ban Cloudflare.")
	} else {
		line("Run:  cf-origin install")
		line("It is safe while no site is proxied, and must be done BEFORE the proxy is switched on:")
		line("otherwise fail2ban may ban Cloudflare's addresses, which is the site for everybody.")
	}
	if len(ranges) == 0 {
		ranges, _ = cfranges.Fetch()
	}

	if len(sites) == 0 {
		fmt.Println("\nNo sites were found on this server (Plesk's list, or the names the web server serves), so the next steps are general:")
		sites = []string{"example.com"}
	}
	for _, d := range sites {
		if len(d)+1 > nameW {
			nameW = len(d) + 1
		}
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
				mode += fmt.Sprintf("%-*s SSL mode: %s\n", nameW, z.Name, now)
			}
			if mode != "" {
				m2 = mark(all, "2")
			}
		}
	} else if len(off) > 0 {
		m2 = mark(false, "2")
	}
	step(m2, "2. In Cloudflare, set the SSL mode to \"Full (strict)\"")
	help("https://dash.cloudflare.com > the domain > SSL/TLS > Overview > Configure > Full (strict).")
	help("It has no effect while the records are \"DNS only\", and it works with the certificate the")
	help("server has now. With \"Flexible\" Cloudflare would talk to the server without encryption.")
	if mode != "" {
		for _, l := range strings.Split(strings.TrimSpace(mode), "\n") {
			line(l)
		}
		help("Read through the API. To set it from here: cf-origin cloudflare apply")
	} else if len(off) > 0 {
		line("This cannot be seen from the server: confirm it in Cloudflare yourself before step 3,")
		line("or let cf-origin read it: cf-origin cloudflare connect")
	} else {
		line("This cannot be seen from the server. The sites are proxied, so look once in Cloudflare that")
		line("the mode is \"Full (strict)\" and not \"Full\": both work, only the strict one checks the certificate.")
	}

	step(mark(len(off) == 0, "3"), "3. Switch the proxy on")
	for _, d := range on {
		line(fmt.Sprintf("%-*s behind Cloudflare", nameW, d))
	}
	for _, d := range off {
		_, addrs := vhosts.IsProxied(d, ranges)
		line(fmt.Sprintf("%-*s NOT proxied yet (resolves to %s)", nameW, d, sys.OrNothing(addrs)))
	}
	if len(off) > 0 {
		line("Cloudflare > the domain > DNS > Records > \"Edit\" on the record of the name (and of \"www\")")
		line("> switch \"Proxy status\" on (orange cloud) > Save.")
		for _, d := range off {
			if mx := mailHosts(d); len(mx) > 0 {
				line(fmt.Sprintf("Keep \"DNS only\" for mail: %s (mail of %s). Cloudflare does not pass mail.", strings.Join(mx, ", "), d))
			}
		}
		line("If a site does not open afterwards, switch the proxy off again: it is back within minutes.")
	}

	// Done only when the logs of today really hold requests and none of them carries a Cloudflare address.
	seen, fromCF := 0, 0
	for _, kind := range []string{"nginx", "apache"} {
		for _, f := range status.AccessLogs(kind) {
			in, total := cfranges.CountInside(status.FirstFields(sys.TailLines(f, 2000)), ranges)
			seen, fromCF = seen+total, fromCF+in
		}
	}
	step(mark(len(on) > 0 && len(off) == 0 && prepared && seen > 0 && fromCF == 0, "4"), "4. Check that the server sees the visitors, not Cloudflare")
	if len(on) > 0 {
		line(fmt.Sprintf("Today's logs: %d requests looked at, %d of them logged with a Cloudflare address.", seen, fromCF))
	}
	help("Run:  cf-origin status")
	help("The lines under \"what the logs show\" must say that no request is logged with a Cloudflare")
	help("address, and the result must be \"RESULT: ok\". Open the site in a browser first, so that")
	help("there are requests to look at.")

	allOrigin := len(on) > 0
	var lines []string
	for _, d := range on {
		issuer, end := presented(d)
		switch {
		case issuer == "":
			lines = append(lines, fmt.Sprintf("%-*s no certificate answered on port 443", nameW, d))
			allOrigin = false
		case strings.Contains(strings.ToLower(issuer), "cloudflare"):
			lines = append(lines, fmt.Sprintf("%-*s origin certificate, valid until %s", nameW, d, end.Format("2006-01-02")))
		default:
			lines = append(lines, fmt.Sprintf("%-*s still a public certificate, valid until %s; it keeps working until then", nameW, d, end.Format("2006-01-02")))
			allOrigin = false
		}
	}
	step(mark(allOrigin, "5"), "5. Install a Cloudflare origin certificate (15 years, no renewals)")
	for _, l := range lines {
		line(l)
	}
	if !allOrigin {
		if cfapi.Connected() {
			line("Run:  cf-origin cert install --api   (Cloudflare issues it, nothing to paste, renewed by cron)")
			line("or, by hand:")
		}
		line("Run:  cf-origin cert install        (on a terminal; over ssh use `ssh -t`)")
		line("It lists the sites and asks which get the certificate, tells where to create it in")
		line("Cloudflare (SSL/TLS > Origin Server > Create Certificate), and then waits twice:")
		line("  - copy the box \"Private Key\" in Cloudflare, paste it into the terminal (it is not shown)")
		line("  - copy the box \"Origin Certificate\", paste it")
		line("It goes on by itself after each END line, checks both parts and installs them.")
		line("Only for sites of step 3 that are proxied: browsers do not trust an origin certificate.")
	}

	step(mark(lock.IsOn(), "6"), "6. Let only Cloudflare use HTTPS on this server")
	if lock.IsOn() {
		if per := lock.PerSite(); len(per) > 0 {
			line(fmt.Sprintf("Locked for %s: there nginx demands Cloudflare's certificate. The other sites are open.", strings.Join(per, ", ")))
		} else {
			line("Locked: " + web.Name() + " demands Cloudflare's certificate (Authenticated Origin Pulls).")
		}
	} else {
		line("Until then anybody who knows the server's address can go around Cloudflare.")
		line("Run:  cf-origin lock")
		line("It checks that every site is proxied, has \"Authenticated Origin Pulls\" switched on at")
		line("Cloudflare (itself with a token, or it tells you where), and takes itself off again if")
		line("visitors are turned away. Take it off any time with: cf-origin unlock")
		line("With sites on this server that stay off the proxy: cf-origin lock --site NAME[,NAME...]")
	}

	cfgNow := config.Load()
	if fail2ban.Running() {
		step(mark(cfgNow.Bans, "7"), "7. Make fail2ban's bans count for web visitors")
		if cfgNow.Bans {
			line(fmt.Sprintf("On: %s answers 403 to the %d addresses fail2ban has banned now.", web.Name(), len(bans.InFile())))
		} else {
			line("Behind the proxy the firewall sees Cloudflare, not the visitor, so a ban does not stop")
			line("a web request. Run:  cf-origin bans on")
			line("" + web.Name() + " then turns the banned addresses away itself and follows fail2ban within a minute.")
		}
	}

	fmt.Println()
	if next == "" {
		fmt.Println(sys.Green(sys.Bold("Every step is done.")))
	} else {
		fmt.Println(sys.Orange(sys.Bold("Next: step " + next + ".")))
	}
}

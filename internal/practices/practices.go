package practices

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/lock"
	"github.com/sonole/cf-origin/internal/report"
	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/vhosts"
)

type dnssec struct {
	Status string `json:"status"`
	DS     string `json:"ds"`
}

// practice is one setting of a zone that cf-origin has an opinion about.
type practice struct {
	id    string
	title string
	want  string // shown as the recommended value
	where string // the way to it in the dashboard
	why   string
	care  string // not empty: only applied when asked for by name, and this is said first
}

var All = []practice{
	{"ssl", "SSL mode", "Full (strict)", "SSL/TLS > Overview > Configure",
		"Cloudflare then talks to this server encrypted and checks its certificate. \"Flexible\" sends visitors' data to the server unencrypted.", ""},
	{"always_use_https", "Always Use HTTPS", "on", "SSL/TLS > Edge Certificates > Always Use HTTPS",
		"Requests over plain HTTP are sent on to HTTPS at Cloudflare.", ""},
	{"min_tls_version", "Minimum TLS version", "1.2 or higher", "SSL/TLS > Edge Certificates > Minimum TLS Version",
		"TLS 1.0 and 1.1 are broken and no current browser needs them.", ""},
	{"tls_1_3", "TLS 1.3", "on", "SSL/TLS > Edge Certificates > TLS 1.3",
		"The current version of TLS: faster and safer for visitors whose browsers have it.", ""},
	{"automatic_https_rewrites", "Automatic HTTPS Rewrites", "on", "SSL/TLS > Edge Certificates > Automatic HTTPS Rewrites",
		"Links to http:// inside pages are rewritten where HTTPS is known to work, which avoids mixed-content warnings.", ""},
	{"dnssec", "DNSSEC", "active", "DNS > Settings > DNSSEC > Enable DNSSEC",
		"Answers of the zone are signed, so they cannot be forged on the way. Cloudflare gives a DS record that has to be entered at the registrar of the domain.",
		"After it is switched on, the DS record must be entered at the registrar; until then nothing changes for visitors. Never remove the zone from Cloudflare or change nameservers while a DS record is at the registrar."},
	{"hsts", "HSTS (Strict Transport Security)", "on, once every name of the domain works over HTTPS", "SSL/TLS > Edge Certificates > HTTP Strict Transport Security (HSTS)",
		"Browsers then refuse plain HTTP for the domain by themselves.",
		"Browsers remember it for months: if HTTPS stops working for the domain, visitors cannot get in until it works again. cf-origin sets six months, without subdomains and without preload."},
}

// Read returns the current value in words, and whether it is as recommended.
func Read(token string, z *cfapi.Zone, p practice) (now string, good bool, err error) {
	switch p.id {
	case "dnssec":
		var d dnssec
		if err := cfapi.Call(token, "GET", "/zones/"+z.ID+"/dnssec", nil, &d); err != nil {
			return "", false, err
		}
		return d.Status, d.Status == "active", nil
	case "hsts":
		raw, err := cfapi.GetSetting(token, z.ID, "security_header")
		if err != nil {
			return "", false, err
		}
		var v struct {
			STS struct {
				Enabled bool `json:"enabled"`
				MaxAge  int  `json:"max_age"`
			} `json:"strict_transport_security"`
		}
		json.Unmarshal(raw, &v)
		if v.STS.Enabled {
			return fmt.Sprintf("on (max-age %d)", v.STS.MaxAge), true, nil
		}
		return "off", false, nil
	}
	raw, err := cfapi.GetSetting(token, z.ID, p.id)
	if err != nil {
		return "", false, err
	}
	var v string
	json.Unmarshal(raw, &v)
	switch p.id {
	case "ssl":
		names := map[string]string{"off": "Off", "flexible": "Flexible", "full": "Full", "strict": "Full (strict)"}
		if n, ok := names[v]; ok {
			return n, v == "strict", nil
		}
		return v, false, nil
	case "min_tls_version":
		f, _ := strconv.ParseFloat(v, 64)
		return v, f >= 1.2, nil
	case "tls_1_3":
		return v, v == "on" || v == "zrt", nil
	}
	return v, v == "on", nil
}

// originCertProblem says why Cloudflare in "Full (strict)" would refuse this server for the name; "" when it would not.
func originCertProblem(host string) string {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp", net.JoinHostPort(sys.FirstPublicAddress(), "443"),
		&tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err != nil {
		return "this server does not answer with TLS on port 443 for " + host
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "this server presents no certificate for " + host
	}
	leaf := certs[0]
	if time.Now().After(leaf.NotAfter) {
		return "the certificate this server presents for " + host + " has expired"
	}
	if leaf.VerifyHostname(host) != nil {
		return "the certificate this server presents does not name " + host
	}
	if strings.Contains(strings.ToLower(leaf.Issuer.String()), "cloudflare origin") {
		return ""
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter}); err != nil {
		return "the certificate this server presents for " + host + " is neither a Cloudflare origin certificate nor publicly trusted"
	}
	return ""
}

func applyPractice(token string, z *cfapi.Zone, p practice, sites []string) (string, error) {
	switch p.id {
	case "ssl":
		for _, d := range sites {
			if ok, _ := vhosts.IsProxied(d, sys.ReadLines(sys.StateDir+"/ranges")); !ok {
				continue // not proxied: the mode does not touch it
			}
			if why := originCertProblem(d); why != "" {
				return "", fmt.Errorf("not switched to Full (strict): %s, and Cloudflare would answer visitors with error 526. Install a certificate first (cf-origin cert install)", why)
			}
		}
		return "Full (strict)", cfapi.SetSetting(token, z.ID, "ssl", "strict")
	case "min_tls_version":
		return "1.2", cfapi.SetSetting(token, z.ID, p.id, "1.2")
	case "dnssec":
		var d dnssec
		if err := cfapi.Call(token, "PATCH", "/zones/"+z.ID+"/dnssec", map[string]any{"status": "active"}, &d); err != nil {
			return "", err
		}
		return d.Status, nil
	case "hsts":
		v := map[string]any{"strict_transport_security": map[string]any{
			"enabled": true, "max_age": 15552000, "include_subdomains": false, "preload": false, "nosniff": true}}
		return "on (six months, without subdomains, no preload)", cfapi.SetSetting(token, z.ID, "security_header", v)
	}
	return "on", cfapi.SetSetting(token, z.ID, p.id, "on")
}

func showDS(token string, z *cfapi.Zone) {
	var d dnssec
	if cfapi.Call(token, "GET", "/zones/"+z.ID+"/dnssec", nil, &d) != nil || d.DS == "" {
		return
	}
	if d.Status == "active" {
		return
	}
	sys.Hint(8, "%s", "Enter this DS record at the registrar of "+z.Name+" (DNSSEC is only complete then):")
	sys.Hint(8, "%s", "  "+d.DS)
}

var traceURL = sys.Env("CF_ORIGIN_TRACE_URL", "https://api.cloudflare.com/cdn-cgi/trace")

// outboundAddress asks Cloudflare which address it sees this server coming from, over IPv4 or IPv6
// ("tcp4" or "tcp6"). Empty when this server has no way out over that protocol.
func outboundAddress(network string) string {
	d := &net.Dialer{Timeout: 5 * time.Second}
	client := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return d.DialContext(ctx, network, addr) },
	}}
	resp, err := client.Get(traceURL)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ip="); ok && net.ParseIP(v) != nil {
			return v
		}
	}
	return ""
}

// tokenName suggests a name that tells, in Cloudflare's list of tokens, which program on which server uses it.
func tokenName(sites []string) string {
	what := sys.Hostname()
	if len(sites) == 1 {
		what = sites[0]
	}
	return "cf-origin-" + strings.ReplaceAll(what, ".", "-")
}

// tokenHelp is written to follow Cloudflare's "Create token" form from top to bottom.
func tokenHelp() string {
	sites := vhosts.Sites()
	zones := "the domain of each site of this server"
	if len(sites) > 0 {
		zones = strings.Join(sites, ", ") + "  (the domain each of them belongs to)"
	}
	v4, v6 := outboundAddress("tcp4"), outboundAddress("tcp6")
	var addrs string
	switch {
	case v4 != "" && v6 != "":
		addrs = fmt.Sprintf(`       This server reaches Cloudflare over IPv4 and over IPv6, so enter BOTH (with only one of them,
       Cloudflare refuses the token whenever the other is used):
           %s
           %s`, v4, v6)
	case v4 != "":
		addrs = "       This server reaches Cloudflare over IPv4 only (it was tried over IPv6 too), so enter:\n           " + v4
	case v6 != "":
		addrs = "       This server reaches Cloudflare over IPv6 only, so enter:\n           " + v6
	default:
		addrs = "       cf-origin could not find out which address Cloudflare sees this server under. Enter the server's\n" +
			"       public address (probably " + sys.FirstPublicAddress() + "), and its IPv6 address if it has one."
	}
	return fmt.Sprintf(`Create the token in Cloudflare. Open https://dash.cloudflare.com/profile/api-tokens, press "Create Token"
and choose "Custom token". The form, from top to bottom:

  1. Token name:  %s
       Any name works. This one tells you later, in the list of tokens, what uses it and where.

  2. Policies: set the first row to   Include  |  Specific zone  |  the domain
       For: %s
       One row per domain ("Add more"). Not "All zones": the token should reach nothing else.

  3. Permissions: tick these four and nothing else. The search box finds them by name.
       under "DNS & Zones":
           Zone                    Read    to find the zone of each site
           Zone Settings           Edit    SSL mode, minimum TLS version, Always Use HTTPS
           DNS                     Read    to read whether DNSSEC is on
       under "Cache & Performance":
           SSL and Certificates    Edit    to issue and renew origin certificates
       "DNS: Edit" is only needed if cf-origin itself should switch DNSSEC on, and it would also allow
       changing every DNS record of the zone. Recommended: Read, and switch DNSSEC on in the dashboard.
       For a token that may only look and never change anything, tick Read everywhere.
       One more, only if Cloudflare itself should block the addresses fail2ban bans
       (cf-origin bans cloudflare on):
           Firewall Services       Edit    (type "Firewall" into the search box)
       It can be added to the token later as well, without making a new one.

  4. Token expiration:  No expiration
       cf-origin uses the token from cron for years (it renews certificates), and a token that runs out
       stops that silently at Cloudflare's side. What limits the token instead is step 5 and the single
       zone. If your rules demand an end date, take "1 year": "cf-origin status" warns 30 days before.

  5. Client IP address filtering:  Allow  |  the address of this server
%s
       The token then works from this server only; copied elsewhere it is useless.

  6. Press "Continue to summary", check it, press "Create Token", and copy the token.
       Cloudflare shows it only this once. It is not needed anywhere else: do not save it.
`, tokenName(sites), zones, addrs)
}

func Command(args []string) {
	sys.NeedRoot()
	sub := "check"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "connect":
		cfConnect(args)
	case "disconnect":
		if !sys.Exists(cfapi.TokenFile) {
			fmt.Println("no token is stored here")
			return
		}
		if config.Load().BansCF {
			sys.Die("blocking at Cloudflare is still on, and without the token its rules would stay there for good. First: cf-origin bans cloudflare off")
		}
		if lock.ZoneCertOn() {
			sys.Die("the lock uses a certificate of its own at Cloudflare, which needs the token to be renewed and removed. First: cf-origin unlock")
		}
		os.Remove(cfapi.TokenFile)
		sys.Logf("cloudflare: token removed from this server")
		fmt.Println("The token is removed from this server. It is still valid at Cloudflare: delete it there too")
		fmt.Println("(https://dash.cloudflare.com/profile/api-tokens).")
	case "check", "status":
		var only []string
		if len(args) == 2 && args[0] == "--domain" {
			only = config.List(args[1])
		} else if len(args) > 0 {
			sys.Die("usage: cf-origin cloudflare check [--domain NAME[,NAME...]]")
		}
		if !cfCheck(false, only, nil) {
			os.Exit(1)
		}
	case "apply":
		cfApply(args)
	default:
		sys.Die("usage: cf-origin cloudflare connect [--token-file FILE] | check [--domain NAME[,NAME...]] | apply [--domain NAME[,NAME...]] [--yes] [--dnssec] [--hsts] | disconnect")
	}
}

func cfConnect(args []string) {
	token := ""
	if len(args) == 2 && args[0] == "--token-file" {
		b, err := os.ReadFile(args[1])
		if err != nil {
			sys.Die("cannot read %s", args[1])
		}
		token = strings.TrimSpace(string(b))
	} else if len(args) > 0 {
		sys.Die("usage: cf-origin cloudflare connect [--token-file FILE]")
	} else {
		tty, err := os.Open("/dev/tty")
		if err != nil || !sys.IsTerminal(os.Stdout) {
			sys.Die("no terminal to paste on. Use `ssh -t`, or: cf-origin cloudflare connect --token-file FILE")
		}
		defer tty.Close()
		sys.Banner()
		fmt.Println("This connects cf-origin to your Cloudflare account, for the steps that can be done for you:")
		fmt.Println("checking and setting the SSL mode and other settings, and issuing origin certificates.")
		fmt.Println("It is optional; everything else works without it.")
		fmt.Println()
		fmt.Print(tokenHelp())
		fmt.Print("\nPaste the token here (it is not shown) and press Enter: ")
		sys.TTYEcho(tty, false)
		line, _ := bufio.NewReader(tty).ReadString('\n')
		sys.TTYEcho(tty, true)
		fmt.Println()
		token = strings.TrimSpace(line)
	}
	if token == "" || strings.ContainsAny(token, " \t\n") {
		sys.Die("that is not a token")
	}
	var v struct {
		Status string `json:"status"`
	}
	if err := cfapi.Call(token, "GET", "/user/tokens/verify", nil, &v); err != nil {
		fmt.Fprintln(os.Stderr, "If the token is right, the address filter may be the reason: Cloudflare sees this server as "+
			sys.OrNothing(sys.NonEmpty(outboundAddress("tcp4"), outboundAddress("tcp6")))+", and each of them must be in the token's filter.")
		sys.Die("the token was not accepted, nothing is stored. %v", err)
	}
	if v.Status != "active" {
		sys.Die("Cloudflare says the token is %s, nothing is stored", v.Status)
	}
	sys.Mark("ok", "Cloudflare accepts the token")
	zones, sites, missing, err := cfapi.ServerZones(token)
	if err != nil {
		sys.Die("the token cannot list zones, nothing is stored. %v", err)
	}
	for _, z := range zones {
		sys.Mark("ok", "zone %s (%s) for: %s", z.Name, z.Status, strings.Join(sites[z.ID], ", "))
	}
	for _, d := range missing {
		sys.Mark("warn", "no zone visible to the token for the site %s", d)
	}
	if len(zones) == 0 {
		sys.Die("the token sees no zone of any site of this server, nothing is stored. Add the zones to the token's zone resources")
	}
	os.MkdirAll(sys.EtcDir, 0o755)
	if err := os.WriteFile(cfapi.TokenFile+".new", []byte(token+"\n"), 0o600); err != nil || os.Rename(cfapi.TokenFile+".new", cfapi.TokenFile) != nil {
		sys.Die("could not store the token in %s", cfapi.TokenFile)
	}
	os.Chmod(cfapi.TokenFile, 0o600)
	sys.Logf("cloudflare: token stored (%d zones visible)", len(zones))
	fmt.Printf("Stored in %s, readable by root only. Take it away again with: cf-origin cloudflare disconnect\n", cfapi.TokenFile)
	fmt.Println("Next: cf-origin cloudflare check")
}

// cfCheck prints the settings of each zone against the recommendations. Without a token it explains them.
// With fix set, it calls fix for every setting that is not as recommended.
// only: the domains whose zones are looked at (none named: every zone of the server's sites).
func cfCheck(quietOK bool, only []string, fix func(z *cfapi.Zone, p practice, sites []string, now string, others []string)) bool {
	token := cfapi.Token()
	if token == "" {
		fmt.Println("cf-origin is not connected to Cloudflare, so it cannot look for you. What to look at in the dashboard")
		fmt.Println("(https://dash.cloudflare.com > the domain), and why:")
		for _, p := range All {
			fmt.Printf("\n  %s: %s\n      %s\n      %s\n", p.title, p.want, p.where, p.why)
			if p.care != "" {
				fmt.Println("      Take care: " + p.care)
			}
		}
		fmt.Println("\nTo have cf-origin check and set these for you: cf-origin cloudflare connect")
		return true
	}
	zones, sites, missing, err := cfapi.ServerZones(token)
	if err != nil {
		sys.Mark("fail", "%s", err.Error())
		return false
	}
	r := &report.Report{}
	if len(only) > 0 {
		picked, unknown := cfapi.PickZones(zones, only)
		if len(unknown) > 0 {
			sys.Die("no zone of this server's sites for %s. The zones the token sees here: %s", strings.Join(unknown, ", "), cfapi.ZoneNames(zones))
		}
		zones, missing = picked, nil
	}
	for _, d := range missing {
		r.Warn("no zone visible to the token for the site %s", d)
	}
	for _, z := range zones {
		sys.Title(fmt.Sprintf("zone %s (sites here: %s)", z.Name, strings.Join(sites[z.ID], ", ")))
		others := cfapi.OtherOrigins(token, z)
		if len(others) > 0 {
			r.Info("this zone also sends visitors to other servers: %s. What is set below holds for the whole zone, so for them too", strings.Join(others, ", "))
		}
		for _, p := range All {
			now, good, err := Read(token, z, p)
			switch {
			case err != nil:
				r.Info("%s: could not be read (%v)", p.title, err)
			case good:
				r.Ok("%s: %s", p.title, now)
			default:
				if p.id == "ssl" && (now == "Flexible" || now == "Off") {
					r.Bad("%s: %s (recommended: %s)", p.title, now, p.want)
				} else {
					r.Warn("%s: %s (recommended: %s)", p.title, now, p.want)
				}
				if fix == nil {
					sys.Explain(8, p.why)
					sys.Explain(8, "In the dashboard: "+p.where)
				} else { // about to be asked: everything is said each time
					sys.Hint(8, "%s", p.why)
					sys.Hint(8, "%s", "In the dashboard: "+p.where)
				}
				if p.id == "dnssec" && now == "pending" {
					showDS(token, z)
				}
				if fix != nil {
					fix(z, p, sites[z.ID], now, others)
				}
			}
		}
	}
	if fix == nil && (r.Failed > 0 || r.Warned > 0) {
		fmt.Println()
		sys.Para("To set them from here: cf-origin cloudflare apply   (it asks for each one). Or by hand, at the places named above.")
	}
	return r.Failed == 0
}

func cfApply(args []string) {
	yes, named := false, map[string]bool{}
	var only []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--domain":
			if i+1 >= len(args) {
				sys.Die("--domain takes the domains to set: --domain NAME[,NAME...]")
			}
			i++
			only = config.List(args[i])
		case "--yes":
			yes = true
		case "--dnssec":
			named["dnssec"] = true
		case "--hsts":
			named["hsts"] = true
		default:
			sys.Die("usage: cf-origin cloudflare apply [--domain NAME[,NAME...]] [--yes] [--dnssec] [--hsts]")
		}
	}
	token := cfapi.Token()
	if token == "" {
		sys.Die("not connected to Cloudflare. First: cf-origin cloudflare connect")
	}
	var ask *sys.Asker
	if !yes {
		tty, err := os.Open("/dev/tty")
		if err != nil || !sys.IsTerminal(os.Stdout) {
			sys.Die("no terminal to ask on. Use `ssh -t`, or --yes (which sets everything except DNSSEC and HSTS; name those with --dnssec, --hsts)")
		}
		defer tty.Close()
		ask = &sys.Asker{In: bufio.NewReader(tty)}
	}
	changed, failed := 0, 0
	cfCheck(true, only, func(z *cfapi.Zone, p practice, sites []string, now string, others []string) {
		if p.care != "" {
			sys.Hint(8, "%s", "Take care: "+p.care)
		}
		// Unasked, nothing is set for a zone that also serves other machines: the setting would reach them.
		if ask == nil && len(others) > 0 && len(only) == 0 {
			sys.Hint(8, "left as it is: the zone also serves other servers, and --yes alone does not decide for them. To set it there too: --yes --domain %s", z.Name)
			return
		}
		do := false
		switch {
		case ask != nil:
			do = ask.Yes("        Set it for "+z.Name+"?", p.care == "")
		case p.care == "":
			do = true
		default:
			do = named[p.id]
			if !do {
				sys.Hint(8, "left as it is (--yes does not set this one; name it with --%s)", p.id)
			}
		}
		if !do {
			return
		}
		to, err := applyPractice(token, z, p, sites)
		if err != nil {
			failed++
			sys.Hint(8, "NOT set: %v", err)
			sys.Logf("cloudflare: %s of %s NOT set: %v", p.title, z.Name, err)
			return
		}
		changed++
		sys.Hint(8, "set: %s is now %s (was %s)", p.title, to, now)
		sys.Logf("cloudflare: %s of %s set to %s (was %s)", p.title, z.Name, to, now)
		if p.id == "dnssec" {
			showDS(token, z)
		}
	})
	fmt.Printf("\n%d settings changed, %d could not be set. Look again with: cf-origin cloudflare check\n", changed, failed)
	if failed > 0 {
		os.Exit(1)
	}
}

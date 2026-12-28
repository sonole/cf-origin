package main

// The optional part of cf-origin that talks to Cloudflare's API with a token of the account's owner.
// Nothing here is needed for install, refresh or status: without a token every step is explained instead.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	apiBase   = env("CF_ORIGIN_API", "https://api.cloudflare.com/client/v4")
	tokenFile = etcDir + "/cloudflare-token"
)

func apiToken() string {
	b, _ := os.ReadFile(tokenFile)
	return strings.TrimSpace(string(b))
}

func connected() bool { return apiToken() != "" }

type apiEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

// cfCall makes one call to Cloudflare's API and unpacks the result. The token is never part of an error text.
func cfCall(token, method, path string, body, result any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, apiBase+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "cf-origin/"+version)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare's API could not be reached (%s %s)", method, path)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var env apiEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return fmt.Errorf("Cloudflare's API answered with status %d and no readable body (%s %s)", resp.StatusCode, method, path)
	}
	if !env.Success {
		var msgs []string
		for _, e := range env.Errors {
			msgs = append(msgs, fmt.Sprintf("%s (code %d)", e.Message, e.Code))
		}
		hint := ""
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			hint = ". The token is not valid for this, or lacks the permission"
		}
		if resp.StatusCode == 429 {
			hint = ". Too many calls: Cloudflare allows 1200 in five minutes, try again later"
		}
		return fmt.Errorf("Cloudflare refused %s %s: %s%s", method, path, strings.Join(msgs, "; "), hint)
	}
	if result != nil {
		return json.Unmarshal(env.Result, result)
	}
	return nil
}

type zone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

var zoneCache = map[string]*zone{}

// zoneFor finds the zone a host name belongs to: the name itself, or the nearest parent the token can see.
func zoneFor(token, host string) (*zone, error) {
	labels := strings.Split(strings.ToLower(host), ".")
	for i := 0; i+2 <= len(labels); i++ {
		name := strings.Join(labels[i:], ".")
		if z, seen := zoneCache[name]; seen {
			if z != nil {
				return z, nil
			}
			continue
		}
		var found []zone
		if err := cfCall(token, "GET", "/zones?name="+url.QueryEscape(name), nil, &found); err != nil {
			return nil, err
		}
		if len(found) > 0 {
			zoneCache[name] = &found[0]
			return &found[0], nil
		}
		zoneCache[name] = nil
	}
	return nil, fmt.Errorf("the token sees no zone for %s (is the zone among the token's zone resources?)", host)
}

// serverZones returns the zones of the sites of this server, and the sites no zone was found for.
func serverZones(token string) (zones []*zone, sites map[string][]string, missing []string, err error) {
	sites = map[string][]string{}
	for _, d := range serverSites() {
		z, e := zoneFor(token, d)
		if e != nil {
			if strings.Contains(e.Error(), "sees no zone") {
				missing = append(missing, d)
				continue
			}
			return nil, nil, nil, e
		}
		if len(sites[z.ID]) == 0 {
			zones = append(zones, z)
		}
		sites[z.ID] = append(sites[z.ID], d)
	}
	return zones, sites, missing, nil
}

func getSetting(token, zoneID, id string) (json.RawMessage, error) {
	var res struct {
		Value json.RawMessage `json:"value"`
	}
	err := cfCall(token, "GET", "/zones/"+zoneID+"/settings/"+id, nil, &res)
	return res.Value, err
}

func setSetting(token, zoneID, id string, value any) error {
	return cfCall(token, "PATCH", "/zones/"+zoneID+"/settings/"+id, map[string]any{"value": value}, nil)
}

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

var practices = []practice{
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

// readPractice returns the current value in words, and whether it is as recommended.
func readPractice(token string, z *zone, p practice) (now string, good bool, err error) {
	switch p.id {
	case "dnssec":
		var d dnssec
		if err := cfCall(token, "GET", "/zones/"+z.ID+"/dnssec", nil, &d); err != nil {
			return "", false, err
		}
		return d.Status, d.Status == "active", nil
	case "hsts":
		raw, err := getSetting(token, z.ID, "security_header")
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
	raw, err := getSetting(token, z.ID, p.id)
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
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp", net.JoinHostPort(firstPublicAddress(), "443"),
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

func applyPractice(token string, z *zone, p practice, sites []string) (string, error) {
	switch p.id {
	case "ssl":
		for _, d := range sites {
			if ok, _ := isProxied(d, readLines(stateDir+"/ranges")); !ok {
				continue // not proxied: the mode does not touch it
			}
			if why := originCertProblem(d); why != "" {
				return "", fmt.Errorf("not switched to Full (strict): %s, and Cloudflare would answer visitors with error 526. Install a certificate first (cf-origin cert install)", why)
			}
		}
		return "Full (strict)", setSetting(token, z.ID, "ssl", "strict")
	case "min_tls_version":
		return "1.2", setSetting(token, z.ID, p.id, "1.2")
	case "dnssec":
		var d dnssec
		if err := cfCall(token, "PATCH", "/zones/"+z.ID+"/dnssec", map[string]any{"status": "active"}, &d); err != nil {
			return "", err
		}
		return d.Status, nil
	case "hsts":
		v := map[string]any{"strict_transport_security": map[string]any{
			"enabled": true, "max_age": 15552000, "include_subdomains": false, "preload": false, "nosniff": true}}
		return "on (six months, without subdomains, no preload)", setSetting(token, z.ID, "security_header", v)
	}
	return "on", setSetting(token, z.ID, p.id, "on")
}

func showDS(token string, z *zone) {
	var d dnssec
	if cfCall(token, "GET", "/zones/"+z.ID+"/dnssec", nil, &d) != nil || d.DS == "" {
		return
	}
	if d.Status == "active" {
		return
	}
	fmt.Println("        Enter this DS record at the registrar of " + z.Name + " (DNSSEC is only complete then):")
	fmt.Println("          " + d.DS)
}

var traceURL = env("CF_ORIGIN_TRACE_URL", "https://api.cloudflare.com/cdn-cgi/trace")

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
	what := hostname()
	if len(sites) == 1 {
		what = sites[0]
	}
	return "cf-origin-" + strings.ReplaceAll(what, ".", "-")
}

// tokenHelp is written to follow Cloudflare's "Create token" form from top to bottom.
func tokenHelp() string {
	sites := serverSites()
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
			"       public address (probably " + firstPublicAddress() + "), and its IPv6 address if it has one."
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

func cmdCloudflare(args []string) {
	needRoot()
	sub := "check"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "connect":
		cfConnect(args)
	case "disconnect":
		if !exists(tokenFile) {
			fmt.Println("no token is stored here")
			return
		}
		if loadConfig().BansCF {
			die("blocking at Cloudflare is still on, and without the token its rules would stay there for good. First: cf-origin bans cloudflare off")
		}
		if zoneLocked() {
			die("the lock uses a certificate of its own at Cloudflare, which needs the token to be renewed and removed. First: cf-origin unlock")
		}
		os.Remove(tokenFile)
		logf("cloudflare: token removed from this server")
		fmt.Println("The token is removed from this server. It is still valid at Cloudflare: delete it there too")
		fmt.Println("(https://dash.cloudflare.com/profile/api-tokens).")
	case "check", "status":
		if !cfCheck(false, nil) {
			os.Exit(1)
		}
	case "apply":
		cfApply(args)
	default:
		die("usage: cf-origin cloudflare connect [--token-file FILE] | check | apply [--yes] [--dnssec] [--hsts] | disconnect")
	}
}

func cfConnect(args []string) {
	token := ""
	if len(args) == 2 && args[0] == "--token-file" {
		b, err := os.ReadFile(args[1])
		if err != nil {
			die("cannot read %s", args[1])
		}
		token = strings.TrimSpace(string(b))
	} else if len(args) > 0 {
		die("usage: cf-origin cloudflare connect [--token-file FILE]")
	} else {
		tty, err := os.Open("/dev/tty")
		if err != nil || !isTerminal(os.Stdout) {
			die("no terminal to paste on. Use `ssh -t`, or: cf-origin cloudflare connect --token-file FILE")
		}
		defer tty.Close()
		banner()
		fmt.Println("This connects cf-origin to your Cloudflare account, for the steps that can be done for you:")
		fmt.Println("checking and setting the SSL mode and other settings, and issuing origin certificates.")
		fmt.Println("It is optional; everything else works without it.")
		fmt.Println()
		fmt.Print(tokenHelp())
		fmt.Print("\nPaste the token here (it is not shown) and press Enter: ")
		ttyEcho(tty, false)
		line, _ := bufio.NewReader(tty).ReadString('\n')
		ttyEcho(tty, true)
		fmt.Println()
		token = strings.TrimSpace(line)
	}
	if token == "" || strings.ContainsAny(token, " \t\n") {
		die("that is not a token")
	}
	var v struct {
		Status string `json:"status"`
	}
	if err := cfCall(token, "GET", "/user/tokens/verify", nil, &v); err != nil {
		fmt.Fprintln(os.Stderr, "If the token is right, the address filter may be the reason: Cloudflare sees this server as "+
			orNothing(nonEmpty(outboundAddress("tcp4"), outboundAddress("tcp6")))+", and each of them must be in the token's filter.")
		die("the token was not accepted, nothing is stored. %v", err)
	}
	if v.Status != "active" {
		die("Cloudflare says the token is %s, nothing is stored", v.Status)
	}
	fmt.Println("  ok    Cloudflare accepts the token")
	zones, sites, missing, err := serverZones(token)
	if err != nil {
		die("the token cannot list zones, nothing is stored. %v", err)
	}
	for _, z := range zones {
		fmt.Printf("  ok    zone %s (%s) for: %s\n", z.Name, z.Status, strings.Join(sites[z.ID], ", "))
	}
	for _, d := range missing {
		fmt.Printf("  warn  no zone visible to the token for the site %s\n", d)
	}
	if len(zones) == 0 {
		die("the token sees no zone of any site of this server, nothing is stored. Add the zones to the token's zone resources")
	}
	os.MkdirAll(etcDir, 0o755)
	if err := os.WriteFile(tokenFile+".new", []byte(token+"\n"), 0o600); err != nil || os.Rename(tokenFile+".new", tokenFile) != nil {
		die("could not store the token in %s", tokenFile)
	}
	os.Chmod(tokenFile, 0o600)
	logf("cloudflare: token stored (%d zones visible)", len(zones))
	fmt.Printf("Stored in %s, readable by root only. Take it away again with: cf-origin cloudflare disconnect\n", tokenFile)
	fmt.Println("Next: cf-origin cloudflare check")
}

// cfCheck prints the settings of each zone against the recommendations. Without a token it explains them.
// With fix set, it calls fix for every setting that is not as recommended.
func cfCheck(quietOK bool, fix func(z *zone, p practice, sites []string, now string)) bool {
	token := apiToken()
	if token == "" {
		fmt.Println("cf-origin is not connected to Cloudflare, so it cannot look for you. What to look at in the dashboard")
		fmt.Println("(https://dash.cloudflare.com > the domain), and why:")
		for _, p := range practices {
			fmt.Printf("\n  %s: %s\n      %s\n      %s\n", p.title, p.want, p.where, p.why)
			if p.care != "" {
				fmt.Println("      Take care: " + p.care)
			}
		}
		fmt.Println("\nTo have cf-origin check and set these for you: cf-origin cloudflare connect")
		return true
	}
	zones, sites, missing, err := serverZones(token)
	if err != nil {
		fmt.Println("  FAIL  " + err.Error())
		return false
	}
	r := &report{}
	for _, d := range missing {
		r.warn("no zone visible to the token for the site %s", d)
	}
	for _, z := range zones {
		fmt.Printf("zone %s (sites here: %s):\n", z.Name, strings.Join(sites[z.ID], ", "))
		for _, p := range practices {
			now, good, err := readPractice(token, z, p)
			switch {
			case err != nil:
				r.info("%s: could not be read (%v)", p.title, err)
			case good:
				r.ok("%s: %s", p.title, now)
			default:
				if p.id == "ssl" && (now == "Flexible" || now == "Off") {
					r.bad("%s: %s (recommended: %s)", p.title, now, p.want)
				} else {
					r.warn("%s: %s (recommended: %s)", p.title, now, p.want)
				}
				fmt.Println("        " + p.why)
				fmt.Println("        In the dashboard: " + p.where)
				if p.id == "dnssec" && now == "pending" {
					showDS(token, z)
				}
				if fix != nil {
					fix(z, p, sites[z.ID], now)
				}
			}
		}
	}
	if fix == nil && (r.failed > 0 || r.warned > 0) {
		fmt.Println("\nTo set them from here: cf-origin cloudflare apply   (it asks for each one). Or by hand, at the places named above.")
	}
	return r.failed == 0
}

func cfApply(args []string) {
	yes, named := false, map[string]bool{}
	for _, a := range args {
		switch a {
		case "--yes":
			yes = true
		case "--dnssec":
			named["dnssec"] = true
		case "--hsts":
			named["hsts"] = true
		default:
			die("usage: cf-origin cloudflare apply [--yes] [--dnssec] [--hsts]")
		}
	}
	token := apiToken()
	if token == "" {
		die("not connected to Cloudflare. First: cf-origin cloudflare connect")
	}
	var ask *asker
	if !yes {
		tty, err := os.Open("/dev/tty")
		if err != nil || !isTerminal(os.Stdout) {
			die("no terminal to ask on. Use `ssh -t`, or --yes (which sets everything except DNSSEC and HSTS; name those with --dnssec, --hsts)")
		}
		defer tty.Close()
		ask = &asker{bufio.NewReader(tty)}
	}
	changed, failed := 0, 0
	cfCheck(true, func(z *zone, p practice, sites []string, now string) {
		if p.care != "" {
			fmt.Println("        Take care: " + p.care)
		}
		do := false
		switch {
		case ask != nil:
			do = ask.yes("        Set it for "+z.Name+"?", p.care == "")
		case p.care == "":
			do = true
		default:
			do = named[p.id]
			if !do {
				fmt.Printf("        left as it is (--yes does not set this one; name it with --%s)\n", p.id)
			}
		}
		if !do {
			return
		}
		to, err := applyPractice(token, z, p, sites)
		if err != nil {
			failed++
			fmt.Printf("        NOT set: %v\n", err)
			logf("cloudflare: %s of %s NOT set: %v", p.title, z.Name, err)
			return
		}
		changed++
		fmt.Printf("        set: %s is now %s (was %s)\n", p.title, to, now)
		logf("cloudflare: %s of %s set to %s (was %s)", p.title, z.Name, to, now)
		if p.id == "dnssec" {
			showDS(token, z)
		}
	})
	fmt.Printf("\n%d settings changed, %d could not be set. Look again with: cf-origin cloudflare check\n", changed, failed)
	if failed > 0 {
		os.Exit(1)
	}
}

// apiIssue has Cloudflare's origin CA sign a certificate for the names. The key is made here and never leaves
// this server.
func apiIssue(token string, hostnames []string, days int) (certPEM, keyPEM []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hostnames[0]}, DNSNames: hostnames}, key)
	if err != nil {
		return nil, nil, err
	}
	var res struct {
		Certificate string `json:"certificate"`
	}
	body := map[string]any{
		"csr":                string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		"hostnames":          hostnames,
		"request_type":       "origin-rsa",
		"requested_validity": days,
	}
	if err := cfCall(token, "POST", "/certificates", body, &res); err != nil {
		return nil, nil, err
	}
	if !strings.Contains(res.Certificate, "BEGIN CERTIFICATE") {
		return nil, nil, fmt.Errorf("Cloudflare answered without a certificate")
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return []byte(strings.TrimSpace(res.Certificate) + "\n"), keyPEM, nil
}

var validities = []int{7, 30, 90, 365, 730, 1095, 5475}

// apiHostnames: the zone and its wildcard for each chosen site, as Cloudflare's own form suggests.
func apiHostnames(token string, domains []string) ([]string, error) {
	var out []string
	for _, d := range domains {
		z, err := zoneFor(token, d)
		if err != nil {
			return nil, err
		}
		for _, n := range []string{z.Name, "*." + z.Name} {
			if !contains(out, n) {
				out = append(out, n)
			}
		}
		// A name two levels below the zone is not covered by its wildcard.
		if d != z.Name && strings.Count(strings.TrimSuffix(d, "."+z.Name), ".") > 0 && !contains(out, d) {
			out = append(out, d)
		}
	}
	return out, nil
}

func apiCertMark(domain string) string { return stateDir + "/cert-api-" + domain }

// renewCerts reissues the certificates cf-origin got through the API when they have under 30 days left
// (or all of them, with force). Returns what it did, for the log and the mail.
func renewCerts(cfg config, force bool) (done []string, problems []string) {
	marks, _ := filepath.Glob(stateDir + "/cert-api-*")
	sort.Strings(marks)
	token := apiToken()
	handled := map[string]bool{}
	for _, m := range marks {
		domain := strings.TrimPrefix(filepath.Base(m), "cert-api-")
		if handled[domain] {
			continue
		}
		cert, err := readCertificate(stateDir + "/certs/" + domain)
		if err != nil {
			continue
		}
		left := int(time.Until(cert.NotAfter).Hours() / 24)
		if !force && left >= 30 {
			continue
		}
		if token == "" {
			problems = append(problems, fmt.Sprintf("%s: %d days left, and cf-origin is no longer connected to Cloudflare", domain, left))
			continue
		}
		days, _ := strconv.Atoi(strings.Join(readLines(m), ""))
		if days == 0 {
			days = 5475
		}
		certPEM, keyPEM, err := apiIssue(token, cert.DNSNames, days)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %d days left, a new certificate could not be issued: %v", domain, left, err))
			continue
		}
		block, _ := pem.Decode(certPEM)
		fresh, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			problems = append(problems, domain+": Cloudflare's answer is not a certificate")
			continue
		}
		// One certificate may serve several sites of this server: give the new one to all that had the old one.
		for _, m2 := range marks {
			d2 := strings.TrimPrefix(filepath.Base(m2), "cert-api-")
			old, err := readCertificate(stateDir + "/certs/" + d2)
			if err != nil || !bytes.Equal(old.Raw, cert.Raw) || fresh.VerifyHostname(d2) != nil {
				continue
			}
			fmt.Printf("%s: renewing (the old certificate had %d days left)\n", d2, left)
			installCert(d2, fresh, certPEM, keyPEM)
			os.WriteFile(stateDir+"/certs/"+d2, certPEM, 0o644)
			handled[d2] = true
			done = append(done, fmt.Sprintf("%s: new origin certificate, valid until %s", d2, fresh.NotAfter.Format("2006-01-02")))
			logf("origin certificate renewed for %s (valid until %s)", d2, fresh.NotAfter.Format("2006-01-02"))
		}
	}
	if len(done) > 0 {
		notify(cfg, "origin certificate renewed", "cf-origin renewed through Cloudflare's API:\n\n"+strings.Join(done, "\n"))
	}
	if len(problems) > 0 {
		for _, p := range problems {
			logf("certificate renewal FAILED: %s", p)
		}
		notify(cfg, "origin certificate NOT renewed", "cf-origin could not renew:\n\n"+strings.Join(problems, "\n")+
			"\n\nLook at it with: cf-origin status\nRenew by hand with: cf-origin cert install")
	}
	return done, problems
}

func nonEmpty(list ...string) []string {
	var out []string
	for _, x := range list {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func urlQuery(s string) string { return url.QueryEscape(s) }

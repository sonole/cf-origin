package lock

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/cert"
	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/mail"
	"github.com/sonole/cf-origin/internal/report"
	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/vhosts"
	"github.com/sonole/cf-origin/internal/web"
)

var (
	ConfFile  = sys.Env("CF_ORIGIN_LOCK_CONF", sys.WebConfDir()+"/00-cf-origin-lock.conf")
	pullCA    = sys.CertDir + "/origin-pull-ca.pem"
	pullCAURL = sys.Env("CF_ORIGIN_PULL_CA_URL", "https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem")
	// edgeAddr: where to reach "the site through Cloudflare". Empty: wherever the name resolves to. The tests
	// point it at a stand-in.
	edgeAddr = os.Getenv("CF_ORIGIN_EDGE")
)

const noCertPhrase = "No required SSL certificate was sent"

// IsOn: the lock is on, for the whole server or for some of its sites.
func IsOn() bool { return sys.Exists(ConfFile) || len(PerSite()) > 0 }

func lockText() string { return lockTextFor(pullCA) }

// w puts the name of this server's web server into a message written for nginx.
func w(s string) string {
	if web.IsApache() {
		return strings.ReplaceAll(strings.ReplaceAll(s, "nginx -t", "Apache's configuration test"), "nginx", "Apache")
	}
	return s
}

// usesCA: the lock's lines name this file as the CA whose certificates are accepted.
func usesCA(text, caFile string) bool {
	return strings.Contains(text, "ssl_client_certificate "+caFile+";") || strings.Contains(text, "SSLCACertificateFile "+caFile+"\n")
}

// directRefused: asked without Cloudflare's certificate, the web server turned the request away. nginx answers
// 400 with a fixed sentence; Apache ends the TLS connection with an alert. how says which, for the report.
func directRefused(status int, body string, err error) (refused bool, how string) {
	if web.IsApache() {
		if err != nil && strings.Contains(err.Error(), "remote error: tls:") {
			return true, "TLS alert"
		}
		return false, ""
	}
	return err == nil && status == 400 && strings.Contains(body, noCertPhrase), "400"
}

// demands: the web server's configuration asks every client for a certificate.
func demands(full string) bool {
	if web.IsApache() {
		return regexp.MustCompile(`(?im)^[ \t]*SSLVerifyClient[ \t]+require`).MatchString(full)
	}
	return strings.Contains(full, "ssl_verify_client on")
}

func lockTextFor(caFile string) string {
	if web.IsApache() {
		return "# Written by cf-origin lock. Only Cloudflare may talk to the sites of this server over HTTPS: Apache asks\n" +
			"# every HTTPS client for Cloudflare's origin-pull certificate (Authenticated Origin Pulls).\n" +
			"# Take it away with: cf-origin unlock\n" +
			"SSLCACertificateFile " + caFile + "\n" +
			"SSLVerifyClient require\n" +
			"SSLVerifyDepth 2\n"
	}
	return "# Written by cf-origin lock. Only Cloudflare may talk to the sites of this server over HTTPS: nginx asks\n" +
		"# every HTTPS client for Cloudflare's origin-pull certificate (Authenticated Origin Pulls).\n" +
		"# Take it away with: cf-origin unlock\n" +
		"ssl_client_certificate " + caFile + ";\n" +
		"ssl_verify_client on;\n"
}

// fetchPullCA downloads Cloudflare's origin-pull CA and checks that it is what it should be.
func fetchPullCA() ([]byte, *x509.Certificate, error) {
	b, err := sys.Get(pullCAURL, 1<<20)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("what %s gave is not a certificate", pullCAURL)
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("what %s gave is not a certificate", pullCAURL)
	}
	if !ca.IsCA || !strings.Contains(strings.ToLower(ca.Subject.String()), "cloudflare") {
		return nil, nil, fmt.Errorf("the certificate from %s is not Cloudflare's origin-pull CA (subject: %s)", pullCAURL, ca.Subject)
	}
	if time.Now().After(ca.NotAfter) {
		return nil, nil, fmt.Errorf("the origin-pull CA from %s has expired", pullCAURL)
	}
	return b, ca, nil
}

// fetchSite gets the front page of a name. direct: from this server itself, without a client certificate.
// Otherwise the way visitors go, through Cloudflare.
func fetchSite(domain string, direct bool) (status int, body string, err error) {
	target := ""
	if direct {
		target = net.JoinHostPort(sys.FirstPublicAddress(), "443")
	} else if edgeAddr != "" {
		target = edgeAddr
	}
	d := &net.Dialer{Timeout: 8 * time.Second}
	client := &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{ServerName: domain, InsecureSkipVerify: true},
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if target != "" {
					addr = target
				}
				return d.DialContext(ctx, network, addr)
			},
		},
	}
	req, _ := http.NewRequest("GET", "https://"+domain+"/", nil)
	req.Header.Set("User-Agent", "cf-origin/"+sys.Version)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(b), nil
}

// refused: the origin turned the request away for want of the client certificate, or Cloudflare could not get
// an answer from the origin at all.
func refused(status int, body string) bool {
	// nginx answers 400 both when no certificate came and when one came that it does not trust.
	return (status == 400 && (strings.Contains(body, noCertPhrase) || strings.Contains(body, "SSL certificate error"))) || (status >= 520 && status <= 526)
}

// lockNames: the names the lock that is on covers. allNames: every name of this server that nginx serves over HTTPS for a site, with its webmail name if there is one.
func lockNames() []string {
	if per := PerSite(); len(per) > 0 {
		return per
	}
	return allNames()
}

func allNames() []string {
	var out []string
	for _, d := range vhosts.AllSites() { // also the sites the settings leave alone: this lock closes them too
		out = append(out, d)
		if w := "webmail." + d; sys.Platform() == "plesk" && !strings.HasPrefix(d, "webmail.") {
			if addrs, _ := net.LookupHost(w); len(addrs) > 0 {
				out = append(out, w)
			}
		}
	}
	return out
}

func removeLock() error {
	names := lockNames()
	if len(PerSite()) > 0 {
		removeSiteLock()
	}
	os.Remove(ConfFile)
	if _, ok := web.Test(); !ok {
		return fmt.Errorf("%s", w("the lock file is removed, but nginx -t fails now: look at it"))
	}
	web.Reload()
	// nginx takes a reload up a moment later: wait until a direct request is no longer turned away.
	if len(names) > 0 {
		for i := 0; i < 10; i++ {
			if no, _ := directRefused(fetchSite(names[0], true)); !no {
				break
			}
			time.Sleep(time.Second)
		}
	}
	return nil
}

func Command(args []string) {
	sys.NeedRoot()
	yes, zoneCert := false, false
	var sites []string
	const usage = "usage: cf-origin lock [--site NAME[,NAME...]] [--yes] | cf-origin lock --zone-cert | cf-origin lock --renew"
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--site":
			if i+1 >= len(args) {
				sys.Die(usage)
			}
			i++
			for _, d := range strings.Split(args[i], ",") {
				if d = strings.ToLower(strings.TrimSpace(d)); d != "" && !sys.Contains(sites, d) {
					sites = append(sites, d)
				}
			}
		case "--yes":
			yes = true
		case "--zone-cert":
			zoneCert = true
		case "--renew":
			sys.Lock()
			if !ZoneCertOn() {
				sys.Die("nothing to renew: the lock does not use a certificate of its own")
			}
			renewZoneCerts(config.Load(), true)
			return
		default:
			sys.Die(usage)
		}
	}
	if zoneCert {
		if len(sites) > 0 {
			sys.Die("--zone-cert builds on the lock that is on: first cf-origin lock --site ..., then cf-origin lock --zone-cert")
		}
		if !web.Present() {
			sys.Die("%s", w("no nginx on this server"))
		}
		sys.Lock()
		cmdLockZone()
		return
	}
	if ZoneCertOn() {
		sys.Die("this server is locked with a certificate of its own already, which is the stricter lock. To go back to the plain one: cf-origin unlock, then cf-origin lock")
	}
	if !web.Present() {
		sys.Die("%s", w("no nginx on this server: cf-origin lock works through nginx"))
	}
	sys.Lock()
	ranges := sys.ReadLines(sys.StateDir + "/ranges")
	if len(ranges) == 0 {
		sys.Die("run `cf-origin install` first")
	}
	perSite := len(sites) > 0
	if perSite && web.IsApache() {
		sys.Die("the lock for single sites is built for nginx so far. With Apache the lock is for the whole server: cf-origin lock")
	}
	switch {
	case perSite && sys.Exists(ConfFile):
		sys.Die("the whole server is locked already, which covers every site. For a lock on some sites only: cf-origin unlock, then cf-origin lock --site ...")
	case !perSite && len(PerSite()) > 0:
		sys.Die("the lock is on for some sites only (%s). Name the sites again with --site, or for the whole server: cf-origin unlock, then cf-origin lock", strings.Join(PerSite(), ", "))
	}
	if perSite {
		all := vhosts.Sites()
		for _, s := range sites {
			if !sys.Contains(all, s) {
				sys.Die("%s is not a site of this server. The sites: %s", s, strings.Join(all, ", "))
			}
		}
	}
	var ask *sys.Asker
	if tty, err := os.Open("/dev/tty"); err == nil && sys.IsTerminal(os.Stdout) {
		defer tty.Close()
		ask = &sys.Asker{In: bufio.NewReader(tty)}
	} else if !yes {
		sys.Die("no terminal to ask on. Use `ssh -t`, or --yes")
	}

	if perSite {
		fmt.Printf(w("Lock: after this, nginx answers over HTTPS only to Cloudflare for %s. The other sites of the server stay as they are.\n\n"), strings.Join(sites, ", "))
	} else {
		fmt.Println(w("Lock: after this, nginx on this server answers over HTTPS only to Cloudflare."))
		fmt.Println()
	}

	// 1. Everything that gets locked must be behind the proxy.
	names := sites
	if !perSite {
		names = allNames()
	}
	if len(names) == 0 {
		sys.Die("no sites were found on this server")
	}
	var notProxied []string
	for _, n := range names {
		if ok, _ := vhosts.IsProxied(n, ranges); ok {
			fmt.Printf("  ok    %s is behind Cloudflare\n", n)
		} else {
			notProxied = append(notProxied, n)
			fmt.Printf("  FAIL  %s is NOT behind Cloudflare's proxy\n", n)
		}
	}
	if len(notProxied) > 0 && perSite {
		sys.Die("%s would stop working for visitors under the lock. Switch the proxy on first, or leave it out of --site", strings.Join(notProxied, ", "))
	}
	if len(notProxied) > 0 {
		sys.Die("the lock closes HTTPS on this server for everybody but Cloudflare, so %s would stop working for visitors. "+
			"Switch the proxy on for them first, or lock only the sites that are behind it: cf-origin lock --site NAME[,NAME...]", strings.Join(notProxied, ", "))
	}
	current, _ := os.ReadFile(ConfFile)
	currentInc, _ := os.ReadFile(SiteInc)
	others := strings.ReplaceAll(strings.ReplaceAll(web.Dump(), string(current), ""), string(currentInc), "")
	if (!web.IsApache() && strings.Contains(others, "ssl_client_certificate")) || (web.IsApache() && regexp.MustCompile(`(?im)^[ \t]*SSLVerifyClient[ \t]+(require|optional)`).MatchString(others)) {
		sys.Die("%s already uses client certificates somewhere in its configuration; cf-origin will not put its own next to it", web.Name())
	}

	// 2. The sites must work through Cloudflare now, or the test afterwards would mean nothing.
	for _, n := range names {
		status, body, err := fetchSite(n, false)
		if err != nil || refused(status, body) {
			sys.Die("%s does not answer through Cloudflare even now (status %d, %v). Nothing is changed; get that working first", n, status, err)
		}
	}

	// 3. Cloudflare's side: it must present its certificate before nginx demands it.
	token := cfapi.Token()
	switchedNow := false
	if token != "" {
		zones, _, _, err := cfapi.ServerZones(token)
		if perSite {
			zones, _, err = zonesOf(token, names)
		}
		if err != nil {
			sys.Die("%v", err)
		}
		for _, z := range zones {
			raw, err := cfapi.GetSetting(token, z.ID, "tls_client_auth")
			if err != nil {
				sys.Die("could not read \"Authenticated Origin Pulls\" of %s: %v", z.Name, err)
			}
			var v string
			json.Unmarshal(raw, &v)
			if v == "on" {
				fmt.Printf("  ok    %s: Authenticated Origin Pulls is on at Cloudflare\n", z.Name)
				continue
			}
			if !yes && !ask.Yes("  Authenticated Origin Pulls is off for "+z.Name+" at Cloudflare. Switch it on now (through the API)?", true) {
				sys.Die("nothing is changed")
			}
			if err := cfapi.SetSetting(token, z.ID, "tls_client_auth", "on"); err != nil {
				sys.Die("could not switch it on for %s, nothing is changed on this server. %v", z.Name, err)
			}
			switchedNow = true
			sys.Logf("lock: Authenticated Origin Pulls switched on at Cloudflare for %s", z.Name)
			fmt.Printf("  set   %s: Authenticated Origin Pulls is now on at Cloudflare\n", z.Name)
		}
	} else {
		fmt.Println(`
  Cloudflare must show its certificate first. In the dashboard (https://dash.cloudflare.com), for each domain:
      SSL/TLS > Origin Server > Authenticated Origin Pulls: switch it ON
  It changes nothing for visitors by itself. (With "cf-origin cloudflare connect" this step is done for you.)`)
		switch {
		case ask != nil:
			if !ask.Yes("  Is it switched on for every domain of this server?", false) {
				sys.Die("nothing is changed. Switch it on, wait a minute, and run cf-origin lock again")
			}
		default:
			fmt.Println("  --yes: taking it that it is switched on")
		}
	}
	if switchedNow {
		fmt.Println("  waiting 45 seconds for Cloudflare's network to take the setting up ...")
		time.Sleep(time.Duration(envInt("CF_ORIGIN_LOCK_SETTLE", 45)) * time.Second)
	}

	// 4. Cloudflare's CA, then the nginx file, tested before use.
	caPEM, ca, err := fetchPullCA()
	if err != nil {
		sys.Die("%v. Nothing is changed", err)
	}
	os.MkdirAll(sys.CertDir, 0o755)
	if err := sys.WriteFile(pullCA, string(caPEM), 0o644); err != nil {
		sys.Die("could not store %s", pullCA)
	}
	fmt.Printf("  ok    Cloudflare's origin-pull CA stored (%s, valid until %s)\n", ca.Subject.CommonName, ca.NotAfter.Format("2006-01-02"))
	if perSite {
		prepareSites(names)
		if err := writeSiteLock(pullCA); err != nil {
			sys.Die("%v", err)
		}
		sys.WriteFile(sitesState, strings.Join(names, "\n")+"\n", 0o644)
		fmt.Printf(w("  ok    %s written, nginx tested and reloaded\n"), SiteInc)
	} else {
		if err := sys.WriteFile(ConfFile, lockText(), 0o644); err != nil {
			sys.Die("could not write %s", ConfFile)
		}
		if out, ok := web.Test(); !ok {
			os.Remove(ConfFile)
			sys.Die(w("nginx does not accept the lock file, it is removed again and nothing is changed: %s"), out)
		}
		web.Reload()
		fmt.Printf(w("  ok    %s written, nginx tested and reloaded\n"), ConfFile)
	}

	// 5. The proof, both ways. If visitors are shut out, the lock comes off again at once.
	time.Sleep(2 * time.Second)
	deadline := time.Now().Add(time.Duration(envInt("CF_ORIGIN_LOCK_PATIENCE", 20)) * time.Second)
	bad := ""
	for {
		bad = ""
		for _, n := range names {
			if status, body, err := fetchSite(n, false); err != nil || refused(status, body) {
				bad = fmt.Sprintf("%s through Cloudflare: status %d", n, status)
				break
			}
		}
		if bad == "" || time.Now().After(deadline) {
			break
		}
		time.Sleep(3 * time.Second)
	}
	if bad != "" {
		msg := "taken off again"
		if err := removeLock(); err != nil {
			msg = err.Error()
		}
		sys.Logf("lock: put on and %s: %s", msg, bad)
		sys.Die("with the lock on, visitors were turned away (%s), so the lock is %s. Cloudflare is not showing its certificate: "+
			"is Authenticated Origin Pulls on for every domain (SSL/TLS > Origin Server)? Wait a minute after switching it on, then try again", bad, msg)
	}
	for _, n := range names {
		fmt.Printf("  ok    %s answers through Cloudflare\n", n)
	}
	direct := names[:1]
	if perSite {
		direct = names
	}
	for _, n := range direct {
		status, body, err := fetchSite(n, true)
		no, how := directRefused(status, body, err)
		switch {
		case no && perSite:
			fmt.Printf("  ok    %s, asked directly without Cloudflare's certificate: refused (%s)\n", n, how)
		case no:
			fmt.Printf("  ok    asked directly, without Cloudflare's certificate, this server refuses (%s)\n", how)
		default:
			fmt.Printf("  warn  asked directly, this server still answered with status %d (%v): the lock is not doing its work for %s\n", status, err, n)
		}
	}
	sys.WriteFile(sys.StateDir+"/locked", time.Now().Format("2006-01-02 15:04:05")+"\n", 0o644)
	sys.Logf("lock: on (%s)", strings.Join(names, ", "))
	fmt.Println(`
Locked. What it does not cover:
  - Plain HTTP (port 80) still answers directly; with "Always Use HTTPS" on, Cloudflare never uses it.
  - The certificate Cloudflare shows is the same for all its customers: it proves "this comes from Cloudflare",
    not "from your zone".
Take it off with: cf-origin unlock`)
	if perSite {
		fmt.Println("Only the named sites are locked. To change the set, run the command again with all the sites that should be locked.")
		if sys.Platform() == "plesk" {
			fmt.Println("Webmail has a server block of its own in Plesk, which this form of the lock does not reach.")
		}
	}
}

func Unlock() {
	sys.NeedRoot()
	if !IsOn() {
		fmt.Println("this server is not locked by cf-origin")
		return
	}
	sys.Lock()
	wasZone := ZoneCertOn()
	if err := removeLock(); err != nil {
		sys.Die("%v", err)
	}
	if wasZone || len(readZoneState()) > 0 {
		RemoveAtCloudflare()
		os.Remove(lockBundle)
	}
	os.Remove(sys.StateDir + "/locked")
	sys.Logf("lock: off")
	fmt.Println(w("The lock is off: nginx answers every HTTPS client again."))
	fmt.Println("\"Authenticated Origin Pulls\" at Cloudflare was not touched; it does no harm switched on.")
}

// Status is the part of `cf-origin status` about the lock.
func Status(r *report.Report) {
	if !IsOn() {
		return
	}
	r.Section("lock (only Cloudflare may use HTTPS here)")
	full := web.Dump()
	zoneMode := ZoneCertOn()
	per := PerSite()
	switch {
	case len(per) > 0:
		var not []string
		for _, s := range per {
			if !included(full, s) {
				not = append(not, s)
			}
		}
		if len(not) > 0 || !demands(full) {
			r.Bad("the lock is meant for %s, but the server block of %s does not read %s", strings.Join(per, ", "), strings.Join(not, ", "), SiteInc)
		} else {
			r.Ok(w("nginx demands Cloudflare's certificate for %s only (%s); the other sites are open"), strings.Join(per, ", "), SiteInc)
		}
	case demands(full) && (strings.Contains(full, pullCA) || strings.Contains(full, zoneCA) || strings.Contains(full, lockBundle)):
		r.Ok(w("nginx demands Cloudflare's certificate (%s)"), ConfFile)
	default:
		r.Bad(w("%s exists but nginx does not read it"), ConfFile)
	}
	if zoneMode {
		zoneLockStatus(r)
	} else if ca, err := cert.Read(pullCA); err != nil {
		r.Bad("Cloudflare's origin-pull CA is missing or unreadable (%s)", pullCA)
	} else if days := int(time.Until(ca.NotAfter).Hours() / 24); days < 30 {
		r.Bad("Cloudflare's origin-pull CA runs out in %d days; the cron run fetches the new one when Cloudflare publishes it", days)
	} else {
		r.Ok("Cloudflare's origin-pull CA is valid for %d more days", days)
	}
	names := lockNames()
	for _, n := range names {
		status, body, err := fetchSite(n, false)
		switch {
		case err != nil:
			r.Warn("%s could not be reached through Cloudflare from here (%v)", n, err)
		case refused(status, body):
			r.Bad("%s: visitors are turned away (status %d through Cloudflare). Is Authenticated Origin Pulls still on at Cloudflare? To let visitors in at once: cf-origin unlock", n, status)
		default:
			r.Ok("%s answers through Cloudflare (status %d)", n, status)
		}
	}
	direct := names
	if len(per) == 0 && len(names) > 1 {
		direct = names[:1]
	}
	for _, n := range direct {
		status, body, err := fetchSite(n, true)
		no, _ := directRefused(status, body, err)
		switch {
		case no && len(per) > 0:
			r.Ok("%s, asked directly without Cloudflare's certificate: refused", n)
		case no:
			r.Ok("asked directly, without Cloudflare's certificate, this server refuses")
		default:
			r.Bad("asked directly, this server answered with status %d for %s (%v): the lock is not doing its work", status, n, err)
		}
	}
}

// RefreshPullCA keeps the stored CA the one Cloudflare publishes. Part of the cron run while the lock is on.
func RefreshPullCA(cfg config.Config) {
	if !IsOn() {
		return
	}
	if ZoneCertOn() {
		renewZoneCerts(cfg, false)
		return
	}
	fresh, ca, err := fetchPullCA()
	if err != nil {
		sys.Logf("lock: the origin-pull CA could not be fetched, the stored one stays: %v", err)
		return
	}
	old, _ := os.ReadFile(pullCA)
	if bytes.Equal(bytes.TrimSpace(old), bytes.TrimSpace(fresh)) {
		return
	}
	sys.WriteFile(pullCA+".old", string(old), 0o644)
	sys.WriteFile(pullCA, string(fresh), 0o644)
	if _, ok := web.Test(); !ok {
		sys.WriteFile(pullCA, string(old), 0o644)
		sys.Logf("%s", w("lock: nginx refused the new origin-pull CA, the old one stays"))
		return
	}
	web.Reload()
	sys.Note("lock: Cloudflare published a new origin-pull CA (valid until %s); it is in place", ca.NotAfter.Format("2006-01-02"))
	mail.Notify(cfg, "Cloudflare's origin-pull CA changed", "Cloudflare published a new CA for Authenticated Origin Pulls. cf-origin put it in place and reloaded nginx.\n"+
		"The one before is kept as "+pullCA+".old.\n\nCheck with: cf-origin status")
}

func envInt(name string, def int) int {
	var n int
	if _, err := fmt.Sscanf(os.Getenv(name), "%d", &n); err == nil {
		return n
	}
	return def
}

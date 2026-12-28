package main

// cf-origin lock: nginx answers over HTTPS only to Cloudflare (Authenticated Origin Pulls). Cloudflare shows a
// client certificate with every connection to the origin, and nginx refuses HTTPS clients that do not have it.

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
	"strings"
	"time"
)

var (
	lockConf  = env("CF_ORIGIN_LOCK_CONF", "/etc/nginx/conf.d/00-cf-origin-lock.conf")
	pullCA    = certDir + "/origin-pull-ca.pem"
	pullCAURL = env("CF_ORIGIN_PULL_CA_URL", "https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem")
	// edgeAddr: where to reach "the site through Cloudflare". Empty: wherever the name resolves to. The tests
	// point it at a stand-in.
	edgeAddr = os.Getenv("CF_ORIGIN_EDGE")
)

const noCertPhrase = "No required SSL certificate was sent"

func locked() bool { return exists(lockConf) }

func lockText() string { return lockTextFor(pullCA) }

func lockTextFor(caFile string) string {
	return "# Written by cf-origin lock. Only Cloudflare may talk to the sites of this server over HTTPS: nginx asks\n" +
		"# every HTTPS client for Cloudflare's origin-pull certificate (Authenticated Origin Pulls).\n" +
		"# Take it away with: cf-origin unlock\n" +
		"ssl_client_certificate " + caFile + ";\n" +
		"ssl_verify_client on;\n"
}

// fetchPullCA downloads Cloudflare's origin-pull CA and checks that it is what it should be.
func fetchPullCA() ([]byte, *x509.Certificate, error) {
	b, err := get(pullCAURL, 1<<20)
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
		target = net.JoinHostPort(firstPublicAddress(), "443")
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
	req.Header.Set("User-Agent", "cf-origin/"+version)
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

// lockNames: every name of this server that nginx serves over HTTPS for a site, with its webmail name if there is one.
func lockNames() []string {
	var out []string
	for _, d := range serverSites() {
		out = append(out, d)
		if w := "webmail." + d; platform() == "plesk" && !strings.HasPrefix(d, "webmail.") {
			if addrs, _ := net.LookupHost(w); len(addrs) > 0 {
				out = append(out, w)
			}
		}
	}
	return out
}

func removeLock() error {
	os.Remove(lockConf)
	if _, ok := run("nginx", "-t"); !ok {
		return fmt.Errorf("the lock file is removed, but nginx -t fails now: look at it")
	}
	nginxReload()
	// nginx takes a reload up a moment later: wait until a direct request is no longer turned away.
	if names := lockNames(); len(names) > 0 {
		for i := 0; i < 10; i++ {
			if status, body, err := fetchSite(names[0], true); err != nil || !(status == 400 && strings.Contains(body, noCertPhrase)) {
				break
			}
			time.Sleep(time.Second)
		}
	}
	return nil
}

func cmdLock(args []string) {
	needRoot()
	yes, zoneCert := false, false
	for _, a := range args {
		switch a {
		case "--yes":
			yes = true
		case "--zone-cert":
			zoneCert = true
		case "--renew":
			lock()
			if !zoneLocked() {
				die("nothing to renew: the lock does not use a certificate of its own")
			}
			renewZoneCerts(loadConfig(), true)
			return
		default:
			die("usage: cf-origin lock [--yes] [--zone-cert] | cf-origin lock --renew")
		}
	}
	if zoneCert {
		if !hasNginx() {
			die("no nginx on this server")
		}
		lock()
		cmdLockZone()
		return
	}
	if zoneLocked() {
		die("this server is locked with a certificate of its own already, which is the stricter lock. To go back to the plain one: cf-origin unlock, then cf-origin lock")
	}
	if !hasNginx() {
		die("no nginx on this server: cf-origin lock works through nginx")
	}
	lock()
	ranges := readLines(stateDir + "/ranges")
	if len(ranges) == 0 {
		die("run `cf-origin install` first")
	}
	var ask *asker
	if tty, err := os.Open("/dev/tty"); err == nil && isTerminal(os.Stdout) {
		defer tty.Close()
		ask = &asker{bufio.NewReader(tty)}
	} else if !yes {
		die("no terminal to ask on. Use `ssh -t`, or --yes")
	}

	fmt.Println("Lock: after this, nginx on this server answers over HTTPS only to Cloudflare.")
	fmt.Println()

	// 1. Everything nginx serves over HTTPS gets locked, so everything must be behind the proxy.
	names := lockNames()
	if len(names) == 0 {
		die("no sites were found on this server")
	}
	var notProxied []string
	for _, n := range names {
		if ok, _ := isProxied(n, ranges); ok {
			fmt.Printf("  ok    %s is behind Cloudflare\n", n)
		} else {
			notProxied = append(notProxied, n)
			fmt.Printf("  FAIL  %s is NOT behind Cloudflare's proxy\n", n)
		}
	}
	if len(notProxied) > 0 {
		die("the lock closes HTTPS on this server for everybody but Cloudflare, so %s would stop working for visitors. "+
			"Switch the proxy on for them first. (Locking only some sites of a server is not built yet.)", strings.Join(notProxied, ", "))
	}
	current, _ := os.ReadFile(lockConf)
	if full, _ := run("nginx", "-T"); strings.Contains(strings.ReplaceAll(full, string(current), ""), "ssl_client_certificate") {
		die("nginx already uses client certificates somewhere (ssl_client_certificate in its configuration); cf-origin will not put its own next to it")
	}

	// 2. The sites must work through Cloudflare now, or the test afterwards would mean nothing.
	for _, n := range names {
		status, body, err := fetchSite(n, false)
		if err != nil || refused(status, body) {
			die("%s does not answer through Cloudflare even now (status %d, %v). Nothing is changed; get that working first", n, status, err)
		}
	}

	// 3. Cloudflare's side: it must present its certificate before nginx demands it.
	token := apiToken()
	switchedNow := false
	if token != "" {
		zones, _, _, err := serverZones(token)
		if err != nil {
			die("%v", err)
		}
		for _, z := range zones {
			raw, err := getSetting(token, z.ID, "tls_client_auth")
			if err != nil {
				die("could not read \"Authenticated Origin Pulls\" of %s: %v", z.Name, err)
			}
			var v string
			json.Unmarshal(raw, &v)
			if v == "on" {
				fmt.Printf("  ok    %s: Authenticated Origin Pulls is on at Cloudflare\n", z.Name)
				continue
			}
			if !yes && !ask.yes("  Authenticated Origin Pulls is off for "+z.Name+" at Cloudflare. Switch it on now (through the API)?", true) {
				die("nothing is changed")
			}
			if err := setSetting(token, z.ID, "tls_client_auth", "on"); err != nil {
				die("could not switch it on for %s, nothing is changed on this server. %v", z.Name, err)
			}
			switchedNow = true
			logf("lock: Authenticated Origin Pulls switched on at Cloudflare for %s", z.Name)
			fmt.Printf("  set   %s: Authenticated Origin Pulls is now on at Cloudflare\n", z.Name)
		}
	} else {
		fmt.Println(`
  Cloudflare must show its certificate first. In the dashboard (https://dash.cloudflare.com), for each domain:
      SSL/TLS > Origin Server > Authenticated Origin Pulls: switch it ON
  It changes nothing for visitors by itself. (With "cf-origin cloudflare connect" this step is done for you.)`)
		switch {
		case ask != nil:
			if !ask.yes("  Is it switched on for every domain of this server?", false) {
				die("nothing is changed. Switch it on, wait a minute, and run cf-origin lock again")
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
		die("%v. Nothing is changed", err)
	}
	os.MkdirAll(certDir, 0o755)
	if err := writeFile(pullCA, string(caPEM), 0o644); err != nil {
		die("could not store %s", pullCA)
	}
	fmt.Printf("  ok    Cloudflare's origin-pull CA stored (%s, valid until %s)\n", ca.Subject.CommonName, ca.NotAfter.Format("2006-01-02"))
	if err := writeFile(lockConf, lockText(), 0o644); err != nil {
		die("could not write %s", lockConf)
	}
	if out, ok := run("nginx", "-t"); !ok {
		os.Remove(lockConf)
		die("nginx does not accept the lock file, it is removed again and nothing is changed: %s", out)
	}
	nginxReload()
	fmt.Printf("  ok    %s written, nginx tested and reloaded\n", lockConf)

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
		logf("lock: put on and %s: %s", msg, bad)
		die("with the lock on, visitors were turned away (%s), so the lock is %s. Cloudflare is not showing its certificate: "+
			"is Authenticated Origin Pulls on for every domain (SSL/TLS > Origin Server)? Wait a minute after switching it on, then try again", bad, msg)
	}
	for _, n := range names {
		fmt.Printf("  ok    %s answers through Cloudflare\n", n)
	}
	status, body, err := fetchSite(names[0], true)
	switch {
	case err == nil && status == 400 && strings.Contains(body, noCertPhrase):
		fmt.Printf("  ok    asked directly, without Cloudflare's certificate, this server refuses (%d)\n", status)
	default:
		fmt.Printf("  warn  asked directly, this server still answered with status %d (%v): the lock is not doing its work for %s\n", status, err, names[0])
	}
	writeFile(stateDir+"/locked", time.Now().Format("2006-01-02 15:04:05")+"\n", 0o644)
	logf("lock: on (%s)", strings.Join(names, ", "))
	fmt.Println(`
Locked. What it does not cover:
  - Plain HTTP (port 80) still answers directly; with "Always Use HTTPS" on, Cloudflare never uses it.
  - The certificate Cloudflare shows is the same for all its customers: it proves "this comes from Cloudflare",
    not "from your zone".
Take it off with: cf-origin unlock`)
}

func cmdUnlock() {
	needRoot()
	if !locked() {
		fmt.Println("this server is not locked by cf-origin")
		return
	}
	lock()
	wasZone := zoneLocked()
	if err := removeLock(); err != nil {
		die("%v", err)
	}
	if wasZone || len(readZoneState()) > 0 {
		zoneUnlockAtCloudflare()
		os.Remove(lockBundle)
	}
	os.Remove(stateDir + "/locked")
	logf("lock: off")
	fmt.Println("The lock is off: nginx answers every HTTPS client again.")
	fmt.Println("\"Authenticated Origin Pulls\" at Cloudflare was not touched; it does no harm switched on.")
}

// lockStatus is the part of `cf-origin status` about the lock.
func lockStatus(r *report) {
	if !locked() {
		return
	}
	fmt.Println("lock (only Cloudflare may use HTTPS here):")
	full, _ := run("nginx", "-T")
	zoneMode := zoneLocked()
	if strings.Contains(full, "ssl_verify_client on") && (strings.Contains(full, pullCA) || strings.Contains(full, zoneCA) || strings.Contains(full, lockBundle)) {
		r.ok("nginx demands Cloudflare's certificate (%s)", lockConf)
	} else {
		r.bad("%s exists but nginx does not read it", lockConf)
	}
	if zoneMode {
		zoneLockStatus(r)
	} else if ca, err := readCertificate(pullCA); err != nil {
		r.bad("Cloudflare's origin-pull CA is missing or unreadable (%s)", pullCA)
	} else if days := int(time.Until(ca.NotAfter).Hours() / 24); days < 30 {
		r.bad("Cloudflare's origin-pull CA runs out in %d days; the cron run fetches the new one when Cloudflare publishes it", days)
	} else {
		r.ok("Cloudflare's origin-pull CA is valid for %d more days", days)
	}
	names := lockNames()
	for _, n := range names {
		status, body, err := fetchSite(n, false)
		switch {
		case err != nil:
			r.warn("%s could not be reached through Cloudflare from here (%v)", n, err)
		case refused(status, body):
			r.bad("%s: visitors are turned away (status %d through Cloudflare). Is Authenticated Origin Pulls still on at Cloudflare? To let visitors in at once: cf-origin unlock", n, status)
		default:
			r.ok("%s answers through Cloudflare (status %d)", n, status)
		}
	}
	if len(names) > 0 {
		status, body, err := fetchSite(names[0], true)
		if err == nil && status == 400 && strings.Contains(body, noCertPhrase) {
			r.ok("asked directly, without Cloudflare's certificate, this server refuses")
		} else {
			r.bad("asked directly, this server answered with status %d: the lock is not doing its work", status)
		}
	}
}

// refreshPullCA keeps the stored CA the one Cloudflare publishes. Part of the cron run while the lock is on.
func refreshPullCA(cfg config) {
	if !locked() {
		return
	}
	if zoneLocked() {
		renewZoneCerts(cfg, false)
		return
	}
	fresh, ca, err := fetchPullCA()
	if err != nil {
		logf("lock: the origin-pull CA could not be fetched, the stored one stays: %v", err)
		return
	}
	old, _ := os.ReadFile(pullCA)
	if bytes.Equal(bytes.TrimSpace(old), bytes.TrimSpace(fresh)) {
		return
	}
	writeFile(pullCA+".old", string(old), 0o644)
	writeFile(pullCA, string(fresh), 0o644)
	if _, ok := run("nginx", "-t"); !ok {
		writeFile(pullCA, string(old), 0o644)
		logf("lock: nginx refused the new origin-pull CA, the old one stays")
		return
	}
	nginxReload()
	note("lock: Cloudflare published a new origin-pull CA (valid until %s); it is in place", ca.NotAfter.Format("2006-01-02"))
	notify(cfg, "Cloudflare's origin-pull CA changed", "Cloudflare published a new CA for Authenticated Origin Pulls. cf-origin put it in place and reloaded nginx.\n"+
		"The one before is kept as "+pullCA+".old.\n\nCheck with: cf-origin status")
}

func envInt(name string, def int) int {
	var n int
	if _, err := fmt.Sscanf(os.Getenv(name), "%d", &n); err == nil {
		return n
	}
	return def
}

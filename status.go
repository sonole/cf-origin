package main

import (
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type report struct{ failed, warned int }

func (r *report) ok(f string, a ...any)   { fmt.Printf("  ok    "+f+"\n", a...) }
func (r *report) bad(f string, a ...any)  { fmt.Printf("  FAIL  "+f+"\n", a...); r.failed++ }
func (r *report) warn(f string, a ...any) { fmt.Printf("  warn  "+f+"\n", a...); r.warned++ }
func (r *report) info(f string, a ...any) { fmt.Printf("  -     "+f+"\n", a...) }

// accessLogs finds the access logs of one web server that were written in the last day.
func accessLogs(kind string) []string {
	dirs := []string{"/var/log/nginx", "/var/log/apache2", "/var/log/httpd"}
	if m, _ := filepath.Glob("/var/www/vhosts/system/*/logs"); m != nil {
		dirs = append(dirs, m...)
	}
	var out []string
	for _, d := range dirs {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.Contains(name, "access") || !strings.HasSuffix(name, "log") {
				continue
			}
			info, err := e.Info()
			if err != nil || time.Since(info.ModTime()) > 24*time.Hour {
				continue
			}
			p := filepath.Join(d, name)
			isNginx := strings.Contains(p, "nginx") || strings.HasPrefix(name, "proxy_")
			if (kind == "nginx") == isNginx {
				out = append(out, p)
			}
		}
	}
	return out
}

// tailLines returns up to n last lines of a file, reading at most its last 2 MB.
func tailLines(path string, n int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	const max = 2 << 20
	if st, err := f.Stat(); err == nil && st.Size() > max {
		f.Seek(-max, io.SeekEnd)
	}
	b, _ := io.ReadAll(f)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

func firstFields(lines []string) []string {
	var out []string
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 {
			out = append(out, f[0])
		}
	}
	return out
}

func localAddresses() []string {
	out := []string{"127.0.0.1"}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			out = append(out, n.IP.String())
		}
	}
	return out
}

func firstPublicAddress() string {
	if l := localAddresses(); len(l) > 1 {
		return l[1]
	}
	return "127.0.0.1"
}

// forgedHeaderTest sends a request that names a visitor of its own from a non-Cloudflare address and looks up
// in the access log which address nginx wrote down for it.
func forgedHeaderTest(r *report) {
	const fake = "203.0.113.77"
	token := fmt.Sprintf("cf-origin-probe-%d-%d", os.Getpid(), rand.Intn(1000000))
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, ip := range localAddresses() {
		host := ip
		if strings.Contains(ip, ":") {
			host = "[" + ip + "]"
		}
		req, err := http.NewRequest("GET", "http://"+host+"/"+token, nil)
		if err != nil {
			continue
		}
		req.Header.Set("CF-Connecting-IP", fake)
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	time.Sleep(time.Second)
	seen := map[string]bool{}
	for _, f := range accessLogs("nginx") {
		for _, l := range tailLines(f, 5000) {
			if strings.Contains(l, token) {
				if fs := strings.Fields(l); len(fs) > 0 {
					seen[fs[0]] = true
				}
			}
		}
	}
	var list []string
	for a := range seen {
		list = append(list, a)
	}
	switch {
	case len(list) == 0:
		r.warn("forged-header test: the test request was not found in an nginx access log, so it proves nothing")
	case seen[fake]:
		r.bad("forged-header test: nginx believed a CF-Connecting-IP header from a non-Cloudflare address")
	default:
		r.ok("forged-header test: a CF-Connecting-IP header from a non-Cloudflare address is ignored (logged as %s)", strings.Join(list, " "))
	}
}

var setRealIPLine = regexp.MustCompile(`(?m)^\s*set_real_ip_from`)
var cfHeaderLine = regexp.MustCompile(`(?m)^\s*real_ip_header\s+CF-Connecting-IP`)
var apacheModule = regexp.MustCompile(`(?i)remoteip|rpaf`)

func cmdStatus() {
	needRoot()
	cfg := loadConfig()
	r := &report{}
	fmt.Printf("cf-origin %s on %s | system: %s | %s\n", version, hostname(), platform(), time.Now().Format("2006-01-02 15:04:05 MST"))

	if self := selfPath(); self == binPath {
		r.ok("installed at %s", binPath)
	} else {
		r.warn("running from %s, not from %s", self, binPath)
	}
	mail := cfg.Email
	if mail == "" {
		mail = "none"
	}
	if exists(etcDir + "/config") {
		r.ok("settings in %s/config (cron %v, fail2ban %s, mail %s)", etcDir, map[bool]string{true: "yes", false: "no"}[cfg.Cron], cfg.Fail2ban, mail)
	} else {
		r.bad("no settings file %s/config: run cf-origin install", etcDir)
	}
	ranges := readLines(stateDir + "/ranges")
	n := len(ranges)
	last := strings.Join(readLines(stateDir+"/last-success"), "")
	if n > 0 {
		r.ok("%d ranges on record, last good refresh %s", n, map[bool]string{true: "never", false: last}[last == ""])
	} else {
		r.bad("no ranges on record: run cf-origin refresh")
	}

	fmt.Println("Cloudflare's list:")
	if live, err := fetchRanges(); err != nil {
		r.warn("could not fetch Cloudflare's list now, so it was not compared")
	} else if equal(live, ranges) {
		r.ok("the ranges on this server are Cloudflare's current ones")
	} else {
		r.bad("Cloudflare's list differs from this server's: run cf-origin refresh")
	}

	fmt.Println("nginx:")
	if hasNginx() {
		if cur, err := os.ReadFile(nginxConf); err != nil {
			r.bad("%s is not there: run cf-origin refresh", nginxConf)
		} else {
			if string(cur) == nginxText(ranges) {
				r.ok("%s holds the %d ranges", nginxConf, n)
			} else {
				r.bad("%s differs from the ranges on record: run cf-origin refresh", nginxConf)
			}
			full, _ := run("nginx", "-T")
			loaded := len(setRealIPLine.FindAllString(full, -1))
			if loaded >= n && cfHeaderLine.MatchString(full) {
				r.ok("nginx reads it (%d set_real_ip_from lines, real_ip_header CF-Connecting-IP)", loaded)
			} else {
				r.bad("nginx does not read the file (%d set_real_ip_from lines in its full configuration)", loaded)
			}
			if _, ok := run("nginx", "-t"); ok {
				r.ok("nginx -t passes")
			} else {
				r.bad("nginx -t fails")
			}
		}
		forgedHeaderTest(r)
	} else {
		r.info("not installed")
	}

	fmt.Println("what the logs show (last 2000 requests of the logs written today):")
	for _, kind := range []string{"nginx", "apache"} {
		files := accessLogs(kind)
		if len(files) == 0 {
			r.info("%s: no access log written in the last day", kind)
			continue
		}
		var lines []string
		for _, f := range files {
			lines = append(lines, tailLines(f, 2000)...)
		}
		if len(lines) > 2000 {
			lines = lines[len(lines)-2000:]
		}
		inside, total := countInside(firstFields(lines), ranges)
		if inside == 0 {
			r.ok("%s: none of %d requests is logged with a Cloudflare address", kind, total)
		} else {
			r.warn("%s: %d of %d requests are logged with a Cloudflare address instead of the visitor's (expected only for requests from before cf-origin was set up)", kind, inside, total)
		}
	}
	if hasNginx() && (have("apache2ctl") || have("httpd")) {
		mods, ok := run("apache2ctl", "-M")
		if !ok {
			mods, _ = run("httpd", "-M")
		}
		if apacheModule.MatchString(mods) {
			r.ok("apache behind nginx: it has a module that takes over the address nginx hands it")
		} else {
			r.warn("apache behind nginx has neither mod_remoteip nor mod_rpaf: its logs and ModSecurity see nginx, not the visitor")
		}
	}

	fmt.Println("fail2ban:")
	if !cfg.useFail2ban() {
		r.info("not used")
	} else if !hasFail2ban() {
		r.bad("fail2ban is switched on in the settings but is not running")
	} else {
		if miss := f2bMissing(ranges); len(miss) == 0 {
			r.ok("all %d jails ignore all %d ranges", len(f2bJails()), n)
		} else {
			r.bad("%d range/jail pairs are not ignored (first: %s): a jail could ban Cloudflare", len(miss), miss[0])
		}
		if platform() == "plesk" {
			if rec, ok := pleskRecorded(); !ok {
				r.warn("could not read Plesk's list of trusted addresses (plesk bin ip_ban --trusted)")
			} else if lost := minus(ranges, rec); len(lost) == 0 {
				r.ok("Plesk's own list of trusted addresses holds all %d ranges", n)
			} else {
				r.bad("%d ranges are missing in Plesk's own list of trusted addresses (first: %s): run cf-origin refresh", len(lost), lost[0])
			}
		}
		banned := f2bBanned()
		if inside, _ := countInside(banned, ranges); inside == 0 {
			r.ok("no Cloudflare address is banned now (%d bans looked at)", len(banned))
		} else {
			r.bad("%d Cloudflare addresses are banned right now: unban them (fail2ban-client unban ADDRESS)", inside)
		}
	}

	fmt.Println("upkeep:")
	if cfg.Cron {
		line := ""
		for _, l := range readLines(cronFile) {
			if strings.Contains(l, " refresh") && !strings.HasPrefix(l, "#") {
				line = l
			}
		}
		if line != "" {
			r.ok("cron: %s", line)
		} else {
			r.bad("cron is switched on in the settings but %s is missing: run cf-origin install --yes", cronFile)
		}
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", last, time.Local); err == nil {
			age := int(time.Since(t).Hours() / 24)
			limit := 3
			if cfg.Schedule == "weekly" {
				limit = 9
			}
			if age <= limit {
				r.ok("last good refresh %d days ago", age)
			} else {
				r.bad("last good refresh %d days ago: cron is not doing its work (see %s)", age, logFile)
			}
		}
	} else {
		r.info("no cron: the ranges change only when cf-origin refresh is run by hand")
	}
	if exists(logrotateFile) {
		// Ask logrotate itself, in its dry run, whether it would rotate the log.
		problem := ""
		if have("logrotate") {
			out, _ := run("logrotate", "-d", logrotateFile)
			for _, l := range strings.Split(out, "\n") {
				if strings.HasPrefix(strings.TrimSpace(l), "error:") {
					problem = strings.TrimSpace(l)
					break
				}
			}
		}
		if problem == "" {
			r.ok("log %s is rotated (%s)", logFile, logrotateFile)
		} else {
			r.bad("logrotate would not rotate %s: %s", logFile, problem)
		}
	} else {
		r.warn("no logrotate file for %s", logFile)
	}
	if cfg.Email != "" {
		if have("sendmail") || exists("/usr/sbin/sendmail") {
			r.ok("mail goes to %s (try it: cf-origin test-mail)", cfg.Email)
		} else {
			r.bad("mail to %s is wanted but there is no sendmail on this server", cfg.Email)
		}
	} else {
		r.info("no mail on failure or change")
	}
	if cfg.UpgradeURL == "" {
		if tag, err := latestRelease(); err != nil {
			r.info("could not ask for the latest release now")
		} else if newer(tag, version) {
			r.info("a newer release is out: %s (install it with: cf-origin upgrade)", tag)
		} else {
			r.ok("cf-origin %s is the latest release", version)
		}
	}
	lastFail := ""
	// Only a failed refresh that no good refresh has followed is news; a refused command is not.
	for _, l := range readLines(logFile) {
		if strings.Contains(l, "refresh FAILED") {
			lastFail = l
		} else if strings.Contains(l, "refresh ok") {
			lastFail = ""
		}
	}
	if lastFail != "" {
		if len(lastFail) > 160 {
			lastFail = lastFail[:160]
		}
		r.info("the last refresh failed: %s", lastFail)
	}

	if certs, _ := filepath.Glob(stateDir + "/certs/*"); len(certs) > 0 {
		fmt.Println("origin certificates installed by cf-origin:")
		for _, c := range certs {
			domain := filepath.Base(c)
			cert, err := readCertificate(c)
			if err != nil {
				r.bad("%s: the stored copy cannot be read", domain)
				continue
			}
			if days := int(time.Until(cert.NotAfter).Hours() / 24); days > 30 {
				if exists(apiCertMark(domain)) {
					r.ok("%s: valid for %d more days; cf-origin renews it through the API when under 30 are left", domain, days)
				} else {
					r.ok("%s: valid for %d more days", domain, days)
				}
			} else {
				r.bad("%s: only %d days left", domain, days)
			}
			presentedCheck(r, domain, cert)
		}
	}

	bansStatus(r, cfg)
	lockStatus(r)

	if token := apiToken(); token != "" {
		fmt.Println("Cloudflare account (API):")
		var v struct {
			Status    string `json:"status"`
			ExpiresOn string `json:"expires_on"`
		}
		if err := cfCall(token, "GET", "/user/tokens/verify", nil, &v); err != nil {
			r.bad("the stored token does not work any more: %v", err)
		} else if v.Status != "active" {
			r.bad("Cloudflare says the stored token is %s", v.Status)
		} else {
			r.ok("the stored token is accepted")
			if end, err := time.Parse(time.RFC3339, v.ExpiresOn); err == nil {
				if left := int(time.Until(end).Hours() / 24); left < 30 {
					r.warn("the token runs out in %d days (%s); certificates are no longer renewed then. Create a new one and run: cf-origin cloudflare connect", left, end.Format("2006-01-02"))
				} else {
					r.info("the token runs out on %s", end.Format("2006-01-02"))
				}
			}
			zones, sites, _, err := serverZones(token)
			if err != nil {
				r.info("the zones could not be listed (%v)", err)
			}
			for _, z := range zones {
				now, good, err := readPractice(token, z, practices[0])
				switch {
				case err != nil:
					r.info("%s: the SSL mode could not be read", z.Name)
				case good:
					r.ok("%s: SSL mode %s", z.Name, now)
				case now == "Full":
					r.warn("%s: SSL mode Full; Cloudflare does not check this server's certificate. Recommended: Full (strict)", z.Name)
				default:
					r.bad("%s (%s): SSL mode %s: Cloudflare talks to this server unencrypted or not at all over TLS", z.Name, strings.Join(sites[z.ID], ", "), now)
				}
			}
			r.info("all recommended settings: cf-origin cloudflare check")
		}
	}

	fmt.Println()
	if r.failed == 0 {
		if r.warned > 0 {
			fmt.Printf("RESULT: ok, %d warnings\n", r.warned)
		} else {
			fmt.Println("RESULT: ok")
		}
		return
	}
	fmt.Printf("RESULT: %d checks FAILED, %d warnings\n", r.failed, r.warned)
	os.Exit(1)
}

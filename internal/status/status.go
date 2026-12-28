package status

import (
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/bans"
	"github.com/sonole/cf-origin/internal/cert"
	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/cfranges"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/fail2ban"
	"github.com/sonole/cf-origin/internal/lock"
	"github.com/sonole/cf-origin/internal/nginx"
	"github.com/sonole/cf-origin/internal/practices"
	"github.com/sonole/cf-origin/internal/release"
	"github.com/sonole/cf-origin/internal/report"
	"github.com/sonole/cf-origin/internal/sys"
)

// AccessLogs finds the access logs of one web server that were written in the last day.
func AccessLogs(kind string) []string {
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

func FirstFields(lines []string) []string {
	var out []string
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 {
			out = append(out, f[0])
		}
	}
	return out
}

// forgedHeaderTest sends a request that names a visitor of its own from a non-Cloudflare address and looks up
// in the access log which address nginx wrote down for it.
func forgedHeaderTest(r *report.Report) {
	const fake = "203.0.113.77"
	token := fmt.Sprintf("cf-origin-probe-%d-%d", os.Getpid(), rand.Intn(1000000))
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, ip := range sys.LocalAddresses() {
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
	for _, f := range AccessLogs("nginx") {
		for _, l := range sys.TailLines(f, 5000) {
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
		r.Warn("forged-header test: the test request was not found in an nginx access log, so it proves nothing")
	case seen[fake]:
		r.Bad("forged-header test: nginx believed a CF-Connecting-IP header from a non-Cloudflare address")
	default:
		r.Ok("forged-header test: a CF-Connecting-IP header from a non-Cloudflare address is ignored (logged as %s)", strings.Join(list, " "))
	}
}

var setRealIPLine = regexp.MustCompile(`(?m)^\s*set_real_ip_from`)
var cfHeaderLine = regexp.MustCompile(`(?m)^\s*real_ip_header\s+CF-Connecting-IP`)
var apacheModule = regexp.MustCompile(`(?i)remoteip|rpaf`)

func Command() {
	sys.NeedRoot()
	cfg := config.Load()
	r := &report.Report{}
	fmt.Printf("cf-origin %s on %s | system: %s | %s\n", sys.Version, sys.Hostname(), sys.Platform(), time.Now().Format("2006-01-02 15:04:05 MST"))

	if self := sys.SelfPath(); self == sys.BinPath {
		r.Ok("installed at %s", sys.BinPath)
	} else {
		r.Warn("running from %s, not from %s", self, sys.BinPath)
	}
	mail := cfg.Email
	if mail == "" {
		mail = "none"
	}
	if sys.Exists(sys.EtcDir + "/config") {
		r.Ok("settings in %s/config (cron %v, fail2ban %s, mail %s)", sys.EtcDir, map[bool]string{true: "yes", false: "no"}[cfg.Cron], cfg.Fail2ban, mail)
	} else {
		r.Bad("no settings file %s/config: run cf-origin install", sys.EtcDir)
	}
	ranges := sys.ReadLines(sys.StateDir + "/ranges")
	n := len(ranges)
	last := strings.Join(sys.ReadLines(sys.StateDir+"/last-success"), "")
	if n > 0 {
		r.Ok("%d ranges on record, last good refresh %s", n, map[bool]string{true: "never", false: last}[last == ""])
	} else {
		r.Bad("no ranges on record: run cf-origin refresh")
	}

	fmt.Println("Cloudflare's list:")
	if live, err := cfranges.Fetch(); err != nil {
		r.Warn("could not fetch Cloudflare's list now, so it was not compared")
	} else if sys.Equal(live, ranges) {
		r.Ok("the ranges on this server are Cloudflare's current ones")
	} else {
		r.Bad("Cloudflare's list differs from this server's: run cf-origin refresh")
	}

	fmt.Println("nginx:")
	if nginx.Present() {
		if cur, err := os.ReadFile(sys.NginxConf); err != nil {
			r.Bad("%s is not there: run cf-origin refresh", sys.NginxConf)
		} else {
			if string(cur) == nginx.Text(ranges) {
				r.Ok("%s holds the %d ranges", sys.NginxConf, n)
			} else {
				r.Bad("%s differs from the ranges on record: run cf-origin refresh", sys.NginxConf)
			}
			full, _ := sys.Run("nginx", "-T")
			loaded := len(setRealIPLine.FindAllString(full, -1))
			if loaded >= n && cfHeaderLine.MatchString(full) {
				r.Ok("nginx reads it (%d set_real_ip_from lines, real_ip_header CF-Connecting-IP)", loaded)
			} else {
				r.Bad("nginx does not read the file (%d set_real_ip_from lines in its full configuration)", loaded)
			}
			if _, ok := sys.Run("nginx", "-t"); ok {
				r.Ok("nginx -t passes")
			} else {
				r.Bad("nginx -t fails")
			}
		}
		forgedHeaderTest(r)
	} else {
		r.Info("not installed")
	}

	fmt.Println("what the logs show (last 2000 requests of the logs written today):")
	for _, kind := range []string{"nginx", "apache"} {
		files := AccessLogs(kind)
		if len(files) == 0 {
			r.Info("%s: no access log written in the last day", kind)
			continue
		}
		var lines []string
		for _, f := range files {
			lines = append(lines, sys.TailLines(f, 2000)...)
		}
		if len(lines) > 2000 {
			lines = lines[len(lines)-2000:]
		}
		inside, total := cfranges.CountInside(FirstFields(lines), ranges)
		if inside == 0 {
			r.Ok("%s: none of %d requests is logged with a Cloudflare address", kind, total)
		} else {
			r.Warn("%s: %d of %d requests are logged with a Cloudflare address instead of the visitor's (expected only for requests from before cf-origin was set up)", kind, inside, total)
		}
	}
	if nginx.Present() && (sys.Have("apache2ctl") || sys.Have("httpd")) {
		mods, ok := sys.Run("apache2ctl", "-M")
		if !ok {
			mods, _ = sys.Run("httpd", "-M")
		}
		if apacheModule.MatchString(mods) {
			r.Ok("apache behind nginx: it has a module that takes over the address nginx hands it")
		} else {
			r.Warn("apache behind nginx has neither mod_remoteip nor mod_rpaf: its logs and ModSecurity see nginx, not the visitor")
		}
	}

	fmt.Println("fail2ban:")
	if !cfg.UseFail2ban() {
		r.Info("not used")
	} else if !fail2ban.Running() {
		r.Bad("fail2ban is switched on in the settings but is not running")
	} else {
		if miss := fail2ban.Missing(ranges); len(miss) == 0 {
			r.Ok("all %d jails ignore all %d ranges", len(fail2ban.Jails()), n)
		} else {
			r.Bad("%d range/jail pairs are not ignored (first: %s): a jail could ban Cloudflare", len(miss), miss[0])
		}
		if sys.Platform() == "plesk" {
			if rec, ok := fail2ban.PleskRecorded(); !ok {
				r.Warn("could not read Plesk's list of trusted addresses (plesk bin ip_ban --trusted)")
			} else if lost := sys.Minus(ranges, rec); len(lost) == 0 {
				r.Ok("Plesk's own list of trusted addresses holds all %d ranges", n)
			} else {
				r.Bad("%d ranges are missing in Plesk's own list of trusted addresses (first: %s): run cf-origin refresh", len(lost), lost[0])
			}
		}
		banned := fail2ban.Banned()
		if inside, _ := cfranges.CountInside(banned, ranges); inside == 0 {
			r.Ok("no Cloudflare address is banned now (%d bans looked at)", len(banned))
		} else {
			r.Bad("%d Cloudflare addresses are banned right now: unban them (fail2ban-client unban ADDRESS)", inside)
		}
	}

	fmt.Println("upkeep:")
	if cfg.Cron {
		line := ""
		for _, l := range sys.ReadLines(sys.CronFile) {
			if strings.Contains(l, " refresh") && !strings.HasPrefix(l, "#") {
				line = l
			}
		}
		if line != "" {
			r.Ok("cron: %s", line)
		} else {
			r.Bad("cron is switched on in the settings but %s is missing: run cf-origin install --yes", sys.CronFile)
		}
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", last, time.Local); err == nil {
			age := int(time.Since(t).Hours() / 24)
			limit := 3
			if cfg.Schedule == "weekly" {
				limit = 9
			}
			if age <= limit {
				r.Ok("last good refresh %d days ago", age)
			} else {
				r.Bad("last good refresh %d days ago: cron is not doing its work (see %s)", age, sys.LogFile)
			}
		}
	} else {
		r.Info("no cron: the ranges change only when cf-origin refresh is run by hand")
	}
	if sys.Exists(sys.LogrotateFile) {
		// Ask logrotate itself, in its dry run, whether it would rotate the log.
		problem := ""
		if sys.Have("logrotate") {
			out, _ := sys.Run("logrotate", "-d", sys.LogrotateFile)
			for _, l := range strings.Split(out, "\n") {
				if strings.HasPrefix(strings.TrimSpace(l), "error:") {
					problem = strings.TrimSpace(l)
					break
				}
			}
		}
		if problem == "" {
			r.Ok("log %s is rotated (%s)", sys.LogFile, sys.LogrotateFile)
		} else {
			r.Bad("logrotate would not rotate %s: %s", sys.LogFile, problem)
		}
	} else {
		r.Warn("no logrotate file for %s", sys.LogFile)
	}
	if cfg.Email != "" {
		if sys.Have("sendmail") || sys.Exists("/usr/sbin/sendmail") {
			r.Ok("mail goes to %s (try it: cf-origin test-mail)", cfg.Email)
		} else {
			r.Bad("mail to %s is wanted but there is no sendmail on this server", cfg.Email)
		}
	} else {
		r.Info("no mail on failure or change")
	}
	if cfg.UpgradeURL == "" {
		if tag, err := release.Latest(); err != nil {
			r.Info("could not ask for the latest release now")
		} else if release.Newer(tag, sys.Version) {
			r.Info("a newer release is out: %s (install it with: cf-origin upgrade)", tag)
		} else {
			r.Ok("cf-origin %s is the latest release", sys.Version)
		}
	}
	lastFail := ""
	// Only a failed refresh that no good refresh has followed is news; a refused command is not.
	for _, l := range sys.ReadLines(sys.LogFile) {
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
		r.Info("the last refresh failed: %s", lastFail)
	}

	if certs, _ := filepath.Glob(sys.StateDir + "/certs/*"); len(certs) > 0 {
		fmt.Println("origin certificates installed by cf-origin:")
		for _, c := range certs {
			domain := filepath.Base(c)
			stored, err := cert.Read(c)
			if err != nil {
				r.Bad("%s: the stored copy cannot be read", domain)
				continue
			}
			if days := int(time.Until(stored.NotAfter).Hours() / 24); days > 30 {
				if sys.Exists(cert.APIMark(domain)) {
					r.Ok("%s: valid for %d more days; cf-origin renews it through the API when under 30 are left", domain, days)
				} else {
					r.Ok("%s: valid for %d more days", domain, days)
				}
			} else {
				r.Bad("%s: only %d days left", domain, days)
			}
			cert.PresentedCheck(r, domain, stored)
		}
	}

	bans.Status(r, cfg)
	lock.Status(r)

	if token := cfapi.Token(); token != "" {
		fmt.Println("Cloudflare account (API):")
		var v struct {
			Status    string `json:"status"`
			ExpiresOn string `json:"expires_on"`
		}
		if err := cfapi.Call(token, "GET", "/user/tokens/verify", nil, &v); err != nil {
			r.Bad("the stored token does not work any more: %v", err)
		} else if v.Status != "active" {
			r.Bad("Cloudflare says the stored token is %s", v.Status)
		} else {
			r.Ok("the stored token is accepted")
			if end, err := time.Parse(time.RFC3339, v.ExpiresOn); err == nil {
				if left := int(time.Until(end).Hours() / 24); left < 30 {
					r.Warn("the token runs out in %d days (%s); certificates are no longer renewed then. Create a new one and run: cf-origin cloudflare connect", left, end.Format("2006-01-02"))
				} else {
					r.Info("the token runs out on %s", end.Format("2006-01-02"))
				}
			}
			zones, sites, _, err := cfapi.ServerZones(token)
			if err != nil {
				r.Info("the zones could not be listed (%v)", err)
			}
			for _, z := range zones {
				now, good, err := practices.Read(token, z, practices.All[0])
				switch {
				case err != nil:
					r.Info("%s: the SSL mode could not be read", z.Name)
				case good:
					r.Ok("%s: SSL mode %s", z.Name, now)
				case now == "Full":
					r.Warn("%s: SSL mode Full; Cloudflare does not check this server's certificate. Recommended: Full (strict)", z.Name)
				default:
					r.Bad("%s (%s): SSL mode %s: Cloudflare talks to this server unencrypted or not at all over TLS", z.Name, strings.Join(sites[z.ID], ", "), now)
				}
			}
			r.Info("all recommended settings: cf-origin cloudflare check")
		}
	}

	fmt.Println()
	if r.Failed == 0 {
		if r.Warned > 0 {
			fmt.Printf("RESULT: ok, %d warnings\n", r.Warned)
		} else {
			fmt.Println("RESULT: ok")
		}
		return
	}
	fmt.Printf("RESULT: %d checks FAILED, %d warnings\n", r.Failed, r.Warned)
	os.Exit(1)
}

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// newer reports whether version a is higher than b (dotted numbers; anything after a dash is ignored).
func newer(a, b string) bool {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func versionParts(v string) []int {
	v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "-")
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

// latestRelease asks where the releases live for the tag of the newest one, e.g. "v1.2.3".
func latestRelease() (string, error) {
	b, err := get(latestURL, 1<<20)
	if err != nil {
		return "", err
	}
	var r struct {
		Tag string `json:"tag_name"`
	}
	if json.Unmarshal(b, &r) != nil || len(versionParts(r.Tag)) < 2 || strings.ContainsAny(r.Tag, "/ \n") {
		return "", fmt.Errorf("no usable release found at %s", latestURL)
	}
	return r.Tag, nil
}

func cmdUpgrade(args []string) {
	needRoot()
	cfg := loadConfig()
	force, check, src := false, false, ""
	for _, a := range args {
		switch a {
		case "--force":
			force = true
		case "--check":
			check = true
		default:
			src = a
		}
	}
	if src == "" {
		src = cfg.UpgradeURL
	}
	if src == "" {
		// The usual way: ask for the newest release first, and download only when it is newer.
		tag, err := latestRelease()
		if err != nil {
			die("could not find out the latest release: %v", err)
		}
		if !newer(tag, version) && !force {
			fmt.Printf("cf-origin %s is installed and %s is the latest release: nothing to do\n", version, tag)
			return
		}
		fmt.Printf("cf-origin %s is installed, the latest release is %s\n", version, tag)
		if check {
			fmt.Println("Install it with: cf-origin upgrade")
			return
		}
		src = releaseBase + "/download/" + tag + "/cf-origin-linux-{arch}"
	} else if check {
		die("--check asks for the latest release; it does not go with a file or URL")
	}
	src = strings.ReplaceAll(src, "{arch}", runtime.GOARCH)

	os.MkdirAll(stateDir, 0o755)
	tmp := stateDir + "/upgrade-candidate"
	defer os.Remove(tmp)
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		body, err := get(src, 100<<20)
		if err != nil {
			die("%v", err)
		}
		// A download is only used when the checksum published next to it agrees.
		sumText, err := get(src+".sha256", 1<<10)
		if err != nil {
			die("no checksum at %s.sha256, so the download is not used; nothing changed", src)
		}
		sum := sha256.Sum256(body)
		want := strings.Fields(string(sumText))
		if len(want) == 0 || !strings.EqualFold(want[0], hex.EncodeToString(sum[:])) {
			die("the download does not match its checksum; nothing changed")
		}
		if err := os.WriteFile(tmp, body, 0o755); err != nil {
			die("%v", err)
		}
	} else {
		if err := copyFile(src, tmp, 0o755); err != nil {
			die("cannot read %s", src)
		}
	}
	os.Chmod(tmp, 0o755)
	out, ok := run(tmp, "version")
	newV, isOurs := strings.CutPrefix(out, "cf-origin ")
	if !ok || !isOurs || strings.ContainsAny(newV, " \n") {
		die("what came from %s is not a cf-origin that runs on this machine; nothing changed", src)
	}
	if !newer(newV, version) && !force {
		fmt.Printf("cf-origin %s is installed, %s has %s: nothing to do (--force installs it anyway)\n", version, src, newV)
		return
	}
	backup := stateDir + "/backup/cf-origin-" + version
	if err := copyFile(binPath, backup, 0o755); err != nil {
		die("could not keep the old program: %v", err)
	}
	if err := copyFile(tmp, binPath, 0o755); err != nil {
		die("could not replace %s: %v", binPath, err)
	}
	logf("upgrade: %s -> %s from %s", version, newV, src)
	fmt.Printf("cf-origin %s -> %s (the old one is kept as %s)\n", version, newV, backup)
	// From here on the new version does the work: its own migration, cron line, refresh and checks.
	if runShow(binPath, "install", "--yes") {
		return
	}
	fmt.Printf("The new version did not pass its own checks. To go back: install -m 755 %s %s && %s install --yes\n", backup, binPath, binPath)
	os.Exit(1)
}

func cmdTestMail() {
	needRoot()
	cfg := loadConfig()
	if cfg.Email == "" {
		die("no mail address in the settings: cf-origin install --yes --email ADDRESS")
	}
	_, before := mailLogStatus(cfg.Email)
	if err := notify(cfg, "test mail", "This is the test mail of cf-origin. Mail like this comes when a refresh fails or Cloudflare changes its ranges."); err != nil {
		die("could not hand the mail to sendmail: %v", err)
	}
	from := cfg.From
	if from == "" {
		from = "root@" + hostname()
	}
	fmt.Printf("handed to the mail system: from %s to %s\n", from, cfg.Email)
	// Handing it over is not delivery. The mail log says what the receiving side answered.
	// Only a line that was not there before this mail counts: an older mail to the same address proves nothing.
	status := ""
	for i := 0; i < 10 && status == ""; i++ {
		time.Sleep(2 * time.Second)
		if s, n := mailLogStatus(cfg.Email); n > before {
			status = s
		}
	}
	switch {
	case status == "":
		fmt.Println("The mail log shows nothing about it yet. Look for the mail (also in the spam folder), or in the mail log for " + cfg.Email)
	case strings.HasPrefix(status, "sent"):
		fmt.Println("The mail system says: " + status)
		fmt.Println("The receiving side took it. If it is not in the inbox, look in the spam folder.")
	default:
		fmt.Println("The mail system says: " + status)
		fmt.Println("NOT delivered. If the answer speaks of authentication, SPF or DKIM, set a sender on a domain of this server:\n  cf-origin install --yes --from ADDRESS")
		os.Exit(1)
	}
}

// mailLogStatus returns what the mail log says about the newest mail to the address ("sent (250 ...)",
// "bounced (...)", "deferred (...)", or nothing) and how many such lines the log holds.
func mailLogStatus(to string) (string, int) {
	status, count := "", 0
	for _, f := range []string{"/var/log/maillog", "/var/log/mail.log"} {
		for _, l := range tailLines(f, 100000) {
			if !strings.Contains(l, "to=<"+to+">") {
				continue
			}
			if _, s, ok := strings.Cut(l, "status="); ok {
				status = s
				count++
			}
		}
	}
	if len(status) > 300 {
		status = status[:300]
	}
	return status, count
}

func cmdUninstall(args []string) {
	needRoot()
	yes := len(args) > 0 && args[0] == "--yes"
	old := readLines(stateDir + "/ranges")
	// Say what it means before anything is taken away: a site that is still proxied needs what is removed here.
	var proxied []string
	for _, d := range serverSites() {
		if ok, _ := isProxied(d, old); ok {
			proxied = append(proxied, d)
		}
	}
	if len(proxied) > 0 {
		fmt.Printf("Still behind Cloudflare's proxy: %s\n", strings.Join(proxied, ", "))
		fmt.Println("Without cf-origin their logs show Cloudflare's addresses instead of the visitors', and fail2ban")
		fmt.Println("can ban Cloudflare, which blocks the site for everybody. Switch the proxy off in Cloudflare first")
		fmt.Println("(DNS > Records > Proxy status), or go on knowing this.")
		if !yes {
			tty, err := os.Open("/dev/tty")
			if err != nil || !isTerminal(os.Stdout) {
				die("not removed. To remove anyway: cf-origin uninstall --yes")
			}
			fmt.Print("Remove anyway? Type yes: ")
			l, _ := bufio.NewReader(tty).ReadString('\n')
			tty.Close()
			if strings.TrimSpace(l) != "yes" {
				die("not removed")
			}
		}
	}
	// Certificates stay where they are. The record of what each site had before goes with the state, so print it.
	if before, _ := filepath.Glob(stateDir + "/cert-before-*"); len(before) > 0 {
		fmt.Println("Certificates are not touched: the sites keep the origin certificate. To give a site back what it had before:")
		for _, f := range before {
			d := strings.TrimPrefix(filepath.Base(f), "cert-before-")
			name := strings.Join(readLines(f), "")
			if name == "" {
				name = "NAME OF THE OLD ONE"
			}
			fmt.Printf("  plesk bin site --update %s -certificate-name '%s'\n", d, name)
		}
		fmt.Println("  (only with the proxy off, or while that certificate is still valid: \"Full (strict)\" refuses an expired one.)")
	}
	os.Remove(cronFile)
	os.Remove(logrotateFile)
	if cfg := loadConfig(); cfg.BansCF {
		if token := apiToken(); token != "" {
			if _, n, err := cfBansSync(token, nil); err == nil {
				fmt.Printf("bans: %d rules removed at Cloudflare\n", n)
			} else {
				fmt.Printf("bans: the rules at Cloudflare could NOT be removed (%v). Delete them by hand: Security > WAF > Tools, note \"%s\"\n", err, cfBanNote())
			}
		} else {
			fmt.Printf("bans: rules were left at Cloudflare. Delete them by hand: Security > WAF > Tools, note \"%s\"\n", cfBanNote())
		}
	}
	if zoneLocked() {
		zoneUnlockAtCloudflare()
	}
	os.Remove(bansConf)
	if locked() {
		os.Remove(lockConf)
		fmt.Println("lock: taken off (nginx answers every HTTPS client again)")
	}
	if exists(nginxConf) {
		os.Remove(nginxConf)
		if _, ok := run("nginx", "-t"); ok {
			nginxReload()
			fmt.Printf("nginx: %s removed, reloaded\n", nginxConf)
		} else {
			fmt.Printf("nginx: %s removed, but nginx -t fails now: look at it\n", nginxConf)
		}
	}
	if hasFail2ban() {
		if platform() == "plesk" {
			for _, r := range old {
				run("plesk", "bin", "ip_ban", "--remove-trusted", r)
			}
		} else {
			os.Remove(f2bFile)
			run("fail2ban-client", "reload")
		}
		fmt.Println("fail2ban: Cloudflare's ranges are not trusted any more")
	}
	if exists(tokenFile) {
		fmt.Println("The Cloudflare API token stored here is removed with the settings. It is still valid at Cloudflare:")
		fmt.Println("delete it there too (https://dash.cloudflare.com/profile/api-tokens).")
	}
	os.RemoveAll(etcDir)
	os.RemoveAll(stateDir)
	fmt.Printf("Removed. Left in place: %s, certificates assigned in Plesk or stored under %s, and %s itself (rm %s).\n", logFile, certDir, binPath, binPath)
	fmt.Println("If a site is still behind Cloudflare's proxy, its logs and fail2ban see Cloudflare's addresses again.")
}

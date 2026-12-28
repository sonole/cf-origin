package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

var (
	binPath       = env("CF_ORIGIN_BIN", "/usr/local/sbin/cf-origin")
	etcDir        = env("CF_ORIGIN_ETC", "/etc/cf-origin")
	stateDir      = env("CF_ORIGIN_STATE", "/var/lib/cf-origin")
	logFile       = env("CF_ORIGIN_LOG", "/var/log/cf-origin.log")
	nginxConf     = env("CF_ORIGIN_NGINX_CONF", "/etc/nginx/conf.d/00-cf-origin-realip.conf")
	urlV4         = env("CF_ORIGIN_URL_V4", "https://www.cloudflare.com/ips-v4")
	urlV6         = env("CF_ORIGIN_URL_V6", "https://www.cloudflare.com/ips-v6")
	f2bFile       = "/etc/fail2ban/jail.d/zz-cf-origin.local"
	cronFile      = "/etc/cron.d/cf-origin"
	logrotateFile = "/etc/logrotate.d/cf-origin"
	certDir       = "/etc/ssl/cf-origin"
	quiet         = false
)

// Where releases live. The two addresses can be pointed elsewhere (a mirror, the tests).
const repo = "sonole/cf-origin"

var (
	latestURL   = env("CF_ORIGIN_LATEST_URL", "https://api.github.com/repos/"+repo+"/releases/latest")
	releaseBase = env("CF_ORIGIN_RELEASE_BASE", "https://github.com/"+repo+"/releases")
)

func say(format string, a ...any) {
	if !quiet {
		fmt.Printf(format+"\n", a...)
	}
}

func logf(format string, a ...any) {
	os.MkdirAll(filepath.Dir(logFile), 0o755)
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
}

func note(format string, a ...any) { say(format, a...); logf(format, a...) }

func die(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	fmt.Fprintln(os.Stderr, "STOP: "+msg)
	logf("STOP: %s", msg)
	os.Exit(1)
}

func needRoot() {
	if os.Geteuid() != 0 {
		die("run as root")
	}
}

func have(name string) bool { _, err := exec.LookPath(name); return err == nil }

// run returns the combined output of a command, trimmed, and whether it ended well.
func run(name string, args ...string) (string, bool) {
	var buf bytes.Buffer
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = &buf, &buf
	err := c.Run()
	return strings.TrimSpace(buf.String()), err == nil
}

// runShow runs a command with its output on this terminal.
func runShow(name string, args ...string) bool {
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr, c.Stdin = os.Stdout, os.Stderr, os.Stdin
	return c.Run() == nil
}

func hostname() string {
	if out, ok := run("hostname", "-f"); ok && out != "" {
		return out
	}
	h, _ := os.Hostname()
	return h
}

func platform() string {
	if have("plesk") {
		return "plesk"
	}
	return "plain"
}

func readLines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func writeFile(path, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func equal(a, b []string) bool { return strings.Join(a, "\n") == strings.Join(b, "\n") }

// minus returns the items of a that are not in b.
func minus(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func orNone(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, " ")
}

// sendmail hands a mail to the local mail system. No address in the settings: nothing to do.
func notify(cfg config, subject, body string) error {
	if cfg.Email == "" {
		return nil
	}
	sm, err := exec.LookPath("sendmail")
	if err != nil {
		sm = "/usr/sbin/sendmail"
	}
	if !exists(sm) {
		logf("no sendmail on this server, mail not sent: %s", subject)
		return fmt.Errorf("no sendmail on this server")
	}
	h := hostname()
	// A sender on a domain of this server with SPF and DKIM is what the big mail providers accept;
	// mail from root@ the host name is often refused by them.
	from, args := "root@"+h, []string{"-t"}
	if cfg.From != "" {
		from, args = cfg.From, []string{"-t", "-f", cfg.From}
	}
	msg := fmt.Sprintf("To: %s\nFrom: cf-origin <%s>\nSubject: [cf-origin] %s (%s)\n\n%s\n\n-- \ncf-origin %s on %s\n",
		cfg.Email, from, subject, h, body, version, h)
	c := exec.Command(sm, args...)
	c.Stdin = strings.NewReader(msg)
	return c.Run()
}

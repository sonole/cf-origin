package sys

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func OrNothing(list []string) string {
	if len(list) == 0 {
		return "nothing"
	}
	return strings.Join(list, " ")
}

func NonEmpty(list ...string) []string {
	var out []string
	for _, x := range list {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func Env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

var (
	BinPath  = Env("CF_ORIGIN_BIN", "/usr/local/sbin/cf-origin")
	EtcDir   = Env("CF_ORIGIN_ETC", "/etc/cf-origin")
	StateDir = Env("CF_ORIGIN_STATE", "/var/lib/cf-origin")
	LogFile  = Env("CF_ORIGIN_LOG", "/var/log/cf-origin.log")
	// NginxConf is the file that makes the web server take the visitor's address from Cloudflare's header: nginx's,
	// or Apache's where Apache faces Cloudflare itself.
	NginxConf     = Env("CF_ORIGIN_NGINX_CONF", WebConfDir()+"/00-cf-origin-realip.conf")
	URLV4         = Env("CF_ORIGIN_URL_V4", "https://www.cloudflare.com/ips-v4")
	URLV6         = Env("CF_ORIGIN_URL_V6", "https://www.cloudflare.com/ips-v6")
	F2bFile       = "/etc/fail2ban/jail.d/zz-cf-origin.local"
	CronFile      = "/etc/cron.d/cf-origin"
	LogrotateFile = "/etc/logrotate.d/cf-origin"
	CertDir       = "/etc/ssl/cf-origin"
	Quiet         = false
)

// Where releases live. The two addresses can be pointed elsewhere (a mirror, the tests).
const repo = "sonole/cf-origin"

var (
	LatestURL   = Env("CF_ORIGIN_LATEST_URL", "https://api.github.com/repos/"+repo+"/releases/latest")
	ReleaseBase = Env("CF_ORIGIN_RELEASE_BASE", "https://github.com/"+repo+"/releases")
)

func Say(format string, a ...any) {
	if !Quiet {
		fmt.Printf(format+"\n", a...)
	}
}

func Logf(format string, a ...any) {
	os.MkdirAll(filepath.Dir(LogFile), 0o755)
	f, err := os.OpenFile(LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
}

func Note(format string, a ...any) { Say(format, a...); Logf(format, a...) }

func Die(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if styled && IsTerminal(os.Stderr) {
		fmt.Fprintln(os.Stderr, cRed+cBold+"STOP:"+cReset+" "+msg)
	} else {
		fmt.Fprintln(os.Stderr, "STOP: "+msg)
	}
	Logf("STOP: %s", msg)
	os.Exit(1)
}

func NeedRoot() {
	if os.Geteuid() != 0 {
		Die("run as root")
	}
}

func Have(name string) bool { _, err := exec.LookPath(name); return err == nil }

// Run returns the combined output of a command, trimmed, and whether it ended well.
func Run(name string, args ...string) (string, bool) {
	var buf bytes.Buffer
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = &buf, &buf
	err := c.Run()
	return strings.TrimSpace(buf.String()), err == nil
}

// RunShow runs a command with its output on this terminal.
func RunShow(name string, args ...string) bool {
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr, c.Stdin = os.Stdout, os.Stderr, os.Stdin
	return c.Run() == nil
}

func Hostname() string {
	if out, ok := Run("hostname", "-f"); ok && out != "" {
		return out
	}
	h, _ := os.Hostname()
	return h
}

// Web names the web server that faces Cloudflare: "nginx" (also when it stands in front of an Apache), "apache"
// when there is no nginx, or "" when there is neither.
func Web() string {
	switch {
	case Have("nginx"):
		return "nginx"
	case Have("apache2ctl") || Have("httpd") || Have("apachectl"):
		return "apache"
	}
	return ""
}

// ApacheRoot is the directory of Apache's configuration.
func ApacheRoot() string {
	if Exists("/etc/apache2") {
		return "/etc/apache2"
	}
	return "/etc/httpd"
}

// WebConfDir is where a file is read by the whole web server.
func WebConfDir() string {
	if Web() != "apache" {
		return "/etc/nginx/conf.d"
	}
	if d := ApacheRoot() + "/conf-enabled"; Exists(d) {
		return d
	}
	return ApacheRoot() + "/conf.d"
}

func Platform() string {
	if Have("plesk") {
		return "plesk"
	}
	return "plain"
}

// PlatformName is Platform as a person reads it.
func PlatformName() string {
	if Platform() == "plesk" {
		return "Plesk"
	}
	return "plain server (no panel)"
}

func ReadLines(path string) []string {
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

func WriteFile(path, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func Exists(path string) bool { _, err := os.Stat(path); return err == nil }

func Contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func Equal(a, b []string) bool { return strings.Join(a, "\n") == strings.Join(b, "\n") }

// Minus returns the items of a that are not in b.
func Minus(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func OrNone(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, " ")
}

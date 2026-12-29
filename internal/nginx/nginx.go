package nginx

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sonole/cf-origin/internal/sys"
)

func Present() bool { return sys.Have("nginx") }

func Text(ranges []string) string {
	var b strings.Builder
	b.WriteString("# Written by cf-origin. Do not edit: `cf-origin refresh` rewrites it.\n")
	b.WriteString("# The visitor's address behind Cloudflare's proxy. Only requests that come from these ranges may name the\n")
	b.WriteString("# visitor; for everybody else the header is ignored.\n")
	for _, r := range ranges {
		b.WriteString("set_real_ip_from " + r + ";\n")
	}
	b.WriteString("real_ip_header CF-Connecting-IP;\n")
	return b.String()
}

// SharedText is the file for a server where another file already sets real_ip_header CF-Connecting-IP: nginx
// takes that line only once, but set_real_ip_from as often as it comes. So this one brings the ranges alone and
// leaves the other file as it is.
func SharedText(ranges []string, others []string) string {
	var b strings.Builder
	b.WriteString("# Written by cf-origin. Do not edit: `cf-origin refresh` rewrites it.\n")
	b.WriteString("# The ranges of Cloudflare's proxy, kept current. The line `real_ip_header CF-Connecting-IP` is not here\n")
	b.WriteString("# because this file already sets it: " + strings.Join(others, " ") + "\n")
	b.WriteString("# If that file is removed one day, run `cf-origin refresh` and the line comes here.\n")
	for _, r := range ranges {
		b.WriteString("set_real_ip_from " + r + ";\n")
	}
	return b.String()
}

// Current is the text the file should hold now, and the other files it shares the header with (none: it has
// the header itself). It follows what is on disk: shared only when Apply found it had to be.
func Current(ranges []string) (text string, sharedWith []string) {
	old, err := os.ReadFile(sys.NginxConf)
	if err == nil && !realIPHeaderLine.Match(old) {
		if others := OtherRealIPFiles(); len(others) > 0 {
			return SharedText(ranges, others), others
		}
	}
	return Text(ranges), nil
}

var (
	realIPHeaderValue = regexp.MustCompile(`(?m)^\s*real_ip_header\s+([^;\s]+)\s*;`)
	realIPFromValue   = regexp.MustCompile(`(?m)^\s*set_real_ip_from\s+([^;\s]+)\s*;`)
)

// otherHeaders gives the header each other file names in real_ip_header.
func otherHeaders(others []string) map[string]string {
	out := map[string]string{}
	for _, p := range others {
		b, _ := os.ReadFile(p)
		for _, m := range realIPHeaderValue.FindAllStringSubmatch(string(b), -1) {
			out[p] = m[1]
		}
	}
	return out
}

// StaleRanges lists the set_real_ip_from entries of the other files that are not among the ranges: addresses
// nginx still believes although Cloudflare no longer lists them (or that never were Cloudflare's).
func StaleRanges(others []string, ranges []string) []string {
	known := map[string]bool{}
	for _, r := range ranges {
		known[r] = true
	}
	var out []string
	for _, p := range others {
		b, _ := os.ReadFile(p)
		for _, m := range realIPFromValue.FindAllStringSubmatch(string(b), -1) {
			if !known[m[1]] {
				out = append(out, m[1])
			}
		}
	}
	return out
}

func Reload() {
	if sys.Have("systemctl") {
		if _, ok := sys.Run("systemctl", "is-active", "nginx"); ok {
			sys.Run("systemctl", "reload", "nginx")
			return
		}
	}
	sys.Run("nginx", "-s", "reload")
}

var realIPHeaderLine = regexp.MustCompile(`(?m)^\s*real_ip_header`)

// OtherRealIPFiles lists nginx files besides ours that set real_ip_header: two in the same place are a duplicate.
func OtherRealIPFiles() []string {
	var out []string
	filepath.WalkDir("/etc/nginx", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == sys.NginxConf {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil && realIPHeaderLine.Match(b) {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// Apply writes the file when it differs, tests nginx and reloads it. If nginx refuses the new file, the
// previous state is put back and nginx is left alone.
func Apply(ranges []string) (changed bool, err error) {
	if v, _ := sys.Run("nginx", "-V"); !strings.Contains(v, "--with-http_realip_module") {
		return false, fmt.Errorf("this nginx is built without the realip module")
	}
	if !sys.Exists(filepath.Dir(sys.NginxConf)) {
		return false, fmt.Errorf("%s does not exist", filepath.Dir(sys.NginxConf))
	}
	want, shared := Current(ranges)
	old, readErr := os.ReadFile(sys.NginxConf)
	if readErr == nil && string(old) == want {
		return false, nil
	}
	if err := sys.WriteFile(sys.NginxConf, want, 0o644); err != nil {
		return false, err
	}
	out, ok := sys.Run("nginx", "-t")
	if ok {
		Reload()
		return true, nil
	}
	putBack := func() {
		if readErr == nil {
			sys.WriteFile(sys.NginxConf, string(old), 0o644)
		} else {
			os.Remove(sys.NginxConf)
		}
	}
	others := OtherRealIPFiles()
	// The header is set somewhere already. When it is the same header, the two can live side by side: this
	// file then brings the ranges only. nginx itself is asked, not guessed at: it says "duplicate".
	if shared == nil && len(others) > 0 && strings.Contains(out, "real_ip_header") && strings.Contains(out, "duplicate") {
		for p, h := range otherHeaders(others) {
			if !strings.EqualFold(h, "CF-Connecting-IP") {
				putBack()
				return false, fmt.Errorf("%s already sets real_ip_header %s, so this nginx takes the visitor's address from another header than Cloudflare's. That is a different setup (another proxy in front?) and cf-origin does not change it; nothing was changed.\nIf the line is a leftover, remove it and run cf-origin install again", p, h)
			}
		}
		if err := sys.WriteFile(sys.NginxConf, SharedText(ranges, others), 0o644); err != nil {
			putBack()
			return false, err
		}
		if out2, ok := sys.Run("nginx", "-t"); ok {
			Reload()
			sys.Note("nginx: %s already sets real_ip_header CF-Connecting-IP; it was left as it is, and %s brings the ranges only", strings.Join(others, " "), sys.NginxConf)
			return true, nil
		} else {
			out = out2
		}
	}
	putBack()
	msg := "nginx refused the new file, the old state was put back and nginx was not reloaded.\n" + out
	if len(others) > 0 {
		msg += "\nOther files that set real_ip_header (two in the same place are a duplicate): " + strings.Join(others, " ")
	}
	return false, fmt.Errorf("%s", msg)
}

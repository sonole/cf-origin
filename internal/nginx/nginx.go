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
	want := Text(ranges)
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
	if readErr == nil {
		sys.WriteFile(sys.NginxConf, string(old), 0o644)
	} else {
		os.Remove(sys.NginxConf)
	}
	msg := "nginx refused the new file, the old state was put back and nginx was not reloaded.\n" + out
	if others := OtherRealIPFiles(); len(others) > 0 {
		msg += "\nOther files that set real_ip_header (two in the same place are a duplicate): " + strings.Join(others, " ")
	}
	return false, fmt.Errorf("%s", msg)
}

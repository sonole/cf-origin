package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func hasNginx() bool { return have("nginx") }

func nginxText(ranges []string) string {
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

func nginxReload() {
	if have("systemctl") {
		if _, ok := run("systemctl", "is-active", "nginx"); ok {
			run("systemctl", "reload", "nginx")
			return
		}
	}
	run("nginx", "-s", "reload")
}

var realIPHeaderLine = regexp.MustCompile(`(?m)^\s*real_ip_header`)

// otherRealIPFiles lists nginx files besides ours that set real_ip_header: two in the same place are a duplicate.
func otherRealIPFiles() []string {
	var out []string
	filepath.WalkDir("/etc/nginx", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == nginxConf {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil && realIPHeaderLine.Match(b) {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// nginxApply writes the file when it differs, tests nginx and reloads it. If nginx refuses the new file, the
// previous state is put back and nginx is left alone.
func nginxApply(ranges []string) (changed bool, err error) {
	if v, _ := run("nginx", "-V"); !strings.Contains(v, "--with-http_realip_module") {
		return false, fmt.Errorf("this nginx is built without the realip module")
	}
	if !exists(filepath.Dir(nginxConf)) {
		return false, fmt.Errorf("%s does not exist", filepath.Dir(nginxConf))
	}
	want := nginxText(ranges)
	old, readErr := os.ReadFile(nginxConf)
	if readErr == nil && string(old) == want {
		return false, nil
	}
	if err := writeFile(nginxConf, want, 0o644); err != nil {
		return false, err
	}
	out, ok := run("nginx", "-t")
	if ok {
		nginxReload()
		return true, nil
	}
	if readErr == nil {
		writeFile(nginxConf, string(old), 0o644)
	} else {
		os.Remove(nginxConf)
	}
	msg := "nginx refused the new file, the old state was put back and nginx was not reloaded.\n" + out
	if others := otherRealIPFiles(); len(others) > 0 {
		msg += "\nOther files that set real_ip_header (two in the same place are a duplicate): " + strings.Join(others, " ")
	}
	return false, fmt.Errorf("%s", msg)
}

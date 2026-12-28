// Package apache does for an Apache that faces Cloudflare itself (no nginx in front) what package nginx does for
// nginx: the visitor's address through mod_remoteip, and the few things the other packages need to know about it.
package apache

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/sonole/cf-origin/internal/sys"
)

// Ctl is the command that knows this Apache's configuration: apache2ctl on Debian and Ubuntu (it sets the
// environment the configuration needs), httpd on the Red Hat family.
func Ctl() string {
	for _, c := range []string{"apache2ctl", "httpd", "apachectl"} {
		if sys.Have(c) {
			return c
		}
	}
	return ""
}

func Present() bool { return Ctl() != "" }

func Version() string {
	out, _ := sys.Run(Ctl(), "-v")
	if m := regexp.MustCompile(`Apache/[0-9.]+`).FindString(out); m != "" {
		return m
	}
	return "Apache"
}

func service() string {
	if sys.Exists("/etc/apache2") {
		return "apache2"
	}
	return "httpd"
}

// Test runs Apache's own check of its configuration.
func Test() (string, bool) { return sys.Run(Ctl(), "-t") }

func Reload() {
	if sys.Have("systemctl") {
		if _, ok := sys.Run("systemctl", "is-active", service()); ok {
			sys.Run("systemctl", "reload", service())
			return
		}
	}
	sys.Run(Ctl(), "-k", "graceful")
}

var includeLine = regexp.MustCompile(`(?m)^\s*\(\S+\)\s+(/\S+)\s*$`)

// Dump returns the text of every configuration file Apache reads, each under a line that names it.
func Dump() string {
	var files []string
	if out, ok := sys.Run(Ctl(), "-t", "-D", "DUMP_INCLUDES"); ok {
		for _, m := range includeLine.FindAllStringSubmatch(out, -1) {
			files = append(files, m[1])
		}
	}
	if len(files) == 0 { // an Apache too old for DUMP_INCLUDES: every file under its directory
		filepath.WalkDir(sys.ApacheRoot(), func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && (strings.HasSuffix(p, ".conf") || strings.HasSuffix(p, ".load")) && !strings.Contains(p, "-available/") {
				files = append(files, p)
			}
			return nil
		})
	}
	var b strings.Builder
	for _, f := range files {
		if text, err := os.ReadFile(f); err == nil {
			b.WriteString("# configuration file " + f + ":\n")
			b.Write(text)
			b.WriteString("\n")
		}
	}
	return b.String()
}

// without takes one file's part out of a dump.
func without(dump, file string) string {
	head := "# configuration file " + file + ":\n"
	i := strings.Index(dump, head)
	if i < 0 {
		return dump
	}
	rest := dump[i+len(head):]
	if j := strings.Index(rest, "# configuration file "); j >= 0 {
		return dump[:i] + rest[j:]
	}
	return dump[:i]
}

var logFormatLine = regexp.MustCompile(`(?m)^[ \t]*LogFormat[ \t]+"((?:[^"\\\n]|\\.)*)"[ \t]+(\S+)[ \t]*$`)

// logFormats returns the named log formats of this Apache that write the connection's address (%h), rewritten
// to write the visitor's (%a). Behind a proxy %h is not reliable for that; %a is what mod_remoteip sets.
func logFormats(dump string) []string {
	byName := map[string]string{}
	for _, m := range logFormatLine.FindAllStringSubmatch(without(dump, sys.NginxConf), -1) {
		if strings.Contains(m[1], "%h") {
			byName[m[2]] = strings.ReplaceAll(m[1], "%h", "%a")
		} else {
			delete(byName, m[2])
		}
	}
	var out []string
	for name, f := range byName {
		out = append(out, `LogFormat "`+f+`" `+name)
	}
	sort.Strings(out)
	return out
}

// Text is the file for mod_remoteip.
func Text(ranges []string) string { return textWith(ranges, logFormats(Dump())) }

func textWith(ranges, formats []string) string {
	var b strings.Builder
	b.WriteString("# Written by cf-origin. Do not edit: `cf-origin refresh` rewrites it.\n")
	b.WriteString("# The visitor's address behind Cloudflare's proxy (mod_remoteip). Only requests that come from these ranges\n")
	b.WriteString("# may name the visitor; for everybody else the header is ignored.\n")
	b.WriteString("RemoteIPHeader CF-Connecting-IP\n")
	for _, r := range ranges {
		b.WriteString("RemoteIPTrustedProxy " + r + "\n")
	}
	if len(formats) > 0 {
		b.WriteString("# The log formats of this server that wrote the connection's address (%h), with the visitor's (%a) instead,\n")
		b.WriteString("# so that the logs, and fail2ban which reads them, name the visitor and not Cloudflare.\n")
		b.WriteString(strings.Join(formats, "\n") + "\n")
	}
	return b.String()
}

func hasModule(name string) bool {
	mods, _ := sys.Run(Ctl(), "-M")
	return strings.Contains(mods, name+"_module")
}

// Apply writes the file when it differs, tests Apache and reloads it. If Apache refuses the new file, the
// previous state is put back and Apache is left alone.
func Apply(ranges []string) (changed bool, err error) {
	if !sys.Exists(filepath.Dir(sys.NginxConf)) {
		return false, fmt.Errorf("%s does not exist", filepath.Dir(sys.NginxConf))
	}
	enabledNow := false
	if !hasModule("remoteip") {
		if !sys.Have("a2enmod") {
			return false, fmt.Errorf("this Apache does not load mod_remoteip. Load it (LoadModule remoteip_module modules/mod_remoteip.so) and run again")
		}
		if out, ok := sys.Run("a2enmod", "-q", "remoteip"); !ok {
			return false, fmt.Errorf("mod_remoteip could not be switched on (a2enmod remoteip): %s", out)
		}
		enabledNow = true
	}
	want := Text(ranges)
	old, readErr := os.ReadFile(sys.NginxConf)
	if readErr == nil && string(old) == want && !enabledNow {
		return false, nil
	}
	if err := sys.WriteFile(sys.NginxConf, want, 0o644); err != nil {
		return false, err
	}
	out, ok := Test()
	if ok {
		Reload()
		return true, nil
	}
	if readErr == nil {
		sys.WriteFile(sys.NginxConf, string(old), 0o644)
	} else {
		os.Remove(sys.NginxConf)
	}
	if enabledNow {
		sys.Run("a2dismod", "-q", "remoteip")
	}
	return false, fmt.Errorf("Apache refused the new file, the old state was put back and Apache was not reloaded.\n%s", out)
}

var (
	vhostOne   = regexp.MustCompile(`(?m)^\S+:(\d+)\s+(\S+) \(`)
	vhostPort  = regexp.MustCompile(`^\S+:(\d+)\s+is a NameVirtualHost`)
	vhostNamed = regexp.MustCompile(`^\s+port (\d+) namevhost (\S+) \(`)
	vhostAlias = regexp.MustCompile(`^\s+(?:alias|wild alias) (\S+)`)
)

// Names lists the names Apache serves, as its own `-S` gives them. httpsOnly: those of port 443 alone.
func Names(httpsOnly bool) []string {
	out, _ := sys.Run(Ctl(), "-S")
	return namesFrom(out, httpsOnly)
}

func namesFrom(dumpS string, httpsOnly bool) []string {
	seen := map[string]bool{}
	var names []string
	port := ""
	add := func(n string) {
		n = strings.ToLower(n)
		if (httpsOnly && port != "443") || seen[n] {
			return
		}
		seen[n] = true
		names = append(names, n)
	}
	for _, l := range strings.Split(dumpS, "\n") {
		switch {
		case vhostPort.MatchString(l):
			port = vhostPort.FindStringSubmatch(l)[1]
		case vhostNamed.MatchString(l):
			m := vhostNamed.FindStringSubmatch(l)
			port = m[1]
			add(m[2])
		case vhostAlias.MatchString(l):
			add(vhostAlias.FindStringSubmatch(l)[1])
		case vhostOne.MatchString(l):
			m := vhostOne.FindStringSubmatch(l)
			port = m[1]
			add(m[2])
		}
	}
	return names
}

var (
	vhostBlock = regexp.MustCompile(`(?is)<VirtualHost[^>]*>(.*?)</VirtualHost>`)
	nameLine   = regexp.MustCompile(`(?im)^[ \t]*Server(?:Name|Alias)[ \t]+(.+)$`)
	docRoot    = regexp.MustCompile(`(?im)^[ \t]*DocumentRoot[ \t]+"?([^"\s]+)"?`)
)

// Roots gives the directory each name is served from.
func Roots() map[string]string {
	out := map[string]string{}
	for _, b := range vhostBlock.FindAllStringSubmatch(Dump(), -1) {
		root := docRoot.FindStringSubmatch(b[1])
		if root == nil || !sys.Exists(root[1]) {
			continue
		}
		for _, m := range nameLine.FindAllStringSubmatch(b[1], -1) {
			for _, n := range strings.Fields(m[1]) {
				n = strings.ToLower(n)
				if _, have := out[n]; !have && strings.Contains(n, ".") && !strings.ContainsAny(n, "*?") {
					out[n] = root[1]
				}
			}
		}
	}
	return out
}

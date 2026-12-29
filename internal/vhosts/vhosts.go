package vhosts

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/sonole/cf-origin/internal/apache"
	"github.com/sonole/cf-origin/internal/cfranges"
	"github.com/sonole/cf-origin/internal/nginx"
	"github.com/sonole/cf-origin/internal/sys"
)

var pleskCertLine = regexp.MustCompile(`(?m)^\s*Certificate:\s*(.*)$`)

// IsProxied says whether every address the name resolves to is one of Cloudflare's.
func IsProxied(domain string, ranges []string) (bool, []string) {
	addrs, _ := net.LookupHost(domain)
	inside, total := cfranges.CountInside(addrs, ranges)
	return total > 0 && inside == total, addrs
}

// ProxiedCheck: browsers do not trust an origin certificate, only Cloudflare may see it. So the name has to be proxied.
func ProxiedCheck(domain string, ranges []string, force bool) {
	ok, addrs := IsProxied(domain, ranges)
	if ok {
		fmt.Printf("  ok: %s resolves to Cloudflare (%s), so only Cloudflare will see this certificate\n", domain, strings.Join(addrs, " "))
		return
	}
	fmt.Printf("  %s resolves to: %s\n", domain, sys.OrNothing(addrs))
	if !force {
		sys.Die("%s is not behind Cloudflare's proxy. With an origin certificate installed, visitors would get a security warning. Switch the proxy on first (SSL mode Full (strict) works with the current certificate), or use --force", domain)
	}
	fmt.Printf("  --force: going on although %s is not proxied\n", domain)
}

var serverNameLine = regexp.MustCompile(`(?m)(?:^|[;{])\s*server_name\s+([^;]+);`)

// Sites lists the sites of this server: Plesk's own list, or else the names nginx serves.
func Sites() []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] || !strings.Contains(n, ".") || strings.ContainsAny(n, "*~^$\\ ") || net.ParseIP(n) != nil {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	if sys.Platform() == "plesk" {
		list, _ := sys.Run("plesk", "bin", "site", "--list")
		for _, l := range strings.Split(list, "\n") {
			add(l)
		}
	} else if sys.Web() == "apache" {
		for _, n := range apache.Names(false) {
			add(n)
		}
	} else if nginx.Present() {
		full, _ := sys.Run("nginx", "-T")
		for _, m := range serverNameLine.FindAllStringSubmatch(full, -1) {
			for _, n := range strings.Fields(m[1]) {
				add(n)
			}
		}
	}
	sort.Strings(out)
	if ignored := Ignored(); len(ignored) > 0 && !everySite {
		var kept []string
		for _, n := range out {
			if !sys.Contains(ignored, n) {
				kept = append(kept, n)
			}
		}
		out = kept
	}
	return out
}

// everySite makes Sites return the ignored ones too, for AllSites.
var everySite bool

// AllSites is Sites with the ignored ones: for what touches every site of the web server whatever the settings
// say, as the lock for the whole server does.
func AllSites() []string {
	everySite = true
	defer func() { everySite = false }()
	return Sites()
}

// Ignored lists the sites the settings tell cf-origin to leave alone (IGNORE_SITES). It is read here, from the
// file, because every other package asks this one for the sites.
func Ignored() []string {
	var out []string
	for _, l := range sys.ReadLines(sys.EtcDir + "/config") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "IGNORE_SITES="); ok {
			for _, n := range strings.FieldsFunc(strings.ToLower(strings.Trim(v, `"'`)), func(r rune) bool { return r == ',' || r == ' ' }) {
				out = append(out, n)
			}
		}
	}
	return out
}

func PleskCurrentCert(domain string) string {
	out, _ := sys.Run("plesk", "bin", "site", "--info", domain)
	if m := pleskCertLine.FindStringSubmatch(out); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

var (
	pleskRootLine = regexp.MustCompile(`(?mi)^\s*-*WWW-Root-*:?\s+(/\S+)`)
	serverBlock   = regexp.MustCompile(`(?m)^\s*server\s*\{`)
	rootLine      = regexp.MustCompile(`(?m)(?:^|[;{])\s*root\s+([^;\s]+);`)
)

// Roots gives the directory each site is served from, where it can be told: Plesk's own answer, or the root
// line of the nginx server block that names the site.
func Roots() map[string]string {
	out := map[string]string{}
	if sys.Platform() == "plesk" {
		for _, d := range Sites() {
			info, _ := sys.Run("plesk", "bin", "site", "--info", d)
			if m := pleskRootLine.FindStringSubmatch(info); m != nil && sys.Exists(m[1]) {
				out[d] = m[1]
			} else if p := "/var/www/vhosts/" + d + "/httpdocs"; sys.Exists(p) {
				out[d] = p
			}
		}
		return out
	}
	if sys.Web() == "apache" {
		return apache.Roots()
	}
	if !nginx.Present() {
		return out
	}
	full, _ := sys.Run("nginx", "-T")
	for _, block := range serverBlock.Split(full, -1)[1:] {
		root := rootLine.FindStringSubmatch(block)
		if root == nil || !sys.Exists(root[1]) {
			continue
		}
		for _, m := range serverNameLine.FindAllStringSubmatch(block, -1) {
			for _, n := range strings.Fields(m[1]) {
				n = strings.ToLower(n)
				if _, have := out[n]; !have && strings.Contains(n, ".") && !strings.ContainsAny(n, "*~^$\\") {
					out[n] = root[1]
				}
			}
		}
	}
	return out
}

package vhosts

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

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
	} else if nginx.Present() {
		full, _ := sys.Run("nginx", "-T")
		for _, m := range serverNameLine.FindAllStringSubmatch(full, -1) {
			for _, n := range strings.Fields(m[1]) {
				add(n)
			}
		}
	}
	sort.Strings(out)
	return out
}

func PleskCurrentCert(domain string) string {
	out, _ := sys.Run("plesk", "bin", "site", "--info", domain)
	if m := pleskCertLine.FindStringSubmatch(out); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

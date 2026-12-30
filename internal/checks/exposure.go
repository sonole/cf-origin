package checks

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"

	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/dnsq"
	"github.com/sonole/cf-origin/internal/report"
	"github.com/sonole/cf-origin/internal/sys"
)

// usualNames are the names tried in a zone when its records cannot be listed (no token).
var usualNames = []string{"www", "mail", "webmail", "smtp", "imap", "pop", "pop3", "mx", "ftp", "sftp", "ssh", "vpn", "cpanel", "whm", "plesk",
	"panel", "direct", "origin", "server", "host", "ns1", "ns2", "dev", "staging", "test", "api", "admin", "autodiscover", "autoconfig"}

var mailNames = map[string]bool{"mail": true, "smtp": true, "imap": true, "pop": true, "pop3": true, "mx": true}

type dnsRecord struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
}

// zoneNames gives the names of a zone to look at: all of them through the API, or else the usual ones.
func zoneNames(token, zone string) (names []string, complete bool) {
	if token != "" {
		if z, err := cfapi.ZoneFor(token, zone); err == nil {
			seen := map[string]bool{}
			for page := 1; page <= 50; page++ {
				var recs []dnsRecord
				if err := cfapi.Call(token, "GET", fmt.Sprintf("/zones/%s/dns_records?per_page=100&page=%d", z.ID, page), nil, &recs); err != nil {
					names = nil
					break
				}
				for _, rec := range recs {
					n := strings.ToLower(rec.Name)
					if (rec.Type == "A" || rec.Type == "AAAA" || rec.Type == "CNAME") && !rec.Proxied && !seen[n] && !strings.Contains(n, "*") {
						seen[n] = true
						names = append(names, n)
					}
				}
				if len(recs) == 0 {
					sort.Strings(names)
					return names, true
				}
			}
		}
	}
	names = []string{zone}
	for _, n := range usualNames {
		names = append(names, n+"."+zone)
	}
	return names, false
}

// Exposure says which names of the sites' domains resolve straight to this server. Cloudflare hides the address
// only behind proxied names; every other name that points here tells anybody where the server is.
func Exposure(r *report.Report, sites []string, locked bool) {
	r.Section("what gives this server's address away")
	local := map[string]bool{}
	for _, a := range sys.LocalAddresses() {
		if ip := net.ParseIP(a); ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
			local[ip.String()] = true
		}
	}
	// a server behind another address (NAT) can be told its public one
	for _, a := range strings.Split(os.Getenv("CF_ORIGIN_OWN_ADDRESSES"), ",") {
		if ip := net.ParseIP(strings.TrimSpace(a)); ip != nil {
			local[ip.String()] = true
		}
	}
	if len(local) == 0 {
		r.Info("this server has no public address of its own (it sits behind another address), so this cannot be checked from here. Name the address: CF_ORIGIN_OWN_ADDRESSES=ADDRESS cf-origin status")
		return
	}
	zones, _, _ := Zones(sites)
	if len(zones) == 0 {
		r.Info("no zone found in the DNS for the sites: not checked")
		return
	}
	pointsHere := func(name string) bool {
		addrs, _ := net.LookupHost(name)
		for _, a := range addrs {
			if ip := net.ParseIP(a); ip != nil && local[ip.String()] {
				return true
			}
		}
		return false
	}
	token := cfapi.Token()
	total := 0
	var hows []string
	for _, z := range sortedKeys(zones) {
		names, complete := zoneNames(token, z)
		mx, _ := dnsq.Query(z, dnsq.MX)
		for _, m := range mx {
			if !sys.Contains(names, m) && strings.HasSuffix(m, z) {
				names = append(names, m)
			}
		}
		if !complete && pointsHere("cf-origin-no-such-name-7q."+z) {
			r.Warn("%s: every name of the zone that is not defined resolves to this server (a wildcard record that is not proxied)", z)
			total++
			continue
		}
		var mail, other []string
		for _, n := range names {
			if !pointsHere(n) {
				continue
			}
			if sys.Contains(mx, n) || mailNames[strings.TrimSuffix(strings.TrimSuffix(n, z), ".")] {
				mail = append(mail, n)
			} else {
				other = append(other, n)
			}
		}
		total += len(mail) + len(other)
		how := "the usual names were tried; with a token cf-origin reads the zone's real list"
		if complete {
			how = "all records of the zone were read through the API"
		}
		if len(mail) > 0 {
			r.Info("%s: %s resolve(s) to this server. Mail needs that: a mail server cannot stand behind Cloudflare's proxy", z, strings.Join(mail, ", "))
		}
		if len(other) > 0 {
			r.Warn("%s: %s resolve(s) straight to this server, not through Cloudflare. Switch the proxy on for the name, or delete the record if nothing uses it", z, strings.Join(other, ", "))
		}
		if len(mail)+len(other) == 0 {
			r.Ok("%s: no name was found that resolves to this server", z)
			hows = append(hows, how)
		} else if !complete {
			r.Info("%s: %s", z, how)
		}
	}
	// how it was looked for is said once, not on the line of every zone
	for i, h := range hows {
		if !sys.Contains(hows[:i], h) {
			r.Info("where no name was found: %s", h)
		}
	}
	if total > 0 {
		if locked {
			r.Info("the address can be found, then; the lock is what keeps the sites closed to whoever finds it. Other services (mail, SSH, a panel) need the firewall")
		} else {
			r.Info("the address can be found, then, and the sites answer whoever asks it directly. cf-origin lock closes that way")
		}
	}
}

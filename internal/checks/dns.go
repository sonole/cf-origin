// Package checks holds the parts of the self-check that look beyond cf-origin's own installation: the DNS and
// mail records of the sites' domains, which names give the server's address away, and how the applications on
// the server deal with a proxy. They only read, and they warn: none of them can fail the check.
package checks

import (
	"net"
	"sort"
	"strings"

	"github.com/sonole/cf-origin/internal/dnsq"
	"github.com/sonole/cf-origin/internal/report"
	"github.com/sonole/cf-origin/internal/sys"
)

// Zones groups the sites by the DNS zone they belong to. unknown: sites for which no zone was found.
func Zones(sites []string) (zones map[string][]string, ns map[string][]string, unknown []string) {
	zones, ns = map[string][]string{}, map[string][]string{}
	cache := map[string]string{}
	for _, s := range sites {
		parent := s
		if i := strings.Index(s, "."); i > 0 && strings.Count(s, ".") > 1 {
			parent = s[i+1:]
		}
		z, ok := cache[parent]
		if !ok || !strings.HasSuffix(s, z) {
			var servers []string
			z, servers = dnsq.Zone(s)
			if z != "" {
				ns[z] = servers
			}
			cache[parent] = z
		}
		if z == "" {
			unknown = append(unknown, s)
			continue
		}
		zones[z] = append(zones[z], s)
	}
	return zones, ns, unknown
}

func sortedKeys(m map[string][]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func startsWith(records []string, prefix string) []string {
	var out []string
	for _, r := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), prefix) {
			out = append(out, strings.TrimSpace(r))
		}
	}
	return out
}

// dkimSelectors are the names mail systems commonly publish their key under. A zone cannot be asked for all of
// its selectors, so only these can be tried.
var dkimSelectors = []string{"default", "dkim", "mail", "selector1", "selector2", "google", "k1", "s1", "s2", "mx", "smtp"}

// DNS checks, for every zone of the sites: DNSSEC at the registry, and the three records that decide whether
// mail from the domain is believed (SPF, DKIM, DMARC). Then whether a DNS server listens here without need.
func DNS(r *report.Report, sites []string) {
	r.Section("DNS and mail records of the domains")
	zones, ns, unknown := Zones(sites)
	if len(unknown) > 0 {
		r.Info("no zone found in the DNS for %s: not checked", strings.Join(unknown, ", "))
	}
	for _, z := range sortedKeys(zones) {
		if ds, err := dnsq.DSRecords(z); err != nil {
			r.Info("%s: DNSSEC could not be looked up (%v)", z, err)
		} else if len(ds) > 0 {
			r.Ok("%s: DNSSEC is complete, the registry holds the DS record (key tag %s)", z, strings.Fields(ds[0])[0])
		} else {
			r.Info("%s: no DNSSEC (no DS record at the registry). If it was switched on at the DNS provider, the DS record has not been entered at the registrar yet", z)
		}
		mx, err := dnsq.Query(z, dnsq.MX)
		if err != nil {
			r.Info("%s: mail records could not be looked up (%v)", z, err)
			continue
		}
		txt, _ := dnsq.Query(z, dnsq.TXT)
		spf := startsWith(txt, "v=spf1")
		if len(mx) == 0 {
			if len(spf) == 0 {
				r.Info("%s: receives no mail (no MX). A record \"v=spf1 -all\" would tell the world that it sends none either", z)
			} else {
				r.Ok("%s: receives no mail (no MX); SPF: %s", z, sys.NoBreak(spf[0]))
			}
			continue
		}
		switch {
		case len(spf) == 0:
			r.Warn("%s: no SPF record. Mail from the domain is likely to be refused or to land in spam (Gmail refuses it)", z)
		case len(spf) > 1:
			r.Warn("%s: %d SPF records. Receivers treat that as an error: keep exactly one", z, len(spf))
		case strings.Contains(spf[0], "+all") || strings.HasSuffix(spf[0], " all"):
			r.Warn("%s: the SPF record lets everybody send for the domain: %s", z, spf[0])
		case strings.Contains(spf[0], "?all"):
			r.Warn("%s: the SPF record ends in \"?all\", which says nothing about other senders: %s", z, spf[0])
		default:
			r.Ok("%s: SPF: %s", z, sys.NoBreak(spf[0]))
		}
		dmarcTXT, _ := dnsq.Query("_dmarc."+z, dnsq.TXT)
		dmarc := startsWith(dmarcTXT, "v=dmarc1")
		switch {
		case len(dmarc) == 0:
			r.Warn("%s: no DMARC record (_dmarc.%s). Without it receivers decide by themselves what to do with forged mail", z, z)
		case strings.Contains(strings.ReplaceAll(strings.ToLower(dmarc[0]), " ", ""), ";p=none"):
			r.Info("%s: DMARC only reports (p=none); forged mail is still delivered. Move to quarantine once the reports look right", z)
		default:
			r.Ok("%s: DMARC: %s", z, sys.NoBreak(dmarc[0]))
		}
		found := ""
		for _, sel := range dkimSelectors {
			if k, _ := dnsq.Query(sel+"._domainkey."+z, dnsq.TXT); len(k) > 0 && strings.Contains(strings.ToLower(k[0]), "p=") {
				found = sel
				break
			}
		}
		if found != "" {
			r.Ok("%s: DKIM key published (selector \"%s\")", z, found)
		} else {
			r.Info("%s: no DKIM key under the usual selector names. Selectors cannot be listed: look for \"dkim=pass\" in the headers of a mail the domain sent", z)
		}
	}
	port53(r, zones, ns)
}

// port53 warns when a DNS server listens on this server for the outside although no zone is served from here.
func port53(r *report.Report, zones, ns map[string][]string) {
	if !sys.Have("ss") {
		return
	}
	out, _ := sys.Run("ss", "-H", "-lntu")
	var public []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || !strings.HasSuffix(f[4], ":53") {
			continue
		}
		addr := strings.TrimSuffix(f[4], ":53")
		if i := strings.Index(addr, "%"); i >= 0 { // [fe80::1]%eth0
			addr = addr[:i]
		}
		addr = strings.Trim(addr, "[]")
		if ip := net.ParseIP(addr); ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			continue // not reachable from outside this machine or its own network segment
		}
		if addr == "0.0.0.0" || addr == "*" || addr == "::" {
			addr = "every address"
		}
		if !sys.Contains(public, addr) {
			public = append(public, addr)
		}
	}
	if len(public) == 0 {
		return
	}
	local := sys.LocalAddresses()
	served := false
	for _, servers := range ns {
		for _, s := range servers {
			if addrs, _ := dnsq.Query(s, dnsq.A); len(addrs) > 0 && sys.Contains(local, addrs[0]) {
				served = true
			}
		}
	}
	if served {
		r.Ok("a DNS server listens on port 53, and a domain's nameservers point here")
		return
	}
	if len(zones) == 0 {
		return
	}
	r.Warn("a DNS server listens on port 53 for the outside (on %s), but no domain here has its nameservers on this server. "+
		"Stop it or close the port in the firewall: an open resolver or a forgotten zone is of use only to others", strings.Join(public, ", "))
}

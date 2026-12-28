package cfranges

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/sonole/cf-origin/internal/sys"
)

// parseRanges turns the two downloaded lists into one checked list. Anything that is not a clean address range,
// or a list that is suspiciously short, is an error: a bad download must never become the server's configuration.
func parseRanges(v4, v6 string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	n4, n6 := 0, 0
	for _, line := range strings.Split(v4+"\n"+v6, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil || p.Masked() != p {
			return nil, fmt.Errorf("the downloaded lists hold lines that are not address ranges")
		}
		if seen[p.String()] {
			continue
		}
		seen[p.String()] = true
		out = append(out, p.String())
		if p.Addr().Is4() {
			n4++
		} else {
			n6++
		}
	}
	if n4 < 5 || n6 < 3 {
		return nil, fmt.Errorf("the downloaded lists look too short (%d IPv4, %d IPv6 ranges)", n4, n6)
	}
	sort.Strings(out)
	return out, nil
}

func Fetch() ([]string, error) {
	v4, err := sys.Get(sys.URLV4, 1<<20)
	if err != nil {
		return nil, err
	}
	v6, err := sys.Get(sys.URLV6, 1<<20)
	if err != nil {
		return nil, err
	}
	return parseRanges(string(v4), string(v6))
}

func Prefixes(ranges []string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range ranges {
		if p, err := netip.ParsePrefix(r); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// CountInside says how many of the given addresses lie in the ranges, and how many were addresses at all.
func CountInside(addrs []string, ranges []string) (inside, total int) {
	nets := Prefixes(ranges)
	for _, a := range addrs {
		ip, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil {
			continue
		}
		total++
		ip = ip.Unmap()
		for _, n := range nets {
			if n.Contains(ip) {
				inside++
				break
			}
		}
	}
	return
}

package main

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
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

func get(url string, limit int64) ([]byte, error) {
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("could not fetch %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("could not fetch %s: status %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

func fetchRanges() ([]string, error) {
	v4, err := get(urlV4, 1<<20)
	if err != nil {
		return nil, err
	}
	v6, err := get(urlV6, 1<<20)
	if err != nil {
		return nil, err
	}
	return parseRanges(string(v4), string(v6))
}

func prefixes(ranges []string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range ranges {
		if p, err := netip.ParsePrefix(r); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// countInside says how many of the given addresses lie in the ranges, and how many were addresses at all.
func countInside(addrs []string, ranges []string) (inside, total int) {
	nets := prefixes(ranges)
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

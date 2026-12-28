package fail2ban

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/sonole/cf-origin/internal/sys"
)

func Running() bool {
	if !sys.Have("fail2ban-client") {
		return false
	}
	_, ok := sys.Run("fail2ban-client", "ping")
	return ok
}

var jailListLine = regexp.MustCompile(`Jail list:\s*(.*)`)

func Jails() []string {
	out, _ := sys.Run("fail2ban-client", "status")
	m := jailListLine.FindStringSubmatch(out)
	if m == nil {
		return nil
	}
	return strings.Fields(strings.ReplaceAll(m[1], ",", " "))
}

// f2bNorm: fail2ban shows a single address without its /32 or /128, so compare in that form.
func f2bNorm(r string) string {
	if strings.Contains(r, ":") {
		return strings.TrimSuffix(r, "/128")
	}
	return strings.TrimSuffix(r, "/32")
}

var ignoreLine = regexp.MustCompile("^[|`]- *(.+)$")

func Ignored(jail string) []string {
	out, _ := sys.Run("fail2ban-client", "get", jail, "ignoreip")
	var list []string
	for _, l := range strings.Split(out, "\n") {
		if m := ignoreLine.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			list = append(list, f2bNorm(strings.TrimSpace(m[1])))
		}
	}
	return list
}

// Missing lists "jail range" for every range that a jail does not ignore.
func Missing(ranges []string) []string {
	var miss []string
	for _, j := range Jails() {
		ignored := Ignored(j)
		for _, r := range ranges {
			if !sys.Contains(ignored, f2bNorm(r)) {
				miss = append(miss, j+" "+r)
			}
		}
	}
	return miss
}

var bannedLine = regexp.MustCompile(`Banned IP list:\s*(.*)`)

func Banned() []string {
	var all []string
	for _, j := range Jails() {
		out, _ := sys.Run("fail2ban-client", "status", j)
		if m := bannedLine.FindStringSubmatch(out); m != nil {
			all = append(all, strings.Fields(m[1])...)
		}
	}
	return all
}

// pleskDescription is what Plesk shows next to the addresses in its list of trusted addresses.
const pleskDescription = "Cloudflare (cf-origin)"

// pleskTrust adds or removes trusted addresses through Plesk. Plesk takes several addresses in one call,
// separated by semicolons; if it refuses the call as a whole, they go one by one, so that one bad entry
// cannot keep the others out.
func pleskTrust(action string, list []string) {
	if len(list) == 0 {
		return
	}
	args := func(addrs string) []string {
		a := []string{"bin", "ip_ban", action, addrs}
		if action == "--add-trusted" {
			a = append(a, "-description", pleskDescription)
		}
		return a
	}
	if len(list) > 1 {
		if _, ok := sys.Run("plesk", args(strings.Join(list, ";"))...); ok {
			return
		}
		sys.Logf("plesk did not take %d addresses in one call (%s); trying one by one", len(list), action)
	}
	for _, r := range list {
		if out, ok := sys.Run("plesk", args(r)...); !ok {
			if out2, ok2 := sys.Run("plesk", "bin", "ip_ban", action, r); !ok2 {
				sys.Logf("plesk refused %s %s: %s | %s", action, r, out, out2)
			}
		}
	}
}

var rangeToken = regexp.MustCompile(`[0-9a-fA-F:.]+/[0-9]{1,3}`)

// PleskRecorded returns the ranges that Plesk's own list of trusted addresses holds, and whether it could be read.
// fail2ban may ignore a range right now without Plesk knowing it; such a range is lost when Plesk rewrites its file.
func PleskRecorded() ([]string, bool) {
	out, ok := sys.Run("plesk", "bin", "ip_ban", "--trusted")
	if !ok {
		return nil, false
	}
	return rangeToken.FindAllString(out, -1), true
}

func f2bPlainText(base, ranges []string) string {
	return "# Written by cf-origin. Do not edit: `cf-origin refresh` rewrites it.\n[DEFAULT]\nignoreip = " +
		strings.Join(append(append([]string{}, base...), ranges...), " ") + "\n"
}

// Apply makes every jail ignore the new ranges and stops trusting ranges that Cloudflare dropped.
func Apply(ranges, old []string) error {
	jails := Jails()
	if sys.Platform() == "plesk" {
		// Plesk keeps the trusted addresses itself (Tools & Settings > IP Address Banning > Trusted IP Addresses).
		var trusted []string
		if len(jails) > 0 {
			trusted = Ignored(jails[0])
		}
		var add []string
		for _, r := range ranges {
			if !sys.Contains(trusted, f2bNorm(r)) {
				add = append(add, r)
			}
		}
		pleskTrust("--add-trusted", add)
		if gone := sys.Minus(old, ranges); len(gone) > 0 {
			pleskTrust("--remove-trusted", gone)
			sys.Logf("no longer Cloudflare ranges, not trusted any more: %s", strings.Join(gone, " "))
		}
	} else {
		// Plain fail2ban: one file that sets the default ignoreip to what was there before plus the ranges.
		ours := map[string]bool{}
		for _, r := range append(append([]string{}, ranges...), old...) {
			ours[f2bNorm(r)] = true
		}
		set := map[string]bool{"127.0.0.1/8": true, "::1": true}
		if len(jails) > 0 {
			for _, x := range Ignored(jails[0]) {
				set[x] = true
			}
		}
		var base []string
		for x := range set {
			if !ours[x] {
				base = append(base, x)
			}
		}
		sort.Strings(base)
		want := f2bPlainText(base, ranges)
		if cur, err := os.ReadFile(sys.F2bFile); err != nil || string(cur) != want {
			if err := sys.WriteFile(sys.F2bFile, want, 0o644); err != nil {
				return err
			}
			if _, ok := sys.Run("fail2ban-client", "reload"); !ok {
				sys.Logf("fail2ban reload failed")
			}
		}
	}
	// A jail with its own ignoreip does not take the default: add there at run time, and say so in the log.
	miss := Missing(ranges)
	if len(miss) > 0 {
		for _, m := range miss {
			j, r, _ := strings.Cut(m, " ")
			sys.Run("fail2ban-client", "set", j, "addignoreip", r)
		}
		miss = Missing(ranges)
		if len(miss) == 0 {
			sys.Logf("some jails have their own ignoreip; the ranges were added to them until the next restart of fail2ban")
		}
	}
	if len(miss) > 0 {
		return fmt.Errorf("fail2ban does not ignore all of Cloudflare's ranges: %d missing. Until this is solved a jail may ban Cloudflare. See: cf-origin status", len(miss))
	}
	return nil
}

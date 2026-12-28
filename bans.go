package main

// cf-origin bans: make fail2ban's bans count for web visitors behind Cloudflare.
//
// fail2ban bans in the firewall, by the visitor's address. Behind the proxy the packets come from Cloudflare's
// addresses, so those bans never match a web request. nginx, though, knows the visitor (that is what the
// real-ip file is for), so it can turn the banned ones away itself. A run every minute keeps nginx's list equal
// to what fail2ban has banned right now; an unban is followed the same way.

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
)

var bansConf = env("CF_ORIGIN_BANS_CONF", "/etc/nginx/conf.d/00-cf-origin-bans.conf")

const bansMax = 5000

const bansHead = "# Written by cf-origin (bans sync), every minute: the addresses fail2ban has banned now. nginx answers them 403.\n" +
	"# Do not edit: unban in fail2ban, the next run follows. Switch off with: cf-origin bans off\n"

// bannable returns the banned addresses that may be denied in nginx: real addresses, never Cloudflare's, never
// this server's own, never one that a jail is told to ignore.
func bannable(banned, ranges []string) (list []string, skipped int) {
	cf := prefixes(ranges)
	var trusted []netip.Prefix
	for _, j := range f2bJails() {
		for _, e := range f2bIgnored(j) {
			if p, err := netip.ParsePrefix(e); err == nil {
				trusted = append(trusted, p.Masked())
			} else if a, err := netip.ParseAddr(e); err == nil {
				trusted = append(trusted, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	local := map[string]bool{}
	for _, a := range localAddresses() {
		local[a] = true
	}
	seen := map[string]bool{}
next:
	for _, b := range banned {
		a, err := netip.ParseAddr(strings.TrimSpace(b))
		if err != nil {
			skipped++
			continue
		}
		a = a.Unmap()
		if seen[a.String()] {
			continue
		}
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() || local[a.String()] {
			skipped++
			continue
		}
		for _, p := range append(cf, trusted...) {
			if p.Contains(a) {
				skipped++
				continue next
			}
		}
		seen[a.String()] = true
		list = append(list, a.String())
	}
	sort.Strings(list)
	if len(list) > bansMax {
		skipped += len(list) - bansMax
		list = list[:bansMax]
	}
	return list, skipped
}

func bansText(list []string) string {
	var b strings.Builder
	b.WriteString(bansHead)
	for _, a := range list {
		b.WriteString("deny " + a + ";\n")
	}
	return b.String()
}

func bansInFile() []string {
	var out []string
	for _, l := range readLines(bansConf) {
		if v, ok := strings.CutPrefix(l, "deny "); ok {
			out = append(out, strings.TrimSuffix(v, ";"))
		}
	}
	return out
}

// bansSync makes nginx's list equal to fail2ban's bans. Returns what changed.
func bansSync() (added, removed []string, err error) {
	if !hasFail2ban() {
		return nil, nil, fmt.Errorf("fail2ban is not running")
	}
	want, _ := bannable(f2bBanned(), readLines(stateDir+"/ranges"))
	have := bansInFile()
	if exists(bansConf) && equal(want, have) {
		return nil, nil, nil
	}
	old, _ := os.ReadFile(bansConf)
	had := exists(bansConf)
	if err := writeFile(bansConf, bansText(want), 0o644); err != nil {
		return nil, nil, err
	}
	if out, ok := run("nginx", "-t"); !ok {
		if had {
			writeFile(bansConf, string(old), 0o644)
		} else {
			os.Remove(bansConf)
		}
		return nil, nil, fmt.Errorf("nginx does not accept the new list, the one before stays: %s", out)
	}
	nginxReload()
	return minus(want, have), minus(have, want), nil
}

func cmdBans(args []string) {
	needRoot()
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	for _, a := range args {
		if a == "--quiet" {
			quiet = true
		}
	}
	cfg := loadConfig()
	switch sub {
	case "cloudflare":
		cmdBansCloudflare(args)
	case "on":
		if !hasNginx() {
			die("no nginx on this server: cf-origin bans works through nginx")
		}
		if !hasFail2ban() {
			die("fail2ban is not running here, so there are no bans to follow")
		}
		if !exists(nginxConf) {
			die("run `cf-origin install` first: without it nginx does not know the visitors' addresses")
		}
		lock()
		added, _, err := bansSync()
		if err != nil {
			die("%v", err)
		}
		cfg.Bans = true
		saveConfig(cfg)
		writeCron(cfg)
		logf("bans: on (%d addresses denied in nginx)", len(bansInFile()))
		fmt.Printf("On. nginx now answers 403 to the %d addresses fail2ban has banned (%d new in this run),\n", len(bansInFile()), len(added))
		fmt.Println("and a run every minute follows fail2ban's bans and unbans (" + cronFile + ").")
		fmt.Println("See them with: cf-origin bans list     Switch off with: cf-origin bans off")
	case "off":
		if cfg.BansCF {
			die("blocking at Cloudflare is still on, and its rules would stay there. First: cf-origin bans cloudflare off")
		}
		lock()
		cfg.Bans = false
		saveConfig(cfg)
		writeCron(cfg)
		if exists(bansConf) {
			os.Remove(bansConf)
			if _, ok := run("nginx", "-t"); ok {
				nginxReload()
			}
		}
		logf("bans: off")
		fmt.Println("Off. nginx no longer turns away the addresses fail2ban has banned.")
	case "sync":
		if !cfg.Bans {
			die("not switched on. First: cf-origin bans on")
		}
		lock()
		added, removed, err := bansSync()
		if err != nil {
			logf("bans: sync FAILED: %v", err)
			die("%v", err)
		}
		cfBansAfterSync(cfg)
		if len(added)+len(removed) > 0 {
			note("bans: nginx now denies %d addresses (added: %s; removed: %s)", len(bansInFile()), orNone(added), orNone(removed))
		} else {
			say("bans: no change, nginx denies %d addresses", len(bansInFile()))
		}
	case "list":
		if !cfg.Bans {
			fmt.Println("not switched on (cf-origin bans on)")
			return
		}
		list := bansInFile()
		fmt.Printf("nginx denies %d addresses, all banned by fail2ban:\n", len(list))
		for _, a := range list {
			fmt.Println("  " + a)
		}
	default:
		die("usage: cf-origin bans on | off | list | sync [--quiet] | cloudflare on|off")
	}
}

// bansStatus is the part of `cf-origin status` about the bans.
func bansStatus(r *report, cfg config) {
	if !cfg.Bans {
		return
	}
	fmt.Println("bans (fail2ban's bans, kept by nginx for web visitors):")
	if !exists(bansConf) {
		r.bad("switched on, but %s is missing: run cf-origin bans sync", bansConf)
		return
	}
	full, _ := run("nginx", "-T")
	have := bansInFile()
	if len(have) > 0 && !strings.Contains(full, "deny "+have[0]+";") {
		r.bad("%s exists but nginx does not read it", bansConf)
	}
	want, skipped := bannable(f2bBanned(), readLines(stateDir+"/ranges"))
	late := len(minus(want, have)) + len(minus(have, want))
	switch {
	case late == 0:
		r.ok("nginx denies the %d addresses fail2ban has banned now", len(have))
	case late <= 5:
		r.ok("nginx denies %d addresses; %d changes of the last minute are not in yet", len(have), late)
	default:
		r.bad("nginx's list is %d changes behind fail2ban: is the cron run working? (cf-origin bans sync)", late)
	}
	if skipped > 0 {
		r.info("%d banned entries are never denied in nginx (Cloudflare's, this server's own, trusted or private addresses)", skipped)
	}
	cfBansStatus(r, cfg)
	if b, _ := os.ReadFile(cronFile); !strings.Contains(string(b), "bans sync") {
		r.bad("no cron line for the bans in %s: run cf-origin bans on", cronFile)
	}
}

// --- the same bans at Cloudflare, through the API (optional) ---
//
// With this on, every address fail2ban has banned also gets an IP Access Rule "block" in each zone of this
// server's sites, so the visitor is stopped at Cloudflare and never reaches the server. The rules carry a note
// that names this server; cf-origin only ever lists, adds and deletes rules with exactly that note.

type accessRule struct {
	ID            string `json:"id"`
	Notes         string `json:"notes"`
	Mode          string `json:"mode"`
	Configuration struct {
		Target string `json:"target"`
		Value  string `json:"value"`
	} `json:"configuration"`
}

const cfBansPerRun = 200 // changes per zone in one run; the next run goes on

func cfBanNote() string { return "cf-origin ban (fail2ban on " + hostname() + ")" }

// cfBansList returns the rules of this server in a zone: address -> rule id.
func cfBansList(token string, z *zone) (map[string]string, error) {
	out := map[string]string{}
	for page := 1; page <= 100; page++ {
		var rules []accessRule
		path := fmt.Sprintf("/zones/%s/firewall/access_rules/rules?mode=block&notes=%s&match=all&per_page=100&page=%d",
			z.ID, urlQuery(cfBanNote()), page)
		if err := cfCall(token, "GET", path, nil, &rules); err != nil {
			return nil, err
		}
		for _, r := range rules {
			if r.Notes == cfBanNote() && r.Mode == "block" && (r.Configuration.Target == "ip" || r.Configuration.Target == "ip6") {
				if a, err := netip.ParseAddr(r.Configuration.Value); err == nil {
					out[a.String()] = r.ID
				}
			}
		}
		if len(rules) == 0 { // not "fewer than asked for": the API may give smaller pages than asked
			break
		}
	}
	return out, nil
}

// cfBansSync makes the rules at Cloudflare equal to the wanted list (nil: remove them all).
func cfBansSync(token string, want []string) (added, removed int, err error) {
	zones, _, _, err := serverZones(token)
	if err != nil {
		return 0, 0, err
	}
	for _, z := range zones {
		have, err := cfBansList(token, z)
		if err != nil {
			return added, removed, err
		}
		ops := 0
		for _, a := range want {
			if _, ok := have[a]; ok || ops >= cfBansPerRun {
				continue
			}
			target := "ip"
			if strings.Contains(a, ":") {
				target = "ip6"
			}
			body := map[string]any{"mode": "block", "notes": cfBanNote(), "configuration": map[string]string{"target": target, "value": a}}
			if err := cfCall(token, "POST", "/zones/"+z.ID+"/firewall/access_rules/rules", body, nil); err != nil {
				// A rule for the address that somebody else made is in the way: theirs stays, and that is fine.
				if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "already exists") {
					continue
				}
				return added, removed, err
			}
			added++
			ops++
		}
		for a, id := range have {
			if contains(want, a) || ops >= cfBansPerRun {
				continue
			}
			if err := cfCall(token, "DELETE", "/zones/"+z.ID+"/firewall/access_rules/rules/"+id, nil, nil); err != nil {
				return added, removed, err
			}
			removed++
			ops++
		}
	}
	return added, removed, nil
}

const cfBansPermission = `The token may not manage IP Access Rules. Add one permission to it: open
https://dash.cloudflare.com/profile/api-tokens, "Edit" on the token, and tick
    Firewall Services    Edit     (type "Firewall" into the search box of the permissions)
The token itself stays the same; nothing has to be pasted again. Then run this command again.`

func cmdBansCloudflare(args []string) {
	cfg := loadConfig()
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		die("usage: cf-origin bans cloudflare on | off")
	}
	token := apiToken()
	lock()
	if args[0] == "off" {
		if !cfg.BansCF {
			fmt.Println("not switched on")
			return
		}
		if token == "" {
			die("cf-origin is no longer connected to Cloudflare, so it cannot remove its rules there. They are the IP Access Rules "+
				"with the note \"%s\" (Security > WAF > Tools). Connect again (cf-origin cloudflare connect) and repeat, or delete them by hand", cfBanNote())
		}
		_, removed, err := cfBansSync(token, nil)
		if err != nil {
			die("could not remove the rules at Cloudflare (%d removed so far); it stays switched on. %v", removed, err)
		}
		cfg.BansCF = false
		saveConfig(cfg)
		logf("bans: Cloudflare off (%d rules removed)", removed)
		fmt.Printf("Off. %d rules removed at Cloudflare. nginx goes on turning the banned addresses away.\n", removed)
		return
	}
	if !cfg.Bans {
		die("first: cf-origin bans on   (nginx is the layer that acts within the minute; Cloudflare comes on top of it)")
	}
	if token == "" {
		die("not connected to Cloudflare. First: cf-origin cloudflare connect")
	}
	want, _ := bannable(f2bBanned(), readLines(stateDir+"/ranges"))
	added, removed, err := cfBansSync(token, want)
	if err != nil {
		if strings.Contains(err.Error(), "lacks the permission") {
			fmt.Fprintln(os.Stderr, cfBansPermission)
		}
		die("not switched on. %v", err)
	}
	cfg.BansCF = true
	saveConfig(cfg)
	logf("bans: Cloudflare on (%d rules added)", added)
	fmt.Printf("On. Cloudflare now blocks the %d addresses fail2ban has banned (%d rules added, %d removed), before they\n", len(want), added, removed)
	fmt.Println("reach this server. The run of every minute keeps the rules equal to fail2ban's bans.")
	fmt.Printf("They are IP Access Rules with the note \"%s\" (Security > WAF > Tools).\n", cfBanNote())
	fmt.Println("Switch off (and remove the rules) with: cf-origin bans cloudflare off")
}

// cfBansAfterSync is the Cloudflare part of the run of every minute.
func cfBansAfterSync(cfg config) {
	if !cfg.BansCF {
		return
	}
	token := apiToken()
	if token == "" {
		logf("bans: Cloudflare is switched on but no token is stored")
		return
	}
	want, _ := bannable(f2bBanned(), readLines(stateDir+"/ranges"))
	added, removed, err := cfBansSync(token, want)
	if err != nil {
		writeFile(stateDir+"/bans-cloudflare-error", err.Error()+"\n", 0o644)
		logf("bans: Cloudflare sync FAILED: %v", err)
		return
	}
	os.Remove(stateDir + "/bans-cloudflare-error")
	if added+removed > 0 {
		note("bans: at Cloudflare %d rules added, %d removed", added, removed)
	}
}

func cfBansStatus(r *report, cfg config) {
	if !cfg.BansCF {
		return
	}
	token := apiToken()
	if token == "" {
		r.bad("blocking at Cloudflare is switched on, but cf-origin is not connected any more")
		return
	}
	zones, _, _, err := serverZones(token)
	if err != nil {
		r.bad("the rules at Cloudflare could not be read: %v", err)
		return
	}
	want, _ := bannable(f2bBanned(), readLines(stateDir+"/ranges"))
	for _, z := range zones {
		have, err := cfBansList(token, z)
		if err != nil {
			r.bad("%s: the rules at Cloudflare could not be read: %v", z.Name, err)
			continue
		}
		var list []string
		for a := range have {
			list = append(list, a)
		}
		late := len(minus(want, list)) + len(minus(list, want))
		switch {
		case late == 0:
			r.ok("%s: Cloudflare blocks the same %d addresses", z.Name, len(list))
		case late <= 5:
			r.ok("%s: Cloudflare blocks %d addresses; %d changes of the last minute are not in yet", z.Name, len(list), late)
		default:
			r.bad("%s: Cloudflare's rules are %d changes behind fail2ban", z.Name, late)
		}
	}
	if e := readLines(stateDir + "/bans-cloudflare-error"); len(e) > 0 {
		r.bad("the last run could not update Cloudflare: %s", e[0])
	}
}

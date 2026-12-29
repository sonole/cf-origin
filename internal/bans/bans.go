package bans

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"

	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/cfranges"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/cron"
	"github.com/sonole/cf-origin/internal/fail2ban"
	"github.com/sonole/cf-origin/internal/report"
	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/web"
)

var ConfFile = sys.Env("CF_ORIGIN_BANS_CONF", sys.WebConfDir()+"/00-cf-origin-bans.conf")

const bansMax = 5000

const bansHead = "# Written by cf-origin (bans sync), every minute: the addresses fail2ban has banned now. They are answered 403.\n" +
	"# Do not edit: unban in fail2ban, the next run follows. Switch off with: cf-origin bans off\n"

// bannable returns the banned addresses that may be denied in nginx: real addresses, never Cloudflare's, never
// this server's own, never one that a jail is told to ignore.
func bannable(banned, ranges []string) (list []string, skipped int) {
	cf := cfranges.Prefixes(ranges)
	var trusted []netip.Prefix
	for _, j := range fail2ban.Jails() {
		for _, e := range fail2ban.Ignored(j) {
			if p, err := netip.ParsePrefix(e); err == nil {
				trusted = append(trusted, p.Masked())
			} else if a, err := netip.ParseAddr(e); err == nil {
				trusted = append(trusted, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	local := map[string]bool{}
	for _, a := range sys.LocalAddresses() {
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
	if web.IsApache() {
		// "And" joins this to what each site and directory already demands, so nothing they closed is opened here.
		b.WriteString("<Location \"/\">\n  AuthMerging And\n  <RequireAll>\n    Require all granted\n")
		for _, a := range list {
			b.WriteString("    Require not ip " + a + "\n")
		}
		b.WriteString("  </RequireAll>\n</Location>\n")
		return b.String()
	}
	for _, a := range list {
		b.WriteString("deny " + a + ";\n")
	}
	return b.String()
}

func InFile() []string {
	var out []string
	for _, l := range sys.ReadLines(ConfFile) {
		if v, ok := strings.CutPrefix(l, "deny "); ok {
			out = append(out, strings.TrimSuffix(v, ";"))
		} else if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Require not ip "); ok {
			out = append(out, v)
		}
	}
	return out
}

// bansSync makes nginx's list equal to fail2ban's bans. Returns what changed.
func bansSync() (added, removed []string, err error) {
	if !fail2ban.Running() {
		return nil, nil, fmt.Errorf("fail2ban is not running")
	}
	want, _ := bannable(fail2ban.Banned(), sys.ReadLines(sys.StateDir+"/ranges"))
	have := InFile()
	if sys.Exists(ConfFile) && sys.Equal(want, have) {
		return nil, nil, nil
	}
	old, _ := os.ReadFile(ConfFile)
	had := sys.Exists(ConfFile)
	if err := sys.WriteFile(ConfFile, bansText(want), 0o644); err != nil {
		return nil, nil, err
	}
	if out, ok := web.Test(); !ok {
		if had {
			sys.WriteFile(ConfFile, string(old), 0o644)
		} else {
			os.Remove(ConfFile)
		}
		return nil, nil, fmt.Errorf("%s does not accept the new list, the one before stays: %s", web.Name(), out)
	}
	web.Reload()
	return sys.Minus(want, have), sys.Minus(have, want), nil
}

func Command(args []string) {
	sys.NeedRoot()
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	for _, a := range args {
		if a == "--quiet" {
			sys.Quiet = true
		}
	}
	cfg := config.Load()
	switch sub {
	case "cloudflare":
		cmdBansCloudflare(args)
	case "on":
		if !web.Present() {
			sys.Die("no nginx and no Apache on this server: cf-origin bans works through the web server")
		}
		if !fail2ban.Running() {
			sys.Die("fail2ban is not running here, so there are no bans to follow")
		}
		if !sys.Exists(sys.NginxConf) {
			sys.Die("run `cf-origin install` first: without it the web server does not know the visitors' addresses")
		}
		sys.Lock()
		added, _, err := bansSync()
		if err != nil {
			sys.Die("%v", err)
		}
		cfg.Bans = true
		config.Save(cfg)
		cron.Write(cfg)
		sys.Logf("bans: on (%d addresses denied in %s)", len(InFile()), web.Name())
		fmt.Printf("On. %s now answers 403 to the %d addresses fail2ban has banned (%d new in this run),\n", web.Name(), len(InFile()), len(added))
		fmt.Println("and a run every minute follows fail2ban's bans and unbans (" + sys.CronFile + ").")
		fmt.Println("See them with: cf-origin bans list     Switch off with: cf-origin bans off")
	case "off":
		if cfg.BansCF {
			sys.Die("blocking at Cloudflare is still on, and its rules would stay there. First: cf-origin bans cloudflare off")
		}
		sys.Lock()
		cfg.Bans = false
		config.Save(cfg)
		cron.Write(cfg)
		if sys.Exists(ConfFile) {
			os.Remove(ConfFile)
			if _, ok := web.Test(); ok {
				web.Reload()
			}
		}
		sys.Logf("bans: off")
		fmt.Println("Off. " + web.Name() + " no longer turns away the addresses fail2ban has banned.")
	case "sync":
		if !cfg.Bans {
			sys.Die("not switched on. First: cf-origin bans on")
		}
		sys.Lock()
		added, removed, err := bansSync()
		if err != nil {
			sys.Logf("bans: sync FAILED: %v", err)
			sys.Die("%v", err)
		}
		cfBansAfterSync(cfg)
		if len(added)+len(removed) > 0 {
			sys.Note("bans: %s now denies %d addresses (added: %s; removed: %s)", web.Name(), len(InFile()), sys.OrNone(added), sys.OrNone(removed))
		} else {
			sys.Say("bans: no change, %s denies %d addresses", web.Name(), len(InFile()))
		}
	case "list":
		if !cfg.Bans {
			fmt.Println("not switched on (cf-origin bans on)")
			return
		}
		list := InFile()
		fmt.Printf("%s denies %d addresses, all banned by fail2ban:\n", web.Name(), len(list))
		for _, a := range list {
			fmt.Println("  " + a)
		}
	default:
		sys.Die("usage: cf-origin bans on | off | list | sync [--quiet] | cloudflare on [--domain NAME[,NAME...]] | cloudflare off")
	}
}

// Status is the part of `cf-origin status` about the bans.
func Status(r *report.Report, cfg config.Config) {
	if !cfg.Bans {
		return
	}
	r.Section("bans (fail2ban's bans, kept by " + web.Name() + " for web visitors)")
	if !sys.Exists(ConfFile) {
		r.Bad("switched on, but %s is missing: run cf-origin bans sync", ConfFile)
		return
	}
	have := InFile()
	if len(have) > 0 && !strings.Contains(web.Dump(), " "+have[0]) {
		r.Bad("%s exists but %s does not read it", ConfFile, web.Name())
	}
	want, skipped := bannable(fail2ban.Banned(), sys.ReadLines(sys.StateDir+"/ranges"))
	late := len(sys.Minus(want, have)) + len(sys.Minus(have, want))
	switch {
	case late == 0:
		r.Ok("%s denies the %d addresses fail2ban has banned now", web.Name(), len(have))
	case late <= 5:
		r.Ok("%s denies %d addresses; %d changes of the last minute are not in yet", web.Name(), len(have), late)
	default:
		r.Bad("%s's list is %d changes behind fail2ban: is the cron run working? (cf-origin bans sync)", web.Name(), late)
	}
	if skipped > 0 {
		r.Info("%d banned entries are never denied in the web server (Cloudflare's, this server's own, trusted or private addresses)", skipped)
	}
	cfBansStatus(r, cfg)
	if b, _ := os.ReadFile(sys.CronFile); !strings.Contains(string(b), "bans sync") {
		r.Bad("no cron line for the bans in %s: run cf-origin bans on", sys.CronFile)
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

func CloudflareNote() string { return "cf-origin ban (fail2ban on " + sys.Hostname() + ")" }

// cfBansList returns the rules of this server in a zone: address -> rule id.
func cfBansList(token string, z *cfapi.Zone) (map[string]string, error) {
	out := map[string]string{}
	for page := 1; page <= 100; page++ {
		var rules []accessRule
		path := fmt.Sprintf("/zones/%s/firewall/access_rules/rules?mode=block&notes=%s&match=all&per_page=100&page=%d",
			z.ID, cfapi.Query(CloudflareNote()), page)
		if err := cfapi.Call(token, "GET", path, nil, &rules); err != nil {
			return nil, err
		}
		for _, r := range rules {
			if r.Notes == CloudflareNote() && r.Mode == "block" && (r.Configuration.Target == "ip" || r.Configuration.Target == "ip6") {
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

// SyncCloudflare makes the rules at Cloudflare equal to the wanted list (nil: remove them all). only: the
// domains whose zones get the rules (none named: every zone); in the other zones this server's rules are removed.
func SyncCloudflare(token string, wanted []string, only []string) (added, removed int, err error) {
	zones, _, _, err := cfapi.ServerZones(token)
	if err != nil {
		return 0, 0, err
	}
	picked, _ := cfapi.PickZones(zones, only)
	for _, z := range zones {
		want := wanted
		if !hasZone(picked, z) {
			want = nil
		}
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
			body := map[string]any{"mode": "block", "notes": CloudflareNote(), "configuration": map[string]string{"target": target, "value": a}}
			if err := cfapi.Call(token, "POST", "/zones/"+z.ID+"/firewall/access_rules/rules", body, nil); err != nil {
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
			if sys.Contains(want, a) || ops >= cfBansPerRun {
				continue
			}
			if err := cfapi.Call(token, "DELETE", "/zones/"+z.ID+"/firewall/access_rules/rules/"+id, nil, nil); err != nil {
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

func hasZone(zones []*cfapi.Zone, z *cfapi.Zone) bool {
	for _, p := range zones {
		if p.ID == z.ID {
			return true
		}
	}
	return false
}

func cmdBansCloudflare(args []string) {
	cfg := config.Load()
	const usage = "usage: cf-origin bans cloudflare on [--domain NAME[,NAME...]] | off"
	var only []string
	if len(args) == 3 && args[0] == "on" && args[1] == "--domain" {
		only, args = config.List(args[2]), args[:1]
		if len(only) == 0 {
			sys.Die(usage)
		}
	}
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		sys.Die(usage)
	}
	token := cfapi.Token()
	sys.Lock()
	if args[0] == "off" {
		if !cfg.BansCF {
			fmt.Println("not switched on")
			return
		}
		if token == "" {
			sys.Die("cf-origin is no longer connected to Cloudflare, so it cannot remove its rules there. They are the IP Access Rules "+
				"with the note \"%s\" (Security > WAF > Tools). Connect again (cf-origin cloudflare connect) and repeat, or delete them by hand", CloudflareNote())
		}
		_, removed, err := SyncCloudflare(token, nil, nil)
		if err != nil {
			sys.Die("could not remove the rules at Cloudflare (%d removed so far); it stays switched on. %v", removed, err)
		}
		cfg.BansCF = false
		config.Save(cfg)
		sys.Logf("bans: Cloudflare off (%d rules removed)", removed)
		fmt.Printf("Off. %d rules removed at Cloudflare. %s goes on turning the banned addresses away.\n", removed, web.Name())
		return
	}
	if !cfg.Bans {
		sys.Die("first: cf-origin bans on   (the web server is the layer that acts within the minute; Cloudflare comes on top of it)")
	}
	if token == "" {
		sys.Die("not connected to Cloudflare. First: cf-origin cloudflare connect")
	}
	scope := "every zone of this server's sites"
	if len(only) > 0 {
		zones, _, _, err := cfapi.ServerZones(token)
		if err != nil {
			sys.Die("%v", err)
		}
		picked, unknown := cfapi.PickZones(zones, only)
		if len(unknown) > 0 {
			sys.Die("no zone of this server's sites for %s. The zones the token sees here: %s", strings.Join(unknown, ", "), cfapi.ZoneNames(zones))
		}
		scope = "only " + cfapi.ZoneNames(picked)
	}
	want, _ := bannable(fail2ban.Banned(), sys.ReadLines(sys.StateDir+"/ranges"))
	added, removed, err := SyncCloudflare(token, want, only)
	if err != nil {
		if strings.Contains(err.Error(), "lacks the permission") {
			fmt.Fprintln(os.Stderr, cfBansPermission)
		}
		sys.Die("not switched on. %v", err)
	}
	cfg.BansCF, cfg.BansCFOnly = true, only
	config.Save(cfg)
	sys.Logf("bans: Cloudflare on (%d rules added; %s)", added, scope)
	fmt.Printf("On. Cloudflare now blocks the %d addresses fail2ban has banned (%d rules added, %d removed), before they\n", len(want), added, removed)
	fmt.Println("reach this server. The run of every minute keeps the rules equal to fail2ban's bans.")
	fmt.Println("Where: " + scope + ". (Change it by running the command again, with or without --domain.)")
	fmt.Printf("They are IP Access Rules with the note \"%s\" (Security > WAF > Tools).\n", CloudflareNote())
	fmt.Println("Switch off (and remove the rules) with: cf-origin bans cloudflare off")
}

// cfBansAfterSync is the Cloudflare part of the run of every minute.
func cfBansAfterSync(cfg config.Config) {
	if !cfg.BansCF {
		return
	}
	token := cfapi.Token()
	if token == "" {
		sys.Logf("bans: Cloudflare is switched on but no token is stored")
		return
	}
	want, _ := bannable(fail2ban.Banned(), sys.ReadLines(sys.StateDir+"/ranges"))
	added, removed, err := SyncCloudflare(token, want, cfg.BansCFOnly)
	if err != nil {
		sys.WriteFile(sys.StateDir+"/bans-cloudflare-error", err.Error()+"\n", 0o644)
		sys.Logf("bans: Cloudflare sync FAILED: %v", err)
		return
	}
	os.Remove(sys.StateDir + "/bans-cloudflare-error")
	if added+removed > 0 {
		sys.Note("bans: at Cloudflare %d rules added, %d removed", added, removed)
	}
}

func cfBansStatus(r *report.Report, cfg config.Config) {
	if !cfg.BansCF {
		return
	}
	token := cfapi.Token()
	if token == "" {
		r.Bad("blocking at Cloudflare is switched on, but cf-origin is not connected any more")
		return
	}
	zones, _, _, err := cfapi.ServerZones(token)
	if err != nil {
		r.Bad("the rules at Cloudflare could not be read: %v", err)
		return
	}
	want, _ := bannable(fail2ban.Banned(), sys.ReadLines(sys.StateDir+"/ranges"))
	if len(cfg.BansCFOnly) > 0 {
		all := zones
		zones, _ = cfapi.PickZones(all, cfg.BansCFOnly)
		if len(zones) < len(all) {
			r.Info("blocking at Cloudflare is set for %s only", cfapi.ZoneNames(zones))
		}
	}
	for _, z := range zones {
		have, err := cfBansList(token, z)
		if err != nil {
			r.Bad("%s: the rules at Cloudflare could not be read: %v", z.Name, err)
			continue
		}
		var list []string
		for a := range have {
			list = append(list, a)
		}
		late := len(sys.Minus(want, list)) + len(sys.Minus(list, want))
		switch {
		case late == 0:
			r.Ok("%s: Cloudflare blocks the same %d addresses", z.Name, len(list))
		case late <= 5:
			r.Ok("%s: Cloudflare blocks %d addresses; %d changes of the last minute are not in yet", z.Name, len(list), late)
		default:
			r.Bad("%s: Cloudflare's rules are %d changes behind fail2ban", z.Name, late)
		}
	}
	if e := sys.ReadLines(sys.StateDir + "/bans-cloudflare-error"); len(e) > 0 {
		r.Bad("the last run could not update Cloudflare: %s", e[0])
	}
}

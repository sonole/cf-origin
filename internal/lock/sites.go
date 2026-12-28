package lock

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/nginx"
	"github.com/sonole/cf-origin/internal/sys"
)

// The lock for some sites only. The whole-server lock is one file read by all of nginx; this one is a file that
// only the server blocks of the chosen sites include, so the other sites of the server answer everybody as before.
var (
	// SitesConf holds, for all of nginx, the variable the included lines test.
	SitesConf = sys.Env("CF_ORIGIN_LOCK_SITES_CONF", "/etc/nginx/conf.d/00-cf-origin-lock-sites.conf")
	// SiteInc holds the lines themselves. It lies where nginx reads nothing by itself.
	SiteInc     = sys.Env("CF_ORIGIN_LOCK_INC", "/etc/nginx/cf-origin-lock-site.inc")
	sitesState  = sys.StateDir + "/lock-sites"
	pleskVhosts = sys.Env("CF_ORIGIN_PLESK_VHOSTS", "/var/www/vhosts/system")
)

const (
	incPlaceholder = "# Written by cf-origin. No lock at the moment: this file is empty on purpose, so that the server blocks\n# that include it keep working.\n"
	incMark        = "# cf-origin lock"
)

func includeLine() string { return "include " + SiteInc + ";" }

// PerSite lists the sites that are locked one by one; empty when the lock is off or covers the whole server.
func PerSite() []string { return sys.ReadLines(sitesState) }

// activeFile is the file that carries the lock's lines in the form of lock that is on.
func activeFile() string {
	if len(PerSite()) > 0 {
		return SiteInc
	}
	return ConfFile
}

func sitesMapText() string {
	return "# Written by cf-origin lock --site. Tells the locked sites when to refuse: HTTPS without Cloudflare's certificate.\n" +
		"# (nginx itself turns away a request for a locked site made under the name of an open one, with 421; this is a\n# second check for the same.) Take it away with: cf-origin unlock\n" +
		"map \"$https:$ssl_client_verify\" $cf_origin_refuse {\n    default      1;\n    \"on:SUCCESS\" 0;\n    \"~^:\"        0;\n}\n"
}

func siteIncText(caFile string) string {
	return "# Written by cf-origin lock --site. Included by the server blocks of the locked sites only: there nginx asks\n" +
		"# every HTTPS client for Cloudflare's origin-pull certificate. Take it away with: cf-origin unlock\n" +
		"ssl_client_certificate " + caFile + ";\n" +
		"ssl_verify_client on;\n" +
		"if ($cf_origin_refuse) { return 403; }\n"
}

var serverStart = regexp.MustCompile(`(?m)^[ \t]*server[ \t]*\{`)

// serverBlocks cuts nginx's whole configuration into its server blocks.
func serverBlocks(full string) []string {
	var out []string
	for _, loc := range serverStart.FindAllStringIndex(full, -1) {
		depth := 0
		for i := loc[1] - 1; i < len(full); i++ {
			switch full[i] {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth == 0 {
				out = append(out, full[loc[0]:i+1])
				break
			}
		}
	}
	return out
}

var (
	serverNames = regexp.MustCompile(`(?m)(?:^|[;{])\s*server_name\s+([^;]+);`)
	listenTLS   = regexp.MustCompile(`(?m)(?:^|[;{])\s*listen\s+[^;]*(\bssl\b|:443\b|\s443\b)[^;]*;`)
)

// httpsBlocks returns the server blocks that serve the site over HTTPS.
func httpsBlocks(full, site string) []string {
	var out []string
	for _, b := range serverBlocks(full) {
		if !listenTLS.MatchString(b) {
			continue
		}
		for _, m := range serverNames.FindAllStringSubmatch(b, -1) {
			// Plesk writes the names in quotes: server_name "example.com";
			if sys.Contains(strings.Fields(strings.NewReplacer(`"`, "", "'", "").Replace(strings.ToLower(m[1]))), site) {
				out = append(out, b)
				break
			}
		}
	}
	return out
}

func pleskVhostFile(site string) string { return pleskVhosts + "/" + site + "/conf/vhost_nginx.conf" }

// included says whether every HTTPS server block of the site reads the lock's lines (and there is at least one).
func included(full, site string) bool {
	blocks := httpsBlocks(full, site)
	if len(blocks) == 0 {
		return false
	}
	for _, b := range blocks {
		if strings.Contains(b, SiteInc) {
			continue
		}
		// Plesk: the block reads the site's own file of additional directives, and that file reads the lock's.
		if f := pleskVhostFile(site); sys.Platform() == "plesk" && strings.Contains(b, f) {
			if text, _ := os.ReadFile(f); strings.Contains(string(text), SiteInc) {
				continue
			}
		}
		return false
	}
	return true
}

// pleskInclude puts the include line into the site's file of additional nginx directives, or takes it out.
func pleskInclude(site string, on bool) error {
	f := pleskVhostFile(site)
	b, err := os.ReadFile(f)
	var kept []string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if !strings.Contains(l, SiteInc) && (l != "" || len(kept) > 0) {
			kept = append(kept, l)
		}
	}
	if on {
		kept = append(kept, includeLine()+" "+incMark)
	} else if err != nil {
		return nil
	}
	text := strings.Join(kept, "\n")
	if text != "" {
		text += "\n"
	}
	if text == string(b) {
		return nil
	}
	mode := os.FileMode(0o644)
	if st, e := os.Stat(f); e == nil {
		mode = st.Mode().Perm()
	}
	return os.WriteFile(f, []byte(text), mode)
}

// prepareSites sees to it that the server blocks of exactly these sites read the lock's file. The file itself
// may still be empty: nothing is locked by this step.
func prepareSites(sites []string) {
	if !sys.Exists(SiteInc) {
		if err := sys.WriteFile(SiteInc, incPlaceholder, 0o644); err != nil {
			sys.Die("could not write %s", SiteInc)
		}
	}
	full, _ := sys.Run("nginx", "-T")
	plesk := sys.Platform() == "plesk"
	// A site that reads the file but is not among the chosen ones would be locked without having been checked.
	for _, was := range PerSite() {
		if sys.Contains(sites, was) || !included(full, was) {
			continue
		}
		if !plesk {
			sys.Die("%s was locked before and is not among the sites named now, but its server block still reads the lock's file. "+
				"Take the line \"%s\" out of it and reload nginx, or name it too", was, includeLine())
		}
		pleskInclude(was, false)
	}
	var todo []string
	for _, s := range sites {
		if len(httpsBlocks(full, s)) == 0 {
			sys.Die("nginx has no server block that serves %s over HTTPS, so there is nothing to lock for it", s)
		}
		if !included(full, s) {
			todo = append(todo, s)
		}
	}
	if len(todo) == 0 {
		return
	}
	if !plesk {
		sys.Die("the lock for single sites works through one line in the site's own server block, and cf-origin does not edit your nginx files.\n"+
			"Put this line into the server block that serves HTTPS (listen 443 ssl) for: %s\n\n    %s\n\n"+
			"Then: nginx -t && nginx -s reload, and run the same command again. The file exists and is empty for now, so the line changes nothing yet",
			strings.Join(todo, ", "), includeLine())
	}
	for _, s := range todo {
		if err := os.MkdirAll(pleskVhosts+"/"+s+"/conf", 0o755); err != nil {
			sys.Die("%v", err)
		}
		if err := pleskInclude(s, true); err != nil {
			sys.Die("could not write %s: %v", pleskVhostFile(s), err)
		}
	}
	if out, ok := sys.Run("nginx", "-t"); !ok {
		for _, s := range todo {
			pleskInclude(s, false)
		}
		sys.Die("nginx does not accept the line in the sites' additional directives; it is taken out again. %s", out)
	}
	// Plesk reads a site's file of additional directives only if it was there when it last wrote the site's configuration.
	full, _ = sys.Run("nginx", "-T")
	for _, s := range todo {
		if included(full, s) {
			continue
		}
		sys.Run("plesk", "sbin", "httpdmng", "--reconfigure-domain", s)
		if full, _ = sys.Run("nginx", "-T"); !included(full, s) {
			for _, s2 := range todo {
				pleskInclude(s2, false)
			}
			sys.Die("Plesk does not read %s for %s even after rebuilding the site's configuration, so the line is taken out again and nothing is locked. "+
				"Is nginx switched on for the site (Hosting & DNS > Apache & nginx Settings)?", pleskVhostFile(s), s)
		}
	}
	fmt.Printf("  ok    Plesk: the line is in the additional nginx directives of %s\n", strings.Join(todo, ", "))
}

// writeSiteLock puts the per-site lock in force with the given CA file, or puts back what was there.
func writeSiteLock(caFile string) error {
	oldInc, _ := os.ReadFile(SiteInc)
	oldMap, hadMap := os.ReadFile(SitesConf)
	if sys.WriteFile(SitesConf, sitesMapText(), 0o644) != nil || sys.WriteFile(SiteInc, siteIncText(caFile), 0o644) != nil {
		return fmt.Errorf("could not write %s and %s", SitesConf, SiteInc)
	}
	if out, ok := sys.Run("nginx", "-t"); !ok {
		sys.WriteFile(SiteInc, string(oldInc), 0o644)
		if hadMap == nil {
			sys.WriteFile(SitesConf, string(oldMap), 0o644)
		} else {
			os.Remove(SitesConf)
		}
		return fmt.Errorf("nginx does not accept the lock, what was there before is back: %s", out)
	}
	nginx.Reload()
	return nil
}

// removeSiteLock takes the per-site lock off. On Plesk the line leaves the sites' files; elsewhere the included
// file is emptied, because a server block that includes a missing file would stop nginx.
func removeSiteLock() {
	sites := PerSite()
	if sys.Platform() == "plesk" {
		for _, s := range sites {
			pleskInclude(s, false)
		}
	}
	sys.WriteFile(SiteInc, incPlaceholder, 0o644)
	os.Remove(SitesConf)
	os.Remove(sitesState)
	if full, _ := sys.Run("nginx", "-T"); !strings.Contains(strings.ReplaceAll(full, "# configuration file "+SiteInc, ""), SiteInc) {
		os.Remove(SiteInc)
	} else {
		fmt.Printf("  The line \"%s\" in your server blocks may stay or go: the file it reads is empty now.\n", includeLine())
	}
}

// zonesOf returns the Cloudflare zones of these names.
func zonesOf(token string, names []string) (zones []*cfapi.Zone, missing []string, err error) {
	seen := map[string]bool{}
	for _, n := range names {
		z, e := cfapi.ZoneFor(token, n)
		if e != nil {
			if strings.Contains(e.Error(), "sees no zone") {
				missing = append(missing, n)
				continue
			}
			return nil, nil, e
		}
		if !seen[z.ID] {
			seen[z.ID] = true
			zones = append(zones, z)
		}
	}
	return zones, missing, nil
}

// RemoveFiles takes the lock's files away without reloading nginx (for uninstall, which reloads once at the end).
func RemoveFiles() {
	if len(PerSite()) > 0 {
		removeSiteLock()
	}
	os.Remove(ConfFile)
}

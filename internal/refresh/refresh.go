package refresh

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/apache"
	"github.com/sonole/cf-origin/internal/cert"
	"github.com/sonole/cf-origin/internal/cfranges"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/fail2ban"
	"github.com/sonole/cf-origin/internal/lock"
	"github.com/sonole/cf-origin/internal/mail"
	"github.com/sonole/cf-origin/internal/nginx"
	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/web"
)

// failRefresh ends a refresh that cannot go on: log, mail, exit.
func failRefresh(cfg config.Config, reason string) {
	sys.Logf("refresh FAILED: %s", reason)
	mail.Notify(cfg, "refresh failed", "The refresh of Cloudflare's address ranges stopped:\n\n"+reason+
		"\n\nThe ranges of the last good run stay in use.\nLook at it with: cf-origin status")
	fmt.Fprintln(os.Stderr, "STOP: "+reason)
	os.Exit(1)
}

func Command(args []string) {
	sys.NeedRoot()
	cfg := config.Load()
	for _, a := range args {
		if a == "--quiet" {
			sys.Quiet = true
		}
	}
	sys.Lock()
	ranges, err := cfranges.Fetch()
	if err != nil {
		failRefresh(cfg, err.Error())
	}
	old := sys.ReadLines(sys.StateDir + "/ranges")
	changed := false

	if web.IsApache() {
		ch, err := apache.Apply(ranges)
		if err != nil {
			failRefresh(cfg, err.Error())
		}
		if ch {
			changed = true
			sys.Note("Apache: %d ranges written to %s (mod_remoteip), tested and reloaded", len(ranges), sys.NginxConf)
		}
	} else if nginx.Present() {
		ch, err := nginx.Apply(ranges)
		if err != nil {
			failRefresh(cfg, err.Error())
		}
		if ch {
			changed = true
			sys.Note("nginx: %d ranges written to %s, tested and reloaded", len(ranges), sys.NginxConf)
		}
	} else {
		sys.Note("web server: neither nginx nor Apache is installed here, nothing to do for it")
	}

	if cfg.UseFail2ban() {
		if err := fail2ban.Apply(ranges, old); err != nil {
			sys.WriteFile(sys.StateDir+"/ranges", strings.Join(ranges, "\n")+"\n", 0o644)
			failRefresh(cfg, err.Error())
		}
		sys.Say("fail2ban: every jail ignores all %d ranges", len(ranges))
	}

	if len(old) > 0 && !sys.Equal(old, ranges) {
		added, removed := sys.OrNone(sys.Minus(ranges, old)), sys.OrNone(sys.Minus(old, ranges))
		sys.Note("Cloudflare's ranges changed. Added: %s. Removed: %s.", added, removed)
		mail.Notify(cfg, "Cloudflare's ranges changed", "Cloudflare changed its address ranges and this server follows them now.\n\n"+
			"Added:   "+added+"\nRemoved: "+removed+
			"\n\nIf a firewall in front of this server lists Cloudflare's ranges by hand, change it there too.")
	}
	sys.WriteFile(sys.StateDir+"/ranges", strings.Join(ranges, "\n")+"\n", 0o644)
	sys.WriteFile(sys.StateDir+"/last-success", time.Now().Format("2006-01-02 15:04:05")+"\n", 0o644)
	yn := map[bool]string{true: "yes", false: "no"}
	sys.Logf("refresh ok: %d ranges, changed: %s", len(ranges), yn[changed])
	sys.Done("refresh ok: %d ranges", len(ranges))
	lock.RefreshPullCA(cfg)
	// Certificates issued through the API are kept valid by the same run.
	if done, problems := cert.Renew(cfg, false); len(done)+len(problems) > 0 {
		for _, l := range append(done, problems...) {
			sys.Say("%s", l)
		}
	}
}

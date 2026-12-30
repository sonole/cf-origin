package setup

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/sonole/cf-origin/internal/apache"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/cron"
	"github.com/sonole/cf-origin/internal/fail2ban"
	"github.com/sonole/cf-origin/internal/nginx"
	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/web"
)

// Migrate moves an installation of an older version to this version's layout. Safe to run again.
// There is no older layout yet; later versions put their steps here.
func Migrate(silent bool) {
	_ = silent
}

func validEmail(s string) bool {
	at := strings.Index(s, "@")
	return at > 0 && strings.Contains(s[at+1:], ".") && !strings.ContainsAny(s, " \t\n,;")
}

func Install(args []string) {
	sys.NeedRoot()
	cfg := config.Load()
	yes := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--yes", "-y":
			yes = true
		case "--cron":
			cfg.Cron = true
		case "--no-cron":
			cfg.Cron = false
		case "--daily":
			cfg.Schedule = "daily"
		case "--weekly":
			cfg.Schedule = "weekly"
		case "--email":
			if i+1 >= len(args) {
				sys.Die("--email needs an address")
			}
			i++
			cfg.Email = args[i]
		case "--no-email":
			cfg.Email = ""
		case "--from":
			if i+1 >= len(args) {
				sys.Die("--from needs an address")
			}
			i++
			cfg.From = args[i]
		case "--check":
			cfg.Check = true
		case "--no-check":
			cfg.Check = false
		case "--ignore":
			if i+1 >= len(args) {
				sys.Die("--ignore takes the sites to leave alone: --ignore NAME[,NAME...]   (--ignore none: leave none alone)")
			}
			i++
			if cfg.Ignore = config.List(args[i]); args[i] == "none" {
				cfg.Ignore = nil
			}
		case "--fail2ban":
			cfg.Fail2ban = "yes"
		case "--no-fail2ban":
			cfg.Fail2ban = "no"
		default:
			sys.Die("unknown option for install: %s", args[i])
		}
	}

	sys.Banner()
	nginxV, f2b := "none", "none"
	webLabel := "nginx"
	if nginx.Present() {
		v, _ := sys.Run("nginx", "-v")
		nginxV = strings.TrimPrefix(v, "nginx version: ")
	} else if web.IsApache() {
		webLabel, nginxV = "web server", apache.Version()
	}
	if fail2ban.Running() {
		f2b = "running"
	}
	fmt.Printf("cf-origin %s | system: %s | %s: %s | fail2ban: %s\n", sys.Version, sys.PlatformName(), webLabel, nginxV, f2b)
	if !web.Present() && !fail2ban.Running() {
		sys.Die("neither nginx, Apache nor fail2ban is here: there is nothing for cf-origin to set up")
	}

	if !yes {
		tty, err := os.Open("/dev/tty")
		if err != nil || !sys.IsTerminal(os.Stdout) {
			sys.Die("no terminal to ask questions on. Use `ssh -t`, or answer with options: --yes [--no-cron] [--weekly] [--email ADDRESS] [--no-fail2ban]")
		}
		defer tty.Close()
		ask := sys.Asker{In: bufio.NewReader(tty)}
		if fail2ban.Running() {
			if ask.Yes("fail2ban is running. Make Cloudflare's ranges trusted, so that no jail can ban Cloudflare?", true) {
				cfg.Fail2ban = "yes"
			} else {
				cfg.Fail2ban = "no"
			}
		}
		if cfg.Cron = ask.Yes("Refresh the ranges by cron?", true); cfg.Cron {
			if ask.Yes("Every day? (no = once a week)", cfg.Schedule != "weekly") {
				cfg.Schedule = "daily"
			} else {
				cfg.Schedule = "weekly"
			}
		}
		if ask.Yes("Send mail when a refresh fails, Cloudflare changes its ranges, or the daily self-check finds a failure?", cfg.Email != "") {
			prompt := "Address: "
			if cfg.Email != "" {
				prompt = "Address [" + cfg.Email + "]: "
			}
			if a := ask.Line(prompt); a != "" {
				cfg.Email = a
			}
			fmt.Println("Sender of that mail: an address on a domain of this server that has SPF and DKIM is accepted best.")
			def := cfg.From
			if def == "" {
				def = "root@" + sys.Hostname()
			}
			if a := ask.Line("Sender [" + def + "]: "); a != "" {
				cfg.From = a
			}
		} else {
			cfg.Email = ""
		}
	}
	if cfg.Email != "" && !validEmail(cfg.Email) {
		sys.Die("'%s' is not a mail address", cfg.Email)
	}
	if cfg.From != "" && !validEmail(cfg.From) {
		sys.Die("'%s' is not a mail address", cfg.From)
	}

	// The program itself, when this was started from somewhere else (a download, a checkout).
	if self := sys.SelfPath(); self != sys.BinPath {
		if err := sys.CopyFile(self, sys.BinPath, 0o755); err != nil {
			sys.Die("could not install %s: %v", sys.BinPath, err)
		}
		fmt.Println("installed " + sys.BinPath)
	}
	if err := config.Save(cfg); err != nil {
		sys.Die("could not write the settings: %v", err)
	}
	os.MkdirAll(sys.StateDir, 0o755)
	Migrate(true)
	cron.Write(cfg)
	cron := "no"
	if cfg.Cron {
		cron = "yes (" + cfg.Schedule + ")"
	}
	mail := cfg.Email
	if mail == "" {
		mail = "none"
	} else if cfg.From != "" {
		mail += " (from " + cfg.From + ")"
	}
	fmt.Printf("settings: cron %s | fail2ban %s | mail %s\n", cron, cfg.Fail2ban, mail)
	if !sys.RunShow(sys.BinPath, "refresh") {
		sys.Die("the first refresh failed; nothing else was set up. Fix the cause and run: cf-origin install")
	}
	fmt.Println()
	if !sys.RunShow(sys.BinPath, "status") {
		os.Exit(1)
	}
	fmt.Println("What comes next, step by step: cf-origin guide")
}

package main

import (
	"bufio"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	os.MkdirAll(filepath.Dir(dst), 0o755)
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	out.Close()
	os.Chmod(tmp, mode)
	return os.Rename(tmp, dst) // a rename works while the old program is running
}

func writeCron(cfg config) {
	text := ""
	if cfg.Cron {
		h, _ := os.Hostname()
		minute := crc32.ChecksumIEEE([]byte(h)) % 60
		when := fmt.Sprintf("%d 4 * * *", minute)
		if cfg.Schedule == "weekly" {
			when = fmt.Sprintf("%d 4 * * 1", minute)
		}
		text += "# Written by cf-origin: follow Cloudflare's address ranges.\n" + when + " root " + binPath + " refresh --quiet\n"
	}
	if cfg.Bans {
		text += "# Written by cf-origin: nginx follows fail2ban's bans.\n* * * * * root " + binPath + " bans sync --quiet >/dev/null 2>&1\n"
	}
	if text != "" {
		writeFile(cronFile, text, 0o644)
	} else {
		os.Remove(cronFile)
	}
	if exists("/etc/logrotate.d") {
		// "su": where /var/log is writable by a group (Ubuntu: root:syslog), logrotate refuses to rotate without it.
		writeFile(logrotateFile, logFile+" {\n  su root root\n  monthly\n  rotate 12\n  compress\n  missingok\n  notifempty\n}\n", 0o644)
	}
}

// migrate moves an installation of an older version to this version's layout. Safe to run again.
// There is no older layout yet; later versions put their steps here.
func migrate(silent bool) {
	_ = silent
}

type asker struct{ in *bufio.Reader }

func (a asker) line(prompt string) string {
	fmt.Print(prompt)
	s, _ := a.in.ReadString('\n')
	return strings.TrimSpace(s)
}

func (a asker) yes(question string, def bool) bool {
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	s := strings.ToLower(a.line(question + " [" + hint + "] "))
	if s == "" {
		return def
	}
	return strings.HasPrefix(s, "y")
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func validEmail(s string) bool {
	at := strings.Index(s, "@")
	return at > 0 && strings.Contains(s[at+1:], ".") && !strings.ContainsAny(s, " \t\n,;")
}

func cmdInstall(args []string) {
	needRoot()
	cfg := loadConfig()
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
				die("--email needs an address")
			}
			i++
			cfg.Email = args[i]
		case "--no-email":
			cfg.Email = ""
		case "--from":
			if i+1 >= len(args) {
				die("--from needs an address")
			}
			i++
			cfg.From = args[i]
		case "--fail2ban":
			cfg.Fail2ban = "yes"
		case "--no-fail2ban":
			cfg.Fail2ban = "no"
		default:
			die("unknown option for install: %s", args[i])
		}
	}

	banner()
	nginxV, f2b := "none", "none"
	if hasNginx() {
		v, _ := run("nginx", "-v")
		nginxV = strings.TrimPrefix(v, "nginx version: ")
	}
	if hasFail2ban() {
		f2b = "running"
	}
	fmt.Printf("cf-origin %s | system: %s | nginx: %s | fail2ban: %s\n", version, platform(), nginxV, f2b)
	if !hasNginx() && !hasFail2ban() {
		die("neither nginx nor fail2ban is here: there is nothing for cf-origin to set up")
	}

	if !yes {
		tty, err := os.Open("/dev/tty")
		if err != nil || !isTerminal(os.Stdout) {
			die("no terminal to ask questions on. Use `ssh -t`, or answer with options: --yes [--no-cron] [--weekly] [--email ADDRESS] [--no-fail2ban]")
		}
		defer tty.Close()
		ask := asker{bufio.NewReader(tty)}
		if hasFail2ban() {
			if ask.yes("fail2ban is running. Make Cloudflare's ranges trusted, so that no jail can ban Cloudflare?", true) {
				cfg.Fail2ban = "yes"
			} else {
				cfg.Fail2ban = "no"
			}
		}
		if cfg.Cron = ask.yes("Refresh the ranges by cron?", true); cfg.Cron {
			if ask.yes("Every day? (no = once a week)", cfg.Schedule != "weekly") {
				cfg.Schedule = "daily"
			} else {
				cfg.Schedule = "weekly"
			}
		}
		if ask.yes("Send mail when a refresh fails or Cloudflare changes its ranges?", cfg.Email != "") {
			prompt := "Address: "
			if cfg.Email != "" {
				prompt = "Address [" + cfg.Email + "]: "
			}
			if a := ask.line(prompt); a != "" {
				cfg.Email = a
			}
			fmt.Println("Sender of that mail: an address on a domain of this server that has SPF and DKIM is accepted best.")
			def := cfg.From
			if def == "" {
				def = "root@" + hostname()
			}
			if a := ask.line("Sender [" + def + "]: "); a != "" {
				cfg.From = a
			}
		} else {
			cfg.Email = ""
		}
	}
	if cfg.Email != "" && !validEmail(cfg.Email) {
		die("'%s' is not a mail address", cfg.Email)
	}
	if cfg.From != "" && !validEmail(cfg.From) {
		die("'%s' is not a mail address", cfg.From)
	}

	// The program itself, when this was started from somewhere else (a download, a checkout).
	if self := selfPath(); self != binPath {
		if err := copyFile(self, binPath, 0o755); err != nil {
			die("could not install %s: %v", binPath, err)
		}
		fmt.Println("installed " + binPath)
	}
	if err := saveConfig(cfg); err != nil {
		die("could not write the settings: %v", err)
	}
	os.MkdirAll(stateDir, 0o755)
	migrate(true)
	writeCron(cfg)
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
	if !runShow(binPath, "refresh") {
		die("the first refresh failed; nothing else was set up. Fix the cause and run: cf-origin install")
	}
	fmt.Println()
	if !runShow(binPath, "status") {
		os.Exit(1)
	}
	fmt.Println("What comes next, step by step: cf-origin guide")
}

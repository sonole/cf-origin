package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
)

// failRefresh ends a refresh that cannot go on: log, mail, exit.
func failRefresh(cfg config, reason string) {
	logf("refresh FAILED: %s", reason)
	notify(cfg, "refresh failed", "The refresh of Cloudflare's address ranges stopped:\n\n"+reason+
		"\n\nThe ranges of the last good run stay in use.\nLook at it with: cf-origin status")
	fmt.Fprintln(os.Stderr, "STOP: "+reason)
	os.Exit(1)
}

func lock() {
	os.MkdirAll(stateDir, 0o755)
	f, err := os.OpenFile(stateDir+"/lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return
	}
	// Another run (the one of every minute, say) is usually done within a second: wait for it a little.
	for i := 0; syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; i++ {
		if i >= 40 {
			die("another cf-origin has been running for 20 seconds; try again when it is done")
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Kept open, and so locked, until the program ends.
	lockFile = f
}

var lockFile *os.File

func cmdRefresh(args []string) {
	needRoot()
	cfg := loadConfig()
	for _, a := range args {
		if a == "--quiet" {
			quiet = true
		}
	}
	lock()
	ranges, err := fetchRanges()
	if err != nil {
		failRefresh(cfg, err.Error())
	}
	old := readLines(stateDir + "/ranges")
	changed := false

	if hasNginx() {
		ch, err := nginxApply(ranges)
		if err != nil {
			failRefresh(cfg, err.Error())
		}
		if ch {
			changed = true
			note("nginx: %d ranges written to %s, tested and reloaded", len(ranges), nginxConf)
		}
	} else {
		note("nginx: not installed here, nothing to do for it")
	}

	if cfg.useFail2ban() {
		if err := f2bApply(ranges, old); err != nil {
			writeFile(stateDir+"/ranges", strings.Join(ranges, "\n")+"\n", 0o644)
			failRefresh(cfg, err.Error())
		}
		say("fail2ban: every jail ignores all %d ranges", len(ranges))
	}

	if len(old) > 0 && !equal(old, ranges) {
		added, removed := orNone(minus(ranges, old)), orNone(minus(old, ranges))
		note("Cloudflare's ranges changed. Added: %s. Removed: %s.", added, removed)
		notify(cfg, "Cloudflare's ranges changed", "Cloudflare changed its address ranges and this server follows them now.\n\n"+
			"Added:   "+added+"\nRemoved: "+removed+
			"\n\nIf a firewall in front of this server lists Cloudflare's ranges by hand, change it there too.")
	}
	writeFile(stateDir+"/ranges", strings.Join(ranges, "\n")+"\n", 0o644)
	writeFile(stateDir+"/last-success", time.Now().Format("2006-01-02 15:04:05")+"\n", 0o644)
	yn := map[bool]string{true: "yes", false: "no"}
	logf("refresh ok: %d ranges, changed: %s", len(ranges), yn[changed])
	say("refresh ok: %d ranges", len(ranges))
	refreshPullCA(cfg)
	// Certificates issued through the API are kept valid by the same run.
	if done, problems := renewCerts(cfg, false); len(done)+len(problems) > 0 {
		for _, l := range append(done, problems...) {
			say("%s", l)
		}
	}
}

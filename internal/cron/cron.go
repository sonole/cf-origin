package cron

import (
	"fmt"
	"hash/crc32"
	"os"

	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/sys"
)

func Write(cfg config.Config) {
	text := ""
	if cfg.Cron {
		h, _ := os.Hostname()
		minute := crc32.ChecksumIEEE([]byte(h)) % 60
		when := fmt.Sprintf("%d 4 * * *", minute)
		if cfg.Schedule == "weekly" {
			when = fmt.Sprintf("%d 4 * * 1", minute)
		}
		text += "# Written by cf-origin: follow Cloudflare's address ranges.\n" + when + " root " + sys.BinPath + " refresh --quiet\n"
	}
	if cfg.Cron && cfg.Check && cfg.Email != "" {
		h, _ := os.Hostname()
		text += fmt.Sprintf("# Written by cf-origin: the daily self-check, which mails when a check fails.\n%d 5 * * * root %s status --mail >/dev/null 2>&1\n",
			crc32.ChecksumIEEE([]byte(h))%60, sys.BinPath)
	}
	if cfg.Bans {
		text += "# Written by cf-origin: nginx follows fail2ban's bans.\n* * * * * root " + sys.BinPath + " bans sync --quiet >/dev/null 2>&1\n"
	}
	if text != "" {
		sys.WriteFile(sys.CronFile, text, 0o644)
	} else {
		os.Remove(sys.CronFile)
	}
	if sys.Exists("/etc/logrotate.d") {
		// "su": where /var/log is writable by a group (Ubuntu: root:syslog), logrotate refuses to rotate without it.
		sys.WriteFile(sys.LogrotateFile, sys.LogFile+" {\n  su root root\n  monthly\n  rotate 12\n  compress\n  missingok\n  notifempty\n}\n", 0o644)
	}
}

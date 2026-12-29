package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/sonole/cf-origin/internal/fail2ban"
	"github.com/sonole/cf-origin/internal/sys"
)

type Config struct {
	Cron       bool
	Schedule   string // daily | weekly
	Fail2ban   string // auto | yes | no
	Email      string
	From       string   // sender of the mail; empty: root@ this host
	Check      bool     // a daily self-check from cron that mails when a check fails
	Bans       bool     // nginx denies the addresses fail2ban has banned
	BansCF     bool     // and Cloudflare blocks them too, through the API
	BansCFOnly []string // only in the zones of these domains; empty: in every zone of the server's sites
	Ignore     []string // sites of this server that cf-origin leaves alone: not checked, not locked, not counted
	UpgradeURL string   // empty: the releases on GitHub; else a URL of the program, {arch} is replaced
}

func defaultConfig() Config {
	return Config{Cron: true, Schedule: "daily", Fail2ban: "auto", Check: true}
}

func parseConfig(text string) Config {
	c := defaultConfig()
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "CRON":
			c.Cron = v == "yes"
		case "CRON_SCHEDULE":
			if v == "weekly" || v == "daily" {
				c.Schedule = v
			}
		case "FAIL2BAN":
			if v == "yes" || v == "no" || v == "auto" {
				c.Fail2ban = v
			}
		case "NOTIFY_EMAIL":
			c.Email = v
		case "NOTIFY_FROM":
			c.From = v
		case "DAILY_CHECK":
			c.Check = v != "no"
		case "BLOCK_BANNED":
			c.Bans = v == "yes"
		case "BLOCK_AT_CLOUDFLARE":
			c.BansCF = v == "yes"
		case "BLOCK_AT_CLOUDFLARE_DOMAINS":
			c.BansCFOnly = List(v)
		case "IGNORE_SITES":
			c.Ignore = List(v)
		case "UPGRADE_URL":
			if v != "" {
				c.UpgradeURL = v
			}
		}
	}
	return c
}

func (c Config) text() string {
	yn := map[bool]string{true: "yes", false: "no"}
	return fmt.Sprintf("# cf-origin settings. Change them with `cf-origin install`, or edit and run `cf-origin install --yes`.\n"+
		"CONFIG_VERSION=1\nCRON=%s\nCRON_SCHEDULE=%s\nFAIL2BAN=%s\nNOTIFY_EMAIL=%s\nNOTIFY_FROM=%s\nDAILY_CHECK=%s\nBLOCK_BANNED=%s\nBLOCK_AT_CLOUDFLARE=%s\nBLOCK_AT_CLOUDFLARE_DOMAINS=%s\nIGNORE_SITES=%s\nUPGRADE_URL=%s\n",
		yn[c.Cron], c.Schedule, c.Fail2ban, c.Email, c.From, yn[c.Check], yn[c.Bans], yn[c.BansCF], strings.Join(c.BansCFOnly, ","), strings.Join(c.Ignore, ","), c.UpgradeURL)
}

// List reads names separated by commas or spaces, in lower case and each once.
func List(v string) []string {
	var out []string
	for _, n := range strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return r == ',' || r == ' ' }) {
		if !sys.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func Load() Config {
	b, err := os.ReadFile(sys.EtcDir + "/config")
	if err != nil {
		return defaultConfig()
	}
	return parseConfig(string(b))
}

func Save(c Config) error { return sys.WriteFile(sys.EtcDir+"/config", c.text(), 0o644) }

func (c Config) UseFail2ban() bool {
	switch c.Fail2ban {
	case "yes":
		return true
	case "no":
		return false
	}
	return fail2ban.Running()
}

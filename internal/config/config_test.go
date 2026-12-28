package config

import (
	"testing"
)

func TestConfigRoundTrip(t *testing.T) {
	c := Config{Cron: false, Schedule: "weekly", Fail2ban: "no", Email: "ops@example.org", From: "shop@example.org", UpgradeURL: "https://example.org/x-{arch}"}
	if got := parseConfig(c.text()); got != c {
		t.Errorf("got %+v, want %+v", got, c)
	}
	if d := parseConfig("garbage\nCRON_SCHEDULE=hourly\n"); d != defaultConfig() {
		t.Errorf("unknown values must leave the defaults, got %+v", d)
	}
}

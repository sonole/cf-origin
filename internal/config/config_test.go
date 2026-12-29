package config

import (
	"reflect"
	"testing"
)

func TestConfigRoundTrip(t *testing.T) {
	c := Config{Cron: false, Schedule: "weekly", Fail2ban: "no", Email: "ops@example.org", From: "shop@example.org", UpgradeURL: "https://example.org/x-{arch}",
		BansCFOnly: []string{"shop.example"}, Ignore: []string{"old.example", "test.example"}}
	if got := parseConfig(c.text()); !reflect.DeepEqual(got, c) {
		t.Errorf("got %+v, want %+v", got, c)
	}
	if d := parseConfig("garbage\nCRON_SCHEDULE=hourly\n"); !reflect.DeepEqual(d, defaultConfig()) {
		t.Errorf("unknown values must leave the defaults, got %+v", d)
	}
}

package main

import (
	"strings"
	"testing"
)

const goodV4 = "173.245.48.0/20\n103.21.244.0/22\n103.22.200.0/22\n103.31.4.0/22\n141.101.64.0/18\n"
const goodV6 = "2400:cb00::/32\n2606:4700::/32\n2803:f800::/32\n"

func TestParseRanges(t *testing.T) {
	got, err := parseRanges(goodV4+"\r\n173.245.48.0/20\n", goodV6)
	if err != nil || len(got) != 8 {
		t.Fatalf("good lists: got %d ranges, err %v", len(got), err)
	}
	bad := map[string][2]string{
		"an error page":        {"<html>error</html>", goodV6},
		"too few IPv4":         {"173.245.48.0/20\n", goodV6},
		"too few IPv6":         {goodV4, "2400:cb00::/32\n"},
		"empty":                {"", ""},
		"an address, no range": {goodV4 + "1.2.3.4\n", goodV6},
		"host bits set":        {goodV4 + "10.0.0.1/8\n", goodV6},
		"a directive smuggled": {goodV4 + "1.2.3.0/24; include /etc/passwd\n", goodV6},
	}
	for name, in := range bad {
		if _, err := parseRanges(in[0], in[1]); err == nil {
			t.Errorf("%s: accepted, must be refused", name)
		}
	}
}

func TestNginxText(t *testing.T) {
	txt := nginxText([]string{"173.245.48.0/20", "2400:cb00::/32"})
	for _, want := range []string{"set_real_ip_from 173.245.48.0/20;\n", "set_real_ip_from 2400:cb00::/32;\n", "real_ip_header CF-Connecting-IP;\n"} {
		if !strings.Contains(txt, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestCountInside(t *testing.T) {
	in, total := countInside([]string{"173.245.48.7", "8.8.8.8", "2606:4700::1", "not-an-address", "::ffff:173.245.48.9"}, []string{"173.245.48.0/20", "2606:4700::/32"})
	if in != 3 || total != 4 {
		t.Errorf("got %d of %d, want 3 of 4", in, total)
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{{"0.2.0", "0.1.9", true}, {"0.10.0", "0.9.0", true}, {"1.0.0", "1.0.0", false}, {"0.1.0", "0.2.0", false}, {"v1.2.3", "1.2", true}, {"0.0.0-dev", "0.1.0", false}}
	for _, c := range cases {
		if newer(c.a, c.b) != c.want {
			t.Errorf("newer(%s, %s) != %v", c.a, c.b, c.want)
		}
	}
}

func TestConfigRoundTrip(t *testing.T) {
	c := config{Cron: false, Schedule: "weekly", Fail2ban: "no", Email: "ops@example.org", From: "shop@example.org", UpgradeURL: "https://example.org/x-{arch}"}
	if got := parseConfig(c.text()); got != c {
		t.Errorf("got %+v, want %+v", got, c)
	}
	if d := parseConfig("garbage\nCRON_SCHEDULE=hourly\n"); d != defaultConfig() {
		t.Errorf("unknown values must leave the defaults, got %+v", d)
	}
}

func TestSmallThings(t *testing.T) {
	if f2bNorm("127.0.0.1/32") != "127.0.0.1" || f2bNorm("::1/128") != "::1" || f2bNorm("10.0.0.0/8") != "10.0.0.0/8" {
		t.Error("f2bNorm")
	}
	if !validEmail("ops@example.org") || validEmail("ops") || validEmail("a b@example.org") || validEmail("ops@localhost") {
		t.Error("validEmail")
	}
	if got := minus([]string{"a", "b", "c"}, []string{"b"}); strings.Join(got, "") != "ac" {
		t.Error("minus")
	}
}

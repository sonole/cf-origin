package cfranges

import (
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

func TestCountInside(t *testing.T) {
	in, total := CountInside([]string{"173.245.48.7", "8.8.8.8", "2606:4700::1", "not-an-address", "::ffff:173.245.48.9"}, []string{"173.245.48.0/20", "2606:4700::/32"})
	if in != 3 || total != 4 {
		t.Errorf("got %d of %d, want 3 of 4", in, total)
	}
}

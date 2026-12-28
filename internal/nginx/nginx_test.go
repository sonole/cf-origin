package nginx

import (
	"strings"
	"testing"
)

func TestNginxText(t *testing.T) {
	txt := Text([]string{"173.245.48.0/20", "2400:cb00::/32"})
	for _, want := range []string{"set_real_ip_from 173.245.48.0/20;\n", "set_real_ip_from 2400:cb00::/32;\n", "real_ip_header CF-Connecting-IP;\n"} {
		if !strings.Contains(txt, want) {
			t.Errorf("missing %q", want)
		}
	}
}

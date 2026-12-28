package fail2ban

import (
	"testing"
)

func TestNorm(t *testing.T) {
	if f2bNorm("127.0.0.1/32") != "127.0.0.1" || f2bNorm("::1/128") != "::1" || f2bNorm("10.0.0.0/8") != "10.0.0.0/8" {
		t.Error("f2bNorm")
	}
}

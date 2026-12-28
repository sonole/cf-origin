package sys

import (
	"strings"
	"testing"
)

func TestMinus(t *testing.T) {
	if got := Minus([]string{"a", "b", "c"}, []string{"b"}); strings.Join(got, "") != "ac" {
		t.Error("minus")
	}
}

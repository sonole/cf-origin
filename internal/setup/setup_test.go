package setup

import (
	"testing"
)

func TestValidEmail(t *testing.T) {
	if !validEmail("ops@example.org") || validEmail("ops") || validEmail("a b@example.org") || validEmail("ops@localhost") {
		t.Error("validEmail")
	}
}

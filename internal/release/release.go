package release

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/sonole/cf-origin/internal/sys"
)

// Newer reports whether version a is higher than b (dotted numbers; anything after a dash is ignored).
func Newer(a, b string) bool {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func versionParts(v string) []int {
	v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "-")
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

// Latest asks where the releases live for the tag of the newest one, e.g. "v1.2.3".
func Latest() (string, error) {
	b, err := sys.Get(sys.LatestURL, 1<<20)
	if err != nil {
		return "", err
	}
	var r struct {
		Tag string `json:"tag_name"`
	}
	if json.Unmarshal(b, &r) != nil || len(versionParts(r.Tag)) < 2 || strings.ContainsAny(r.Tag, "/ \n") {
		return "", fmt.Errorf("no usable release found at %s", sys.LatestURL)
	}
	return r.Tag, nil
}

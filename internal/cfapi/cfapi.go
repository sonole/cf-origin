package cfapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/vhosts"
)

var (
	apiBase   = sys.Env("CF_ORIGIN_API", "https://api.cloudflare.com/client/v4")
	TokenFile = sys.EtcDir + "/cloudflare-token"
)

func Token() string {
	b, _ := os.ReadFile(TokenFile)
	return strings.TrimSpace(string(b))
}

func Connected() bool { return Token() != "" }

type apiEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

// Call makes one call to Cloudflare's API and unpacks the result. The token is never part of an error text.
func Call(token, method, path string, body, result any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, apiBase+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "cf-origin/"+sys.Version)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare's API could not be reached (%s %s)", method, path)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var env apiEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return fmt.Errorf("Cloudflare's API answered with status %d and no readable body (%s %s)", resp.StatusCode, method, path)
	}
	if !env.Success {
		var msgs []string
		for _, e := range env.Errors {
			msgs = append(msgs, fmt.Sprintf("%s (code %d)", e.Message, e.Code))
		}
		hint := ""
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			hint = ". The token is not valid for this, or lacks the permission"
		}
		if resp.StatusCode == 429 {
			hint = ". Too many calls: Cloudflare allows 1200 in five minutes, try again later"
		}
		return fmt.Errorf("Cloudflare refused %s %s: %s%s", method, path, strings.Join(msgs, "; "), hint)
	}
	if result != nil {
		return json.Unmarshal(env.Result, result)
	}
	return nil
}

type Zone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

var zoneCache = map[string]*Zone{}

// ZoneFor finds the zone a host name belongs to: the name itself, or the nearest parent the token can see.
func ZoneFor(token, host string) (*Zone, error) {
	labels := strings.Split(strings.ToLower(host), ".")
	for i := 0; i+2 <= len(labels); i++ {
		name := strings.Join(labels[i:], ".")
		if z, seen := zoneCache[name]; seen {
			if z != nil {
				return z, nil
			}
			continue
		}
		var found []Zone
		if err := Call(token, "GET", "/zones?name="+url.QueryEscape(name), nil, &found); err != nil {
			return nil, err
		}
		if len(found) > 0 {
			zoneCache[name] = &found[0]
			return &found[0], nil
		}
		zoneCache[name] = nil
	}
	return nil, fmt.Errorf("the token sees no zone for %s (is the zone among the token's zone resources?)", host)
}

// ServerZones returns the zones of the sites of this server, and the sites no zone was found for.
func ServerZones(token string) (zones []*Zone, sites map[string][]string, missing []string, err error) {
	sites = map[string][]string{}
	for _, d := range vhosts.Sites() {
		z, e := ZoneFor(token, d)
		if e != nil {
			if strings.Contains(e.Error(), "sees no zone") {
				missing = append(missing, d)
				continue
			}
			return nil, nil, nil, e
		}
		if len(sites[z.ID]) == 0 {
			zones = append(zones, z)
		}
		sites[z.ID] = append(sites[z.ID], d)
	}
	return zones, sites, missing, nil
}

func GetSetting(token, zoneID, id string) (json.RawMessage, error) {
	var res struct {
		Value json.RawMessage `json:"value"`
	}
	err := Call(token, "GET", "/zones/"+zoneID+"/settings/"+id, nil, &res)
	return res.Value, err
}

func SetSetting(token, zoneID, id string, value any) error {
	return Call(token, "PATCH", "/zones/"+zoneID+"/settings/"+id, map[string]any{"value": value}, nil)
}

func Query(s string) string { return url.QueryEscape(s) }

// PickZones keeps the zones the named domains belong to (a zone's own name, or a name under it). With no
// domains named, all of them. unknown: the names no zone was found for.
func PickZones(zones []*Zone, domains []string) (picked []*Zone, unknown []string) {
	if len(domains) == 0 {
		return zones, nil
	}
	for _, d := range domains {
		found := false
		for _, z := range zones {
			if d == z.Name || strings.HasSuffix(d, "."+z.Name) {
				found = true
				already := false
				for _, p := range picked {
					already = already || p.ID == z.ID
				}
				if !already {
					picked = append(picked, z)
				}
			}
		}
		if !found {
			unknown = append(unknown, d)
		}
	}
	return picked, unknown
}

// ZoneNames lists the names of zones, for a message.
func ZoneNames(zones []*Zone) string {
	var n []string
	for _, z := range zones {
		n = append(n, z.Name)
	}
	return strings.Join(n, ", ")
}

package cfapi

import "testing"

func TestPickZones(t *testing.T) {
	zones := []*Zone{{ID: "a", Name: "shop.example"}, {ID: "b", Name: "blog.example"}}
	if p, u := PickZones(zones, nil); len(p) != 2 || len(u) != 0 {
		t.Errorf("no names: all zones, got %d %v", len(p), u)
	}
	p, u := PickZones(zones, []string{"www.shop.example", "shop.example", "other.example", "notshop.example"})
	if len(p) != 1 || p[0].ID != "a" {
		t.Errorf("picked %v", ZoneNames(p))
	}
	if len(u) != 2 || u[0] != "other.example" || u[1] != "notshop.example" {
		t.Errorf("unknown %v", u)
	}
}

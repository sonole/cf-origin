package dnsq

import "testing"

func TestParse(t *testing.T) {
	q, id := question("example.com", TXT, true)
	// an answer made by hand: the question, then one TXT record of two strings with a compressed name
	m := append([]byte{}, q...)
	m[2], m[3] = 0x81, 0x80
	m[7] = 1
	rd := []byte{3, 'v', '=', 's', 4, 'p', 'f', '1', ' '}
	m = append(m, 0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, byte(len(rd)))
	m = append(m, rd...)
	got, tc, err := parse(m, id, TXT)
	if err != nil || tc || len(got) != 1 || got[0] != "v=spf1 " {
		t.Fatalf("got %q %v %v", got, tc, err)
	}
	if _, _, err := parse(m[:20], id, TXT); err == nil {
		t.Error("a cut answer must be refused")
	}
	if _, _, err := parse(m, id+1, TXT); err == nil {
		t.Error("an answer to another question must be refused")
	}
}

package sys

import (
	"regexp"
	"strings"
	"testing"
)

var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestSplitHint(t *testing.T) {
	for _, c := range []struct{ level, text, found, hint string }{
		{"ok", "nginx -t passes. Nothing to do", "nginx -t passes. Nothing to do", ""},
		{"fail", "no ranges on record: run cf-origin refresh", "no ranges on record", "Run cf-origin refresh"},
		{"warn", "shop.example: no SPF record. Mail from the domain is likely to be refused", "shop.example: no SPF record", "Mail from the domain is likely to be refused"},
		{"info", "the sites answer whoever asks directly. cf-origin lock closes that way", "the sites answer whoever asks directly", "cf-origin lock closes that way"},
		{"warn", "version 1.2 is old" + HintBreak + "upgrade it", "version 1.2 is old", "upgrade it"},
		{"warn", "nothing to split here", "nothing to split here", ""},
	} {
		if f, h := splitHint(c.level, c.text); f != c.found || h != c.hint {
			t.Errorf("%q: got %q / %q", c.text, f, h)
		}
	}
	if got := Plain("a" + HintBreak + "b"); got != "a b" {
		t.Errorf("Plain: %q", got)
	}
}

func TestRenderMark(t *testing.T) {
	symbols = true
	out := ansi.ReplaceAllString(renderMark("warn", "shop.example: no DMARC record (_dmarc.shop.example). Without it receivers decide by themselves", 60), "")
	want := "  ! shop.example  no DMARC record (_dmarc.shop.example)\n                  Without it receivers decide by themselves\n"
	if out != want {
		t.Errorf("got:\n%s", out)
	}
	for _, l := range strings.Split(ansi.ReplaceAllString(renderMark("fail", strings.Repeat("word ", 60), 60), ""), "\n") {
		if len(l) > 60 {
			t.Errorf("line longer than the width: %q", l)
		}
	}
	symbols = false
	if out := ansi.ReplaceAllString(renderMark("ok", "fine", 60), ""); out != "  ok    fine\n" {
		t.Errorf("without symbols: %q", out)
	}
}

func TestWrap(t *testing.T) {
	got := wrap("one two three four five six seven eight nine ten eleven twelve", 30, 20)
	if len(got) != 3 || got[0] != "one two three four" {
		t.Errorf("%q", got)
	}
}

func TestNameColumnAndNoBreak(t *testing.T) {
	symbols = true
	NameWidth = 16
	defer func() { NameWidth = 0 }()
	out := ansi.ReplaceAllString(renderMark("ok", "shop.example: SPF: "+NoBreak("v=spf1 mx include:mail.example ~all"), 60), "")
	// the name is padded to the column, the record's value is not cut, and what wraps stays in the column
	want := "  ✓ shop.example      SPF:\n                      v=spf1 mx include:mail.example ~all\n"
	if out != want {
		t.Errorf("got:\n%s", out)
	}
	if got := Plain("a: " + NoBreak("b c")); got != "a: b c" {
		t.Errorf("Plain: %q", got)
	}
}

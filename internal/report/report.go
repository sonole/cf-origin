package report

import (
	"fmt"

	"github.com/sonole/cf-origin/internal/sys"
)

// Item is one line of a check.
type Item struct {
	Section string `json:"section"`
	Level   string `json:"level"` // ok | fail | warn | info
	Text    string `json:"text"`
}

// Report prints the lines of a check as they come and keeps them. With Silent set it only keeps them.
type Report struct {
	Failed, Warned int
	Passed         int
	Silent         bool
	Items          []Item
	// Align: on a terminal the lines of a section are shown when the section is complete, with the names they
	// start with in one column. Whoever sets it calls Flush at the end, and prints nothing in between itself.
	Align   bool
	section string
	held    []Item
}

// Section starts a group of lines under a title.
func (r *Report) Section(title string) {
	r.Flush()
	r.section = title
	if !r.Silent {
		sys.Title(title)
	}
}

func (r *Report) add(level, f string, a ...any) {
	text := fmt.Sprintf(f, a...)
	r.Items = append(r.Items, Item{r.section, level, sys.Plain(text)})
	switch {
	case r.Silent:
	case r.Align && sys.Styled():
		r.held = append(r.held, Item{Level: level, Text: text})
	default:
		sys.Mark(level, "%s", text)
	}
}

// Flush shows the lines held back for the section.
func (r *Report) Flush() {
	width := 0
	for _, it := range r.held {
		if n := len(sys.LineName(it.Text)); n > width && n <= 36 {
			width = n
		}
	}
	sys.NameWidth = width
	for _, it := range r.held {
		sys.Mark(it.Level, "%s", it.Text)
	}
	sys.NameWidth, r.held = 0, nil
}

func (r *Report) Ok(f string, a ...any)   { r.add("ok", f, a...); r.Passed++ }
func (r *Report) Bad(f string, a ...any)  { r.add("fail", f, a...); r.Failed++ }
func (r *Report) Warn(f string, a ...any) { r.add("warn", f, a...); r.Warned++ }
func (r *Report) Info(f string, a ...any) { r.add("info", f, a...) }

// Lines gives the kept lines of the given levels as text, with their sections.
func (r *Report) Lines(levels ...string) []string {
	var out []string
	for _, it := range r.Items {
		for _, l := range levels {
			if it.Level == l {
				s := it.Text
				if it.Section != "" {
					s = it.Section + ": " + s
				}
				out = append(out, s)
			}
		}
	}
	return out
}

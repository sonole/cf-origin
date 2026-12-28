package report

import (
	"fmt"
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
	Silent         bool
	Items          []Item
	section        string
}

// Section starts a group of lines under a title.
func (r *Report) Section(title string) {
	r.section = title
	if !r.Silent {
		fmt.Println(title + ":")
	}
}

func (r *Report) add(level, mark, f string, a ...any) {
	text := fmt.Sprintf(f, a...)
	r.Items = append(r.Items, Item{r.section, level, text})
	if !r.Silent {
		fmt.Println("  " + mark + text)
	}
}

func (r *Report) Ok(f string, a ...any)   { r.add("ok", "ok    ", f, a...) }
func (r *Report) Bad(f string, a ...any)  { r.add("fail", "FAIL  ", f, a...); r.Failed++ }
func (r *Report) Warn(f string, a ...any) { r.add("warn", "warn  ", f, a...); r.Warned++ }
func (r *Report) Info(f string, a ...any) { r.add("info", "-     ", f, a...) }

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

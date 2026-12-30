package sys

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// How the output looks. On a terminal a check line gets a coloured mark, and what was found is set apart from
// what to do about it. Everywhere else (a pipe, a file, cron, mail) the text is exactly the plain one, which
// scripts and the tests read: "  ok    text", "  FAIL  text", "RESULT: ok".

const (
	cReset  = "\033[0m"
	cBold   = "\033[1m"
	cDim    = "\033[2m"
	cRed    = "\033[31m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cCyan   = "\033[36m"
	cOrange = "\033[38;5;208m" // Cloudflare's orange
)

// HintBreak, inside a message, parts what was found from what to do about it. Plain output shows a space there.
const HintBreak = "\v"

var styled = func() bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	if v := os.Getenv("CLICOLOR_FORCE"); v != "" && v != "0" {
		return true
	}
	return IsTerminal(os.Stdout)
}()

// Styled says whether the output goes to a terminal that takes colour.
func Styled() bool { return styled }

// symbols are used only where the terminal's locale says it shows them.
var symbols = func() bool {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := os.Getenv(k); v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	return false
}()

func paint(code, s string) string {
	if !styled || s == "" {
		return s
	}
	return code + s + cReset
}

func Bold(s string) string   { return paint(cBold, s) }
func Dim(s string) string    { return paint(cDim, s) }
func Red(s string) string    { return paint(cRed, s) }
func Green(s string) string  { return paint(cGreen, s) }
func Yellow(s string) string { return paint(cYellow, s) }
func Cyan(s string) string   { return paint(cCyan, s) }
func Orange(s string) string { return paint(cOrange, s) }

// Plain is a message as plain output shows it.
func Plain(s string) string { return plainer.Replace(s) }

var plainer = strings.NewReplacer(HintBreak, " ", nbsp, " ")

const nbsp = "\u00a0"

// NoBreak keeps a piece of a message on one line where lines are wrapped: a record's value, a piece of code.
// Everywhere it is shown, it reads as it was given.
func NoBreak(s string) string { return strings.ReplaceAll(s, " ", nbsp) }

// LineName is the name a check line starts with ("shop.example: ..."), or "".
func LineName(text string) string {
	if m := nameFirst.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// NameWidth is the room the name at the start of a check line gets, so that the lines of several sites stand
// under each other. 0: each name takes what it needs.
var NameWidth int

var plainMark = map[string]string{"ok": "ok    ", "fail": "FAIL  ", "warn": "warn  ", "info": "-     "}

// Mark prints one line of a check: level is ok, fail, warn or info.
func Mark(level, format string, a ...any) {
	text := format
	if len(a) > 0 {
		text = fmt.Sprintf(format, a...)
	}
	if !styled {
		fmt.Println("  " + plainMark[level] + Plain(text))
		return
	}
	fmt.Print(renderMark(level, text, Width()))
}

var (
	sentenceEnd = regexp.MustCompile(`\. (?:[A-Z]|cf-origin )`)
	runPart     = regexp.MustCompile(`: (run|first:|see) `)
	tailParen   = regexp.MustCompile(` \([^()]*\)$`)
	nameFirst   = regexp.MustCompile(`^((?:[a-z0-9-]+\.)+[a-z]{2,})(:? )`)
)

// splitHint parts a message into what was found and what to do. Where the message does not say itself
// (HintBreak), the first sentence is the finding and the rest the advice.
func splitHint(level, text string) (found, hint string) {
	if i := strings.Index(text, HintBreak); i >= 0 {
		return strings.TrimSpace(text[:i]), strings.TrimSpace(Plain(text[i+1:]))
	}
	if level == "ok" {
		return text, ""
	}
	if loc := sentenceEnd.FindStringIndex(text); loc != nil && loc[0] >= 12 {
		return text[:loc[0]], text[loc[0]+2:]
	}
	if loc := runPart.FindStringIndex(text); loc != nil && loc[0] >= 12 {
		rest := text[loc[0]+2:]
		return text[:loc[0]], strings.ToUpper(rest[:1]) + rest[1:]
	}
	return text, ""
}

func renderMark(level, text string, width int) string {
	mark := map[string]string{"ok": "✓", "fail": "✗", "warn": "!", "info": "·"}[level]
	indent := "    "
	if !symbols {
		mark = strings.TrimSpace(plainMark[level])
		indent = "        "
	}
	colour := map[string]string{"ok": cGreen, "fail": cRed + cBold, "warn": cYellow, "info": cDim}[level]
	found, hint := splitHint(level, text)
	// what a warning or a remark means is explained the first time; a failure always says what to do
	if hint != "" && level != "fail" {
		if explained[hint] {
			hint = ""
		} else {
			explained[hint] = true
		}
	}

	// the name a line is about, and a trailing remark in brackets, are set apart from the finding
	name, tail := "", ""
	if m := nameFirst.FindStringSubmatch(found); m != nil {
		name, found = m[1], found[len(m[0]):]
	}
	if level != "fail" {
		if loc := tailParen.FindStringIndex(found); loc != nil && loc[0] > 0 {
			found, tail = found[:loc[0]], found[loc[0]+1:]
		}
	}
	// with a name in front, the text of the line stands in a column of its own, and stays there when it wraps
	pad := ""
	if name != "" {
		n := utf8.RuneCountInString(name)
		if n < NameWidth {
			name += strings.Repeat(" ", NameWidth-n)
			n = NameWidth
		}
		if len(indent)+n+2 <= width/2 {
			pad = strings.Repeat(" ", n+2)
		}
	}
	first := width - len(indent) - utf8.RuneCountInString(name) - ifInt(name != "", 2)
	lines := wrap(found+ifNot(tail == "", " "+tail), width-len(indent)-len(pad), first)
	var b strings.Builder
	for i, l := range lines {
		body := l
		// the remark in brackets is dimmed wherever the wrapping put it
		if tail != "" {
			if j := strings.LastIndex(body, tail); j >= 0 {
				body = style(level, body[:j]) + cDim + tail + cReset
			} else if i == len(lines)-1 && strings.HasSuffix(tail, body) {
				body = cDim + body + cReset
			} else {
				body = style(level, body)
			}
		} else {
			body = style(level, body)
		}
		if i == 0 {
			b.WriteString("  " + colour + mark + cReset + " ")
			if !symbols {
				b.WriteString(strings.Repeat(" ", 5-len(mark)))
			}
			if name != "" {
				b.WriteString(cCyan + name + cReset + "  ")
			}
		} else {
			b.WriteString(indent + pad)
		}
		b.WriteString(body + "\n")
	}
	hintIn := indent + "  "
	if pad != "" {
		hintIn = indent + pad
	}
	for _, l := range wrap(hint, width-len(hintIn), width-len(hintIn)) {
		b.WriteString(hintIn + cDim + l + cReset + "\n")
	}
	return strings.ReplaceAll(b.String(), nbsp, " ")
}

// style colours the finding itself: a failure stays red to the end of the line, plain information is dimmed.
func style(level, s string) string {
	switch level {
	case "fail":
		return cRed + cBold + s + cReset
	case "info":
		return cDim + s + cReset
	}
	return s
}

func ifInt(yes bool, n int) int {
	if yes {
		return n
	}
	return 0
}

func ifNot(skip bool, s string) string {
	if skip {
		return ""
	}
	return s
}

// wrap breaks text at spaces. The first line may be shorter than the rest (something stands in front of it).
func wrap(text string, width, firstWidth int) []string {
	if text == "" {
		return nil
	}
	if width < 30 {
		width = 30
	}
	if firstWidth < 20 {
		firstWidth = 20
	}
	var out []string
	line, limit := "", firstWidth
	for _, w := range strings.Split(text, " ") { // not Fields: a no-break space holds its words together
		switch {
		case w == "":
		case line == "":
			line = w
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(w) <= limit:
			line += " " + w
		default:
			out = append(out, line)
			line, limit = w, width
		}
	}
	return append(out, line)
}

// Width is how wide a line may be: the terminal's width, but never so wide that it is hard to read.
func Width() int {
	w := 0
	if n, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && n > 0 {
		w = n
	} else {
		w = terminalWidth()
	}
	switch {
	case w <= 0:
		return 100
	case w < 50:
		return 50
	case w > 110:
		return 110
	}
	return w
}

// Title starts a group of check lines.
func Title(title string) {
	if !styled {
		fmt.Println(title + ":")
		return
	}
	fmt.Println()
	rest := ""
	if i := strings.Index(title, " ("); i > 0 && strings.HasSuffix(title, ")") {
		title, rest = title[:i], title[i:]
	}
	// a long remark after the title wraps under it
	lines := wrap(title+rest, Width()-2, Width())
	for i, l := range lines {
		switch {
		case i == 0 && len(l) >= len(title):
			fmt.Println(cBold + title + cReset + cDim + l[len(title):] + cReset)
		case i == 0:
			fmt.Println(cBold + l + cReset)
		default:
			fmt.Println("  " + cDim + l + cReset)
		}
	}
}

// Done prints the line that says a command did its work.
func Done(format string, a ...any) {
	if !Quiet {
		fmt.Println(Green(fmt.Sprintf(format, a...)))
	}
}

// Para prints a sentence or two of running text, wrapped to the terminal where the output is one.
func Para(text string) {
	if !styled {
		fmt.Println(text)
		return
	}
	for _, l := range wrap(text, Width(), Width()) {
		fmt.Println(l)
	}
}

var explained = map[string]bool{}

// Explain is Hint for a text that says what a finding means: on a terminal it is shown the first time only,
// however many sites or zones have the same finding.
func Explain(indent int, text string) {
	if styled {
		if explained[text] {
			return
		}
		explained[text] = true
	}
	Hint(indent, "%s", text)
}

// Hint prints lines that explain the check line above them. indent is the plain output's indentation.
func Hint(indent int, format string, a ...any) {
	text := format
	if len(a) > 0 {
		text = fmt.Sprintf(format, a...)
	}
	if !styled {
		fmt.Println(strings.Repeat(" ", indent) + Plain(text))
		return
	}
	in := "      "
	if !symbols {
		in = "          "
	}
	for _, l := range wrap(text, Width()-len(in), Width()-len(in)) {
		fmt.Println(in + cDim + strings.ReplaceAll(l, nbsp, " ") + cReset)
	}
}

// Result prints the last line of a check.
func Result(failed, warned, passed int) {
	plural := func(n int, noun string) string {
		if n == 1 {
			return "1 " + noun
		}
		return fmt.Sprintf("%d %ss", n, noun)
	}
	text := "RESULT: ok"
	switch {
	case failed > 0:
		text = fmt.Sprintf("RESULT: %s FAILED, %s", plural(failed, "check"), plural(warned, "warning"))
	case warned > 0:
		text = "RESULT: ok, " + plural(warned, "warning")
	}
	if !styled {
		fmt.Println(text)
		return
	}
	colour := cGreen
	if failed > 0 {
		colour = cRed
	} else if warned > 0 {
		colour = cYellow
	}
	fmt.Println(colour + cBold + text + cReset + cDim + "   " + plural(passed, "check") + " passed" + cReset)
}

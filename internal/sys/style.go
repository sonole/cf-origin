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
func Plain(s string) string { return strings.ReplaceAll(s, HintBreak, " ") }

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
	first := len(indent)
	if name != "" {
		first += utf8.RuneCountInString(name) + 2
	}
	lines := wrap(found+ifNot(tail == "", " "+tail), width-len(indent), width-first)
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
			b.WriteString(indent)
		}
		b.WriteString(body + "\n")
	}
	for _, l := range wrap(hint, width-len(indent)-2, width-len(indent)-2) {
		b.WriteString(indent + "  " + cDim + l + cReset + "\n")
	}
	return b.String()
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
	for _, w := range strings.Fields(text) {
		switch {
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
	fmt.Println(cBold + title + cReset + ifNot(rest == "", cDim+rest+cReset))
}

// Hint prints lines that explain the check line above them. indent is the plain output's indentation.
func Hint(indent int, format string, a ...any) {
	text := format
	if len(a) > 0 {
		text = fmt.Sprintf(format, a...)
	}
	if !styled {
		fmt.Println(strings.Repeat(" ", indent) + text)
		return
	}
	in := "      "
	if !symbols {
		in = "          "
	}
	for _, l := range wrap(text, Width()-len(in), Width()-len(in)) {
		fmt.Println(in + cDim + l + cReset)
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

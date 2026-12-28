package sys

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

var bannerLines = []string{
	"        ____                 _       _",
	"  _____/ __/     ____  _____(_)___ _(_)___",
	" / ___/ /_______/ __ \\/ ___/ / __ `/ / __ \\",
	"/ /__/ __/_____/ /_/ / /  / / /_/ / / / / /",
	"\\___/_/        \\____/_/  /_/\\__, /_/_/ /_/",
	"                           /____/",
}

// Banner greets a person at a terminal. Nothing is printed into pipes, logs or cron mail.
func Banner() {
	if !IsTerminal(os.Stdout) {
		return
	}
	on, off := "\033[38;5;208m", "\033[0m" // Cloudflare's orange
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		on, off = "", ""
	}
	fmt.Println()
	for _, l := range bannerLines {
		fmt.Println(on + l + off)
	}
	fmt.Printf("   your origin, correct behind Cloudflare   v%s\n\n", Version)
}

func TTYEcho(tty *os.File, on bool) {
	arg := "-echo"
	if on {
		arg = "echo"
	}
	c := exec.Command("stty", arg)
	c.Stdin = tty
	c.Run()
}

type Asker struct{ In *bufio.Reader }

func (a Asker) Line(prompt string) string {
	fmt.Print(prompt)
	s, _ := a.In.ReadString('\n')
	return strings.TrimSpace(s)
}

func (a Asker) Yes(question string, def bool) bool {
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	s := strings.ToLower(a.Line(question + " [" + hint + "] "))
	if s == "" {
		return def
	}
	return strings.HasPrefix(s, "y")
}

func IsTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

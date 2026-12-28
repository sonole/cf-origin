package main

import (
	"fmt"
	"os"
)

var bannerLines = []string{
	"        ____                 _       _",
	"  _____/ __/     ____  _____(_)___ _(_)___",
	" / ___/ /_______/ __ \\/ ___/ / __ `/ / __ \\",
	"/ /__/ __/_____/ /_/ / /  / / /_/ / / / / /",
	"\\___/_/        \\____/_/  /_/\\__, /_/_/ /_/",
	"                           /____/",
}

// banner greets a person at a terminal. Nothing is printed into pipes, logs or cron mail.
func banner() {
	if !isTerminal(os.Stdout) {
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
	fmt.Printf("   your origin, correct behind Cloudflare   v%s\n\n", version)
}

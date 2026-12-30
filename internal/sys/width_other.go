//go:build !linux && !darwin

package sys

func terminalWidth() int { return 0 }

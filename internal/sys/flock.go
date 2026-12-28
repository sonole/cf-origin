package sys

import (
	"os"
	"syscall"
	"time"
)

func Lock() {
	os.MkdirAll(StateDir, 0o755)
	f, err := os.OpenFile(StateDir+"/lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return
	}
	// Another run (the one of every minute, say) is usually done within a second: wait for it a little.
	for i := 0; syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; i++ {
		if i >= 40 {
			Die("another cf-origin has been running for 20 seconds; try again when it is done")
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Kept open, and so locked, until the program ends.
	lockFile = f
}

var lockFile *os.File

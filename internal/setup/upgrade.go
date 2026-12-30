package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/release"
	"github.com/sonole/cf-origin/internal/sys"
)

func Upgrade(args []string) {
	sys.NeedRoot()
	cfg := config.Load()
	force, check, src := false, false, ""
	for _, a := range args {
		switch a {
		case "--force":
			force = true
		case "--check":
			check = true
		default:
			src = a
		}
	}
	if src == "" {
		src = cfg.UpgradeURL
	}
	if src == "" {
		// The usual way: ask for the newest release first, and download only when it is newer.
		tag, err := release.Latest()
		if err != nil {
			sys.Die("could not find out the latest release: %v", err)
		}
		if !release.Newer(tag, sys.Version) && !force {
			fmt.Printf("cf-origin %s is installed and %s is the latest release: nothing to do\n", sys.Version, tag)
			return
		}
		fmt.Printf("cf-origin %s is installed, the latest release is %s\n", sys.Version, tag)
		if check {
			fmt.Println("Install it with: cf-origin upgrade")
			return
		}
		src = sys.ReleaseBase + "/download/" + tag + "/cf-origin-linux-{arch}"
	} else if check {
		sys.Die("--check asks for the latest release; it does not go with a file or URL")
	}
	src = strings.ReplaceAll(src, "{arch}", runtime.GOARCH)

	os.MkdirAll(sys.StateDir, 0o755)
	tmp := sys.StateDir + "/upgrade-candidate"
	defer os.Remove(tmp)
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		body, err := sys.Get(src, 100<<20)
		if err != nil {
			sys.Die("%v", err)
		}
		// A download is only used when the checksum published next to it agrees.
		sumText, err := sys.Get(src+".sha256", 1<<10)
		if err != nil {
			sys.Die("no checksum at %s.sha256, so the download is not used; nothing changed", src)
		}
		sum := sha256.Sum256(body)
		want := strings.Fields(string(sumText))
		if len(want) == 0 || !strings.EqualFold(want[0], hex.EncodeToString(sum[:])) {
			sys.Die("the download does not match its checksum; nothing changed")
		}
		if err := os.WriteFile(tmp, body, 0o755); err != nil {
			sys.Die("%v", err)
		}
	} else {
		if err := sys.CopyFile(src, tmp, 0o755); err != nil {
			sys.Die("cannot read %s", src)
		}
	}
	os.Chmod(tmp, 0o755)
	out, ok := sys.Run(tmp, "version")
	newV, isOurs := strings.CutPrefix(out, "cf-origin ")
	if !ok || !isOurs || strings.ContainsAny(newV, " \n") {
		sys.Die("what came from %s is not a cf-origin that runs on this machine; nothing changed", src)
	}
	if !release.Newer(newV, sys.Version) && !force {
		fmt.Printf("cf-origin %s is installed, %s has %s: nothing to do (--force installs it anyway)\n", sys.Version, src, newV)
		return
	}
	backup := sys.StateDir + "/backup/cf-origin-" + sys.Version
	if err := sys.CopyFile(sys.BinPath, backup, 0o755); err != nil {
		sys.Die("could not keep the old program: %v", err)
	}
	if err := sys.CopyFile(tmp, sys.BinPath, 0o755); err != nil {
		sys.Die("could not replace %s: %v", sys.BinPath, err)
	}
	sys.Logf("upgrade: %s -> %s from %s", sys.Version, newV, src)
	fmt.Println(sys.Green(fmt.Sprintf("cf-origin %s -> %s", sys.Version, newV)) + fmt.Sprintf(" (the old one is kept as %s)", backup))
	// From here on the new version does the work: its own migration, cron line, refresh and checks.
	if sys.RunShow(sys.BinPath, "install", "--yes") {
		return
	}
	fmt.Printf("The new version did not pass its own checks. To go back: install -m 755 %s %s && %s install --yes\n", backup, sys.BinPath, sys.BinPath)
	os.Exit(1)
}

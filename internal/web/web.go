// Package web speaks to whichever web server faces Cloudflare on this machine, nginx or Apache, for the parts of
// cf-origin that do the same thing on both: test the configuration, reload, read all of it.
package web

import (
	"github.com/sonole/cf-origin/internal/apache"
	"github.com/sonole/cf-origin/internal/nginx"
	"github.com/sonole/cf-origin/internal/sys"
)

func IsApache() bool { return sys.Web() == "apache" }

// Present: there is a web server cf-origin can work with.
func Present() bool { return sys.Web() != "" }

// Name is how the web server is called in what cf-origin prints.
func Name() string {
	if IsApache() {
		return "Apache"
	}
	return "nginx"
}

// Test runs the web server's own check of its configuration.
func Test() (string, bool) {
	if IsApache() {
		return apache.Test()
	}
	return sys.Run("nginx", "-t")
}

func Reload() {
	if IsApache() {
		apache.Reload()
		return
	}
	nginx.Reload()
}

// Dump is the whole configuration as the web server reads it.
func Dump() string {
	if IsApache() {
		return apache.Dump()
	}
	out, _ := sys.Run("nginx", "-T")
	return out
}

// File is the path of a file of cf-origin's that the whole web server reads.
func File(name string) string { return sys.WebConfDir() + "/00-cf-origin-" + name + ".conf" }

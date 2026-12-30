package checks

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/sonole/cf-origin/internal/report"
	"github.com/sonole/cf-origin/internal/sys"
)

// An application behind nginx already gets the visitor's address from nginx: as the address of the connection
// (PHP through FastCGI), or in a header that nginx sets (a Node or Python application behind proxy_pass).
// What goes wrong is an application that also believes forwarded headers from anybody: a visitor can then
// name any address as his own. These checks read a few well-known files and look for exactly that.

func read(path string) string {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > 2<<20 {
		return ""
	}
	b, _ := os.ReadFile(path)
	return string(b)
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// noComments drops whole-line comments, so that a commented-out example is not taken for a setting.
func noComments(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

type finding struct {
	app   string
	level string // ok | warn | info
	text  string
}

var (
	laravelStar   = regexp.MustCompile(`(?s)trustProxies\s*\(\s*(?:at\s*:\s*)?['"]\*['"]|\$proxies\s*=\s*['"]\*['"]`)
	laravelSome   = regexp.MustCompile(`trustProxies\s*\(|\$proxies\s*=\s*\[?\s*['"\[]`)
	wpRemoteAddr  = regexp.MustCompile(`\$_SERVER\s*\[\s*['"]REMOTE_ADDR['"]\s*\]\s*=\s*[^;]*HTTP_(X_FORWARDED_FOR|CF_CONNECTING_IP|X_REAL_IP)`)
	symfonyAll    = regexp.MustCompile(`(?m)trusted_proxies\s*:\s*['"]?[^#\n]*(0\.0\.0\.0/0|REMOTE_ADDR)`)
	drupalOn      = regexp.MustCompile(`\$settings\s*\[\s*['"]reverse_proxy['"]\s*\]\s*=\s*TRUE`)
	drupalAddrs   = regexp.MustCompile(`\$settings\s*\[\s*['"]reverse_proxy_addresses['"]\s*\]`)
	expressAll    = regexp.MustCompile(`['"]trust proxy['"]\s*,\s*true\b`)
	expressSome   = regexp.MustCompile(`['"]trust proxy['"]`)
	djangoXFF     = regexp.MustCompile(`(?m)^\s*(USE_X_FORWARDED_HOST\s*=\s*True|SECURE_PROXY_SSL_HEADER\s*=)`)
	uvicornAll    = regexp.MustCompile(`forwarded[-_]allow[-_]ips[= ]+['"]?\*`)
	proxyFix      = regexp.MustCompile(`ProxyFix\s*\(`)
	railsAll      = regexp.MustCompile(`trusted_proxies\s*=.*0\.0\.0\.0/0`)
	nextcloudTP   = regexp.MustCompile(`['"]trusted_proxies['"]\s*=>`)
	nextcloudProd = regexp.MustCompile(`['"]instanceid['"]\s*=>`)
)

const ownAddressOnly = "Trust only this server itself (127.0.0.1), which is where nginx hands the request over"

// detect looks at one directory and says which application lives there and how it treats a proxy.
func detect(dir string) *finding {
	j := func(parts ...string) string { return filepath.Join(append([]string{dir}, parts...)...) }
	switch {
	case exists(j("artisan")) && exists(j("bootstrap", "app.php")):
		src := noComments(read(j("bootstrap", "app.php")) + "\n" + read(j("app", "Http", "Middleware", "TrustProxies.php")))
		switch {
		case laravelStar.MatchString(src):
			return &finding{"Laravel", "warn", "trusts every proxy ('*'), so a visitor can name any address as his own in X-Forwarded-For. " + ownAddressOnly + ": " + sys.NoBreak("trustProxies(at: '127.0.0.1')") + ", or drop the setting: nginx already hands Laravel the visitor's address"}
		case laravelSome.MatchString(src):
			return &finding{"Laravel", "ok", "trusts named proxies only"}
		}
		return &finding{"Laravel", "ok", "trusts no proxy headers; the visitor's address comes from nginx"}
	case exists(j("wp-config.php")):
		if wpRemoteAddr.MatchString(noComments(read(j("wp-config.php")))) {
			return &finding{"WordPress", "warn", "wp-config.php sets REMOTE_ADDR from a forwarded header. With cf-origin that is not needed (nginx already hands WordPress the visitor's address), and it lets a visitor name any address: remove the line"}
		}
		return &finding{"WordPress", "ok", "takes the visitor's address from nginx; nothing to set"}
	case exists(j("occ")) && exists(j("config", "config.php")) && nextcloudProd.MatchString(read(j("config", "config.php"))):
		if nextcloudTP.MatchString(noComments(read(j("config", "config.php")))) {
			return &finding{"Nextcloud", "info", "has trusted_proxies set. It should name only this server (127.0.0.1): nginx already hands Nextcloud the visitor's address"}
		}
		return &finding{"Nextcloud", "ok", "takes the visitor's address from nginx; no trusted_proxies needed"}
	case exists(j("bin", "console")) && exists(j("config", "packages")):
		if symfonyAll.MatchString(read(j("config", "packages", "framework.yaml")) + "\n" + read(j(".env"))) {
			return &finding{"Symfony", "warn", "trusted_proxies covers every address (0.0.0.0/0 or REMOTE_ADDR), so forwarded headers are believed from anybody. " + ownAddressOnly}
		}
		return &finding{"Symfony", "ok", "does not trust forwarded headers from everybody"}
	case exists(j("sites", "default", "settings.php")) && exists(j("core")):
		src := noComments(read(j("sites", "default", "settings.php")))
		if drupalOn.MatchString(src) && !drupalAddrs.MatchString(src) {
			return &finding{"Drupal", "warn", "reverse_proxy is on without reverse_proxy_addresses. " + ownAddressOnly + ", or switch reverse_proxy off: nginx already hands Drupal the visitor's address"}
		}
		return &finding{"Drupal", "ok", "takes the visitor's address from nginx"}
	case exists(j("manage.py")):
		for _, s := range pythonFiles(dir, "settings.py") {
			if djangoXFF.MatchString(read(s)) {
				return &finding{"Django", "info", "reads forwarded headers (USE_X_FORWARDED_HOST or SECURE_PROXY_SSL_HEADER). That is right only while nothing but nginx can reach the application: bind it to 127.0.0.1 or a socket"}
			}
		}
		return &finding{"Django", "info", "behind proxy_pass it sees nginx (127.0.0.1) as the visitor. Take the address from the X-Real-IP or X-Forwarded-For header that nginx sets, and bind the application to 127.0.0.1 or a socket"}
	case exists(j("config", "application.rb")) && exists(j("Gemfile")):
		if railsAll.MatchString(read(j("config", "application.rb")) + read(j("config", "environments", "production.rb"))) {
			return &finding{"Rails", "warn", "trusted_proxies covers every address, so forwarded headers are believed from anybody. " + ownAddressOnly}
		}
		return &finding{"Rails", "ok", "trusts local proxies only, which is its default and is right behind nginx"}
	case exists(j("package.json")):
		pkg := read(j("package.json"))
		switch {
		case strings.Contains(pkg, `"next"`):
			return &finding{"Next.js", "info", "behind proxy_pass it sees nginx as the visitor. Read the address from the x-forwarded-for or x-real-ip header that nginx sets, and let only nginx reach the port (bind to 127.0.0.1)"}
		case strings.Contains(pkg, `"express"`) || strings.Contains(pkg, `"fastify"`) || strings.Contains(pkg, `"@nestjs/core"`):
			src := ""
			for _, f := range []string{"app.js", "server.js", "index.js", "src/app.js", "src/server.js", "src/index.js", "src/main.ts", "src/app.ts", "src/server.ts", "src/index.ts"} {
				src += noComments(read(j(f))) + "\n"
			}
			switch {
			case expressAll.MatchString(src):
				return &finding{"Node (Express)", "warn", "'trust proxy' is true: forwarded headers are believed from anybody, so a visitor can name any address. Set it to 'loopback', which is where nginx hands the request over"}
			case expressSome.MatchString(src):
				return &finding{"Node (Express)", "ok", "'trust proxy' names what it trusts"}
			}
			return &finding{"Node", "info", "behind proxy_pass it sees nginx as the visitor. In Express set 'trust proxy' to 'loopback' and read req.ip; let only nginx reach the port"}
		case strings.Contains(pkg, `"react"`) || strings.Contains(pkg, `"vue"`) || strings.Contains(pkg, `"@angular/core"`) || strings.Contains(pkg, `"svelte"`):
			return &finding{"JavaScript front end (React, Vue, Angular, Svelte)", "ok", "runs in the browser; the server only hands out files, nothing to set"}
		}
	}
	// Python web applications without Django
	for _, f := range []string{"requirements.txt", "pyproject.toml", "Pipfile"} {
		req := strings.ToLower(read(j(f)))
		if req == "" {
			continue
		}
		name := ""
		switch {
		case strings.Contains(req, "fastapi"):
			name = "FastAPI"
		case strings.Contains(req, "flask"):
			name = "Flask"
		}
		if name == "" {
			continue
		}
		src := ""
		for _, p := range append(pythonFiles(dir, "app.py"), append(pythonFiles(dir, "main.py"), append(pythonFiles(dir, "wsgi.py"), j("Procfile"), j("gunicorn.conf.py"), j("docker-compose.yml"))...)...) {
			src += noComments(read(p)) + "\n"
		}
		switch {
		case uvicornAll.MatchString(src):
			return &finding{name, "warn", "forwarded headers are accepted from every address (forwarded-allow-ips '*'), so a visitor can name any address. Allow 127.0.0.1 only"}
		case proxyFix.MatchString(src):
			return &finding{name, "info", "uses ProxyFix. Count one proxy (x_for=1): that is nginx. More than one lets a visitor add an address of his own"}
		}
		return &finding{name, "info", "behind proxy_pass it sees nginx as the visitor. Read the address from the header nginx sets (ProxyFix with x_for=1, or forwarded-allow-ips 127.0.0.1), and let only nginx reach the port"}
	}
	return nil
}

// pythonFiles finds a file by name in a directory and one level below it.
func pythonFiles(dir, name string) []string {
	var out []string
	if p := filepath.Join(dir, name); exists(p) {
		out = append(out, p)
	}
	m, _ := filepath.Glob(filepath.Join(dir, "*", name))
	return append(out, m...)
}

// static recognises a directory that holds only files for the browser: nothing there runs on the server, so
// nothing reads forwarded headers.
func static(dir string) *finding {
	for _, f := range []string{"flutter_bootstrap.js", "flutter.js", "main.dart.js"} {
		if exists(filepath.Join(dir, f)) {
			return &finding{"Flutter web", "ok", "is static files: nothing here reads forwarded headers"}
		}
	}
	if !exists(filepath.Join(dir, "index.html")) && !exists(filepath.Join(dir, "index.htm")) {
		return nil
	}
	for _, pattern := range []string{"*.php", "*.py", "*.rb", "*.cgi", "*.pl", "*.jsp", "*.aspx"} {
		if m, _ := filepath.Glob(filepath.Join(dir, pattern)); len(m) > 0 {
			return nil
		}
	}
	return &finding{"Static files", "ok", "only: nothing here reads forwarded headers"}
}

// Apps says for every site how what answers there treats forwarded headers: a well-known application in the
// site's directory (or the one above it, where frameworks keep their code), a program nginx hands the requests
// to, or plain files. A site where none of these is recognised is named too, so that it is clear what was not
// looked at. nginxConf is nginx's whole configuration ("" without nginx); skipPorts as for forwards.
func Apps(r *report.Report, sites []string, roots map[string]string, nginxConf string, skipPorts ...string) {
	for s := range roots {
		if !sys.Contains(sites, s) {
			sites = append(sites, s)
		}
	}
	if len(sites) == 0 {
		return
	}
	sites = append([]string(nil), sites...)
	sort.Strings(sites)
	nginxConf = inlined(nginxConf)
	r.Section("applications and the proxy (what answers at each site; nothing is changed)")
	say := func(s string, level, text string) {
		switch level {
		case "warn":
			r.Warn("%s: %s", s, text)
		case "ok":
			r.Ok("%s: %s", s, text)
		default:
			r.Info("%s: %s", s, text)
		}
	}
	seen := map[string]string{}
	for _, s := range sites {
		said := false
		if root := roots[s]; root != "" {
			for _, dir := range []string{root, filepath.Dir(root)} {
				f := detect(dir)
				if f == nil {
					continue
				}
				if first, have := seen[dir]; have {
					r.Info("%s: the same application as %s", s, first)
				} else if seen[dir] = s; f.level == "info" {
					say(s, "info", f.app+": "+f.text)
				} else {
					say(s, f.level, f.app+" "+f.text)
				}
				said = true
				break
			}
		}
		for _, f := range forwards(nginxConf, s, skipPorts...) {
			level, text := f.judge()
			say(s, level, text)
			said = true
		}
		if said {
			continue
		}
		if f := static(roots[s]); roots[s] != "" && f != nil {
			say(s, "ok", f.app+" "+f.text)
		} else {
			r.Info("%s: no well-known application recognised, so not looked at", s)
		}
	}
}

package checks

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// A site, or a path of it, that nginx hands to a program on this server (proxy_pass to a local port). The
// program sees nginx as the visitor, so it has to take the visitor's address from a header nginx sets, and that
// header is only as good as what nginx puts in it.
type forward struct {
	path    string            // the location, "" for the whole site
	target  string            // 127.0.0.1:8788
	headers map[string]string // the address headers nginx sets for it, lower case name: value
}

var (
	serverStart = regexp.MustCompile(`(?m)^[ \t]*server[ \t]*\{`)
	serverName  = regexp.MustCompile(`(?m)(?:^|[;{])\s*server_name\s+([^;]+);`)
	proxyPass   = regexp.MustCompile(`(?m)(?:^|[;{])\s*proxy_pass\s+(?:https?://)?(127\.0\.0\.1|localhost|\[::1\])(:\d+)?[^;]*;`)
	setHeader   = regexp.MustCompile(`(?mi)(?:^|[;{])\s*proxy_set_header\s+(X-Real-IP|X-Forwarded-For)\s+([^;]+);`)
	locationOf  = regexp.MustCompile(`location\s+(?:[=~^*]+\s+)?(\S+)\s*$`)
)

var (
	confFile    = regexp.MustCompile(`(?m)^# configuration file (\S+):[ \t]*$`)
	includeLine = regexp.MustCompile(`(?m)(^|[;{}])([ \t]*)include[ \t]+([^;]+);`)
)

// inlined puts the files an include line names where the line stands. "nginx -T" prints every file by itself, so
// a location that a panel keeps in a file of its own (Plesk's vhost_nginx.conf) is not inside the server block it
// belongs to until this is done. Text that is not the output of "nginx -T" comes back as it is.
func inlined(full string) string {
	marks := confFile.FindAllStringSubmatchIndex(full, -1)
	if len(marks) == 0 {
		return full
	}
	files, order := map[string]string{}, []string{}
	for i, m := range marks {
		end := len(full)
		if i+1 < len(marks) {
			end = marks[i+1][0]
		}
		name := full[m[2]:m[3]]
		files[name] = full[m[1]:end]
		order = append(order, name)
	}
	sort.Strings(order[1:])
	base := path.Dir(order[0])
	var expand func(text string, depth int) string
	expand = func(text string, depth int) string {
		if depth > 10 {
			return text
		}
		return includeLine.ReplaceAllStringFunc(text, func(line string) string {
			m := includeLine.FindStringSubmatch(line)
			pattern := strings.Trim(strings.TrimSpace(m[3]), `"'`)
			if !path.IsAbs(pattern) {
				pattern = path.Join(base, pattern)
			}
			var b strings.Builder
			b.WriteString(m[1])
			for _, name := range order {
				if ok, _ := path.Match(pattern, name); ok || name == pattern {
					b.WriteString("\n" + expand(files[name], depth+1) + "\n")
				}
			}
			return b.String()
		})
	}
	return expand(files[order[0]], 0)
}

// block returns the text between the brace at open and its partner, and where it ends.
func block(s string, open int) (string, int) {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[open+1 : i], i
			}
		}
	}
	return s[open+1:], len(s)
}

// addressHeaders reads the proxy_set_header lines of one level of the configuration, not of the blocks inside it.
func addressHeaders(body string) map[string]string {
	var flat strings.Builder
	depth := 0
	for _, c := range body {
		switch c {
		case '{':
			depth++
		case '}':
			depth--
		default:
			if depth == 0 {
				flat.WriteRune(c)
			}
		}
		if depth == 0 && (c == '{' || c == '}') {
			flat.WriteByte(';')
		}
	}
	out := map[string]string{}
	for _, m := range setHeader.FindAllStringSubmatch(flat.String(), -1) {
		out[strings.ToLower(m[1])] = strings.TrimSpace(m[2])
	}
	return out
}

// forwards finds, in nginx's whole configuration, what the server blocks of a site hand to a local program.
// skipPorts are local ports that are not a program of the site (Plesk's Apache behind nginx).
func forwards(full, site string, skipPorts ...string) []forward {
	var out []forward
	seen := map[string]bool{}
	for _, loc := range serverStart.FindAllStringIndex(full, -1) {
		server, _ := block(full, loc[1]-1)
		named := false
		for _, m := range serverName.FindAllStringSubmatch(server, -1) {
			for _, n := range strings.Fields(strings.NewReplacer(`"`, "", "'", "").Replace(strings.ToLower(m[1]))) {
				named = named || n == site
			}
		}
		if !named {
			continue
		}
		serverHeaders := addressHeaders(server)
		for _, m := range proxyPass.FindAllStringSubmatchIndex(server, -1) {
			host, port := server[m[2]:m[3]], ""
			if m[4] >= 0 {
				port = server[m[4]:m[5]]
			}
			skip := false
			for _, p := range skipPorts {
				skip = skip || port == ":"+p
			}
			if skip {
				continue
			}
			f := forward{target: host + port, headers: serverHeaders}
			// the block the line stands in: a location, or the server itself
			depth, open := 0, -1
			for i := m[0]; i >= 0 && open < 0; i-- {
				switch server[i] {
				case '}':
					depth++
				case '{':
					if depth == 0 {
						open = i
					}
					depth--
				}
			}
			if open >= 0 {
				if l := locationOf.FindStringSubmatch(strings.TrimRight(server[:open], " \t")); l != nil {
					f.path = l[1]
				}
				body, _ := block(server, open)
				// nginx takes the headers of the outer level only where the inner one sets none at all
				if own := addressHeaders(body); len(own) > 0 || strings.Contains(body, "proxy_set_header") {
					f.headers = own
				}
			}
			if key := f.path + " " + f.target; !seen[key] {
				seen[key] = true
				out = append(out, f)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

var asArrived = regexp.MustCompile(`(?i)\$http_(cf_connecting_ip|x_forwarded_for|x_real_ip|true_client_ip)\b`)

// judge says what the program is told about the visitor.
func (f forward) judge() (level, text string) {
	what := "handed to a program on " + f.target
	if f.path != "" && f.path != "/" {
		what = f.path + " is " + what
	}
	var names []string
	for n := range f.headers {
		names = append(names, n)
	}
	sort.Strings(names)
	pretty := map[string]string{"x-real-ip": "X-Real-IP", "x-forwarded-for": "X-Forwarded-For"}
	for _, n := range names {
		if v := f.headers[n]; asArrived.MatchString(v) {
			return "warn", what + ", and nginx passes it " + pretty[n] + " " + v + ": a header as it arrived, so whoever reaches the server directly can name any address as his own. Pass $remote_addr: nginx has already put the visitor's address there, and only for requests from Cloudflare"
		}
	}
	for _, n := range names {
		if v := f.headers[n]; strings.Contains(v, "$realip_remote_addr") {
			return "warn", what + ", and nginx passes it " + pretty[n] + " " + v + ": that is Cloudflare's address, not the visitor's. Pass $remote_addr"
		}
	}
	if v, ok := f.headers["x-real-ip"]; ok && strings.Contains(v, "$remote_addr") {
		return "ok", what + "; nginx passes it the visitor's address (X-Real-IP " + v + ")"
	}
	if v, ok := f.headers["x-forwarded-for"]; ok {
		return "ok", what + "; nginx passes it X-Forwarded-For " + v + ", where the last address is the visitor's"
	}
	return "info", what + ", and nginx passes it no address header: the program sees nginx (127.0.0.1) as every visitor. To tell it: proxy_set_header X-Real-IP $remote_addr;"
}

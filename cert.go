package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func readCertificate(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("no certificate in PEM form")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

// presentedIs says whether this server presents exactly this certificate for the name.
func presentedIs(domain string, want *x509.Certificate) bool {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", net.JoinHostPort(firstPublicAddress(), "443"),
		&tls.Config{ServerName: domain, InsecureSkipVerify: true})
	if err != nil {
		return false
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	return len(certs) > 0 && bytes.Equal(certs[0].Raw, want.Raw)
}

// presentedCheck asks this server which certificate it presents for the name.
func presentedCheck(r *report, domain string, want *x509.Certificate) {
	addr := net.JoinHostPort(firstPublicAddress(), "443")
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{ServerName: domain, InsecureSkipVerify: true})
	if err != nil {
		r.warn("%s: the server gave no certificate on %s", domain, addr)
		return
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) > 0 && bytes.Equal(certs[0].Raw, want.Raw) {
		r.ok("%s: the server presents this certificate", domain)
	} else {
		r.bad("%s: the server presents another certificate than the one cf-origin installed", domain)
	}
}

var pleskCertLine = regexp.MustCompile(`(?m)^\s*Certificate:\s*(.*)$`)

// csrFor writes a certificate request that belongs to the key and names what the certificate names. Some Plesk
// versions want one next to key and certificate; Cloudflare keeps the one it made, but any request made with the
// same key fits.
func csrFor(cert *x509.Certificate, certPEM, keyPEM []byte) ([]byte, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: cert.Subject, DNSNames: cert.DNSNames}, pair.PrivateKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// readPEM reads one pasted PEM block from the terminal: everything from its BEGIN line to its END line.
// kind is the word the BEGIN line must hold ("PRIVATE KEY" or "CERTIFICATE").
func readPEM(in *bufio.Reader, kind string) (string, error) {
	var b strings.Builder
	inside := false
	for {
		line, err := in.ReadString('\n')
		l := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(l, "-----BEGIN "):
			if !strings.Contains(l, kind) {
				return "", fmt.Errorf("that is a %s, not a %s", strings.Trim(strings.TrimPrefix(l, "-----BEGIN "), "- "), kind)
			}
			inside = true
			b.Reset()
			b.WriteString(l + "\n")
		case inside:
			b.WriteString(l + "\n")
			if strings.HasPrefix(l, "-----END ") {
				return b.String(), nil
			}
		}
		if err != nil {
			return "", fmt.Errorf("the input ended before the END line")
		}
	}
}

func ttyEcho(tty *os.File, on bool) {
	arg := "-echo"
	if on {
		arg = "echo"
	}
	c := exec.Command("stty", arg)
	c.Stdin = tty
	c.Run()
}

// pasteBlock asks for one block until it gets one of the right kind (three tries).
func pasteBlock(tty *os.File, in *bufio.Reader, kind string, hidden bool) string {
	for try := 1; ; try++ {
		if hidden {
			ttyEcho(tty, false)
		}
		block, err := readPEM(in, kind)
		if hidden {
			ttyEcho(tty, true)
			fmt.Println()
		}
		if err == nil {
			fmt.Printf("  received: %d lines\n", strings.Count(block, "\n"))
			return block
		}
		if try == 3 || strings.Contains(err.Error(), "input ended") {
			die("%v", err)
		}
		fmt.Printf("  %v. Paste the %s again:\n", err, kind)
	}
}

// isProxied says whether every address the name resolves to is one of Cloudflare's.
func isProxied(domain string, ranges []string) (bool, []string) {
	addrs, _ := net.LookupHost(domain)
	inside, total := countInside(addrs, ranges)
	return total > 0 && inside == total, addrs
}

// proxiedCheck: browsers do not trust an origin certificate, only Cloudflare may see it. So the name has to be proxied.
func proxiedCheck(domain string, ranges []string, force bool) {
	ok, addrs := isProxied(domain, ranges)
	if ok {
		fmt.Printf("  ok: %s resolves to Cloudflare (%s), so only Cloudflare will see this certificate\n", domain, strings.Join(addrs, " "))
		return
	}
	fmt.Printf("  %s resolves to: %s\n", domain, orNothing(addrs))
	if !force {
		die("%s is not behind Cloudflare's proxy. With an origin certificate installed, visitors would get a security warning. Switch the proxy on first (SSL mode Full (strict) works with the current certificate), or use --force", domain)
	}
	fmt.Printf("  --force: going on although %s is not proxied\n", domain)
}

var serverNameLine = regexp.MustCompile(`(?m)(?:^|[;{])\s*server_name\s+([^;]+);`)

// serverSites lists the sites of this server: Plesk's own list, or else the names nginx serves.
func serverSites() []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] || !strings.Contains(n, ".") || strings.ContainsAny(n, "*~^$\\ ") || net.ParseIP(n) != nil {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	if platform() == "plesk" {
		list, _ := run("plesk", "bin", "site", "--list")
		for _, l := range strings.Split(list, "\n") {
			add(l)
		}
	} else if hasNginx() {
		full, _ := run("nginx", "-T")
		for _, m := range serverNameLine.FindAllStringSubmatch(full, -1) {
			for _, n := range strings.Fields(m[1]) {
				add(n)
			}
		}
	}
	sort.Strings(out)
	return out
}

func pleskCurrentCert(domain string) string {
	out, _ := run("plesk", "bin", "site", "--info", domain)
	if m := pleskCertLine.FindStringSubmatch(out); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// chooseSites shows the sites of the server and lets the person pick the ones that get the certificate. A site
// holds one certificate; one certificate can serve several sites when it names them all.
func chooseSites(in *bufio.Reader, ranges []string, force bool) []string {
	sites := serverSites()
	if len(sites) == 0 {
		fmt.Print("No sites were found on this server. Domain the certificate is for (e.g. example.com): ")
		l, _ := in.ReadString('\n')
		if l = strings.TrimSpace(l); l != "" {
			return []string{l}
		}
		die("no domain given")
	}
	fmt.Println("Sites on this server:")
	var eligible []int
	for i, d := range sites {
		state := "NOT behind Cloudflare's proxy: cannot take an origin certificate yet"
		if ok, _ := isProxied(d, ranges); ok {
			state = "behind Cloudflare"
			eligible = append(eligible, i)
		} else if force {
			eligible = append(eligible, i)
		}
		now := ""
		if platform() == "plesk" {
			if c := pleskCurrentCert(d); c != "" {
				now = " | certificate now: " + c
			}
		}
		fmt.Printf("  %2d) %-32s %s%s\n", i+1, d, state, now)
	}
	if len(eligible) == 0 {
		die("no site of this server is behind Cloudflare's proxy yet, and that comes first: browsers do not trust an origin certificate, only Cloudflare does. The current certificate keeps working with the proxy on (SSL mode Full (strict)).\nThe steps in order, with where to click: cf-origin guide")
	}
	def := ""
	if len(eligible) == 1 {
		def = fmt.Sprint(eligible[0] + 1)
	}
	prompt := "\nWhich sites get the new certificate? Numbers separated by spaces, or \"a\" for all that are behind Cloudflare"
	if def != "" {
		prompt += " [" + def + "]"
	}
	fmt.Print(prompt + ": ")
	l, _ := in.ReadString('\n')
	l = strings.TrimSpace(strings.ReplaceAll(l, ",", " "))
	if l == "" {
		l = def
	}
	var chosen []string
	if strings.EqualFold(l, "a") || strings.EqualFold(l, "all") {
		for _, i := range eligible {
			chosen = append(chosen, sites[i])
		}
	} else {
		for _, f := range strings.Fields(l) {
			n, err := strconv.Atoi(f)
			if err != nil || n < 1 || n > len(sites) {
				die("'%s' is not a number from the list", f)
			}
			ok := false
			for _, e := range eligible {
				ok = ok || e == n-1
			}
			if !ok {
				die("%s is not behind Cloudflare's proxy. With an origin certificate installed, its visitors would get a security warning. Switch the proxy on first, or use --force", sites[n-1])
			}
			if !contains(chosen, sites[n-1]) {
				chosen = append(chosen, sites[n-1])
			}
		}
	}
	if len(chosen) == 0 {
		die("no site chosen")
	}
	return chosen
}

func cmdCert(args []string) {
	needRoot()
	const usage = `usage: cf-origin cert install                                            guided: choose the sites, then paste key and certificate
       cf-origin cert install --domain NAME[,NAME...]                    guided, for these sites
       cf-origin cert install --domain NAME[,NAME...] --cert FILE --key FILE     from two files
       --force installs although a name is not behind the proxy or the certificate is not Cloudflare's`
	if len(args) > 0 && args[0] == "renew" {
		lock()
		done, problems := renewCerts(loadConfig(), len(args) > 1 && args[1] == "--force")
		for _, l := range append(done, problems...) {
			fmt.Println(l)
		}
		if len(done)+len(problems) == 0 {
			fmt.Println("nothing to renew: no certificate issued through the API has under 30 days left")
		}
		if len(problems) > 0 {
			os.Exit(1)
		}
		return
	}
	if len(args) == 0 || args[0] != "install" {
		die(usage)
	}
	var domains []string
	var certPath, keyPath string
	force, viaAPI, validity := false, false, 5475
	for i := 1; i < len(args); i++ {
		next := func() string {
			if i+1 >= len(args) {
				die(usage)
			}
			i++
			return args[i]
		}
		switch args[i] {
		case "--domain":
			for _, d := range strings.Split(next(), ",") {
				if d = strings.ToLower(strings.TrimSpace(d)); d != "" && !contains(domains, d) {
					domains = append(domains, d)
				}
			}
		case "--cert":
			certPath = next()
		case "--key":
			keyPath = next()
		case "--force":
			force = true
		case "--api":
			viaAPI = true
		case "--days":
			validity, _ = strconv.Atoi(next())
			ok := false
			for _, v := range validities {
				ok = ok || v == validity
			}
			if !ok {
				die("--days takes one of 7, 30, 90, 365, 730, 1095, 5475 (the validities Cloudflare offers)")
			}
		default:
			die("unknown option for cert install: %s", args[i])
		}
	}
	if (certPath == "") != (keyPath == "") {
		die("give both --cert and --key, or neither (then they are asked for)\n" + usage)
	}
	ranges := readLines(stateDir + "/ranges")
	if len(ranges) == 0 {
		ranges, _ = fetchRanges()
	}

	var certPEM, keyPEM []byte
	guided := certPath == "" && !viaAPI
	if viaAPI {
		token := apiToken()
		if certPath != "" {
			die("--api issues the certificate itself: give no files with it")
		}
		if token == "" {
			die("not connected to Cloudflare. First: cf-origin cloudflare connect   (or paste the certificate: cf-origin cert install)")
		}
		if len(domains) == 0 {
			tty, err := os.Open("/dev/tty")
			if err != nil || !isTerminal(os.Stdout) {
				die("say which sites: cf-origin cert install --api --domain NAME[,NAME...]")
			}
			domains = chooseSites(bufio.NewReader(tty), ranges, force)
			tty.Close()
		}
		for _, d := range domains {
			proxiedCheck(d, ranges, force)
		}
		hostnames, err := apiHostnames(token, domains)
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("asking Cloudflare for an origin certificate for: %s (%d days)\n", strings.Join(hostnames, " "), validity)
		var e error
		if certPEM, keyPEM, e = apiIssue(token, hostnames, validity); e != nil {
			die("no certificate was issued, nothing is changed. %v", e)
		}
	} else if !guided {
		if len(domains) == 0 {
			die(usage)
		}
		var err error
		if certPEM, err = os.ReadFile(certPath); err != nil {
			die("cannot read the certificate file %s", certPath)
		}
		if keyPEM, err = os.ReadFile(keyPath); err != nil {
			die("cannot read the key file %s", keyPath)
		}
	} else {
		// Guided: choose the sites, say where to get the two blocks, and wait for each to be pasted.
		tty, err := os.Open("/dev/tty")
		if err != nil || !isTerminal(os.Stdout) {
			die("no terminal to paste on. Use `ssh -t`, or give the two files:\n" + usage)
		}
		defer tty.Close()
		in := bufio.NewReader(tty)
		if len(domains) == 0 {
			domains = chooseSites(in, ranges, force)
		}
		fmt.Printf("checking %s first:\n", strings.Join(domains, ", "))
		for _, d := range domains {
			proxiedCheck(d, ranges, force)
		}
		fmt.Printf(`
Create the certificate in Cloudflare:
  1. Open https://dash.cloudflare.com and choose the domain.
  2. Go to SSL/TLS > Origin Server and press "Create Certificate".
  3. Keep "Generate private key and CSR with Cloudflare" (RSA 2048). The hostnames must cover:
       %s
     (the suggested "example.com" and "*.example.com" cover a domain and its subdomains.)
     Choose the validity (15 years) and press "Create".
  4. Keep the format on PEM. The page now shows two boxes. Leave it open: Cloudflare shows the
     private key only this once.

Step 1 of 2: copy the content of the box "Private Key" and paste it here.
It is not shown while you paste. cf-origin goes on by itself after the END line.
`, strings.Join(domains, "\n       "))
		keyPEM = []byte(pasteBlock(tty, in, "PRIVATE KEY", true))
		fmt.Println("\nStep 2 of 2: copy the content of the box \"Origin Certificate\" and paste it here.")
		certPEM = []byte(pasteBlock(tty, in, "CERTIFICATE", false))
		fmt.Println()
	}

	fmt.Println("checking the certificate:")
	var cert *x509.Certificate
	if block, _ := pem.Decode(certPEM); block != nil && block.Type == "CERTIFICATE" {
		cert, _ = x509.ParseCertificate(block.Bytes)
	}
	if cert == nil {
		die("what was given as the certificate is not a certificate in PEM form")
	}
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	fmt.Println("  issuer: " + cert.Issuer.String())
	fmt.Println("  names:  " + strings.Join(cert.DNSNames, " "))
	fmt.Printf("  valid until %s (%d days)\n", cert.NotAfter.Format("2006-01-02"), days)
	if !strings.Contains(strings.ToLower(cert.Issuer.String()), "cloudflare") && !force {
		die("this certificate is not issued by Cloudflare's origin CA (issuer above). --force installs it anyway")
	}
	if time.Now().After(cert.NotAfter) {
		die("the certificate has expired")
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		die("the key does not belong to this certificate (%v)", err)
	}
	fmt.Println("  ok: the key belongs to the certificate")
	// Every chosen site must be named by the certificate, before any of them is touched.
	var uncovered []string
	for _, d := range domains {
		if cert.VerifyHostname(d) != nil {
			uncovered = append(uncovered, d)
		}
	}
	if len(uncovered) > 0 {
		die("the certificate does not cover %s (names above). Nothing was installed", strings.Join(uncovered, ", "))
	}
	fmt.Println("  ok: it covers " + strings.Join(domains, ", "))
	if !guided && !viaAPI {
		for _, d := range domains {
			proxiedCheck(d, ranges, force)
		}
	}

	r := &report{}
	for _, domain := range domains {
		fmt.Printf("\n%s:\n", domain)
		installCert(domain, cert, certPEM, keyPEM)
		os.MkdirAll(stateDir+"/certs", 0o755)
		os.WriteFile(stateDir+"/certs/"+domain, certPEM, 0o644)
		if viaAPI {
			writeFile(apiCertMark(domain), fmt.Sprint(validity)+"\n", 0o644)
		} else {
			os.Remove(apiCertMark(domain))
		}
		logf("origin certificate installed for %s (valid until %s)", domain, cert.NotAfter.Format("2006-01-02"))
	}
	fmt.Println()
	// A panel rebuilds and reloads the web server after the assignment, which takes a while. Wait for it
	// before judging; on a server without a panel the two lines have to be put in by hand first.
	wait := 2 * time.Second
	if reloadedForCert {
		wait = 15 * time.Second // a reload is taken up by nginx's workers a moment later
	}
	if platform() == "plesk" {
		wait = 90 * time.Second
		if n, err := strconv.Atoi(os.Getenv("CF_ORIGIN_CERT_WAIT")); err == nil {
			wait = time.Duration(n) * time.Second
		}
	}
	said := false
	for end := time.Now().Add(wait); ; {
		all := true
		for _, domain := range domains {
			all = all && presentedIs(domain, cert)
		}
		if all || time.Now().After(end) {
			break
		}
		if !said && wait > 2*time.Second {
			fmt.Println("waiting for the web server to take up the new certificate (up to " + wait.String() + ") ...")
			said = true
		}
		time.Sleep(2 * time.Second)
	}
	for _, domain := range domains {
		presentedCheck(r, domain, cert)
	}
	if r.failed > 0 && platform() == "plesk" {
		fmt.Println("The certificate is stored and assigned in Plesk, but the web server did not present it in time.")
		fmt.Println("Look again in a minute with: cf-origin status")
	}
	if r.failed > 0 {
		os.Exit(1)
	}
}

// reloadedForCert: nginx was reloaded for a certificate in this run, so it is worth waiting for it.
var reloadedForCert bool

// installCert puts the checked certificate in place for one site.
func installCert(domain string, cert *x509.Certificate, certPEM, keyPEM []byte) {
	if platform() == "plesk" {
		// Plesk takes the parts as files. They go into a private folder that is removed afterwards.
		tmp, err := os.MkdirTemp("", "cf-origin-cert-")
		if err != nil {
			die("%v", err)
		}
		certPath, keyPath := tmp+"/cert.pem", tmp+"/key.pem"
		if os.WriteFile(certPath, certPEM, 0o600) != nil || os.WriteFile(keyPath, keyPEM, 0o600) != nil {
			os.RemoveAll(tmp)
			die("could not write to %s", tmp)
		}
		name := "Cloudflare Origin " + domain + " " + time.Now().Format("2006-01-02")
		before := pleskCurrentCert(domain)
		fail := ""
		if list, _ := run("plesk", "bin", "certificate", "--list", "-domain", domain); !strings.Contains(list, name) {
			out, ok := run("plesk", "bin", "certificate", "--create", name, "-domain", domain, "-key-file", keyPath, "-cert-file", certPath)
			if !ok {
				// Some Plesk versions want a certificate request as well.
				if csr, err := csrFor(cert, certPEM, keyPEM); err == nil && os.WriteFile(tmp+"/request.csr", csr, 0o600) == nil {
					out2, ok2 := run("plesk", "bin", "certificate", "--create", name, "-domain", domain, "-csr-file", tmp+"/request.csr", "-key-file", keyPath, "-cert-file", certPath)
					ok, out = ok2, out+" | with a request: "+out2
				}
			}
			if !ok {
				fail = "Plesk did not take the certificate: " + out
			}
		}
		if fail == "" {
			if out, ok := run("plesk", "bin", "site", "--update", domain, "-certificate-name", name); !ok {
				fail = fmt.Sprintf("Plesk holds the certificate '%s' but could not assign it to %s (%s). Assign it in Plesk: Websites & Domains > %s > Hosting Settings", name, domain, out, domain)
			}
		}
		os.RemoveAll(tmp)
		if fail != "" {
			die("%s", fail)
		}
		if before != name {
			writeFile(stateDir+"/cert-before-"+domain, before+"\n", 0o644)
		}
		shown := before
		if shown == "" {
			shown = "NAME OF THE OLD ONE"
		}
		fmt.Printf("  Plesk: '%s' is assigned (before: '%s')\n", name, before)
		fmt.Printf("  To go back:  plesk bin site --update %s -certificate-name '%s'\n", domain, shown)
		fmt.Println("  Webmail and mail have their own certificate settings in Plesk; this did not change them.")
		return
	}
	dir := certDir + "/" + domain
	os.MkdirAll(dir, 0o700)
	os.Chmod(certDir, 0o700)
	os.Chmod(dir, 0o700)
	if err := os.WriteFile(dir+"/cert.pem", certPEM, 0o644); err != nil {
		die("could not store the certificate: %v", err)
	}
	if err := os.WriteFile(dir+"/key.pem", keyPEM, 0o600); err != nil {
		die("could not store the key: %v", err)
	}
	os.Chmod(dir+"/key.pem", 0o600)
	// Where nginx already reads these two files, a reload is all it takes.
	if full, _ := run("nginx", "-T"); hasNginx() && strings.Contains(full, dir+"/cert.pem") {
		if _, ok := run("nginx", "-t"); ok {
			nginxReload()
			reloadedForCert = true
			fmt.Println("  Stored, and nginx (which already reads these files) is reloaded.")
			return
		}
		fmt.Println("  Stored, but nginx -t fails now, so nginx was not reloaded: look at it.")
		return
	}
	fmt.Println("  Stored. This server has no panel, so put these two lines into its server block and reload nginx:")
	fmt.Printf("    ssl_certificate     %s/cert.pem;\n    ssl_certificate_key %s/key.pem;\n", dir, dir)
}

func orNothing(list []string) string {
	if len(list) == 0 {
		return "nothing"
	}
	return strings.Join(list, " ")
}

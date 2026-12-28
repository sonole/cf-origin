package cert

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
	"strconv"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/cfranges"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/report"
	"github.com/sonole/cf-origin/internal/sys"
	"github.com/sonole/cf-origin/internal/vhosts"
	"github.com/sonole/cf-origin/internal/web"
)

func Read(path string) (*x509.Certificate, error) {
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
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", net.JoinHostPort(sys.FirstPublicAddress(), "443"),
		&tls.Config{ServerName: domain, InsecureSkipVerify: true})
	if err != nil {
		return false
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	return len(certs) > 0 && bytes.Equal(certs[0].Raw, want.Raw)
}

// PresentedCheck asks this server which certificate it presents for the name.
func PresentedCheck(r *report.Report, domain string, want *x509.Certificate) {
	addr := net.JoinHostPort(sys.FirstPublicAddress(), "443")
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{ServerName: domain, InsecureSkipVerify: true})
	if err != nil {
		r.Warn("%s: the server gave no certificate on %s", domain, addr)
		return
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) > 0 && bytes.Equal(certs[0].Raw, want.Raw) {
		r.Ok("%s: the server presents this certificate", domain)
	} else {
		r.Bad("%s: the server presents another certificate than the one cf-origin installed", domain)
	}
}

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

// pasteBlock asks for one block until it gets one of the right kind (three tries).
func pasteBlock(tty *os.File, in *bufio.Reader, kind string, hidden bool) string {
	for try := 1; ; try++ {
		if hidden {
			sys.TTYEcho(tty, false)
		}
		block, err := readPEM(in, kind)
		if hidden {
			sys.TTYEcho(tty, true)
			fmt.Println()
		}
		if err == nil {
			fmt.Printf("  received: %d lines\n", strings.Count(block, "\n"))
			return block
		}
		if try == 3 || strings.Contains(err.Error(), "input ended") {
			sys.Die("%v", err)
		}
		fmt.Printf("  %v. Paste the %s again:\n", err, kind)
	}
}

// chooseSites shows the sites of the server and lets the person pick the ones that get the certificate. A site
// holds one certificate; one certificate can serve several sites when it names them all.
func chooseSites(in *bufio.Reader, ranges []string, force bool) []string {
	sites := vhosts.Sites()
	if len(sites) == 0 {
		fmt.Print("No sites were found on this server. Domain the certificate is for (e.g. example.com): ")
		l, _ := in.ReadString('\n')
		if l = strings.TrimSpace(l); l != "" {
			return []string{l}
		}
		sys.Die("no domain given")
	}
	fmt.Println("Sites on this server:")
	var eligible []int
	for i, d := range sites {
		state := "NOT behind Cloudflare's proxy: cannot take an origin certificate yet"
		if ok, _ := vhosts.IsProxied(d, ranges); ok {
			state = "behind Cloudflare"
			eligible = append(eligible, i)
		} else if force {
			eligible = append(eligible, i)
		}
		now := ""
		if sys.Platform() == "plesk" {
			if c := vhosts.PleskCurrentCert(d); c != "" {
				now = " | certificate now: " + c
			}
		}
		fmt.Printf("  %2d) %-32s %s%s\n", i+1, d, state, now)
	}
	if len(eligible) == 0 {
		sys.Die("no site of this server is behind Cloudflare's proxy yet, and that comes first: browsers do not trust an origin certificate, only Cloudflare does. The current certificate keeps working with the proxy on (SSL mode Full (strict)).\nThe steps in order, with where to click: cf-origin guide")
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
				sys.Die("'%s' is not a number from the list", f)
			}
			ok := false
			for _, e := range eligible {
				ok = ok || e == n-1
			}
			if !ok {
				sys.Die("%s is not behind Cloudflare's proxy. With an origin certificate installed, its visitors would get a security warning. Switch the proxy on first, or use --force", sites[n-1])
			}
			if !sys.Contains(chosen, sites[n-1]) {
				chosen = append(chosen, sites[n-1])
			}
		}
	}
	if len(chosen) == 0 {
		sys.Die("no site chosen")
	}
	return chosen
}

func Command(args []string) {
	sys.NeedRoot()
	const usage = `usage: cf-origin cert install                                            guided: choose the sites, then paste key and certificate
       cf-origin cert install --domain NAME[,NAME...]                    guided, for these sites
       cf-origin cert install --domain NAME[,NAME...] --cert FILE --key FILE     from two files
       --webmail / --no-webmail   on Plesk: give the webmail name of each site the same certificate, or leave it (asked otherwise)
       --force installs although a name is not behind the proxy or the certificate is not Cloudflare's`
	if len(args) > 0 && args[0] == "renew" {
		sys.Lock()
		done, problems := Renew(config.Load(), len(args) > 1 && args[1] == "--force")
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
		sys.Die(usage)
	}
	var domains []string
	var certPath, keyPath string
	force, viaAPI, validity := false, false, 5475
	webmail := "" // "yes", "no", or asked where there is somebody to ask
	for i := 1; i < len(args); i++ {
		next := func() string {
			if i+1 >= len(args) {
				sys.Die(usage)
			}
			i++
			return args[i]
		}
		switch args[i] {
		case "--domain":
			for _, d := range strings.Split(next(), ",") {
				if d = strings.ToLower(strings.TrimSpace(d)); d != "" && !sys.Contains(domains, d) {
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
		case "--webmail":
			webmail = "yes"
		case "--no-webmail":
			webmail = "no"
		case "--days":
			validity, _ = strconv.Atoi(next())
			ok := false
			for _, v := range validities {
				ok = ok || v == validity
			}
			if !ok {
				sys.Die("--days takes one of 7, 30, 90, 365, 730, 1095, 5475 (the validities Cloudflare offers)")
			}
		default:
			sys.Die("unknown option for cert install: %s", args[i])
		}
	}
	if (certPath == "") != (keyPath == "") {
		sys.Die("give both --cert and --key, or neither (then they are asked for)\n" + usage)
	}
	ranges := sys.ReadLines(sys.StateDir + "/ranges")
	if len(ranges) == 0 {
		ranges, _ = cfranges.Fetch()
	}

	var certPEM, keyPEM []byte
	var ttyIn *bufio.Reader // the terminal of the guided way, for a later question
	guided := certPath == "" && !viaAPI
	if viaAPI {
		token := cfapi.Token()
		if certPath != "" {
			sys.Die("--api issues the certificate itself: give no files with it")
		}
		if token == "" {
			sys.Die("not connected to Cloudflare. First: cf-origin cloudflare connect   (or paste the certificate: cf-origin cert install)")
		}
		if len(domains) == 0 {
			tty, err := os.Open("/dev/tty")
			if err != nil || !sys.IsTerminal(os.Stdout) {
				sys.Die("say which sites: cf-origin cert install --api --domain NAME[,NAME...]")
			}
			domains = chooseSites(bufio.NewReader(tty), ranges, force)
			tty.Close()
		}
		for _, d := range domains {
			vhosts.ProxiedCheck(d, ranges, force)
		}
		hostnames, err := apiHostnames(token, domains)
		if err != nil {
			sys.Die("%v", err)
		}
		fmt.Printf("asking Cloudflare for an origin certificate for: %s (%d days)\n", strings.Join(hostnames, " "), validity)
		var e error
		if certPEM, keyPEM, e = apiIssue(token, hostnames, validity); e != nil {
			sys.Die("no certificate was issued, nothing is changed. %v", e)
		}
	} else if !guided {
		if len(domains) == 0 {
			sys.Die(usage)
		}
		var err error
		if certPEM, err = os.ReadFile(certPath); err != nil {
			sys.Die("cannot read the certificate file %s", certPath)
		}
		if keyPEM, err = os.ReadFile(keyPath); err != nil {
			sys.Die("cannot read the key file %s", keyPath)
		}
	} else {
		// Guided: choose the sites, say where to get the two blocks, and wait for each to be pasted.
		tty, err := os.Open("/dev/tty")
		if err != nil || !sys.IsTerminal(os.Stdout) {
			sys.Die("no terminal to paste on. Use `ssh -t`, or give the two files:\n" + usage)
		}
		defer tty.Close()
		in := bufio.NewReader(tty)
		ttyIn = in
		if len(domains) == 0 {
			domains = chooseSites(in, ranges, force)
		}
		fmt.Printf("checking %s first:\n", strings.Join(domains, ", "))
		for _, d := range domains {
			vhosts.ProxiedCheck(d, ranges, force)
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
		sys.Die("what was given as the certificate is not a certificate in PEM form")
	}
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	fmt.Println("  issuer: " + cert.Issuer.String())
	fmt.Println("  names:  " + strings.Join(cert.DNSNames, " "))
	fmt.Printf("  valid until %s (%d days)\n", cert.NotAfter.Format("2006-01-02"), days)
	if !strings.Contains(strings.ToLower(cert.Issuer.String()), "cloudflare") && !force {
		sys.Die("this certificate is not issued by Cloudflare's origin CA (issuer above). --force installs it anyway")
	}
	if time.Now().After(cert.NotAfter) {
		sys.Die("the certificate has expired")
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		sys.Die("the key does not belong to this certificate (%v)", err)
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
		sys.Die("the certificate does not cover %s (names above). Nothing was installed", strings.Join(uncovered, ", "))
	}
	fmt.Println("  ok: it covers " + strings.Join(domains, ", "))
	if !guided && !viaAPI {
		for _, d := range domains {
			vhosts.ProxiedCheck(d, ranges, force)
		}
	}

	withWebmail := webmailChoice(domains, cert, ranges, webmail, ttyIn, force)

	r := &report.Report{}
	for _, domain := range domains {
		fmt.Printf("\n%s:\n", domain)
		installCert(domain, cert, certPEM, keyPEM)
		if sys.Contains(withWebmail, domain) {
			assignWebmail(domain, pleskCertName(domain))
		}
		os.MkdirAll(sys.StateDir+"/certs", 0o755)
		os.WriteFile(sys.StateDir+"/certs/"+domain, certPEM, 0o644)
		if viaAPI {
			sys.WriteFile(APIMark(domain), fmt.Sprint(validity)+"\n", 0o644)
		} else {
			os.Remove(APIMark(domain))
		}
		sys.Logf("origin certificate installed for %s (valid until %s)", domain, cert.NotAfter.Format("2006-01-02"))
	}
	fmt.Println()
	// A panel rebuilds and reloads the web server after the assignment, which takes a while. Wait for it
	// before judging; on a server without a panel the two lines have to be put in by hand first.
	wait := 2 * time.Second
	if reloadedForCert {
		wait = 15 * time.Second // a reload is taken up by nginx's workers a moment later
	}
	if sys.Platform() == "plesk" {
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
			if WebmailFollows(domain) {
				all = all && presentedIs("webmail."+domain, cert)
			}
		}
		if all {
			// A reloading web server lets its old workers answer for a moment longer: give them time to go,
			// so that the check below is not answered by one of them.
			time.Sleep(time.Second)
			break
		}
		if time.Now().After(end) {
			break
		}
		if !said && wait > 2*time.Second {
			fmt.Println("waiting for the web server to take up the new certificate (up to " + wait.String() + ") ...")
			said = true
		}
		time.Sleep(2 * time.Second)
	}
	for _, domain := range domains {
		PresentedCheck(r, domain, cert)
		if WebmailFollows(domain) {
			PresentedCheck(r, "webmail."+domain, cert)
		}
	}
	if r.Failed > 0 && sys.Platform() == "plesk" {
		fmt.Println("The certificate is stored and assigned in Plesk, but the web server did not present it in time.")
		fmt.Println("Look again in a minute with: cf-origin status")
	}
	if r.Failed > 0 {
		os.Exit(1)
	}
}

// reloadedForCert: nginx was reloaded for a certificate in this run, so it is worth waiting for it.
var reloadedForCert bool

// installCert puts the checked certificate in place for one site.
func installCert(domain string, cert *x509.Certificate, certPEM, keyPEM []byte) {
	if sys.Platform() == "plesk" {
		// Plesk takes the parts as files. They go into a private folder that is removed afterwards.
		tmp, err := os.MkdirTemp("", "cf-origin-cert-")
		if err != nil {
			sys.Die("%v", err)
		}
		certPath, keyPath := tmp+"/cert.pem", tmp+"/key.pem"
		if os.WriteFile(certPath, certPEM, 0o600) != nil || os.WriteFile(keyPath, keyPEM, 0o600) != nil {
			os.RemoveAll(tmp)
			sys.Die("could not write to %s", tmp)
		}
		name := pleskCertName(domain)
		before := vhosts.PleskCurrentCert(domain)
		fail := ""
		if list, _ := sys.Run("plesk", "bin", "certificate", "--list", "-domain", domain); !strings.Contains(list, name) {
			out, ok := sys.Run("plesk", "bin", "certificate", "--create", name, "-domain", domain, "-key-file", keyPath, "-cert-file", certPath)
			if !ok {
				// Some Plesk versions want a certificate request as well.
				if csr, err := csrFor(cert, certPEM, keyPEM); err == nil && os.WriteFile(tmp+"/request.csr", csr, 0o600) == nil {
					out2, ok2 := sys.Run("plesk", "bin", "certificate", "--create", name, "-domain", domain, "-csr-file", tmp+"/request.csr", "-key-file", keyPath, "-cert-file", certPath)
					ok, out = ok2, out+" | with a request: "+out2
				}
			}
			if !ok {
				fail = "Plesk did not take the certificate: " + out
			}
		}
		if fail == "" {
			if out, ok := sys.Run("plesk", "bin", "site", "--update", domain, "-certificate-name", name); !ok {
				fail = fmt.Sprintf("Plesk holds the certificate '%s' but could not assign it to %s (%s). Assign it in Plesk: Websites & Domains > %s > Hosting Settings", name, domain, out, domain)
			}
		}
		os.RemoveAll(tmp)
		if fail != "" {
			sys.Die("%s", fail)
		}
		if before != name {
			sys.WriteFile(sys.StateDir+"/cert-before-"+domain, before+"\n", 0o644)
		}
		shown := before
		if shown == "" {
			shown = "NAME OF THE OLD ONE"
		}
		fmt.Printf("  Plesk: '%s' is assigned (before: '%s')\n", name, before)
		fmt.Printf("  To go back:  plesk bin site --update %s -certificate-name '%s'\n", domain, shown)
		fmt.Println("  The mail server (IMAP, SMTP) has its own certificate setting in Plesk; this does not change it.")
		return
	}
	dir := sys.CertDir + "/" + domain
	os.MkdirAll(dir, 0o700)
	os.Chmod(sys.CertDir, 0o700)
	os.Chmod(dir, 0o700)
	if err := os.WriteFile(dir+"/cert.pem", certPEM, 0o644); err != nil {
		sys.Die("could not store the certificate: %v", err)
	}
	if err := os.WriteFile(dir+"/key.pem", keyPEM, 0o600); err != nil {
		sys.Die("could not store the key: %v", err)
	}
	os.Chmod(dir+"/key.pem", 0o600)
	// Where nginx already reads these two files, a reload is all it takes.
	if web.Present() && strings.Contains(web.Dump(), dir+"/cert.pem") {
		if _, ok := web.Test(); ok {
			web.Reload()
			reloadedForCert = true
			fmt.Printf("  Stored, and %s (which already reads these files) is reloaded.\n", web.Name())
			return
		}
		fmt.Printf("  Stored, but the configuration test of %s fails now, so it was not reloaded: look at it.\n", web.Name())
		return
	}
	if web.IsApache() {
		fmt.Println("  Stored. This server has no panel, so put these two lines into the site's <VirtualHost *:443> and reload Apache:")
		fmt.Printf("    SSLCertificateFile    %s/cert.pem\n    SSLCertificateKeyFile %s/key.pem\n", dir, dir)
		return
	}
	fmt.Println("  Stored. This server has no panel, so put these two lines into its server block and reload nginx:")
	fmt.Printf("    ssl_certificate     %s/cert.pem;\n    ssl_certificate_key %s/key.pem;\n", dir, dir)
}

// pleskCertName is the name the certificate gets in the site's certificate list in Plesk.
func pleskCertName(domain string) string {
	return "Cloudflare Origin " + domain + " " + time.Now().Format("2006-01-02")
}

// WebmailMark records that the webmail name of a site was given the site's certificate, so a renewal takes it along.
func WebmailMark(domain string) string { return sys.StateDir + "/cert-webmail-" + domain }

// WebmailFollows: the webmail of this site was given the site's certificate by cf-origin.
func WebmailFollows(domain string) bool {
	_, err := os.Stat(WebmailMark(domain))
	return err == nil
}

// PleskWebmailCert names the certificate Plesk has assigned to the webmail of a domain, "" when it cannot be told.
func PleskWebmailCert(domain string) string {
	out, _ := sys.Run("plesk", "bin", "domain_pref", "--info", domain)
	for _, l := range strings.Split(out, "\n") {
		low := strings.ToLower(l)
		if i := strings.Index(l, ":"); i > 0 && strings.Contains(low[:i], "webmail") && strings.Contains(low[:i], "certificate") {
			return strings.TrimSpace(l[i+1:])
		}
	}
	return ""
}

// webmailChoice decides, on Plesk, for which of the sites the webmail name gets the certificate as well. It is
// never done unasked: webmail keeps a setting of its own in Plesk, and whoever runs this may want it left alone.
func webmailChoice(domains []string, cert *x509.Certificate, ranges []string, choice string, in *bufio.Reader, force bool) []string {
	if sys.Platform() != "plesk" || choice == "no" {
		return nil
	}
	var can, names []string
	for _, d := range domains {
		w := "webmail." + d
		if strings.HasPrefix(d, "webmail.") {
			continue
		}
		if addrs, _ := net.LookupHost(w); len(addrs) == 0 {
			continue // no webmail name in the DNS
		}
		if cert.VerifyHostname(w) != nil {
			fmt.Printf("  %s is not named by this certificate: webmail keeps the certificate it has\n", w)
			continue
		}
		if proxied, _ := vhosts.IsProxied(w, ranges); !proxied && !force {
			fmt.Printf("  %s is not behind Cloudflare's proxy: browsers reach it directly and would not trust this certificate, so webmail keeps the one it has\n", w)
			continue
		}
		can, names = append(can, d), append(names, w)
	}
	if len(can) == 0 {
		return nil
	}
	if choice == "yes" {
		return can
	}
	if in == nil {
		tty, err := os.Open("/dev/tty")
		if err != nil || !sys.IsTerminal(os.Stdout) {
			fmt.Printf("  webmail (%s) keeps the certificate it has. To give it this one as well, add --webmail\n", strings.Join(names, ", "))
			return nil
		}
		defer tty.Close()
		in = bufio.NewReader(tty)
	}
	fmt.Printf("\nWebmail: %s is behind the proxy too, and this certificate covers it.\n", strings.Join(names, ", "))
	if (sys.Asker{In: in}).Yes("Use this certificate for webmail as well?", false) {
		return can
	}
	fmt.Println("  webmail keeps the certificate it has")
	return nil
}

// assignWebmail gives the webmail of a Plesk domain the certificate of that name, which the domain already holds.
func assignWebmail(domain, name string) bool {
	before := PleskWebmailCert(domain)
	if out, ok := sys.Run("plesk", "bin", "domain_pref", "--update", domain, "-webmail_certificate", name); !ok {
		fmt.Printf("  Plesk did not assign the certificate to webmail (%s).\n  By hand: Domains > %s > Mail > Mail Settings > \"SSL/TLS certificate for webmail\" > '%s'\n", strings.TrimSpace(out), domain, name)
		return false
	}
	if before != name && before != "" {
		sys.WriteFile(sys.StateDir+"/cert-webmail-before-"+domain, before+"\n", 0o644)
	}
	sys.WriteFile(WebmailMark(domain), name+"\n", 0o644)
	shown := before
	if shown == "" || shown == name {
		shown = strings.Join(sys.ReadLines(sys.StateDir+"/cert-webmail-before-"+domain), "")
	}
	if shown == "" {
		shown = "NAME OF THE OLD ONE"
	}
	fmt.Printf("  Plesk: webmail.%s uses it as well\n", domain)
	fmt.Printf("  To go back:  plesk bin domain_pref --update %s -webmail_certificate '%s'\n", domain, shown)
	sys.Logf("origin certificate assigned to webmail.%s", domain)
	return true
}

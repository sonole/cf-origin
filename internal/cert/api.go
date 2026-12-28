package cert

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/mail"
	"github.com/sonole/cf-origin/internal/sys"
)

// apiIssue has Cloudflare's origin CA sign a certificate for the names. The key is made here and never leaves
// this server.
func apiIssue(token string, hostnames []string, days int) (certPEM, keyPEM []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hostnames[0]}, DNSNames: hostnames}, key)
	if err != nil {
		return nil, nil, err
	}
	var res struct {
		Certificate string `json:"certificate"`
	}
	body := map[string]any{
		"csr":                string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		"hostnames":          hostnames,
		"request_type":       "origin-rsa",
		"requested_validity": days,
	}
	if err := cfapi.Call(token, "POST", "/certificates", body, &res); err != nil {
		return nil, nil, err
	}
	if !strings.Contains(res.Certificate, "BEGIN CERTIFICATE") {
		return nil, nil, fmt.Errorf("Cloudflare answered without a certificate")
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return []byte(strings.TrimSpace(res.Certificate) + "\n"), keyPEM, nil
}

var validities = []int{7, 30, 90, 365, 730, 1095, 5475}

// apiHostnames: the zone and its wildcard for each chosen site, as Cloudflare's own form suggests.
func apiHostnames(token string, domains []string) ([]string, error) {
	var out []string
	for _, d := range domains {
		z, err := cfapi.ZoneFor(token, d)
		if err != nil {
			return nil, err
		}
		for _, n := range []string{z.Name, "*." + z.Name} {
			if !sys.Contains(out, n) {
				out = append(out, n)
			}
		}
		// A name two levels below the zone is not covered by its wildcard.
		if d != z.Name && strings.Count(strings.TrimSuffix(d, "."+z.Name), ".") > 0 && !sys.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out, nil
}

func APIMark(domain string) string { return sys.StateDir + "/cert-api-" + domain }

// Renew reissues the certificates cf-origin got through the API when they have under 30 days left
// (or all of them, with force). Returns what it did, for the log and the mail.
func Renew(cfg config.Config, force bool) (done []string, problems []string) {
	marks, _ := filepath.Glob(sys.StateDir + "/cert-api-*")
	sort.Strings(marks)
	token := cfapi.Token()
	handled := map[string]bool{}
	for _, m := range marks {
		domain := strings.TrimPrefix(filepath.Base(m), "cert-api-")
		if handled[domain] {
			continue
		}
		cert, err := Read(sys.StateDir + "/certs/" + domain)
		if err != nil {
			continue
		}
		left := int(time.Until(cert.NotAfter).Hours() / 24)
		if !force && left >= 30 {
			continue
		}
		if token == "" {
			problems = append(problems, fmt.Sprintf("%s: %d days left, and cf-origin is no longer connected to Cloudflare", domain, left))
			continue
		}
		days, _ := strconv.Atoi(strings.Join(sys.ReadLines(m), ""))
		if days == 0 {
			days = 5475
		}
		certPEM, keyPEM, err := apiIssue(token, cert.DNSNames, days)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %d days left, a new certificate could not be issued: %v", domain, left, err))
			continue
		}
		block, _ := pem.Decode(certPEM)
		fresh, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			problems = append(problems, domain+": Cloudflare's answer is not a certificate")
			continue
		}
		// One certificate may serve several sites of this server: give the new one to all that had the old one.
		for _, m2 := range marks {
			d2 := strings.TrimPrefix(filepath.Base(m2), "cert-api-")
			old, err := Read(sys.StateDir + "/certs/" + d2)
			if err != nil || !bytes.Equal(old.Raw, cert.Raw) || fresh.VerifyHostname(d2) != nil {
				continue
			}
			fmt.Printf("%s: renewing (the old certificate had %d days left)\n", d2, left)
			installCert(d2, fresh, certPEM, keyPEM)
			if WebmailFollows(d2) && fresh.VerifyHostname("webmail."+d2) == nil {
				assignWebmail(d2, pleskCertName(d2))
			}
			os.WriteFile(sys.StateDir+"/certs/"+d2, certPEM, 0o644)
			handled[d2] = true
			done = append(done, fmt.Sprintf("%s: new origin certificate, valid until %s", d2, fresh.NotAfter.Format("2006-01-02")))
			sys.Logf("origin certificate renewed for %s (valid until %s)", d2, fresh.NotAfter.Format("2006-01-02"))
		}
	}
	if len(done) > 0 {
		mail.Notify(cfg, "origin certificate renewed", "cf-origin renewed through Cloudflare's API:\n\n"+strings.Join(done, "\n"))
	}
	if len(problems) > 0 {
		for _, p := range problems {
			sys.Logf("certificate renewal FAILED: %s", p)
		}
		mail.Notify(cfg, "origin certificate NOT renewed", "cf-origin could not renew:\n\n"+strings.Join(problems, "\n")+
			"\n\nLook at it with: cf-origin status\nRenew by hand with: cf-origin cert install")
	}
	return done, problems
}

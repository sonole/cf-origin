package lock

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/cert"
	"github.com/sonole/cf-origin/internal/cfapi"
	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/mail"
	"github.com/sonole/cf-origin/internal/nginx"
	"github.com/sonole/cf-origin/internal/report"
	"github.com/sonole/cf-origin/internal/sys"
)

var (
	zoneCA     = sys.CertDir + "/zone-ca.pem"
	zoneCAKey  = sys.CertDir + "/zone-ca.key"
	lockBundle = sys.CertDir + "/lock-bundle.pem"
	zoneState  = sys.StateDir + "/lock-zone.json"
)

type zoneCert struct {
	Zone    string `json:"zone"`
	CertID  string `json:"cert_id"`
	Expires string `json:"expires"` // 2006-01-02
}

func readZoneState() map[string]zoneCert {
	out := map[string]zoneCert{}
	if b, err := os.ReadFile(zoneState); err == nil {
		json.Unmarshal(b, &out)
	}
	return out
}

func saveZoneState(s map[string]zoneCert) {
	b, _ := json.MarshalIndent(s, "", "  ")
	sys.WriteFile(zoneState, string(b)+"\n", 0o600)
}

// ZoneCertOn: nginx trusts only this server's own CA.
func ZoneCertOn() bool {
	b, _ := os.ReadFile(activeFile())
	return strings.Contains(string(b), "ssl_client_certificate "+zoneCA+";")
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

// ensureZoneCA returns this server's CA for the lock, making it on first use. Its key never leaves the server.
func ensureZoneCA() (*x509.Certificate, *rsa.PrivateKey, error) {
	if cb, err := os.ReadFile(zoneCA); err == nil {
		if kb, err := os.ReadFile(zoneCAKey); err == nil {
			cblock, _ := pem.Decode(cb)
			kblock, _ := pem.Decode(kb)
			if cblock != nil && kblock != nil {
				ca, err1 := x509.ParseCertificate(cblock.Bytes)
				key, err2 := x509.ParsePKCS1PrivateKey(kblock.Bytes)
				if err1 == nil && err2 == nil && time.Until(ca.NotAfter) > 400*24*time.Hour {
					return ca, key, nil
				}
			}
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{Organization: []string{"cf-origin"}, CommonName: "cf-origin lock CA " + sys.Hostname()},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	os.MkdirAll(sys.CertDir, 0o755)
	if err := os.WriteFile(zoneCAKey, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		return nil, nil, err
	}
	os.Chmod(zoneCAKey, 0o600)
	if err := sys.WriteFile(zoneCA, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), 0o644); err != nil {
		return nil, nil, err
	}
	ca, _ := x509.ParseCertificate(der)
	return ca, key, nil
}

// makeZoneLeaf signs a client certificate for Cloudflare to show: two years, as in Cloudflare's own example.
func makeZoneLeaf(ca *x509.Certificate, caKey *rsa.PrivateKey) (certPEM, keyPEM []byte, notAfter time.Time, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, notAfter, err
	}
	notAfter = time.Now().AddDate(2, 0, 0)
	if notAfter.After(ca.NotAfter) {
		notAfter = ca.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{Organization: []string{"cf-origin"}, CommonName: "cf-origin origin pull " + sys.Hostname()},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, notAfter, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), notAfter, nil
}

type uploaded struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// uploadZoneCert hands a new client certificate to Cloudflare for the zone and waits until it is in use there.
func uploadZoneCert(token string, z *cfapi.Zone, ca *x509.Certificate, caKey *rsa.PrivateKey) (zoneCert, error) {
	certPEM, keyPEM, notAfter, err := makeZoneLeaf(ca, caKey)
	if err != nil {
		return zoneCert{}, err
	}
	var up uploaded
	if err := cfapi.Call(token, "POST", "/zones/"+z.ID+"/origin_tls_client_auth", map[string]string{"certificate": string(certPEM), "private_key": string(keyPEM)}, &up); err != nil {
		return zoneCert{}, err
	}
	zc := zoneCert{Zone: z.Name, CertID: up.ID, Expires: notAfter.Format("2006-01-02")}
	deadline := time.Now().Add(time.Duration(envInt("CF_ORIGIN_ZONE_WAIT", 300)) * time.Second)
	for up.Status != "active" {
		if strings.Contains(up.Status, "timed_out") || up.Status == "deleted" || time.Now().After(deadline) {
			return zc, fmt.Errorf("Cloudflare did not put the certificate for %s into use (its state: %s)", z.Name, up.Status)
		}
		time.Sleep(time.Duration(envInt("CF_ORIGIN_ZONE_POLL", 5)) * time.Second)
		if err := cfapi.Call(token, "GET", "/zones/"+z.ID+"/origin_tls_client_auth/"+up.ID, nil, &up); err != nil {
			return zc, err
		}
	}
	return zc, nil
}

func writeLockFile(caFile string) error {
	if len(PerSite()) > 0 {
		return writeSiteLock(caFile)
	}
	old, had := os.ReadFile(ConfFile)
	if err := sys.WriteFile(ConfFile, lockTextFor(caFile), 0o644); err != nil {
		return err
	}
	if out, ok := sys.Run("nginx", "-t"); !ok {
		if had == nil {
			sys.WriteFile(ConfFile, string(old), 0o644)
		}
		return fmt.Errorf("nginx does not accept the lock file, the one before is back: %s", out)
	}
	nginx.Reload()
	return nil
}

func throughCloudflareOK(names []string, tries int) string {
	bad := ""
	for i := 0; i < tries; i++ {
		bad = ""
		for _, n := range names {
			if status, body, err := fetchSite(n, false); err != nil || refused(status, body) {
				bad = fmt.Sprintf("%s through Cloudflare: status %d", n, status)
				break
			}
		}
		if bad == "" {
			return ""
		}
		time.Sleep(2 * time.Second)
	}
	return bad
}

func cmdLockZone() {
	token := cfapi.Token()
	if token == "" {
		sys.Die("the lock with a certificate of your own needs the API: cf-origin cloudflare connect")
	}
	if !IsOn() {
		sys.Die("first the plain lock: cf-origin lock   (this one builds on it, so that the sites are never without a lock in between)")
	}
	names := lockNames()
	if bad := throughCloudflareOK(names, 2); bad != "" {
		sys.Die("the sites do not answer through Cloudflare even now (%s). Nothing is changed", bad)
	}
	zones, _, missing, err := cfapi.ServerZones(token)
	if len(PerSite()) > 0 {
		zones, missing, err = zonesOf(token, names)
	}
	if err != nil {
		sys.Die("%v", err)
	}
	if len(missing) > 0 {
		sys.Die("the token sees no zone for %s; every locked site must be covered", strings.Join(missing, ", "))
	}
	ca, caKey, err := ensureZoneCA()
	if err != nil {
		sys.Die("could not make the CA: %v", err)
	}
	fmt.Printf("  ok    this server's own CA for the lock: %s (valid until %s; its key stays here, in %s)\n", ca.Subject.CommonName, ca.NotAfter.Format("2006-01-02"), zoneCAKey)

	// nginx trusts both for the change-over: Cloudflare's shared CA and this server's own.
	shared, err := os.ReadFile(pullCA)
	if err != nil {
		sys.Die("%s is missing: run cf-origin lock again first", pullCA)
	}
	own, _ := os.ReadFile(zoneCA)
	sys.WriteFile(lockBundle, strings.TrimSpace(string(shared))+"\n"+string(own), 0o644)
	if err := writeLockFile(lockBundle); err != nil {
		sys.Die("%v", err)
	}
	fmt.Println("  ok    for the change-over nginx accepts both: Cloudflare's shared certificate and the zone's own")

	state := readZoneState()
	for _, z := range zones {
		if zc, ok := state[z.ID]; ok {
			var up uploaded
			if end, _ := time.Parse("2006-01-02", zc.Expires); time.Until(end) > 30*24*time.Hour &&
				cfapi.Call(token, "GET", "/zones/"+z.ID+"/origin_tls_client_auth/"+zc.CertID, nil, &up) == nil && up.Status == "active" {
				fmt.Printf("  ok    %s: the certificate uploaded earlier is in use at Cloudflare (until %s)\n", z.Name, zc.Expires)
				continue
			}
		}
		fmt.Printf("  ...   %s: handing a new client certificate to Cloudflare and waiting for it to be in use\n", z.Name)
		zc, err := uploadZoneCert(token, z, ca, caKey)
		if zc.CertID != "" {
			state[z.ID] = zc
			saveZoneState(state)
		}
		if err != nil {
			sys.Die("%v. nginx still accepts Cloudflare's shared certificate, so the sites work and stay locked as before", err)
		}
		fmt.Printf("  ok    %s: in use at Cloudflare (valid until %s)\n", z.Name, zc.Expires)
		sys.Logf("lock: zone certificate %s uploaded for %s (until %s)", zc.CertID, z.Name, zc.Expires)
	}
	for _, z := range zones {
		if err := cfapi.Call(token, "PUT", "/zones/"+z.ID+"/origin_tls_client_auth/settings", map[string]bool{"enabled": true}, nil); err != nil {
			sys.Die("could not switch zone-level Authenticated Origin Pulls on for %s: %v. The sites work and stay locked as before", z.Name, err)
		}
		fmt.Printf("  ok    %s: zone-level Authenticated Origin Pulls is on at Cloudflare\n", z.Name)
	}

	// Now trust the zone's own CA alone. If Cloudflare is not showing the new certificate yet, go back to
	// accepting both at once (a few seconds), wait, and try again.
	tries, settle := envInt("CF_ORIGIN_ZONE_TRIES", 6), envInt("CF_ORIGIN_ZONE_SETTLE", 30)
	for i := 1; ; i++ {
		fmt.Printf("  waiting %d seconds for Cloudflare's network, then trusting the zone's certificate alone (try %d of %d) ...\n", settle, i, tries)
		time.Sleep(time.Duration(settle) * time.Second)
		if err := writeLockFile(zoneCA); err != nil {
			sys.Die("%v", err)
		}
		time.Sleep(2 * time.Second)
		bad := throughCloudflareOK(names, 2)
		if bad == "" {
			break
		}
		if err := writeLockFile(lockBundle); err != nil {
			sys.Die("%v. Take the lock off (cf-origin unlock) if visitors are turned away", err)
		}
		if i >= tries {
			sys.Logf("lock: zone certificate not in use at Cloudflare after %d tries (%s); both are accepted", tries, bad)
			sys.Die("Cloudflare is still showing its shared certificate (%s). nginx accepts both again, so the sites work and are locked as before. "+
				"Try again later with the same command; the uploaded certificate is kept", bad)
		}
	}
	for _, n := range names {
		fmt.Printf("  ok    %s answers through Cloudflare with the zone's own certificate\n", n)
	}
	status, body, err := fetchSite(names[0], true)
	if err == nil && status == 400 && strings.Contains(body, noCertPhrase) {
		fmt.Println("  ok    asked directly, this server refuses")
	}
	os.Remove(lockBundle)
	sys.WriteFile(sys.StateDir+"/locked", time.Now().Format("2006-01-02 15:04:05")+" zone\n", 0o644)
	sys.Logf("lock: on with the zone's own certificate (%s)", strings.Join(names, ", "))
	fmt.Println(`
Locked with a certificate of your own. nginx no longer accepts the certificate Cloudflare shares between its
customers: only requests that Cloudflare makes for your zone get through.
The certificate at Cloudflare is valid for two years; the cron run replaces it when under 30 days are left.
Back to no lock: cf-origin unlock     Back to the plain lock: cf-origin unlock, then cf-origin lock`)
}

// RemoveAtCloudflare removes what the zone lock put at Cloudflare. Best effort: it says what it could not do.
func RemoveAtCloudflare() {
	token := cfapi.Token()
	state := readZoneState()
	if token == "" {
		if len(state) > 0 {
			fmt.Println("lock: not connected to Cloudflare, so the client certificate stays there (SSL/TLS > Origin Server). It does no harm.")
		}
		return
	}
	for id, zc := range state {
		if err := cfapi.Call(token, "PUT", "/zones/"+id+"/origin_tls_client_auth/settings", map[string]bool{"enabled": false}, nil); err != nil {
			fmt.Printf("lock: zone-level Authenticated Origin Pulls could not be switched off for %s (%v)\n", zc.Zone, err)
			continue
		}
		if err := cfapi.Call(token, "DELETE", "/zones/"+id+"/origin_tls_client_auth/"+zc.CertID, nil, nil); err != nil {
			fmt.Printf("lock: the client certificate of %s could not be deleted at Cloudflare (%v)\n", zc.Zone, err)
			continue
		}
		delete(state, id)
		fmt.Printf("lock: %s: zone-level Authenticated Origin Pulls off and its certificate deleted at Cloudflare\n", zc.Zone)
	}
	if len(state) == 0 {
		os.Remove(zoneState)
	} else {
		saveZoneState(state)
	}
}

// renewZoneCerts replaces a zone's client certificate at Cloudflare when under 30 days are left: upload the
// new one, wait until it is in use, then delete the old one. nginx is not touched: the CA stays the same.
func renewZoneCerts(cfg config.Config, force bool) {
	if !ZoneCertOn() {
		return
	}
	state := readZoneState()
	token := cfapi.Token()
	var done, problems []string
	for id, zc := range state {
		end, _ := time.Parse("2006-01-02", zc.Expires)
		left := int(time.Until(end).Hours() / 24)
		if !force && left >= 30 {
			continue
		}
		if token == "" {
			problems = append(problems, fmt.Sprintf("%s: %d days left and cf-origin is no longer connected to Cloudflare", zc.Zone, left))
			continue
		}
		ca, caKey, err := ensureZoneCA()
		if err != nil {
			problems = append(problems, zc.Zone+": "+err.Error())
			continue
		}
		fresh, err := uploadZoneCert(token, &cfapi.Zone{ID: id, Name: zc.Zone}, ca, caKey)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %d days left, the new certificate is not in use: %v", zc.Zone, left, err))
			continue
		}
		state[id] = fresh
		saveZoneState(state)
		if err := cfapi.Call(token, "DELETE", "/zones/"+id+"/origin_tls_client_auth/"+zc.CertID, nil, nil); err != nil {
			sys.Logf("lock: the old zone certificate %s of %s could not be deleted: %v", zc.CertID, zc.Zone, err)
		}
		done = append(done, fmt.Sprintf("%s: new client certificate at Cloudflare, valid until %s", zc.Zone, fresh.Expires))
		sys.Logf("lock: zone certificate of %s renewed (until %s)", zc.Zone, fresh.Expires)
	}
	for _, l := range append(done, problems...) {
		sys.Say("%s", l)
	}
	if len(done) > 0 {
		mail.Notify(cfg, "lock: client certificate renewed", "cf-origin replaced the certificate Cloudflare shows to this server:\n\n"+strings.Join(done, "\n"))
	}
	if len(problems) > 0 {
		for _, p := range problems {
			sys.Logf("lock: zone certificate renewal FAILED: %s", p)
		}
		mail.Notify(cfg, "lock: client certificate NOT renewed", "When it runs out, this server turns Cloudflare away and the sites stop working.\n\n"+
			strings.Join(problems, "\n")+"\n\nRenew by hand: cf-origin lock --renew\nOr take the lock off: cf-origin unlock")
	}
}

func zoneLockStatus(r *report.Report) {
	if ca, err := cert.Read(zoneCA); err != nil {
		r.Bad("this server's own CA for the lock is missing (%s)", zoneCA)
	} else {
		r.Ok("nginx trusts only this server's own CA (valid for %d more days)", int(time.Until(ca.NotAfter).Hours()/24))
	}
	token := cfapi.Token()
	for id, zc := range readZoneState() {
		end, _ := time.Parse("2006-01-02", zc.Expires)
		left := int(time.Until(end).Hours() / 24)
		switch {
		case left < 14:
			r.Bad("%s: the certificate Cloudflare shows runs out in %d days: cf-origin lock --renew", zc.Zone, left)
		case left < 30:
			r.Warn("%s: the certificate Cloudflare shows runs out in %d days; the cron run replaces it", zc.Zone, left)
		default:
			r.Ok("%s: the certificate Cloudflare shows is valid for %d more days", zc.Zone, left)
		}
		if token == "" {
			r.Warn("%s: cf-origin is not connected to Cloudflare, so that certificate cannot be renewed", zc.Zone)
			continue
		}
		var up uploaded
		if err := cfapi.Call(token, "GET", "/zones/"+id+"/origin_tls_client_auth/"+zc.CertID, nil, &up); err != nil {
			r.Warn("%s: its state at Cloudflare could not be read (%v)", zc.Zone, err)
		} else if up.Status != "active" {
			r.Bad("%s: at Cloudflare the certificate is %s, not active", zc.Zone, up.Status)
		}
	}
}

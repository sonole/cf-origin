package mail

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/sonole/cf-origin/internal/config"
	"github.com/sonole/cf-origin/internal/sys"
)

func TestCommand() {
	sys.NeedRoot()
	cfg := config.Load()
	if cfg.Email == "" {
		sys.Die("no mail address in the settings: cf-origin install --yes --email ADDRESS")
	}
	_, before := mailLogStatus(cfg.Email)
	if err := Notify(cfg, "test mail", "This is the test mail of cf-origin. Mail like this comes when a refresh fails or Cloudflare changes its ranges."); err != nil {
		sys.Die("could not hand the mail to sendmail: %v", err)
	}
	from := cfg.From
	if from == "" {
		from = "root@" + sys.Hostname()
	}
	fmt.Printf("handed to the mail system: from %s to %s\n", from, cfg.Email)
	// Handing it over is not delivery. The mail log says what the receiving side answered.
	// Only a line that was not there before this mail counts: an older mail to the same address proves nothing.
	status := ""
	for i := 0; i < 10 && status == ""; i++ {
		time.Sleep(2 * time.Second)
		if s, n := mailLogStatus(cfg.Email); n > before {
			status = s
		}
	}
	switch {
	case status == "":
		fmt.Println("The mail log shows nothing about it yet. Look for the mail (also in the spam folder), or in the mail log for " + cfg.Email)
	case strings.HasPrefix(status, "sent"):
		fmt.Println("The mail system says: " + status)
		fmt.Println("The receiving side took it. If it is not in the inbox, look in the spam folder.")
	default:
		fmt.Println("The mail system says: " + status)
		fmt.Println("NOT delivered. If the answer speaks of authentication, SPF or DKIM, set a sender on a domain of this server:\n  cf-origin install --yes --from ADDRESS")
		os.Exit(1)
	}
}

// mailLogStatus returns what the mail log says about the newest mail to the address ("sent (250 ...)",
// "bounced (...)", "deferred (...)", or nothing) and how many such lines the log holds.
func mailLogStatus(to string) (string, int) {
	status, count := "", 0
	for _, f := range []string{"/var/log/maillog", "/var/log/mail.log"} {
		for _, l := range sys.TailLines(f, 100000) {
			if !strings.Contains(l, "to=<"+to+">") {
				continue
			}
			if _, s, ok := strings.Cut(l, "status="); ok {
				status = s
				count++
			}
		}
	}
	if len(status) > 300 {
		status = status[:300]
	}
	return status, count
}

// sendmail hands a mail to the local mail system. No address in the settings: nothing to do.
func Notify(cfg config.Config, subject, body string) error {
	if cfg.Email == "" {
		return nil
	}
	sm, err := exec.LookPath("sendmail")
	if err != nil {
		sm = "/usr/sbin/sendmail"
	}
	if !sys.Exists(sm) {
		sys.Logf("no sendmail on this server, mail not sent: %s", subject)
		return fmt.Errorf("no sendmail on this server")
	}
	h := sys.Hostname()
	// A sender on a domain of this server with SPF and DKIM is what the big mail providers accept;
	// mail from root@ the host name is often refused by them.
	from, args := "root@"+h, []string{"-t"}
	if cfg.From != "" {
		from, args = cfg.From, []string{"-t", "-f", cfg.From}
	}
	msg := fmt.Sprintf("To: %s\nFrom: cf-origin <%s>\nSubject: [cf-origin] %s (%s)\n\n%s\n\n-- \ncf-origin %s on %s\n",
		cfg.Email, from, subject, h, body, sys.Version, h)
	c := exec.Command(sm, args...)
	c.Stdin = strings.NewReader(msg)
	return c.Run()
}

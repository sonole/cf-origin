package apache

import (
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	txt := textWith([]string{"173.245.48.0/20", "2400:cb00::/32"}, []string{`LogFormat "%a %l" common`})
	for _, want := range []string{"RemoteIPHeader CF-Connecting-IP\n", "RemoteIPTrustedProxy 173.245.48.0/20\n", "RemoteIPTrustedProxy 2400:cb00::/32\n", `LogFormat "%a %l" common`} {
		if !strings.Contains(txt, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestLogFormats(t *testing.T) {
	dump := "# configuration file /etc/apache2/apache2.conf:\n" +
		`LogFormat "%v:%p %h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" vhost_combined` + "\n" +
		`LogFormat "%h %l %u %t \"%r\" %>s %O" common` + "\n" +
		`  LogFormat "%{Referer}i -> %U" referer` + "\n" +
		`LogFormat "%{c}h %l" peer` + "\n"
	got := logFormats(dump)
	want := []string{`LogFormat "%a %l %u %t \"%r\" %>s %O" common`, `LogFormat "%v:%p %a %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" vhost_combined`}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

const dumpS = `VirtualHost configuration:
*:443                  shop.example (/etc/apache2/sites-enabled/shop.conf:1)
*:80                   is a NameVirtualHost
         default server 172.17.0.4 (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost 172.17.0.4 (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost shop.example (/etc/apache2/sites-enabled/shop.conf:12)
                 alias www.shop.example
         port 80 namevhost plain.example (/etc/apache2/sites-enabled/plain.conf:1)
ServerRoot: "/etc/apache2"
`

func TestNames(t *testing.T) {
	if got := strings.Join(namesFrom(dumpS, false), " "); got != "shop.example 172.17.0.4 www.shop.example plain.example" {
		t.Errorf("all: %s", got)
	}
	if got := strings.Join(namesFrom(dumpS, true), " "); got != "shop.example" {
		t.Errorf("https: %s", got)
	}
}
